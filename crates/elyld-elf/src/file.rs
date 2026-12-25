#[allow(unused_imports)]
use super::types::CompressionHeaderEntry;
use super::types::{
    DynamicEntry, Elf, ElfClass, ElfRel, ElfWord, File, RelocationList, SectionHeader, SymbolTable,
    SymtabEntry, Versym,
};
use super::{
    Cie, CieAtOffset, DynamicLayoutStateExt, DynamicTagValues, EhFrameHdrEntry, EpilogueLayoutExt,
    ExceptionFrame, ExceptionFrames, FDE_PC_BEGIN_OFFSET, NonAddressableCounts,
    NonAddressableIndexes, ObjectLayoutStateExt, RawSymbolName, RelrEncoder, SysvHashLayout,
    VerneedInfo, VerneedTable, VersionNames, decompress_into, dynamic_tags, has_complete_deps,
    is_eh_frame_terminator, output_section_id, part_id, process_relocation,
};
use elyld_args::elf::ElfArgs;
use elyld_error::error::{Context as _, Result};
use elyld_error::{bail, error};
use elyld_layout as layout;
use elyld_layout::DynamicSymbolDefinition;
use elyld_layout::file_writer::copy_section_data;
use elyld_layout::output_section_part_map::OutputSectionPartMap;
use elyld_layout::resolution::LoadedMetrics;
use elyld_platform as platform;
use elyld_platform::{
    Arch, Args as _, FrameIndex, ObjectFile, Platform, Relocation, RelocationSequence, Symbol as _,
};
use linker_utils::elf::sht;
use object::LittleEndian;
use object::read::elf::{
    CompressionHeader, FileHeader as _, RelocationSections, SectionHeader as _,
};
use rayon::Scope;
use rayon::prelude::*;
use std::borrow::Cow;
use std::sync::atomic::Ordering;

impl<'data, C: ElfClass> File<'data, C> {
    pub(super) fn parse_elf_bytes(data: &'data [u8], is_dynamic: bool) -> Result<Self> {
        let header = C::FileHeader::parse(data)?;
        let endian = header.endian()?;
        let architecture = elyld_util::arch::Architecture::from_elf_machine(
            C::ADDRESS_SIZE == 8,
            header.e_machine(endian),
        )?;
        let sections = header.sections(endian, data)?;
        let eflags = header.e_flags(endian);

        let mut symbols = SymbolTable::<C>::default();
        let mut versym: &[Versym] = &[];
        let mut verdef = None;
        let mut verdefnum = 0;
        let mut verneed = None;

        // Find all the sections that we're interested in a single scan of the section table so
        // as to avoid multiple scans.
        for (section_index, section) in sections.enumerate() {
            match section.sh_type(endian) {
                sht::DYNSYM if is_dynamic => {
                    symbols =
                        SymbolTable::<C>::parse(endian, data, &sections, section_index, section)?;
                }
                sht::SYMTAB if !is_dynamic => {
                    symbols =
                        SymbolTable::<C>::parse(endian, data, &sections, section_index, section)?;
                }
                sht::GNU_VERSYM => {
                    versym = section.data_as_array(endian, data)?;
                }
                sht::GNU_VERDEF => {
                    verdef = section.gnu_verdef(endian, data)?;
                    verdefnum = section.sh_info(endian);
                }
                sht::GNU_VERNEED => {
                    verneed = section.gnu_verneed(endian, data)?;
                }
                _ => {}
            }
        }

        let dynamic_tag_values =
            is_dynamic.then(|| DynamicTagValues::read::<C>(&sections, data, &symbols));

        Ok(Self {
            arch: architecture,
            data,
            sections,
            symbols,
            versym,
            verdef,
            verdefnum,
            verneed,
            eflags,
            dynamic_tag_values,
        })
    }
}

impl<'data, C: ElfClass> platform::ObjectFile<'data> for File<'data, C> {
    type Platform = Elf<C>;

    fn parse(data: &'data [u8], is_dynamic: bool, args: &ElfArgs) -> Result<Self> {
        let file = Self::parse_bytes(data, is_dynamic)?;

        if file.arch != args.architecture() {
            bail!(
                "incompatible architecture: {}, expecting {}",
                file.arch,
                args.architecture(),
            )
        }

        Ok(file)
    }

    fn parse_bytes(data: &'data [u8], is_dynamic: bool) -> Result<Self> {
        Self::parse_elf_bytes(data, is_dynamic)
    }

    fn section(&self, index: object::SectionIndex) -> Result<&SectionHeader<C>> {
        Ok(self.sections.section(index)?)
    }

    fn section_by_name(&self, name: &str) -> Option<(object::SectionIndex, &SectionHeader<C>)> {
        self.sections.section_by_name(LittleEndian, name.as_bytes())
    }

    fn section_name(&self, index: object::SectionIndex) -> Result<&'data [u8]> {
        let section = self.sections.section(index)?;
        Ok(self.sections.section_name(LittleEndian, section)?)
    }

    fn section_display_name(&self, index: object::SectionIndex) -> Cow<'data, str> {
        self.section_name(index).map_or_else(
            |_| format!("<index {}>", index.0).into(),
            String::from_utf8_lossy,
        )
    }

    fn raw_section_data(&self, section: &SectionHeader<C>) -> Result<&'data [u8]> {
        Ok(section.data(LittleEndian, self.data)?)
    }

    fn section_data(
        &self,
        section: &SectionHeader<C>,
        member: &elyld_util::arena::Member<'data>,
        loaded_metrics: &LoadedMetrics,
    ) -> Result<&'data [u8]> {
        let data = section.data(LittleEndian, self.data)?;
        loaded_metrics
            .loaded_bytes
            .fetch_add(data.len(), Ordering::Relaxed);

        if let Some((compression, _, _)) = section.compression(LittleEndian, self.data)? {
            loaded_metrics
                .loaded_compressed_bytes
                .fetch_add(data.len(), Ordering::Relaxed);
            let len = checked_decompressed_len(self.section_size(section)?)?;
            let payload = compressed_payload::<C>(data)?;
            let decompressed = member.alloc_slice_fill_default(len);
            decompress_into(compression, payload, decompressed)?;
            loaded_metrics
                .decompressed_bytes
                .fetch_add(decompressed.len(), Ordering::Relaxed);
            Ok(decompressed)
        } else {
            Ok(data)
        }
    }

    fn copy_section_data(&self, section: &SectionHeader<C>, out: &mut [u8]) -> Result {
        if section.sh_type(LittleEndian) == object::elf::SHT_NOBITS {
            out.fill(0);
            return Ok(());
        }
        let data = section.data(LittleEndian, self.data)?;

        if let Some((compression, _, _)) = section.compression(LittleEndian, self.data)? {
            let payload = compressed_payload::<C>(data)?;
            decompress_into(compression, payload, out)?;
        } else {
            copy_section_data(data, out);
        }
        Ok(())
    }

    fn section_data_cow(&self, section: &SectionHeader<C>) -> Result<Cow<'data, [u8]>> {
        let data = section.data(LittleEndian, self.data)?;

        if let Some((compression, _, _)) = section.compression(LittleEndian, self.data)? {
            let len = checked_decompressed_len(self.section_size(section)?)?;
            let payload = compressed_payload::<C>(data)?;
            let mut decompressed = vec![0; len];
            decompress_into(compression, payload, &mut decompressed)?;
            Ok(Cow::Owned(decompressed))
        } else {
            Ok(Cow::Borrowed(data))
        }
    }

    fn section_size(&self, section: &SectionHeader<C>) -> Result<u64> {
        Ok(section.compression(LittleEndian, self.data)?.map_or_else(
            || section.sh_size(LittleEndian).into(),
            |compression| compression.0.ch_size(LittleEndian).into(),
        ))
    }

    fn section_alignment(&self, section: &SectionHeader<C>) -> Result<u64> {
        Ok(section.compression(LittleEndian, self.data)?.map_or_else(
            || section.sh_addralign(LittleEndian).into(),
            |compression| compression.0.ch_addralign(LittleEndian).into(),
        ))
    }

    fn relocations(
        &self,
        index: object::SectionIndex,
        relocations: &RelocationSections,
    ) -> Result<RelocationList<'data, C>> {
        let Some(section_index) = relocations.get(index) else {
            return Ok(RelocationList::Rela(&[]));
        };
        let section = self.sections.section(section_index)?;
        Ok(
            if let Some((rela, _)) = section.rela(LittleEndian, self.data)? {
                RelocationList::Rela(rela)
            } else if let Some((rel, _)) = section.rel(LittleEndian, self.data)? {
                // REL-style: addends live in the bytes of the target section.
                // Read them from the decompressed bytes: Kbuild's i386 setup objects
                // carry SHF_COMPRESSED `.debug_info`.
                let target = self.sections.section(index)?;
                let target_data = self.section_data_cow(target)?;
                RelocationList::Rel(
                    rel.iter()
                        .map(|raw| ElfRel::new(*raw, &target_data))
                        .collect(),
                )
            } else if let Some((crel, _)) = section.crel(LittleEndian, self.data)? {
                RelocationList::Crel(crel)
            } else {
                RelocationList::Rela(&[])
            },
        )
    }

    fn symbol(&self, index: object::SymbolIndex) -> Result<&SymtabEntry<C>> {
        Ok(self.symbols.symbol(index)?)
    }

    fn symbol_name(&self, symbol: &SymtabEntry<C>) -> Result<&'data [u8]> {
        Ok(self.symbols.symbol_name(LittleEndian, symbol)?)
    }

    fn symbol_section(
        &self,
        symbol: &SymtabEntry<C>,
        index: object::SymbolIndex,
    ) -> Result<Option<object::SectionIndex>> {
        let section_index = self.symbols.symbol_section(LittleEndian, symbol, index)?;
        if let Some(section_index) = section_index {
            ensure_symbol_section_in_range(index.0, section_index.0, self.sections.len())?;
        }
        Ok(section_index)
    }

    fn dynamic_tags(&self) -> Result<&'data [DynamicEntry<C>]> {
        dynamic_tags::<C>(&self.sections, self.data)
    }

    fn parse_relocations(&self) -> Result<RelocationSections> {
        Ok(self
            .sections
            .relocation_sections(LittleEndian, self.symbols.section())?)
    }

    fn alloc_group_member(
        &self,
        section_index: object::SectionIndex,
    ) -> Option<object::SectionIndex> {
        use elyld_platform::SectionHeader as _;
        if !self
            .section(section_index)
            .is_ok_and(|s| s.elf_sh_flags() & object::elf::SHF_GROUP.0 != 0)
        {
            return None;
        }
        for (_, sec) in self.enumerate_sections() {
            if sec.sh_type(LittleEndian) != object::elf::SHT_GROUP {
                continue;
            }
            let Ok(raw) = self.raw_section_data(sec) else {
                continue;
            };
            let Ok((entries, _)) =
                object::slice_from_bytes::<object::U32<LittleEndian>>(raw, raw.len() / 4)
            else {
                continue;
            };
            let Some(members) = entries.get(1..) else {
                continue;
            };
            if members
                .iter()
                .any(|m| m.get(LittleEndian) as usize == section_index.0)
            {
                return members.iter().find_map(|m| {
                    let idx = object::SectionIndex(m.get(LittleEndian) as usize);
                    self.section(idx).is_ok_and(|s| s.is_alloc()).then_some(idx)
                });
            }
        }
        None
    }

    fn section_has_relocations(
        &self,
        index: object::SectionIndex,
        relocations: &RelocationSections,
    ) -> bool {
        relocations.get(index).is_some()
    }

    fn num_symbols(&self) -> usize {
        self.symbols.len()
    }

    fn is_dynamic(&self) -> bool {
        self.dynamic_tag_values.is_some()
    }

    fn needed_libraries(&self) -> impl Iterator<Item = Option<&'data [u8]>> {
        use object::read::elf::Dyn as _;
        self.dynamic_tags()
            .unwrap_or_default()
            .iter()
            .filter(|entry| entry.d_tag(LittleEndian) == object::elf::DT_NEEDED)
            .map(|entry| {
                let offset: u64 = entry.d_val(LittleEndian).into();
                self.symbols.strings().get(offset.try_into().ok()?).ok()
            })
    }

    fn dynamic_tag_values(&self) -> Option<DynamicTagValues<'data>> {
        self.dynamic_tag_values
    }

    fn symbol_version_debug(&self, symbol_index: object::SymbolIndex) -> Option<String> {
        let endian = LittleEndian;
        let versym = self.versym.get(symbol_index.0)?;
        let versym = versym.0.get(endian);
        let is_default = !versym.is_hidden();
        let symbol_version_index = versym.index();
        if let Some((verdefs, string_table_index)) = self.verdef.clone() {
            let strings = self
                .sections
                .strings(endian, self.data, string_table_index)
                .ok()?;
            for r in verdefs {
                let (verdef, aux_iterator) = r.ok()?;
                for aux in aux_iterator {
                    let aux = aux.ok()?;
                    let version_index = verdef.vd_ndx.get(endian);
                    if version_index == symbol_version_index {
                        return Some(format!(
                            "{}{}",
                            if is_default { "@@" } else { "@" },
                            String::from_utf8_lossy(aux.name(endian, strings).ok()?)
                        ));
                    }
                }
            }
        }
        if let Some((verneeds, string_table_index)) = self.verneed.clone() {
            let strings = self
                .sections
                .strings(endian, self.data, string_table_index)
                .ok()?;
            for r in verneeds {
                let (_verneed, aux_iterator) = r.ok()?;
                for aux in aux_iterator {
                    let aux = aux.ok()?;
                    let version_index = aux.vna_other.get(endian);
                    if version_index == symbol_version_index {
                        return Some(format!(
                            "{}{}",
                            if is_default { "@@" } else { "@" },
                            String::from_utf8_lossy(aux.name(endian, strings).ok()?)
                        ));
                    }
                }
            }
        }
        None
    }

    fn section_iter<'a>(&'a self) -> core::slice::Iter<'a, SectionHeader<C>> {
        self.sections.iter()
    }

    fn enumerate_sections(
        &self,
    ) -> impl Iterator<Item = (object::SectionIndex, &SectionHeader<C>)> {
        self.sections.enumerate()
    }

    fn get_version_names(&self) -> Result<VersionNames<'data>> {
        let endian = LittleEndian;

        let verdef_slots = checked_verdef_slots(self.verdefnum)?;
        let mut version_names = vec![None; verdef_slots];

        // See https://refspecs.linuxfoundation.org/LSB_3.0.0/LSB-PDA/LSB-PDA.junk/symversion.html
        // for information about symbol versioning.

        if let Some((verdefs, string_table_index)) = &self.verdef {
            let strings = self
                .sections
                .strings(endian, self.data, *string_table_index)?;

            for r in verdefs.clone() {
                let (verdef, mut aux_iterator) = r?;
                // Every VERDEF entry should have at least one AUX entry. We currently only care
                // about the first one.
                let aux = aux_iterator.next()?.context("VERDEF with no AUX entry")?;
                let version_index = verdef.vd_ndx.get(endian);
                let name = aux.name(endian, strings)?;

                *version_names
                    .get_mut(usize::from(version_index))
                    .with_context(|| format!("Invalid version index {version_index}"))? =
                    Some(name);
            }
        }

        Ok(VersionNames {
            names: version_names,
        })
    }

    fn get_symbol_name_and_version(
        &self,
        symbol: &SymtabEntry<C>,
        local_index: usize,
        version_names: &VersionNames<'data>,
    ) -> Result<RawSymbolName<'data>> {
        let name_bytes = self.symbol_name(symbol)?;

        let is_default;
        let version_name;

        if let Some(versym) = self.versym.get(local_index) {
            let versym = versym.0.get(LittleEndian);
            is_default = !versym.is_hidden();
            let version_index = versym.index();
            version_name = version_names
                .names
                .get(usize::from(version_index))
                .copied()
                .flatten();
        } else {
            is_default = true;
            version_name = None;
        }

        Ok(RawSymbolName {
            name: name_bytes,
            version_name,
            is_default,
        })
    }

    fn symbols_iter(&self) -> impl Iterator<Item = &SymtabEntry<C>> {
        self.symbols.iter()
    }

    fn verneed_table(&self) -> Result<VerneedTable<'data>> {
        VerneedTable::new(self)
    }

    fn num_sections(&self) -> usize {
        self.sections.len()
    }

    fn process_gnu_note_section(
        &self,
        state: &mut ObjectLayoutStateExt<'data, C>,
        section_index: object::SectionIndex,
    ) -> Result {
        let section = self.section(section_index)?;
        let e = LittleEndian;

        if section.sh_type(e) != object::elf::SHT_NOTE {
            return Ok(());
        }

        let section_data = section.data(e, self.data)?;
        let section_alignment: u64 = section.sh_addralign(e).into();

        let normalized_data =
            normalize_note_alignment(section_data, section_alignment, C::ADDRESS_SIZE)?;
        let note_data = normalized_data.as_deref().unwrap_or(section_data);
        let note_alignment = section_alignment.clamp(4, C::ADDRESS_SIZE);
        let note_alignment =
            <<C::FileHeader as object::read::elf::FileHeader>::Word as ElfWord>::from_u64(
                note_alignment,
            )?;

        let notes =
            object::read::elf::NoteIterator::<C::FileHeader>::new(e, note_alignment, note_data)?;

        for note in notes {
            for gnu_property in note?
                .gnu_properties(e)
                .context("Invalid type of .note.gnu.property")?
            {
                let gnu_property = gnu_property?;

                // Right now, skip all properties other than PAuth (16 bytes) and 4-byte payloads.
                // There are existing properties, but unused right now:
                // GNU_PROPERTY_STACK_SIZE, GNU_PROPERTY_NO_COPY_ON_PROTECTED
                // TODO: support in the future
                let data =
                    if gnu_property.pr_type() == object::elf::GNU_PROPERTY_AARCH64_FEATURE_PAUTH {
                        let bytes = gnu_property.pr_data();
                        elyld_error::ensure!(
                            bytes.len() == 16,
                            "Invalid AArch64 PAuth GNU property size"
                        );
                        crate::GnuPropertyData::AArch64PAuth(crate::AArch64PAuth {
                            platform: u64::from_le_bytes(bytes[..8].try_into().unwrap()),
                            version: u64::from_le_bytes(bytes[8..].try_into().unwrap()),
                        })
                    } else if gnu_property.pr_data().len() == 4 {
                        crate::GnuPropertyData::U32(gnu_property.data_u32(e)?)
                    } else {
                        continue;
                    };
                state.gnu_property_notes.push(crate::GnuProperty {
                    ptype: gnu_property.pr_type(),
                    data,
                });
            }
        }

        Ok(())
    }

    fn symbol_versions(&self) -> &[Versym] {
        self.versym
    }

    fn comdat_groups(&self) -> Vec<(&'data [u8], &'data [object::U32<object::LittleEndian>])> {
        let mut out = Vec::new();
        for (idx, sec) in self.enumerate_sections() {
            if sec.sh_type(LittleEndian) != object::elf::SHT_GROUP {
                continue;
            }
            let Ok(raw) = self.raw_section_data(sec) else {
                continue;
            };
            let Ok(entries) =
                object::slice_from_bytes::<object::U32<LittleEndian>>(raw, raw.len() / 4)
            else {
                continue;
            };
            let entries = entries.0;
            let Some(flags) = entries.first() else {
                continue;
            };
            if flags.get(LittleEndian) & object::elf::GRP_COMDAT.0 == 0 {
                continue;
            }
            let sig_sym_idx = object::SymbolIndex(sec.sh_info(LittleEndian) as usize);
            let Ok(sig_sym) = self.symbol(sig_sym_idx) else {
                continue;
            };
            let sig_name = match self.symbol_name(sig_sym) {
                Ok(name) if !name.is_empty() => name,
                _ => {
                    let Ok(Some(sig_sec_idx)) = self.symbol_section(sig_sym, sig_sym_idx) else {
                        continue;
                    };
                    match self.section_name(sig_sec_idx) {
                        Ok(name) if !name.is_empty() => name,
                        _ => continue,
                    }
                }
            };
            let _ = idx;
            out.push((sig_name, &entries[1..]));
        }
        out
    }

    fn dynamic_symbol_used(
        &self,
        symbol_index: object::SymbolIndex,
        file: &mut layout::DynamicLayoutState<'data, Elf<C>>,
    ) -> Result {
        if let Some(version_index) = self.versym.get(symbol_index.0) {
            file.format_specific
                .mark_version_as_needed(*version_index)?;
        }

        Ok(())
    }

    fn finalise_sizes_dynamic(
        &self,
        lib_name: &[u8],
        state: &mut DynamicLayoutStateExt<'data, C>,
        mem_sizes: &mut OutputSectionPartMap<u64>,
    ) -> Result {
        let e = LittleEndian;
        let mut version_count = 0;

        if let Some((mut verdef_iterator, link)) = self.verdef.clone() {
            let defs = verdef_iterator.clone();

            let strings = self.sections.strings(e, self.data, link)?;
            let mut base_size = 0;
            while let Some((verdef, mut aux_iterator)) = verdef_iterator.next()? {
                let version_index = verdef.vd_ndx.get(e);

                if version_index == object::elf::VER_NDX_LOCAL {
                    bail!("Invalid version index");
                }

                let flags = verdef.vd_flags.get(e);
                let is_base = flags.contains(object::elf::VER_FLG_BASE);

                // Keep the base version and any versions that are referenced.
                let needed = is_base
                    || *state
                        .symbol_versions_needed
                        .get(usize::from(version_index - object::elf::VER_NDX_GLOBAL))
                        .context("Invalid version index")?;

                if needed {
                    // For the base version, we use the lib_name rather than the version name from
                    // the input file. This matches what GNU ld appears to do. Also, if we don't do
                    // this, then the C runtime hits an assertion failure, because it expects to be
                    // able to find a DT_NEEDED entry that matches the base name of a version.
                    let name = if is_base {
                        lib_name
                    } else {
                        // Every VERDEF entry should have at least one AUX entry.
                        let aux = aux_iterator.next()?.context("VERDEF with no AUX entry")?;
                        aux.name(e, strings)?
                    };

                    let name_size = name.len() as u64 + 1;

                    if is_base {
                        // The base version doesn't count as a version, so we don't increment
                        // version_count here. We emit it as a Verneed, whereas the actual versions
                        // are emitted as Vernaux.
                        base_size = name_size;
                    } else {
                        mem_sizes.increment(part_id::DYNSTR, name_size);
                        version_count += 1;
                    }
                }
            }

            if version_count > 0 {
                mem_sizes.increment(part_id::DYNSTR, base_size);
                mem_sizes.increment(
                    part_id::GNU_VERSION_R,
                    size_of::<crate::Verneed>() as u64
                        + u64::from(version_count) * size_of::<crate::Vernaux>() as u64,
                );

                state.verneed_info = Some(VerneedInfo {
                    defs,
                    string_table_index: link,
                    version_count,
                });
            }
        }

        Ok(())
    }

    fn apply_non_addressable_indexes_dynamic(
        &self,
        indexes: &mut NonAddressableIndexes,
        counts: &mut NonAddressableCounts,
        state: &mut DynamicLayoutStateExt<'_, C>,
    ) -> Result {
        state.non_addressable_indexes = *indexes;
        if let Some(info) = state.verneed_info.as_ref()
            && info.version_count > 0
        {
            counts.verneed_count += 1;
            indexes.next_gnu_version_r_index = indexes
                .next_gnu_version_r_index
                .checked_offset(info.version_count)
                .context("Symbol versions overflowed 2**16")?;
        }
        Ok(())
    }

    fn should_enforce_undefined(
        &self,
        resources: &layout::GraphResources<'data, '_, Elf<C>>,
    ) -> bool {
        let is_executable = resources.symbol_db.output_kind.is_executable();

        !resources.symbol_db. args.allow_shlib_undefined
            && is_executable
            // Like lld, our behaviour for --no-allow-shlib-undefined is to only report errors for
            // shared objects that have all their dependencies in the link. This is in contrast to
            // GNU ld which recursively loads all transitive dependencies of shared objects and
            // checks our shared object against those.
            && has_complete_deps(self, resources)
    }

    fn symbol_offset_in_section(
        &self,
        symbol: &<Self::Platform as Platform>::SymtabEntry,
        _section_index: object::SectionIndex,
    ) -> Result<u64> {
        Ok(symbol.value())
    }
}

impl<C: ElfClass> DynamicLayoutStateExt<'_, C> {
    /// Marks the specified version as needed, provided it's not a local or global version.
    pub(super) fn mark_version_as_needed(&mut self, version_index: Versym) -> Result {
        let version_index = version_index.0.get(LittleEndian).index();

        // Versions 0 and 1 are local and global. We care about the versions after that.
        if !version_index.is_special() {
            *self
                .symbol_versions_needed
                .get_mut(usize::from(version_index - object::elf::VER_NDX_GLOBAL))
                .with_context(|| format!("Invalid symbol version index {version_index}"))? = true;
        }
        Ok(())
    }
}

pub(super) fn process_eh_frame_relocations<
    'data,
    C: ElfClass,
    A: Arch<Platform = Elf<C>>,
    R: Relocation<Platform = Elf<C>>,
>(
    object: &mut layout::ObjectLayoutState<'data, Elf<C>>,
    common: &mut layout::CommonGroupState<'data, Elf<C>>,
    eh_frame_section_index: object::SectionIndex,
    frame_index_offset: usize,
    cie_index_offset: usize,
    data: &'data [u8],
    relocations: &R::Sequence<'data>,
) -> Result<crate::EhFrameEntries<'data, R>> {
    let mut rel_iter = relocations.rel_iter().enumerate().peekable();
    let mut records = crate::EhFrameRecords::new(data);
    let mut entries = crate::EhFrameEntries::default();

    while let Some(record) = records.next()? {
        let offset = record.range.start;
        let next_offset = record.range.end;
        let size = record.range.len();

        if record.cie_id == 0 {
            // This is a CIE. We only keep it if an FDE that we load references it, so we hold on to
            // its relocations until then.
            let rel_start_index = rel_iter.peek().map_or(0, |(i, _)| *i);
            let mut rel_end_index = rel_start_index;
            while let Some((rel_index, rel)) = rel_iter.peek() {
                let rel_offset = rel.offset();
                if rel_offset >= next_offset as u64 {
                    // This relocation belongs to the next entry.
                    break;
                }
                rel_end_index = rel_index + 1;
                rel_iter.next();
            }

            entries.cies.push(CieAtOffset {
                offset: offset as u32,
                eh_frame_section_index,
                cie: Cie {
                    bytes: &data[offset..next_offset],
                },
                relocations: relocations.subsequence(rel_start_index..rel_end_index),
                loaded: false,
                frames_before: (frame_index_offset + entries.frames.len()) as u32,
                dynamic_relocations: crate::DynamicRelocationSizes::default(),
            });
        } else {
            // This is an FDE
            let mut section_index = None;
            let rel_start_index = rel_iter.peek().map_or(0, |(i, _)| *i);
            let mut rel_end_index = 0;

            while let Some((rel_index, rel)) = rel_iter.peek() {
                let rel_offset = rel.offset();
                if rel_offset < next_offset as u64 {
                    if rel_offset < (offset + FDE_PC_BEGIN_OFFSET) as u64 {
                        bail!(
                            "Unsupported .eh_frame relocation {} at {rel_offset:#x} before FDE pc-begin in {}",
                            A::rel_type_to_string(rel.raw_type()),
                            object.input,
                        );
                    }
                    let is_pc_begin = (rel_offset as usize - offset) == FDE_PC_BEGIN_OFFSET;

                    if is_pc_begin && let Some(index) = rel.symbol() {
                        let elf_symbol = object.object.symbol(index)?;
                        section_index = object.object.symbol_section(elf_symbol, index)?;
                    }
                    rel_end_index = rel_index + 1;
                    rel_iter.next();
                } else {
                    break;
                }
            }

            if let Some(section_index) = section_index
                && let Some(unloaded) = object
                    .sections
                    .get_mut(section_index.0)
                    .and_then(|s| s.unloaded_mut())
            {
                let input_cie_pos = record
                    .cie_offset()
                    .with_context(|| format!("Invalid .eh_frame in {}", object.input))?;
                let cie_index = entries
                    .cies
                    .iter()
                    .rposition(|cie| cie.offset == input_cie_pos)
                    .with_context(|| {
                        format!(
                            "FDE referenced CIE at {input_cie_pos}, but no CIE at that position in .eh_frame of {}",
                            object.input
                        )
                    })?;

                let frame_index = FrameIndex::from_usize(frame_index_offset + entries.frames.len());

                // Update our unloaded section to point to our new frame. Our frame will then in
                // turn point to whatever the section pointed to before.
                let previous_frame_for_section = unloaded.last_frame_index.replace(frame_index);

                entries.frames.push(ExceptionFrame {
                    relocations: relocations.subsequence(rel_start_index..rel_end_index),
                    frame_size: size as u32,
                    previous_frame_for_section,
                    eh_frame_section_index,
                    target_section: section_index,
                    cie_index: (cie_index_offset + cie_index) as u32,
                    loaded: false,
                });
            }
        }
    }

    common.format_specific.exception_frame_count += entries.frames.len();

    // Allocate space for any remaining bytes in .eh_frame that aren't large enough to constitute an
    // actual entry. crtend.o has a single u32 equal to 0 as an end marker.
    let remaining = records.remaining();
    if is_eh_frame_terminator(remaining) {
        object.format_specific.omitted_eh_frame_terminator = true;
    } else {
        object.format_specific.eh_frame_size += remaining.len() as u64;
    }

    Ok(entries)
}

/// Processes the exception frames for a section that we're loading. Space for them is allocated
/// later, by `allocate_exception_frames`.
pub(super) fn process_section_exception_frames<
    'data,
    'scope,
    C: ElfClass,
    A: Arch<Platform = Elf<C>>,
    R: Relocation<Platform = Elf<C>>,
>(
    object: &mut layout::ObjectLayoutState<'data, Elf<C>>,
    frame_index: Option<FrameIndex>,
    common: &mut layout::CommonGroupState<'data, Elf<C>>,
    resources: &'scope layout::GraphResources<'data, '_, Elf<C>>,
    queue: &mut layout::LocalWorkQueue<Elf<C>>,
    scope: &Scope<'scope>,
    entries: &mut crate::EhFrameEntries<'data, R>,
) -> Result {
    let mut next_frame_index = frame_index;
    while let Some(frame_index) = next_frame_index {
        let frame_data = &mut entries.frames[frame_index.as_usize()];
        frame_data.loaded = true;
        next_frame_index = frame_data.previous_frame_for_section;

        // Request loading of any sections/symbols referenced by the FDEs for our
        // section.
        let eh_frame_section = object.object.section(frame_data.eh_frame_section_index)?;
        let frame_dynamic_relocations_before = crate::DynamicRelocationSizes::allocated(common);
        for rel in frame_data.relocations.rel_iter() {
            process_relocation::<C, A, <R::Sequence<'data> as RelocationSequence>::Rel>(
                object,
                common,
                &rel,
                eh_frame_section,
                output_section_id::EH_FRAME.base_part_id::<Elf<C>>(),
                resources,
                queue,
                true,
                scope,
                &mut RelrEncoder::default(), // eh_frame relocations are never RELR-eligible
            )?;
        }
        common.format_specific.exception_frame_relocations +=
            frame_data.relocations.num_relocations();

        object.format_specific.record_dynamic_relocations(
            frame_data.target_section,
            crate::DynamicRelocationSizes::allocated(common)
                .since(frame_dynamic_relocations_before),
            resources.symbol_db.args,
        );

        // The first FDE that we load for a CIE causes that CIE to be loaded too. CIEs that no
        // loaded FDE references don't get written, so we don't process their relocations. Once
        // GC is done, `CieDedupPlan::apply` takes back the space of CIEs that are identical to one
        // that comes earlier in the output.
        let cie = &mut entries.cies[frame_data.cie_index as usize];
        if !cie.loaded {
            cie.loaded = true;
            let dynamic_relocations_before = crate::DynamicRelocationSizes::allocated(common);

            for rel in cie.relocations.rel_iter() {
                process_relocation::<C, A, <R::Sequence<'data> as RelocationSequence>::Rel>(
                    object,
                    common,
                    &rel,
                    eh_frame_section,
                    output_section_id::EH_FRAME.base_part_id::<Elf<C>>(),
                    resources,
                    queue,
                    false,
                    scope,
                    &mut RelrEncoder::default(), // eh_frame relocations are never RELR-eligible
                )?;
            }

            cie.dynamic_relocations =
                crate::DynamicRelocationSizes::allocated(common).since(dynamic_relocations_before);
        }
    }

    Ok(())
}

/// Allocates space for the FDEs and CIEs that we loaded. This runs once GC and ICF are done, so
/// that the FDEs of sections that ICF folded, and CIEs that nothing else references, get no space.
pub(super) fn allocate_exception_frames<C: ElfClass>(
    groups: &mut [layout::GroupState<'_, Elf<C>>],
    args: &ElfArgs,
) {
    elyld_layout::timing_phase!("Allocate exception frames");

    groups.par_iter_mut().for_each(|group| {
        let mut num_frames = 0;
        let mut unused_dynamic_relocations = crate::DynamicRelocationSizes::default();

        for file in &mut group.files {
            let layout::FileLayoutState::Object(object) = file else {
                continue;
            };
            let state = &mut object.format_specific;
            let sizes = match &mut state.exception_frames {
                crate::ExceptionFrames::Rela(entries) => {
                    entries.unload_folded(&object.sections, &mut unused_dynamic_relocations)
                }
                crate::ExceptionFrames::Rel(entries) => {
                    entries.unload_folded(&object.sections, &mut unused_dynamic_relocations)
                }
                crate::ExceptionFrames::Crel(entries) => {
                    entries.unload_folded(&object.sections, &mut unused_dynamic_relocations)
                }
            };
            num_frames += sizes.num_frames;
            state.eh_frame_size += sizes.eh_frame_size;
        }

        unused_dynamic_relocations.deallocate(&mut group.common);

        if args.should_write_eh_frame_hdr {
            group.common.allocate(
                part_id::EH_FRAME_HDR,
                size_of::<EhFrameHdrEntry>() as u64 * num_frames,
            );
        }
    });
}

/// Identifies CIEs that are identical to a CIE that comes earlier in the output, so that FDEs can
/// share one copy. Identical means the same bytes and relocations that refer to the same symbols.
/// Groups are processed independently in parallel, then their unique CIEs are merged in output
/// order.
pub(super) fn deduplicate_cies<'data, C: ElfClass, A: Arch<Platform = Elf<C>>>(
    groups: &mut [layout::GroupState<'data, Elf<C>>],
    symbol_db: &elyld_layout::symbol_db::SymbolDb<'data, Elf<C>>,
) -> crate::SharedCies {
    plan_cie_dedup::<C, A>(groups, symbol_db).apply(groups)
}

fn plan_cie_dedup<'data, C: ElfClass, A: Arch<Platform = Elf<C>>>(
    groups: &[layout::GroupState<'data, Elf<C>>],
    symbol_db: &elyld_layout::symbol_db::SymbolDb<'data, Elf<C>>,
) -> CieDedupPlan {
    // GNU ld and lld don't merge CIEs from different objects when writing a relocatable object.
    if symbol_db.args.should_output_partial_object() || symbol_db.incremental {
        return CieDedupPlan::default();
    }

    elyld_layout::timing_phase!("Plan .eh_frame CIE deduplication");

    let mut group_order: Vec<usize> = (0..groups.len()).collect();
    group_order.sort_by_key(|&i| (groups[i].section_group_order, i));

    let (by_group, mut unique_by_group): (Vec<_>, Vec<_>) = groups
        .par_iter()
        .enumerate()
        .map(|(group_index, group)| {
            let mut written = hashbrown::HashMap::new();
            let mut group_cies = crate::GroupSharedCies {
                cies: Vec::new(),
                file_offsets: Vec::with_capacity(group.files.len() + 1),
            };
            let mut offset_in_group = 0;

            for file in &group.files {
                group_cies.file_offsets.push(group_cies.cies.len());

                let layout::FileLayoutState::Object(object) = file else {
                    continue;
                };
                let state = &object.format_specific;
                let mut eh_frame_size = state.eh_frame_size;
                let mut context = ObjectCieDedup {
                    symbol_id_range: object.symbol_id_range,
                    symbol_db,
                    group_index: group_index as u32,
                    offset_in_group,
                    written: &mut written,
                    eh_frame_size: &mut eh_frame_size,
                };

                match &state.exception_frames {
                    ExceptionFrames::Rela(entries) => {
                        context.deduplicate::<A, _>(entries, &mut group_cies.cies);
                    }
                    ExceptionFrames::Rel(entries) => {
                        context.deduplicate::<A, _>(entries, &mut group_cies.cies);
                    }
                    ExceptionFrames::Crel(entries) => {
                        context.deduplicate::<A, _>(entries, &mut group_cies.cies);
                    }
                }

                offset_in_group += eh_frame_size;
            }

            group_cies.file_offsets.push(group_cies.cies.len());
            (group_cies, written)
        })
        .unzip();

    let mut written: hashbrown::HashMap<crate::CieKey<'data>, crate::CieLocation> =
        hashbrown::HashMap::new();
    let mut mappings = vec![Vec::new(); groups.len()];

    for group_index in group_order {
        let unique = std::mem::take(&mut unique_by_group[group_index]);
        let mut unique = unique.into_iter().collect::<Vec<_>>();
        unique.sort_unstable_by_key(|(_, location)| location.offset_in_group);
        let mut removed_bytes = 0;

        mappings[group_index] = unique
            .into_iter()
            .map(|(key, local)| {
                let location = if let Some(&location) = written.get(&key) {
                    removed_bytes += key.bytes.len() as u64;
                    location
                } else {
                    let location = crate::CieLocation {
                        offset_in_group: local.offset_in_group - removed_bytes,
                        ..local
                    };
                    written.insert(key, location);
                    location
                };

                CieLocationMapping {
                    local_offset: local.offset_in_group,
                    location,
                }
            })
            .collect();
    }

    CieDedupPlan {
        shared_cies: crate::SharedCies { by_group },
        mappings,
    }
}

#[derive(Clone)]
struct CieLocationMapping {
    local_offset: u64,
    location: crate::CieLocation,
}

#[derive(Default)]
struct CieDedupPlan {
    shared_cies: crate::SharedCies,
    mappings: Vec<Vec<CieLocationMapping>>,
}

impl CieDedupPlan {
    fn apply<C: ElfClass>(
        mut self,
        groups: &mut [layout::GroupState<'_, Elf<C>>],
    ) -> crate::SharedCies {
        if self.shared_cies.by_group.is_empty() {
            return self.shared_cies;
        }

        elyld_layout::timing_phase!("Apply .eh_frame CIE deduplication");

        groups
            .par_iter_mut()
            .zip(&mut self.shared_cies.by_group)
            .zip(&self.mappings)
            .for_each(|((group, group_cies), mappings)| {
                if group_cies.cies.is_empty() {
                    return;
                }

                let mut unused_dynamic_relocations = crate::DynamicRelocationSizes::default();

                for (file_index, file) in group.files.iter_mut().enumerate() {
                    let layout::FileLayoutState::Object(object) = file else {
                        continue;
                    };
                    let state = &mut object.format_specific;
                    let shared_cies = &mut group_cies.cies[group_cies.file_offsets[file_index]
                        ..group_cies.file_offsets[file_index + 1]];
                    let (removed_bytes, unused) = match &state.exception_frames {
                        ExceptionFrames::Rela(entries) => {
                            apply_cie_dedup(entries, shared_cies, mappings)
                        }
                        ExceptionFrames::Rel(entries) => {
                            apply_cie_dedup(entries, shared_cies, mappings)
                        }
                        ExceptionFrames::Crel(entries) => {
                            apply_cie_dedup(entries, shared_cies, mappings)
                        }
                    };
                    state.eh_frame_size -= removed_bytes;
                    unused_dynamic_relocations.add(unused);
                }

                unused_dynamic_relocations.deallocate(&mut group.common);
            });

        self.shared_cies
    }
}

fn apply_cie_dedup<R: Relocation>(
    entries: &crate::EhFrameEntries<'_, R>,
    shared_cies: &mut [crate::SharedCie],
    mappings: &[CieLocationMapping],
) -> (u64, crate::DynamicRelocationSizes) {
    let mut removed_bytes = 0;
    let mut unused_dynamic_relocations = crate::DynamicRelocationSizes::default();

    for (cie, shared) in entries
        .cies
        .iter()
        .filter(|cie| cie.loaded)
        .zip(shared_cies)
    {
        let index = mappings
            .binary_search_by_key(&shared.location.offset_in_group, |mapping| {
                mapping.local_offset
            })
            .expect("Missing group CIE mapping");
        let location = mappings[index].location;
        shared.is_written_here &= location.group_index == shared.location.group_index;
        shared.location = location;

        if !shared.is_written_here {
            removed_bytes += cie.cie.bytes.len() as u64;
            unused_dynamic_relocations.add(cie.dynamic_relocations);
        }
    }

    (removed_bytes, unused_dynamic_relocations)
}

struct ObjectCieDedup<'a, 'data, C: ElfClass> {
    symbol_id_range: elyld_platform::SymbolIdRange,
    symbol_db: &'a elyld_layout::symbol_db::SymbolDb<'data, Elf<C>>,
    group_index: u32,
    offset_in_group: u64,
    written: &'a mut hashbrown::HashMap<crate::CieKey<'data>, crate::CieLocation>,
    eh_frame_size: &'a mut u64,
}

impl<'data, C: ElfClass> ObjectCieDedup<'_, 'data, C> {
    fn deduplicate<A: Arch<Platform = Elf<C>>, R: Relocation<Platform = Elf<C>>>(
        &mut self,
        entries: &crate::EhFrameEntries<'data, R>,
        shared_cies: &mut Vec<crate::SharedCie>,
    ) {
        let mut offset = 0;
        let mut next_frame = 0;

        for cie in &entries.cies {
            if !cie.loaded {
                continue;
            }

            let key = self.key::<A, R>(cie);
            let (location, is_written_here) = if let Some(&location) = self.written.get(&key) {
                *self.eh_frame_size -= cie.cie.bytes.len() as u64;
                (location, false)
            } else {
                let frames_before = cie.frames_before as usize;
                offset += entries.frames[next_frame..frames_before]
                    .iter()
                    .filter(|frame| frame.loaded)
                    .map(|frame| u64::from(frame.frame_size))
                    .sum::<u64>();
                next_frame = frames_before;

                let location = crate::CieLocation {
                    group_index: self.group_index,
                    offset_in_group: self.offset_in_group + offset,
                };
                self.written.insert(key, location);
                offset += cie.cie.bytes.len() as u64;
                (location, true)
            };

            shared_cies.push(crate::SharedCie {
                eh_frame_section_index: cie.eh_frame_section_index,
                input_offset: cie.offset,
                location,
                is_written_here,
            });
        }
    }

    fn key<A: Arch<Platform = Elf<C>>, R: Relocation<Platform = Elf<C>>>(
        &self,
        cie: &CieAtOffset<'data, R>,
    ) -> crate::CieKey<'data> {
        cie.key::<C, A>(self.symbol_id_range, self.symbol_db)
    }
}

impl<'data, R: Relocation> CieAtOffset<'data, R> {
    /// What makes this CIE identical to another CIE.
    pub(crate) fn key<C: ElfClass, A: Arch<Platform = Elf<C>>>(
        &self,
        symbol_id_range: elyld_platform::SymbolIdRange,
        symbol_db: &elyld_layout::symbol_db::SymbolDb<'data, Elf<C>>,
    ) -> crate::CieKey<'data>
    where
        R: Relocation<Platform = Elf<C>>,
    {
        let cie = self;
        crate::CieKey {
            bytes: cie.cie.bytes,
            relocations: cie
                .relocations
                .rel_iter()
                .filter(|rel| {
                    !matches!(
                        A::relocation_from_raw(rel.raw_type()),
                        Ok(linker_utils::elf::RelocationKindInfo {
                            kind: linker_utils::elf::RelocationKind::None,
                            ..
                        })
                    )
                })
                .map(|rel| crate::CieRelocationKey {
                    offset: (rel.offset() - u64::from(cie.offset)) as u32,
                    r_type: rel.raw_type().0,
                    addend: rel.addend(),
                    symbol_id: rel
                        .symbol()
                        .map(|symbol| symbol_db.definition(symbol_id_range.input_to_id(symbol))),
                })
                .collect(),
        }
    }
}

pub(super) fn allocate_sysv_hash<C: ElfClass>(
    state: &mut EpilogueLayoutExt,
    current_sizes: &OutputSectionPartMap<u64>,
    extra_sizes: &mut OutputSectionPartMap<u64>,
    dynamic_symbol_defs: &[DynamicSymbolDefinition<Elf<C>>],
) -> Result {
    let num_defs = dynamic_symbol_defs.len();
    if num_defs == 0 {
        return Ok(());
    }

    let bucket_count = (num_defs / 2).max(1).next_power_of_two() as u32;
    // Whereas `num_defs` above is the number of definitions, this is the number of dynamic
    // symbols, which also includes undefined dynamic symbols.
    let num_dynsym = current_sizes.get(part_id::DYNSYM) / C::SYMTAB_ENTRY_SIZE;
    let chain_count = num_dynsym
        .try_into()
        .context("Too many dynamic symbols for .hash")?;

    let sysv_hash_layout = SysvHashLayout {
        bucket_count,
        chain_count,
    };

    extra_sizes.increment(part_id::SYSV_HASH, sysv_hash_layout.byte_size()?);
    state.sysv_hash_layout = Some(sysv_hash_layout);

    Ok(())
}

/// Computes a mapping from input versions to output versions.
pub(super) fn compute_version_mapping(
    symbol_versions_needed: &[bool],
    non_addressable_indexes: NonAddressableIndexes,
) -> Vec<object::elf::VersionIndex> {
    let mut out = vec![object::elf::VER_NDX_GLOBAL; symbol_versions_needed.len()];
    let mut next_output_version = non_addressable_indexes.next_gnu_version_r_index;
    for (input_version, needed) in symbol_versions_needed.iter().enumerate() {
        if *needed {
            out[input_version] = next_output_version;
            next_output_version += 1;
        }
    }
    out
}

fn normalize_note_alignment(
    data: &[u8],
    source_alignment: u64,
    target_alignment: u64,
) -> Result<Option<Vec<u8>>> {
    if source_alignment <= target_alignment {
        return Ok(None);
    }

    let source_alignment = elyld_util::alignment::Alignment::new(source_alignment)?;
    let target_alignment = elyld_util::alignment::Alignment::new(target_alignment)?;

    let mut output = Vec::with_capacity(data.len());
    let mut offset = 0;

    while offset < data.len() {
        elyld_error::ensure!(
            data.len() - offset >= 3 * size_of::<u32>(),
            "ELF note is too short"
        );

        let namesz = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
        let descsz = u32::from_le_bytes(data[offset + 4..offset + 8].try_into().unwrap()) as usize;

        let name_start = offset + 3 * size_of::<u32>();
        let name_end = name_start
            .checked_add(namesz)
            .ok_or_else(|| error!("Invalid ELF note namesz"))?;

        elyld_error::ensure!(name_end <= data.len(), "Invalid ELF note namesz");

        let desc_start = source_alignment.align_up_usize(name_end);
        let desc_end = desc_start
            .checked_add(descsz)
            .ok_or_else(|| error!("Invalid ELF note descsz"))?;

        elyld_error::ensure!(desc_end <= data.len(), "Invalid ELF note descsz");

        output.extend_from_slice(&data[offset..name_end]);
        output.resize(target_alignment.align_up_usize(output.len()), 0);
        output.extend_from_slice(&data[desc_start..desc_end]);

        let next_offset = source_alignment.align_up_usize(desc_end);
        if next_offset >= data.len() {
            break;
        }

        output.resize(target_alignment.align_up_usize(output.len()), 0);
        offset = next_offset;
    }

    Ok(Some(output))
}

/// Upper bound on a single decompressed `SHF_COMPRESSED` ELF section (`1 GiB`).
pub const MAX_DECOMPRESSED_SECTION_BYTES: u64 = 1_073_741_824;

/// Upper bound on ELF `SHT_GNU_VERDEF` entries (`vd_ndx` is `u16`).
pub const MAX_VERDEF_ENTRIES: u32 = 65_536;

const fn checked_decompressed_len_opt(raw_len: u64) -> Option<usize> {
    if raw_len > MAX_DECOMPRESSED_SECTION_BYTES {
        return None;
    }
    if raw_len > usize::MAX as u64 {
        return None;
    }
    Some(raw_len as usize)
}

fn checked_decompressed_len(raw_len: u64) -> Result<usize> {
    checked_decompressed_len_opt(raw_len).with_context(|| {
        format!("Compressed ELF section claims invalid decompressed length {raw_len}")
    })
}

fn compressed_payload_opt<C: ElfClass>(data: &[u8]) -> Option<&[u8]> {
    data.get(size_of::<CompressionHeaderEntry<C>>()..)
}

fn compressed_payload<C: ElfClass>(data: &[u8]) -> Result<&[u8]> {
    let hdr_len = size_of::<CompressionHeaderEntry<C>>();
    compressed_payload_opt::<C>(data).with_context(|| {
        format!(
            "Truncated SHF_COMPRESSED section ({} < {hdr_len})",
            data.len()
        )
    })
}

const fn checked_verdef_slots_opt(verdefnum: u32) -> Option<usize> {
    if verdefnum > MAX_VERDEF_ENTRIES {
        return None;
    }
    if verdefnum as u64 > usize::MAX as u64 {
        return None;
    }
    (verdefnum as usize).checked_add(1)
}

fn checked_verdef_slots(verdefnum: u32) -> Result<usize> {
    checked_verdef_slots_opt(verdefnum).with_context(|| {
        format!("ELF SHT_GNU_VERDEF entry count {verdefnum} exceeds limit {MAX_VERDEF_ENTRIES}")
    })
}

fn ensure_symbol_section_in_range(
    symbol_index: usize,
    section_index: usize,
    section_count: usize,
) -> Result {
    elyld_error::ensure!(
        section_index < section_count,
        "Symbol {symbol_index} has out-of-range section index {section_index}"
    );
    Ok(())
}

#[cfg(test)]
mod symbol_section_bounds_tests {
    use super::{
        MAX_DECOMPRESSED_SECTION_BYTES, MAX_VERDEF_ENTRIES, checked_decompressed_len,
        checked_verdef_slots, compressed_payload, ensure_symbol_section_in_range,
    };
    use crate::types::Class64;

    #[test]
    fn accepts_in_range_section_index() {
        assert!(ensure_symbol_section_in_range(3, 0, 1).is_ok());
        assert!(ensure_symbol_section_in_range(3, 4, 5).is_ok());
    }

    #[test]
    fn rejects_out_of_range_section_index() {
        let err = ensure_symbol_section_in_range(7, 5, 5).unwrap_err();
        assert_eq!(
            err.to_string().trim(),
            "Symbol 7 has out-of-range section index 5"
        );
        let err = ensure_symbol_section_in_range(1, 0, 0).unwrap_err();
        assert_eq!(
            err.to_string().trim(),
            "Symbol 1 has out-of-range section index 0"
        );
    }

    #[test]
    fn rejects_oversized_decompressed_len_and_truncated_compressed_header() {
        assert_eq!(checked_decompressed_len(0).unwrap(), 0);
        assert_eq!(
            checked_decompressed_len(MAX_DECOMPRESSED_SECTION_BYTES).unwrap(),
            MAX_DECOMPRESSED_SECTION_BYTES as usize
        );
        assert!(checked_decompressed_len(MAX_DECOMPRESSED_SECTION_BYTES + 1).is_err());
        assert!(checked_decompressed_len(u64::MAX).is_err());

        // Elf64 compression header is 24 bytes; shorter buffers must error cleanly.
        assert!(compressed_payload::<Class64>(&[0u8; 0]).is_err());
        assert!(compressed_payload::<Class64>(&[0u8; 23]).is_err());
        assert_eq!(compressed_payload::<Class64>(&[0u8; 24]).unwrap().len(), 0);
        assert_eq!(compressed_payload::<Class64>(&[1u8; 30]).unwrap().len(), 6);
    }

    #[test]
    fn rejects_oversized_verdef_count() {
        assert_eq!(checked_verdef_slots(0).unwrap(), 1);
        assert_eq!(
            checked_verdef_slots(MAX_VERDEF_ENTRIES).unwrap(),
            MAX_VERDEF_ENTRIES as usize + 1
        );
        assert!(checked_verdef_slots(MAX_VERDEF_ENTRIES + 1).is_err());
        assert!(checked_verdef_slots(u32::MAX).is_err());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        MAX_DECOMPRESSED_SECTION_BYTES, MAX_VERDEF_ENTRIES, checked_decompressed_len_opt,
        checked_verdef_slots_opt, compressed_payload_opt,
    };
    use crate::types::Class64;

    #[kani::proof]
    fn kani_checked_decompressed_len_bounded() {
        let raw_len: u64 = kani::any();
        match checked_decompressed_len_opt(raw_len) {
            Some(n) => {
                assert!(raw_len <= MAX_DECOMPRESSED_SECTION_BYTES);
                assert_eq!(n as u64, raw_len);
            }
            None => {
                assert!(raw_len > MAX_DECOMPRESSED_SECTION_BYTES || raw_len > usize::MAX as u64);
            }
        }
    }

    #[kani::proof]
    fn kani_checked_verdef_slots_bounded() {
        let count: u32 = kani::any();
        match checked_verdef_slots_opt(count) {
            Some(slots) => {
                assert!(count <= MAX_VERDEF_ENTRIES);
                assert_eq!(slots, count as usize + 1);
            }
            None => {
                assert!(count > MAX_VERDEF_ENTRIES);
            }
        }
    }

    #[kani::proof]
    fn kani_compressed_payload_rejects_short() {
        let len: usize = kani::any();
        let buf = [0u8; 32];
        if len <= buf.len() {
            let res = compressed_payload_opt::<Class64>(&buf[..len]);
            if len < 24 {
                assert!(res.is_none());
            } else {
                assert_eq!(res.unwrap().len(), len - 24);
            }
        }
    }
}
