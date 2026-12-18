use super::super::epilogue::should_reverse_contents;
use super::super::types::{ElfLayout, TableWriter};
use super::{
    SectionInfo, apply_debug_relocation, apply_relocation, display_relocation,
    maybe_record_reverse_reloc,
};
use crate as elf;
use crate::ElfClass;
use crate::writable_elf::WritableRela as _;
use elyld_error::error::{Context as _, Result};
use elyld_error::{bail, error};
use elyld_layout::output_section_id::SectionName;
use elyld_layout::output_section_part_map::OutputSectionPartMap;
use elyld_layout::output_trace::TraceOutput;
use elyld_layout::resolution::SectionSlot;
use elyld_layout::{ObjectLayout, Section};
use elyld_platform::{Arch, ObjectFile, Relocation, RelocationList, SectionHeader as _};
use hashbrown::HashMap;
use linker_utils::elf::shf;
use linker_utils::relaxation::{RelocationModifier, opt_input_to_output};
use linker_utils::utils::slice_from_all_bytes_mut;
use object::read::elf::{SectionHeader as _, Sym as _};
use object::{LittleEndian, SymbolIndex};
use std::sync::atomic::Ordering::Relaxed;

/// A cache for managing ELF relocations and optimization of relocation entries.
#[derive(Debug)]
pub(crate) struct RelocationCache<R> {
    /// The last relocation entry processed, used to optimize consecutive relocations.
    pub(crate) previous: Option<R>,
    /// A cache mapping symbol addresses to their relocation entries, optimizing
    /// lookups for relocations involving the high parts of address.
    pub(crate) high_part_symbols: HashMap<u64, R>,
}

pub(crate) fn write_rela_sections<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
    layout: &ElfLayout<'data, C>,
    sym_index_map: &[Option<u32>],
) -> Result {
    let e = LittleEndian;

    for (sec_idx, header) in object.object.enumerate_sections() {
        let section_name = object.object.section_name(sec_idx).unwrap_or_default();
        let is_rel = header.sh_type(e) == object::elf::SHT_REL;
        if !is_rel && !section_name.starts_with(b".rela") && !section_name.starts_with(b".crel") {
            continue;
        }

        let part_id = object.section_part_id(sec_idx, &layout.symbol_db.section_part_ids);
        if part_id == elyld_layout::part_id::UNMAPPED {
            continue;
        }
        if !matches!(
            object.sections.get(sec_idx.0),
            Some(SectionSlot::Loaded(_) | SectionSlot::LoadedDebugInfo(_))
        ) {
            continue;
        }

        let target_sec_idx = object::SectionIndex(header.sh_info(e) as usize);
        if !is_rel
            && matches!(
                object.sections.get(target_sec_idx.0),
                Some(SectionSlot::FrameData(..))
            )
        {
            continue;
        }
        let section_address = object.section_resolutions[target_sec_idx.0]
            .address()
            .unwrap_or(0);

        let relocations = object.relocations(target_sec_idx).with_context(|| {
            format!(
                "Failed to get relocations from rela section {:?} in {}",
                SectionName(section_name),
                object.input
            )
        })?;

        let num_rela = relocations.num_relocations();
        if num_rela == 0 {
            continue;
        }

        if is_rel {
            write_rel_entries(
                object,
                header,
                target_sec_idx,
                section_address,
                buffers,
                part_id,
                layout,
                sym_index_map,
            )?;
            continue;
        }

        let relax_deltas = object.section_relax_deltas.get(target_sec_idx.0);
        let target_part_id =
            object.section_part_id(target_sec_idx, &layout.symbol_db.section_part_ids);
        let should_reverse = should_reverse_contents(
            target_sec_idx,
            target_part_id,
            object.object,
            &layout.output_sections,
        );
        let target_header = object.object.section(target_sec_idx)?;
        let target_is_exec = target_header.sh_flags(e).contains(shf::EXECINSTR);
        let target_bytes = if target_is_exec && target_header.sh_type(e) != object::elf::SHT_NOBITS
        {
            object.object.raw_section_data(target_header)?
        } else {
            &[]
        };
        let target_size = if should_reverse {
            target_header.sh_size(e).into()
        } else {
            0u64
        };

        let num_bytes = num_rela * C::RELA_ENTRY_SIZE as usize;
        let part_buf = buffers.get_mut(part_id);
        let out_buf = part_buf
            .split_off_mut(..num_bytes)
            .with_context(|| format!("Insufficient buffer for rela section {sec_idx:?}"))?;
        let out_relas: &mut [elf::Rela<C>] = slice_from_all_bytes_mut(out_buf);
        let mut rela_iter = out_relas.iter_mut();

        let mut write_one = |offset: u64,
                             sym: Option<SymbolIndex>,
                             r_type: object::elf::RelocationType,
                             raw_addend: i64| {
            let Some(out) = rela_iter.next() else {
                return Ok(());
            };
            let sym_idx = sym
                .and_then(|s| {
                    let symbol_id = object.symbol_id_range.input_to_id(s);
                    if let Some(idx) = sym_index_map.get(symbol_id.as_usize()).copied().flatten() {
                        return Some(idx);
                    }
                    let canonical_id = layout.symbol_db.definition(symbol_id);
                    sym_index_map
                        .get(canonical_id.as_usize())
                        .copied()
                        .flatten()
                })
                .unwrap_or(0);
            let addend = sym
                .map(|s| -> Result<Option<i64>> {
                    let sym_entry = object.object.symbol(s)?;
                    if sym_entry.st_type() != object::elf::STT_SECTION {
                        return Ok(None);
                    }
                    let Some(sec_idx) = object.object.symbol_section(sym_entry, s)? else {
                        return Ok(None);
                    };
                    if object.sections[sec_idx.0].singleton().is_some() {
                        Ok(Some(raw_addend))
                    } else if matches!(object.sections[sec_idx.0], SectionSlot::MergeStrings(..)) {
                        let Some(addr) =
                            elyld_layout::string_merging::get_merged_string_output_address::<
                                elf::Elf<C>,
                            >(
                                s,
                                raw_addend,
                                object.object,
                                &object.sections,
                                &layout.symbol_db.section_part_ids,
                                object.section_id_range,
                                &layout.merged_strings,
                                &layout.merged_string_start_addresses,
                                false,
                            )?
                        else {
                            return Ok(None);
                        };
                        let part_id =
                            object.section_part_id(sec_idx, &layout.symbol_db.section_part_ids);
                        let output_sec_id = part_id.output_section_id::<elf::Elf<C>>();
                        let primary_id =
                            layout.output_sections.primary_output_section(output_sec_id);
                        let base_addr = layout.section_layouts.get(primary_id).mem_offset;
                        Ok(Some(addr.saturating_sub(base_addr) as i64))
                    } else {
                        let Some(sec_addr) = object.section_resolutions[sec_idx.0].address() else {
                            return Ok(None);
                        };
                        let part_id =
                            object.section_part_id(sec_idx, &layout.symbol_db.section_part_ids);
                        let output_sec_id = part_id.output_section_id::<elf::Elf<C>>();
                        let primary_id =
                            layout.output_sections.primary_output_section(output_sec_id);
                        let base_addr = layout.section_layouts.get(primary_id).mem_offset;
                        Ok(Some(raw_addend + sec_addr.saturating_sub(base_addr) as i64))
                    }
                })
                .transpose()?
                .flatten()
                .unwrap_or(raw_addend);

            let can_relax = !layout.args().should_output_partial_object
                && target_is_exec
                && sym.is_some_and(|s| {
                    let symbol_id = object.symbol_id_range.input_to_id(s);
                    let flags = layout.flags_for_symbol(symbol_id);
                    let output_kind = layout.symbol_db.output_kind;
                    let relax_enabled = layout.args().relax
                        || (output_kind.is_static_executable()
                            && output_kind.is_position_independent());
                    relax_enabled
                        && !flags.is_interposable()
                        && !flags.is_ifunc()
                        && !flags.is_dynamic()
                });
            let relaxed = A::relaxed_relocation(
                r_type,
                offset,
                target_bytes,
                relax_deltas,
                can_relax,
                raw_addend,
            );
            let output_offset = if should_reverse {
                target_size.saturating_sub(offset + C::ADDRESS_SIZE)
            } else {
                opt_input_to_output(relax_deltas, offset)
                    .saturating_add_signed(relaxed.offset_delta)
            };
            out.set_offset(section_address + output_offset)?;
            out.set_addend(addend)?;
            out.set_info(sym_idx, relaxed.r_type)?;
            Ok::<_, error::Error>(())
        };

        match relocations {
            elf::RelocationList::Rela(relas) => {
                for raw in relas {
                    let rel: elf::ElfRela<C> = elf::ElfRela::new(*raw);
                    write_one(rel.offset(), rel.symbol(), rel.raw_type(), rel.addend())?;
                }
            }
            elf::RelocationList::Rel(rels) => {
                for rel in rels {
                    write_one(rel.offset(), rel.symbol(), rel.raw_type(), rel.addend())?;
                }
            }
            elf::RelocationList::Crel(crel) => {
                for raw in crel.flatten() {
                    let rel: elf::ElfCrel<C> = elf::ElfCrel::new(raw);
                    write_one(rel.offset(), rel.symbol(), rel.raw_type(), rel.addend())?;
                }
            }
        }

        if should_reverse {
            out_relas.reverse();
        }
    }
    Ok(())
}

/// `--emit-relocs` for a REL input (i386): write `Elf32_Rel` entries. The
/// implicit addend is already in the relocated section bytes, as with GNU ld.
#[allow(clippy::too_many_arguments)]
fn write_rel_entries<'data, C: ElfClass>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    header: &elf::SectionHeader<C>,
    target_sec_idx: object::SectionIndex,
    section_address: u64,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
    part_id: elyld_layout::part_id::PartId,
    layout: &ElfLayout<'data, C>,
    sym_index_map: &[Option<u32>],
) -> Result {
    let e = LittleEndian;
    let entsize = header.sh_entsize(e).into() as usize;
    let elf::RelocationList::Rel(rels) = object.relocations(target_sec_idx)? else {
        return Ok(());
    };
    if entsize != 8 {
        bail!("--emit-relocs: unsupported REL entry size {entsize}");
    }
    let out_buf = buffers
        .get_mut(part_id)
        .split_off_mut(..rels.len() * entsize)
        .context("Insufficient buffer for rel section")?;
    for (rel, out) in rels.iter().zip(out_buf.chunks_exact_mut(entsize)) {
        let sym_idx = rel
            .symbol()
            .and_then(|s| {
                let symbol_id = object.symbol_id_range.input_to_id(s);
                sym_index_map
                    .get(symbol_id.as_usize())
                    .copied()
                    .flatten()
                    .or_else(|| {
                        let canonical = layout.symbol_db.definition(symbol_id);
                        sym_index_map.get(canonical.as_usize()).copied().flatten()
                    })
            })
            .unwrap_or(0);
        let output_offset = opt_input_to_output(
            object.section_relax_deltas.get(target_sec_idx.0),
            rel.offset(),
        );
        let r_offset = u32::try_from(section_address + output_offset)
            .map_err(|_| error!("REL offset does not fit in ELF32"))?;
        let r_info = (sym_idx << 8) | (rel.raw_type().0 & 0xff);
        out[..4].copy_from_slice(&r_offset.to_le_bytes());
        out[4..].copy_from_slice(&r_info.to_le_bytes());
    }
    Ok(())
}

pub(crate) fn write_rela_section<'data, C: ElfClass>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    section: Section,
    sec_idx: object::SectionIndex,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
    layout: &ElfLayout<'data, C>,
    sym_index_map: &[Option<u32>],
) -> Result {
    let e = LittleEndian;
    let header = object.object.section(sec_idx)?;
    let section_name = object.object.section_name(sec_idx).unwrap_or_default();
    let part_id = object.section_part_id(sec_idx, &layout.symbol_db.section_part_ids);

    let target_sec_idx = object::SectionIndex(header.sh_info(e) as usize);
    let target_is_singleton = object.sections[target_sec_idx.0].singleton().is_some();

    let section_address = if target_is_singleton {
        0
    } else {
        object.section_resolutions[target_sec_idx.0]
            .address()
            .unwrap_or(0)
    };

    let relocations = object.relocations(target_sec_idx).with_context(|| {
        format!(
            "Failed to get relocations from rela section {:?} in {}",
            SectionName(section_name),
            object.input
        )
    })?;

    if header.sh_type(e) == object::elf::SHT_REL {
        let elf::RelocationList::Rel(relocations) = relocations else {
            bail!(
                "Expected REL relocations for section {:?} in {}",
                SectionName(section_name),
                object.input
            );
        };
        let entry_size = size_of::<elf::Rel<C>>();
        if entry_size != 8 {
            bail!("Partial link (-r) SHT_REL unsupported entry size {entry_size}");
        }
        let num_bytes = relocations.len() * entry_size;
        let allocation_size = section.capacity(part_id, &layout.output_sections) as usize;
        let part_buf = buffers.get_mut(part_id);
        let out_buf = part_buf
            .split_off_mut(..allocation_size)
            .with_context(|| format!("Insufficient buffer for rel section {sec_idx:?}"))?;
        let (out_buf, padding) = out_buf
            .split_at_mut_checked(num_bytes)
            .with_context(|| format!("Insufficient allocation for rel section {sec_idx:?}"))?;
        padding.fill(0);
        for (rel, out) in relocations.iter().zip(out_buf.chunks_exact_mut(entry_size)) {
            let sym = rel.symbol();
            let sym_idx = sym
                .and_then(|s| {
                    let symbol_id = object.symbol_id_range.input_to_id(s);
                    sym_index_map
                        .get(symbol_id.as_usize())
                        .copied()
                        .flatten()
                        .or_else(|| {
                            let canonical_id = layout.symbol_db.definition(symbol_id);
                            sym_index_map
                                .get(canonical_id.as_usize())
                                .copied()
                                .flatten()
                        })
                })
                .unwrap_or(0);
            if sym.is_some() && sym_idx == 0 {
                // Target symbol's section was discarded (e.g. `/DISCARD/` or duplicate COMDAT).
                // Emit `R_*_NONE` (0), matching LLD `-r`, instead of a dangling `r_sym == 0` reloc.
                out.fill(0);
                continue;
            }
            let r_offset = u32::try_from(section_address + rel.offset())
                .map_err(|_| error!("REL offset does not fit in ELF32"))?;
            let r_info = (sym_idx << 8) | (rel.raw_type().0 & 0xff);
            out[..4].copy_from_slice(&r_offset.to_le_bytes());
            out[4..].copy_from_slice(&r_info.to_le_bytes());
        }
        return Ok(());
    }

    let num_bytes = relocations.num_relocations() * C::RELA_ENTRY_SIZE as usize;
    let elf::RelocationList::Rela(relocations) = relocations else {
        bail!(
            "Expected RELA relocations for section {:?} in {}",
            SectionName(section_name),
            object.input
        );
    };

    let allocation_size = section.capacity(part_id, &layout.output_sections) as usize;
    let part_buf = buffers.get_mut(part_id);

    let out_buf = part_buf
        .split_off_mut(..allocation_size)
        .with_context(|| format!("Insufficient buffer for rela section {sec_idx:?}"))?;

    let (out_buf, padding) = out_buf
        .split_at_mut_checked(num_bytes)
        .with_context(|| format!("Insufficient allocation for rela section {sec_idx:?}"))?;

    padding.fill(0);
    let out_relas: &mut [elf::Rela<C>] = slice_from_all_bytes_mut(out_buf);

    for (out, raw) in out_relas.iter_mut().zip(relocations) {
        let rel = elf::ElfRela::<C>::new(*raw);
        let sym = rel.symbol();
        let addend = rel.addend();

        let sym_idx = sym
            .and_then(|s| {
                let symbol_id = object.symbol_id_range.input_to_id(s);

                if let Some(idx) = sym_index_map.get(symbol_id.as_usize()).copied().flatten() {
                    return Some(idx);
                }

                let canonical_id = layout.symbol_db.definition(symbol_id);

                sym_index_map
                    .get(canonical_id.as_usize())
                    .copied()
                    .flatten()
            })
            .unwrap_or(0);

        if sym.is_some() && sym_idx == 0 {
            // Target symbol's section was discarded (e.g. `/DISCARD/` or duplicate COMDAT).
            // Emit `R_*_NONE` (0), matching LLD `-r`, instead of a dangling `r_sym == 0` reloc.
            out.set_offset(0)?;
            out.set_addend(0)?;
            out.set_info(0, object::elf::RelocationType(0))?;
            continue;
        }

        let addend = sym
            .and_then(|s| {
                let sym_entry = object.object.symbol(s).ok()?;

                if sym_entry.st_type() != object::elf::STT_SECTION {
                    return None;
                }

                let sec_idx = object.object.symbol_section(sym_entry, s).ok()??;

                if object.sections[sec_idx.0].singleton().is_some() {
                    Some(0)
                } else {
                    object.section_resolutions[sec_idx.0].address()
                }
            })
            .map_or(addend, |offset| addend + offset as i64);

        out.set_offset(section_address + rel.offset())?;
        out.set_addend(addend)?;
        out.set_info(sym_idx, rel.raw_type())?;
    }

    Ok(())
}

pub(crate) fn apply_relocations<
    'data,
    C: ElfClass,
    A: Arch<Platform = elf::Elf<C>>,
    R: Relocation<Platform = elf::Elf<C>>,
    I: Iterator<Item = object::Result<R>> + Clone,
>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    out: &mut [u8],
    section_index: object::SectionIndex,
    relocations: I,
    layout: &ElfLayout<'data, C>,
    table_writer: &mut TableWriter<'_, '_, C>,
    trace: &TraceOutput,
) -> Result {
    // Deletions are found in offset order and applying a relaxed relocation skips the entry after
    // it, so sections with deletions have to be relocated in that same order. This is a separate
    // call, rather than a choice of iterator, so that platforms which don't delete bytes don't pay
    // for it.
    if A::supports_size_reduction_relaxations()
        && object.section_relax_deltas.get(section_index.0).is_some()
    {
        // Parse errors can be ignored here, since layout has already read these relocations.
        return apply_relocations_in_iteration_order::<C, A, R, _>(
            object,
            out,
            section_index,
            elf::ordered_relocations(relocations.flatten()).map(Ok),
            layout,
            table_writer,
            trace,
        );
    }

    apply_relocations_in_iteration_order::<C, A, R, I>(
        object,
        out,
        section_index,
        relocations,
        layout,
        table_writer,
        trace,
    )
}

fn apply_relocations_in_iteration_order<
    'data,
    C: ElfClass,
    A: Arch<Platform = elf::Elf<C>>,
    R: Relocation<Platform = elf::Elf<C>>,
    I: Iterator<Item = object::Result<R>> + Clone,
>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    out: &mut [u8],
    section_index: object::SectionIndex,
    mut relocations: I,
    layout: &ElfLayout<'data, C>,
    table_writer: &mut TableWriter<'_, '_, C>,
    trace: &TraceOutput,
) -> Result {
    let section_address = object.section_resolutions[section_index.0]
        .address()
        .context("Attempted to apply relocations to a section that we didn't load")?;
    let object_section = object.object.section(section_index)?;
    let section_flags = object_section.sh_flags(LittleEndian);
    let section_info = SectionInfo {
        section_address,
        alignment: object_section.sh_addralign(LittleEndian).into(),
        is_writable: object_section.is_writable(),
        section_flags,
        part_id: object.section_part_id(section_index, &layout.symbol_db.section_part_ids),
    };
    let is_sframe =
        section_info.part_id.output_section_id::<elf::Elf<C>>() == crate::output_section_id::SFRAME;
    let mut modifier = RelocationModifier::Normal;

    let mut relocation_count = 0;
    let mut relocation_cache = RelocationCache::<R>::default();
    let relax_deltas = object.section_relax_deltas.get(section_index.0);
    let mut relax_cursor = relax_deltas.map(|deltas| deltas.cursor());

    while let Some(rel) = relocations.next() {
        let rel = rel?;
        relocation_count += 1;
        if A::high_part_relocations().contains(&rel.raw_type()) {
            let cache_offset = opt_input_to_output(relax_deltas, rel.offset());
            relocation_cache.high_part_symbols.insert(cache_offset, rel);
        }

        if modifier == RelocationModifier::SkipNextRelocation {
            modifier = RelocationModifier::Normal;
            relocation_cache.previous = Some(rel);
            continue;
        }

        // When relaxation deltas are present, translate the relocation's input
        // offset to the corresponding output offset so that it points to the
        // correct position in the (compacted) output buffer.
        let offset_in_section = match relax_cursor.as_mut() {
            Some(cursor) => cursor.translate(rel.offset()),
            None => rel.offset(),
        };

        // This FDE describes a copy of a function that we discarded. Writing zero makes the
        // function start point into .sframe itself, which `sort_sframe_section` treats as a dead
        // FDE.
        if is_sframe
            && crate::output::refers_to_discarded_comdat_copy(
                object.object,
                &object.sections,
                &rel,
            )?
        {
            A::relocation_from_raw(rel.raw_type())?
                .write_to_buffer(0, &mut out[offset_in_section as usize..])?;
            relocation_cache.previous = Some(rel);
            continue;
        }

        maybe_record_reverse_reloc(layout, object, &rel, section_info, offset_in_section);

        modifier = apply_relocation::<C, A, R, _>(
            object,
            offset_in_section,
            &rel,
            section_info,
            layout,
            out,
            table_writer,
            trace,
            &relocation_cache,
            &relocations,
            relax_deltas,
        )
        .with_context(|| {
            format!(
                "Failed to apply {} at offset 0x{offset_in_section:x}",
                display_relocation::<C, A, R>(object, &rel, layout)
            )
        })?;
        relocation_cache.previous = Some(rel);
    }

    layout
        .relocation_statistics
        .get(
            object
                .section_part_id(section_index, &layout.symbol_db.section_part_ids)
                .output_section_id::<elf::Elf<C>>(),
        )
        .fetch_add(relocation_count, Relaxed);
    Ok(())
}

pub(crate) fn apply_debug_relocations<
    'data,
    C: ElfClass,
    A: Arch<Platform = elf::Elf<C>>,
    R: Relocation<Platform = elf::Elf<C>>,
    I: Iterator<Item = object::Result<R>> + Clone,
>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    out: &mut [u8],
    section_index: object::SectionIndex,
    relocations: I,
    layout: &ElfLayout<'data, C>,
) -> Result {
    let section_name = object.object.section_name(section_index)?;
    let object_section = object.object.section(section_index)?;
    let section_flags = object_section.sh_flags(LittleEndian);
    let debug_section_info =
        object.section_resolutions[section_index.0]
            .address()
            .map(|section_address| SectionInfo {
                section_address,
                alignment: 1,
                is_writable: false,
                section_flags,
                part_id: object.section_part_id(section_index, &layout.symbol_db.section_part_ids),
            });

    let tombstone_value = linker_utils::dwarf::DwarfTombstone::Dwarf5.value(section_name);

    let mut relocation_count = 0;
    let mut relocation_cache = RelocationCache::default();

    for rel in relocations {
        relocation_count += 1;
        let rel = rel?;
        let offset_in_section = rel.offset();
        if let Some(section_info) = debug_section_info {
            maybe_record_reverse_reloc(layout, object, &rel, section_info, offset_in_section);
        }
        apply_debug_relocation::<C, A, R>(
            object,
            offset_in_section,
            &rel,
            layout,
            tombstone_value,
            out,
            &relocation_cache,
        )
        .with_context(|| {
            format!(
                "Failed to apply {} at offset 0x{offset_in_section:x}",
                display_relocation::<C, A, R>(object, &rel, layout)
            )
        })?;
        relocation_cache.previous = Some(rel);
    }
    layout
        .relocation_statistics
        .get(
            object
                .section_part_id(section_index, &layout.symbol_db.section_part_ids)
                .output_section_id::<elf::Elf<C>>(),
        )
        .fetch_add(relocation_count, Relaxed);
    Ok(())
}

impl<R> Default for RelocationCache<R> {
    fn default() -> Self {
        Self {
            previous: Default::default(),
            high_part_symbols: Default::default(),
        }
    }
}
