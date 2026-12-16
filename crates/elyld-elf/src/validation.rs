//! Post-emit Layer 2 structural ELF verifier.
//!
//! Runs when `--validate-output` / `ELYLD_VALIDATE_OUTPUT=1` is enabled (including on every
//! integration test). Validates both:
//! 1. Standalone ELF / Linux `binfmt_elf` / `glibc` `ld.so` / `eu-elflint` structural invariants
//!    directly against the final emitted file bytes (`ET_EXEC`, `ET_DYN`, `ET_REL`, both
//!    `ELFCLASS64` and `ELFCLASS32`).
//! 2. Layout-to-output cross-checks (fixed-address GOT entry verification).

use crate as elf;
use crate::ElfClass;
use elyld_error::error::{Context as _, Result};
use elyld_error::{bail, ensure, error};
use elyld_layout::Layout;
use elyld_platform::{Arch, Args as _, ObjectFile as _, Platform};
use elyld_util::elf_invariants::{
    PtLoadSegmentMeta, PtLoadValidationPolicy, validate_pt_load_segments_with_policy,
};
use hashbrown::{HashMap, HashSet};
use linker_utils::elf::secnames::GOT_SECTION_NAME_STR;
use linker_utils::elf::{DynamicRelocationKind, RelocationKind};
use object::LittleEndian;
use object::elf::{
    DF_TEXTREL, DT_ANDROID_RELR, DT_ANDROID_RELRENT, DT_ANDROID_RELRSZ, DT_FINI_ARRAY,
    DT_FINI_ARRAYSZ, DT_FLAGS, DT_INIT_ARRAY, DT_INIT_ARRAYSZ, DT_JMPREL, DT_NULL, DT_PLTGOT,
    DT_PLTREL, DT_PLTRELSZ, DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ, DT_REL, DT_RELA, DT_RELACOUNT,
    DT_RELAENT, DT_RELASZ, DT_RELCOUNT, DT_RELENT, DT_RELR, DT_RELRENT, DT_RELRSZ, DT_RELSZ,
    DT_TEXTREL, DT_VERDEFNUM, DT_VERNEEDNUM, DynamicTag, ET_REL, PF_W, PF_X, PT_DYNAMIC,
    PT_GNU_RELRO, PT_INTERP, PT_LOAD, PT_PHDR, PT_TLS, ProgramFlags, RelocationType, SHF_ALLOC,
    SHF_COMPRESSED, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHN_ABS, SHN_COMMON, SHN_LORESERVE,
    SHN_UNDEF, SHN_XINDEX, SHT_DYNAMIC, SHT_DYNSYM, SHT_GNU_HASH, SHT_GNU_VERDEF, SHT_GNU_VERNEED,
    SHT_GNU_VERSYM, SHT_HASH, SHT_NOBITS, SHT_NULL, SHT_REL, SHT_RELA, SHT_RELR, SHT_STRTAB,
    SHT_SYMTAB, SHT_SYMTAB_SHNDX, STB_LOCAL, STV_HIDDEN, STV_INTERNAL, SectionType, SymbolInfo,
    SymbolOther, SymbolSection, VERSYM_VERSION,
};
use object::read::elf::{
    Dyn as _, FileHeader as _, ProgramHeader as _, Rel as _, Rela as _, SectionHeader as _,
    Sym as _,
};

type ElfLayout<'data, C> = Layout<'data, elf::Elf<C>>;

/// Context flags describing linker-mode expectations that affect valid ELF layout contracts
/// (e.g. `--only-keep-debug`, `-z nocombreloc`, incremental relocations, or replacing linker
/// scripts that intentionally pack load segments).
#[derive(Clone, Copy, Debug)]
pub(crate) struct ValidationOptions {
    pub(crate) page_size: u64,
    pub(crate) only_keep_debug: bool,
    pub(crate) pack_script_loads: bool,
    pub(crate) has_custom_phdrs: bool,
    pub(crate) has_replacing_script: bool,
    pub(crate) nmagic: bool,
    pub(crate) is_incremental: bool,
    pub(crate) z_combreloc: bool,
}

impl Default for ValidationOptions {
    fn default() -> Self {
        Self {
            page_size: 0x1000,
            only_keep_debug: false,
            pack_script_loads: false,
            has_custom_phdrs: false,
            has_replacing_script: false,
            nmagic: false,
            is_incremental: false,
            z_combreloc: true,
        }
    }
}

pub(crate) fn validate_bytes<C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    layout: &ElfLayout<C>,
    file_bytes: &[u8],
) -> Result {
    let has_replacing_script = layout.output_order.has_custom_phdrs()
        || layout.program_segments.pack_script_loads()
        || !layout.output_order.script_section_order().is_empty();
    let opts = ValidationOptions {
        page_size: layout.args().loadable_segment_alignment().value(),
        only_keep_debug: layout.args().only_keep_debug(),
        pack_script_loads: layout.program_segments.pack_script_loads(),
        has_custom_phdrs: layout.program_segments.has_custom_phdrs(),
        has_replacing_script,
        nmagic: layout.args().nmagic,
        is_incremental: layout.symbol_db.incremental,
        z_combreloc: layout.args().z_combreloc,
    };
    validate_elf_invariants::<C, A>(file_bytes, &opts)
        .context("ELF structural invariant validation failed")?;

    let object =
        elf::File::<C>::parse_bytes(file_bytes, true).context("Failed to parse our output file")?;
    validate_pt_load_wx_policy::<C>(layout, file_bytes)?;
    validate_object(&object, layout).context("Output validation failed")
}

fn validate_pt_load_wx_policy<C: ElfClass>(layout: &ElfLayout<C>, file_bytes: &[u8]) -> Result {
    if layout.args().only_keep_debug() {
        return Ok(());
    }
    let header = C::FileHeader::parse(file_bytes)?;
    let endian = header.endian()?;
    let phdrs = header.program_headers(endian, file_bytes)?;
    let metas: Vec<PtLoadSegmentMeta> = phdrs
        .iter()
        .map(|ph| PtLoadSegmentMeta {
            p_type: ph.p_type(endian).0,
            p_flags: ph.p_flags(endian).0,
            p_offset: ph.p_offset(endian).into(),
            p_vaddr: ph.p_vaddr(endian).into(),
            p_paddr: ph.p_paddr(endian).into(),
            p_filesz: ph.p_filesz(endian).into(),
            p_memsz: ph.p_memsz(endian).into(),
            p_align: ph.p_align(endian).into(),
        })
        .collect();
    let policy = PtLoadValidationPolicy {
        enforce_wx: layout.args().rwx_segment_report == elyld_args::elf::RwxSegmentReport::Error,
        check_filesz_le_memsz: false,
        check_page_congruence: false,
        check_vma_overlap: false,
        check_paddr_overlap: false,
    };
    validate_pt_load_segments_with_policy(&metas, policy).map_err(|err| error!("{err}"))
}

/// Validates standalone ELF, kernel (`binfmt_elf`), dynamic-loader (`glibc` `ld.so`), and
/// `eu-elflint` structural invariants directly on emitted file bytes.
pub(crate) fn validate_elf_invariants<C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    file_bytes: &[u8],
    opts: &ValidationOptions,
) -> Result {
    let e = LittleEndian;
    let header = elf::FileHeader::<C>::parse(file_bytes)
        .context("Failed to parse emitted ELF file header")?;
    let e_type = header.e_type(e);
    let sections = header
        .sections(e, file_bytes)
        .context("Failed to parse emitted ELF section headers")?;
    let phdrs = header
        .program_headers(e, file_bytes)
        .context("Failed to parse emitted ELF program headers")?;

    validate_sections::<C>(file_bytes, header, &sections)?;
    validate_symbol_tables::<C>(file_bytes, header, &sections, opts)?;
    validate_gnu_hash::<C>(file_bytes, &sections, opts)?;

    if e_type == ET_REL {
        validate_relocatable::<C, A>(file_bytes, header, &sections, phdrs)?;
        return Ok(());
    }

    if opts.only_keep_debug {
        return Ok(());
    }

    if !phdrs.is_empty() {
        let loads = validate_program_headers::<C>(file_bytes, header, &sections, phdrs, opts)?;
        validate_dynamic_and_relocations::<C, A>(file_bytes, &sections, &loads, opts)?;
    }

    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct LoadSegment {
    index: usize,
    flags: ProgramFlags,
    offset: u64,
    vaddr: u64,
    paddr: u64,
    filesz: u64,
    memsz: u64,
}

impl LoadSegment {
    fn vaddr_end(self) -> u64 {
        self.vaddr.saturating_add(self.memsz)
    }

    fn file_end(self) -> u64 {
        self.offset.saturating_add(self.filesz)
    }

    fn contains_vaddr_range(self, addr: u64, size: u64) -> bool {
        let Some(end) = addr.checked_add(size) else {
            return false;
        };
        addr >= self.vaddr && end <= self.vaddr_end()
    }

    fn contains_file_range(self, offset: u64, size: u64) -> bool {
        let Some(end) = offset.checked_add(size) else {
            return false;
        };
        offset >= self.offset && end <= self.file_end()
    }

    fn is_writable(self) -> bool {
        (self.flags.0 & PF_W.0) != 0
    }

    fn is_executable(self) -> bool {
        (self.flags.0 & PF_X.0) != 0
    }
}

fn align_down(val: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    val & !(align - 1)
}

fn align_up(val: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    let mask = align - 1;
    val.saturating_add(mask) & !mask
}

/// C5.6: Section header bounds, null section (including SysV gABI extended section numbering
/// when `e_shnum == 0`), and table entry-size divisibility.
fn validate_sections<C: ElfClass>(
    file_bytes: &[u8],
    header: &elf::FileHeader<C>,
    sections: &elf::SectionTable<'_, C>,
) -> Result {
    let e = LittleEndian;
    let file_len = file_bytes.len() as u64;
    let extended_shnum = header.e_shnum(e) == 0;

    for (sec_idx, sec) in sections.enumerate() {
        let sh_type = sec.sh_type(e);
        let sh_flags = sec.sh_flags(e).0;
        let sh_offset: u64 = sec.sh_offset(e).into();
        let sh_size: u64 = sec.sh_size(e).into();
        let sh_entsize: u64 = sec.sh_entsize(e).into();

        if sec_idx.0 == 0 {
            let expected_size = if extended_shnum {
                sections.len() as u64
            } else {
                0
            };
            ensure!(
                sh_type == SHT_NULL && sh_size == expected_size,
                "Section 0 must be SHT_NULL with sh_size == {expected_size} (got type={}, size={sh_size})",
                sh_type.0
            );
            continue;
        }

        if sh_type != SHT_NOBITS && sh_type != SHT_NULL {
            let end = sh_offset.checked_add(sh_size).ok_or_else(|| {
                elyld_error::error!(
                    "Section #{} offset+size overflow (0x{sh_offset:x} + 0x{sh_size:x})",
                    sec_idx.0
                )
            })?;
            ensure!(
                end <= file_len,
                "Section #{} exceeds file bounds (0x{sh_offset:x}..0x{end:x} > 0x{file_len:x})",
                sec_idx.0
            );
        }

        if sh_type == SHT_GNU_HASH {
            ensure!(
                sh_entsize == C::GNU_HASH_ENTSIZE,
                "SHT_GNU_HASH section #{} has sh_entsize={sh_entsize}, expected {} for ELF{}",
                sec_idx.0,
                C::GNU_HASH_ENTSIZE,
                C::ADDRESS_SIZE * 8
            );
        }

        let is_compressed = (sh_flags & SHF_COMPRESSED.0) != 0;
        let is_fixed_table = matches!(
            sh_type,
            SHT_SYMTAB
                | SHT_DYNSYM
                | SHT_RELA
                | SHT_REL
                | SHT_RELR
                | SHT_DYNAMIC
                | SHT_GNU_VERSYM
                | SHT_SYMTAB_SHNDX
                | SHT_HASH
        );
        if is_fixed_table && sh_type != SHT_NOBITS && !is_compressed && sh_size > 0 {
            ensure!(
                sh_entsize > 0 && sh_size.is_multiple_of(sh_entsize),
                "Section #{} (type {}) sh_size=0x{sh_size:x} not divisible by sh_entsize=0x{sh_entsize:x}",
                sec_idx.0,
                sh_type.0
            );
        }
    }

    Ok(())
}

/// C5.6 & C2.2: Validate `SHT_SYMTAB` and `SHT_DYNSYM` invariants (`STN_UNDEF`, local/non-local
/// `sh_info` partition, valid string table offsets, valid section indices / `SHN_XINDEX`, and no
/// hidden/internal defined exports in `.dynsym`).
fn validate_symbol_tables<C: ElfClass>(
    file_bytes: &[u8],
    header: &elf::FileHeader<C>,
    sections: &elf::SectionTable<'_, C>,
    opts: &ValidationOptions,
) -> Result {
    let e = LittleEndian;
    let num_sections = sections.len();

    // Map symtab section index -> associated SHT_SYMTAB_SHNDX array.
    let mut shndx_tables: HashMap<usize, &[object::U32<LittleEndian>]> = HashMap::new();
    for (_, sec) in sections.enumerate() {
        if sec.sh_type(e) == SHT_SYMTAB_SHNDX {
            let link = sec.sh_link(e) as usize;
            let entries: &[object::U32<LittleEndian>] = sec
                .data_as_array(e, file_bytes)
                .context("Invalid SHT_SYMTAB_SHNDX section data")?;
            shndx_tables.insert(link, entries);
        }
    }

    for (sec_idx, sec) in sections.enumerate() {
        let sh_type = sec.sh_type(e);
        if sh_type != SHT_SYMTAB && sh_type != SHT_DYNSYM {
            continue;
        }
        let is_dynsym = sh_type == SHT_DYNSYM;
        let sec_label = if is_dynsym { ".dynsym" } else { ".symtab" };

        let sh_entsize: u64 = sec.sh_entsize(e).into();
        ensure!(
            sh_entsize == C::SYMTAB_ENTRY_SIZE,
            "{sec_label} sh_entsize={sh_entsize}, expected {}",
            C::SYMTAB_ENTRY_SIZE
        );

        let link = sec.sh_link(e) as usize;
        ensure!(
            link > 0 && link < num_sections,
            "{sec_label} has invalid sh_link={link} (num_sections={num_sections})"
        );
        let strtab_sec = sections.section(object::SectionIndex(link))?;
        ensure!(
            strtab_sec.sh_type(e) == SHT_STRTAB
                || (opts.only_keep_debug && strtab_sec.sh_type(e) == SHT_NOBITS),
            "{sec_label} sh_link={link} does not reference an SHT_STRTAB section"
        );
        let strtab = if strtab_sec.sh_type(e) == SHT_NOBITS {
            &[][..]
        } else {
            strtab_sec.data(e, file_bytes)?
        };

        let syms: &[elf::SymtabEntry<C>] = sec
            .data_as_array(e, file_bytes)
            .with_context(|| format!("Invalid {sec_label} table data"))?;
        if syms.is_empty() {
            continue;
        }

        // Index 0 must be all-zero STN_UNDEF.
        let undef = &syms[0];
        ensure!(
            undef.st_name(e) == 0
                && undef.st_value(e).into() == 0
                && undef.st_size(e).into() == 0
                && undef.st_shndx(e) == SymbolSection(0)
                && undef.st_info() == SymbolInfo(0)
                && undef.st_other() == SymbolOther(0),
            "{sec_label}[0] is not a null STN_UNDEF entry"
        );

        let sh_info = sec.sh_info(e) as usize;
        ensure!(
            sh_info >= 1 && sh_info <= syms.len(),
            "{sec_label} sh_info={sh_info} out of range 1..={}",
            syms.len()
        );

        let shndx_ext = shndx_tables.get(&sec_idx.0).copied();
        if let Some(ext) = shndx_ext {
            ensure!(
                ext.len() == syms.len(),
                "SHT_SYMTAB_SHNDX length ({}) != {sec_label} length ({})",
                ext.len(),
                syms.len()
            );
        }

        for (i, sym) in syms.iter().enumerate().skip(1) {
            let st_name = sym.st_name(e) as usize;
            if !strtab.is_empty() {
                ensure!(
                    st_name < strtab.len(),
                    "{sec_label}[{i}] st_name=0x{st_name:x} out of strtab bounds (0x{:x})",
                    strtab.len()
                );
            }

            let bind = sym.st_bind();
            if bind == STB_LOCAL {
                ensure!(
                    i < sh_info,
                    "{sec_label}[{i}] has STB_LOCAL binding at index >= sh_info ({sh_info})"
                );
            } else {
                ensure!(
                    i >= sh_info,
                    "{sec_label}[{i}] has non-local binding ({}) at index < sh_info ({sh_info})",
                    bind.0
                );
            }

            let raw_shndx = sym.st_shndx(e);
            if raw_shndx == SHN_XINDEX {
                let ext = shndx_ext.ok_or_else(|| {
                    elyld_error::error!(
                        "{sec_label}[{i}] uses SHN_XINDEX without an SHT_SYMTAB_SHNDX section"
                    )
                })?;
                let resolved = ext[i].get(e) as usize;
                ensure!(
                    resolved < num_sections,
                    "{sec_label}[{i}] SHN_XINDEX resolved to {resolved} >= num_sections ({num_sections})"
                );
            } else if raw_shndx != SHN_UNDEF
                && raw_shndx != SHN_ABS
                && raw_shndx != SHN_COMMON
                && raw_shndx.0 < SHN_LORESERVE
            {
                ensure!(
                    usize::from(raw_shndx.0) < num_sections,
                    "{sec_label}[{i}] st_shndx={} >= num_sections ({num_sections})",
                    raw_shndx.0
                );
            }

            // C2.2: Hidden/internal defined symbols must never be exported in .dynsym.
            if is_dynsym && raw_shndx != SHN_UNDEF {
                let vis = sym.st_visibility();
                ensure!(
                    vis != STV_HIDDEN && vis != STV_INTERNAL,
                    ".dynsym[{i}] exports a defined symbol with hidden/internal visibility ({})",
                    vis.0
                );
            }

            if sym.st_type() == object::elf::STT_GNU_IFUNC
                || sym.st_bind() == object::elf::STB_GNU_UNIQUE
            {
                let os_abi = header.e_ident().os_abi;
                ensure!(
                    os_abi == object::elf::ELFOSABI_GNU || os_abi == object::elf::ELFOSABI_FREEBSD,
                    "{sec_label}[{i}] uses GNU symbol type/binding (st_info=0x{:x}) with e_ident[EI_OSABI]={os_abi} instead of ELFOSABI_GNU",
                    sym.st_info().0
                );
            }
        }
    }

    Ok(())
}

/// C5.6: Validate `SHT_GNU_HASH` header, bloom filter, buckets, chains, and lookup reachability
/// for every exported symbol in `.dynsym[symbol_base..]`.
fn validate_gnu_hash<C: ElfClass>(
    file_bytes: &[u8],
    sections: &elf::SectionTable<'_, C>,
    opts: &ValidationOptions,
) -> Result {
    if opts.only_keep_debug {
        return Ok(());
    }
    let e = LittleEndian;

    for (sec_idx, sec) in sections.enumerate() {
        if sec.sh_type(e) != SHT_GNU_HASH {
            continue;
        }
        let sh_size: u64 = sec.sh_size(e).into();
        if sh_size == 0 {
            continue;
        }

        let dynsym_idx = sec.sh_link(e) as usize;
        ensure!(
            dynsym_idx > 0 && dynsym_idx < sections.len(),
            "SHT_GNU_HASH #{} has invalid sh_link={dynsym_idx}",
            sec_idx.0
        );
        let dynsym_sec = sections.section(object::SectionIndex(dynsym_idx))?;
        ensure!(
            dynsym_sec.sh_type(e) == SHT_DYNSYM,
            "SHT_GNU_HASH #{} sh_link={dynsym_idx} is not SHT_DYNSYM",
            sec_idx.0
        );
        let dynsym: &[elf::SymtabEntry<C>] = dynsym_sec.data_as_array(e, file_bytes)?;
        let dynstr_sec = sections.section(object::SectionIndex(dynsym_sec.sh_link(e) as usize))?;
        let dynstr = dynstr_sec.data(e, file_bytes)?;

        let data = sec.data(e, file_bytes)?;
        let (hdr, rest) = object::from_bytes::<elf::GnuHashHeader>(data)
            .map_err(|_| elyld_error::error!("SHT_GNU_HASH truncated header"))?;
        let bucket_count = hdr.bucket_count.get(e) as usize;
        let symbol_base = hdr.symbol_base.get(e) as usize;
        let bloom_count = hdr.bloom_count.get(e) as usize;
        let bloom_shift = hdr.bloom_shift.get(e);

        ensure!(
            symbol_base <= dynsym.len(),
            "SHT_GNU_HASH symbol_base ({symbol_base}) > .dynsym len ({})",
            dynsym.len()
        );
        ensure!(
            bloom_count >= 1 && bloom_count.is_power_of_two(),
            "SHT_GNU_HASH bloom_count ({bloom_count}) must be a power of two >= 1"
        );

        let bloom_bytes = bloom_count
            .checked_mul(C::GNU_HASH_BLOOM_SIZE as usize)
            .ok_or_else(|| elyld_error::error!("SHT_GNU_HASH bloom size overflow"))?;
        ensure!(
            rest.len() >= bloom_bytes,
            "SHT_GNU_HASH truncated bloom filter"
        );
        let (bloom_raw, rest) = rest.split_at(bloom_bytes);
        let (buckets, rest) =
            object::slice_from_bytes::<object::U32<LittleEndian>>(rest, bucket_count)
                .map_err(|_| elyld_error::error!("SHT_GNU_HASH truncated buckets"))?;
        let exported_count = dynsym.len() - symbol_base;
        let (chains, trailing) =
            object::slice_from_bytes::<object::U32<LittleEndian>>(rest, exported_count)
                .map_err(|_| elyld_error::error!("SHT_GNU_HASH truncated chains"))?;
        ensure!(
            trailing.is_empty(),
            "SHT_GNU_HASH has {} unexpected trailing bytes",
            trailing.len()
        );

        for (b_idx, bucket) in buckets.iter().enumerate() {
            let start = bucket.get(e) as usize;
            if start != 0 {
                ensure!(
                    start >= symbol_base && start < dynsym.len(),
                    "SHT_GNU_HASH bucket[{b_idx}]={start} out of exported range {symbol_base}..{}",
                    dynsym.len()
                );
            }
        }

        if exported_count > 0 {
            ensure!(
                bucket_count > 0,
                "SHT_GNU_HASH has {exported_count} exported symbols but bucket_count == 0"
            );
        }

        let elf_class_bits = C::ADDRESS_SIZE as u32 * 8;
        let word_size = C::GNU_HASH_BLOOM_SIZE as usize;

        for (offset, sym) in dynsym[symbol_base..].iter().enumerate() {
            let sym_idx = symbol_base + offset;
            let name_off = sym.st_name(e) as usize;
            let name = cstr_at(dynstr, name_off).with_context(|| {
                format!(".dynsym[{sym_idx}] invalid name offset 0x{name_off:x} in .dynstr")
            })?;
            let hash = object::elf::gnu_hash(name);

            // Verify both bloom bits are set.
            let bloom_idx = ((hash / elf_class_bits) as usize) % bloom_count;
            let word_bytes = &bloom_raw[bloom_idx * word_size..(bloom_idx + 1) * word_size];
            let bloom_word: u64 = if word_size == 8 {
                u64::from_le_bytes(word_bytes.try_into().unwrap())
            } else {
                u64::from(u32::from_le_bytes(word_bytes.try_into().unwrap()))
            };
            let bit1 = 1u64 << (hash % elf_class_bits);
            let bit2 = 1u64 << ((hash >> bloom_shift) % elf_class_bits);
            ensure!(
                (bloom_word & (bit1 | bit2)) == (bit1 | bit2),
                "SHT_GNU_HASH bloom filter missing bits for .dynsym[{sym_idx}] (`{}`)",
                String::from_utf8_lossy(name)
            );

            // Verify chain reachability from bucket[hash % bucket_count].
            let bucket_idx = (hash as usize) % bucket_count;
            let mut cur = buckets[bucket_idx].get(e) as usize;
            ensure!(
                cur >= symbol_base && cur < dynsym.len(),
                "SHT_GNU_HASH bucket[{bucket_idx}] is empty/invalid for .dynsym[{sym_idx}] (`{}`)",
                String::from_utf8_lossy(name)
            );

            let mut found = false;
            let mut steps = 0usize;
            while cur < dynsym.len() {
                let chain_val = chains[cur - symbol_base].get(e);
                if cur == sym_idx {
                    ensure!(
                        (chain_val & !1) == (hash & !1),
                        "SHT_GNU_HASH chain hash mismatch for .dynsym[{sym_idx}] (`{}`)",
                        String::from_utf8_lossy(name)
                    );
                    found = true;
                    break;
                }
                if (chain_val & 1) != 0 {
                    break;
                }
                cur += 1;
                steps += 1;
                ensure!(
                    steps <= exported_count,
                    "SHT_GNU_HASH chain exceeded exported symbol count"
                );
            }
            ensure!(
                found,
                "SHT_GNU_HASH lookup failed to reach .dynsym[{sym_idx}] (`{}`)",
                String::from_utf8_lossy(name)
            );
        }
    }

    Ok(())
}

/// C4.1, C4.2, C4.3, C4.5: Validate program headers (`PT_LOAD`, `PT_GNU_RELRO`, `PT_TLS`,
/// `PT_INTERP`, `PT_PHDR`, `PT_DYNAMIC`) and section-to-`PT_LOAD` containment.
fn validate_program_headers<C: ElfClass>(
    file_bytes: &[u8],
    header: &elf::FileHeader<C>,
    sections: &elf::SectionTable<'_, C>,
    phdrs: &[elf::ProgramHeader<C>],
    opts: &ValidationOptions,
) -> Result<Vec<LoadSegment>> {
    let e = LittleEndian;
    let file_len = file_bytes.len() as u64;
    let mut loads = Vec::new();
    let mut relro_phdr: Option<&elf::ProgramHeader<C>> = None;
    let mut tls_phdr: Option<&elf::ProgramHeader<C>> = None;
    let mut interp_phdr: Option<&elf::ProgramHeader<C>> = None;
    let mut phdr_phdr: Option<&elf::ProgramHeader<C>> = None;
    let mut dynamic_phdr: Option<&elf::ProgramHeader<C>> = None;

    for (idx, phdr) in phdrs.iter().enumerate() {
        let p_type = phdr.p_type(e);
        let p_flags = phdr.p_flags(e);
        let p_offset: u64 = phdr.p_offset(e).into();
        let p_vaddr: u64 = phdr.p_vaddr(e).into();
        let p_paddr: u64 = phdr.p_paddr(e).into();
        let p_filesz: u64 = phdr.p_filesz(e).into();
        let p_memsz: u64 = phdr.p_memsz(e).into();
        let p_align: u64 = phdr.p_align(e).into();

        if !matches!(
            p_type,
            PT_LOAD | PT_GNU_RELRO | PT_TLS | PT_INTERP | PT_PHDR | PT_DYNAMIC
        ) {
            continue;
        }

        ensure!(
            p_filesz <= p_memsz,
            "Program header #{idx} (type 0x{:x}) has p_filesz (0x{p_filesz:x}) > p_memsz (0x{p_memsz:x})",
            p_type.0
        );
        let file_end = p_offset.checked_add(p_filesz).ok_or_else(|| {
            elyld_error::error!("Program header #{idx} p_offset + p_filesz overflow")
        })?;
        ensure!(
            file_end <= file_len,
            "Program header #{idx} (type 0x{:x}) exceeds file bounds (0x{p_offset:x}..0x{file_end:x} > 0x{file_len:x})",
            p_type.0
        );
        ensure!(
            p_align == 0 || p_align.is_power_of_two(),
            "Program header #{idx} (type 0x{:x}) p_align=0x{p_align:x} is not a power of two",
            p_type.0
        );

        match p_type {
            PT_LOAD => {
                if p_align > 1 && !opts.pack_script_loads && !opts.has_custom_phdrs && !opts.nmagic
                {
                    ensure!(
                        p_vaddr % p_align == p_offset % p_align,
                        "PT_LOAD #{idx} fails page congruence: p_vaddr=0x{p_vaddr:x}, p_offset=0x{p_offset:x}, p_align=0x{p_align:x}"
                    );
                }
                loads.push(LoadSegment {
                    index: idx,
                    flags: p_flags,
                    offset: p_offset,
                    vaddr: p_vaddr,
                    paddr: p_paddr,
                    filesz: p_filesz,
                    memsz: p_memsz,
                });
            }
            PT_GNU_RELRO => relro_phdr = Some(phdr),
            PT_TLS => tls_phdr = Some(phdr),
            PT_INTERP => interp_phdr = Some(phdr),
            PT_PHDR => phdr_phdr = Some(phdr),
            PT_DYNAMIC => dynamic_phdr = Some(phdr),
            _ => {}
        }
    }

    // C4.1: PT_LOAD ordering and virtual address / page non-overlap.
    if !opts.has_custom_phdrs && !opts.nmagic {
        let min_page = opts.page_size.max(0x1000);
        let mut prev_nonempty: Option<LoadSegment> = None;
        for &load in &loads {
            if let Some(prev) = prev_nonempty {
                let is_overlay = opts.has_replacing_script && load.paddr != prev.paddr;
                if !is_overlay {
                    ensure!(
                        load.vaddr >= prev.vaddr,
                        "PT_LOAD #{} vaddr 0x{:x} is not monotonic after PT_LOAD #{} vaddr 0x{:x}",
                        load.index,
                        load.vaddr,
                        prev.index,
                        prev.vaddr
                    );
                    ensure!(
                        load.vaddr >= prev.vaddr_end(),
                        "PT_LOAD #{} (0x{:x}..0x{:x}) overlaps PT_LOAD #{} (0x{:x}..0x{:x})",
                        load.index,
                        load.vaddr,
                        load.vaddr_end(),
                        prev.index,
                        prev.vaddr,
                        prev.vaddr_end()
                    );
                }
                if !opts.pack_script_loads && !opts.has_replacing_script && load.memsz > 0 {
                    let prev_page_end = align_up(prev.vaddr_end(), min_page);
                    let curr_page_start = align_down(load.vaddr, min_page);
                    ensure!(
                        curr_page_start >= prev_page_end,
                        "PT_LOAD #{} (page start 0x{curr_page_start:x}) shares a virtual page with PT_LOAD #{} (page end 0x{prev_page_end:x})",
                        load.index,
                        prev.index
                    );
                }
            }
            if load.memsz > 0 {
                prev_nonempty = Some(load);
            }
        }
    }

    // C4.1: Every non-empty SHF_ALLOC section (except SHF_TLS + SHT_NOBITS .tbss) must lie inside
    // a PT_LOAD with matching file mapping and compatible permissions.
    if !loads.is_empty() && !opts.has_custom_phdrs {
        for (sec_idx, sec) in sections.enumerate() {
            let sh_flags = sec.sh_flags(e).0;
            let sh_type = sec.sh_type(e);
            let sh_addr: u64 = sec.sh_addr(e).into();
            let sh_offset: u64 = sec.sh_offset(e).into();
            let sh_size: u64 = sec.sh_size(e).into();

            if (sh_flags & SHF_ALLOC.0) == 0 || sh_size == 0 {
                continue;
            }
            if sh_type == SHT_NOBITS && (sh_flags & SHF_TLS.0) != 0 {
                continue;
            }

            let matching = loads.iter().copied().find(|load| {
                load.contains_vaddr_range(sh_addr, sh_size)
                    && (sh_type == SHT_NOBITS || load.contains_file_range(sh_offset, sh_size))
            });
            let Some(load) = matching else {
                // Linker scripts with NOLOAD / outside-segment sections may legitimately place
                // NOBITS sections outside PT_LOAD when pack_script_loads is active.
                if opts.pack_script_loads && sh_type == SHT_NOBITS {
                    continue;
                }
                bail!(
                    "SHF_ALLOC section #{} (`{}`) [vaddr=0x{sh_addr:x}, off=0x{sh_offset:x}, size=0x{sh_size:x}] is not covered by any PT_LOAD",
                    sec_idx.0,
                    section_display_name::<C>(sections, sec_idx)
                );
            };

            if sh_type != SHT_NOBITS {
                ensure!(
                    sh_addr - load.vaddr == sh_offset - load.offset,
                    "SHF_ALLOC section #{} (`{}`) file/VMA delta mismatch in PT_LOAD #{}: (0x{sh_addr:x}-0x{:x}) != (0x{sh_offset:x}-0x{:x})",
                    sec_idx.0,
                    section_display_name::<C>(sections, sec_idx),
                    load.index,
                    load.vaddr,
                    load.offset
                );
            }
            if (sh_flags & SHF_WRITE.0) != 0 {
                ensure!(
                    load.is_writable(),
                    "Writable section #{} (`{}`) lies in non-writable PT_LOAD #{}",
                    sec_idx.0,
                    section_display_name::<C>(sections, sec_idx),
                    load.index
                );
            }
            if (sh_flags & SHF_EXECINSTR.0) != 0 {
                ensure!(
                    load.is_executable(),
                    "Executable section #{} (`{}`) lies in non-executable PT_LOAD #{}",
                    sec_idx.0,
                    section_display_name::<C>(sections, sec_idx),
                    load.index
                );
            }
        }
    }

    // C4.2: PT_GNU_RELRO containment, page-aligned end, and disjointness from non-RELRO writable
    // sections (mirrors glibc/elf/dl-reloc.c `_dl_protect_relro`).
    if let Some(relro) = relro_phdr {
        let r_vaddr: u64 = relro.p_vaddr(e).into();
        let r_memsz: u64 = relro.p_memsz(e).into();
        let r_end = r_vaddr.saturating_add(r_memsz);

        if r_memsz > 0 && !loads.is_empty() {
            let containing = loads
                .iter()
                .copied()
                .find(|load| load.is_writable() && load.contains_vaddr_range(r_vaddr, r_memsz));
            ensure!(
                containing.is_some(),
                "PT_GNU_RELRO (0x{r_vaddr:x}..0x{r_end:x}) is not contained in a writable PT_LOAD"
            );

            if !opts.pack_script_loads && !opts.has_custom_phdrs && !opts.nmagic {
                let pg = opts.page_size.max(0x1000);
                ensure!(
                    r_end.is_multiple_of(pg),
                    "PT_GNU_RELRO end 0x{r_end:x} is not aligned to page size 0x{pg:x}"
                );

                let prot_start = align_down(r_vaddr, pg);
                let prot_end = align_down(r_end, pg);
                for (sec_idx, sec) in sections.enumerate() {
                    let sh_flags = sec.sh_flags(e).0;
                    let sh_type = sec.sh_type(e);
                    let sh_addr: u64 = sec.sh_addr(e).into();
                    let sh_size: u64 = sec.sh_size(e).into();
                    if (sh_flags & SHF_ALLOC.0) == 0
                        || (sh_flags & SHF_WRITE.0) == 0
                        || sh_size == 0
                    {
                        continue;
                    }
                    if sh_type == SHT_NOBITS && (sh_flags & SHF_TLS.0) != 0 {
                        continue;
                    }
                    let sec_end = sh_addr.saturating_add(sh_size);
                    // Sections completely inside RELRO are supposed to be protected read-only.
                    if sh_addr >= r_vaddr && sec_end <= r_end {
                        continue;
                    }
                    // Any writable section outside RELRO must not intersect the mprotect range.
                    ensure!(
                        sec_end <= prot_start || sh_addr >= prot_end,
                        "Non-RELRO writable section #{} (`{}`: 0x{sh_addr:x}..0x{sec_end:x}) intersects PT_GNU_RELRO mprotect pages 0x{prot_start:x}..0x{prot_end:x}",
                        sec_idx.0,
                        section_display_name::<C>(sections, sec_idx)
                    );
                }
            }
        }
    }

    // C4.3: PT_TLS header and .tdata / .tbss containment.
    if let Some(tls) = tls_phdr {
        let t_offset: u64 = tls.p_offset(e).into();
        let t_vaddr: u64 = tls.p_vaddr(e).into();
        let t_filesz: u64 = tls.p_filesz(e).into();
        let t_memsz: u64 = tls.p_memsz(e).into();
        let t_align: u64 = tls.p_align(e).into();

        ensure!(
            t_filesz <= t_memsz,
            "PT_TLS has p_filesz (0x{t_filesz:x}) > p_memsz (0x{t_memsz:x})"
        );
        ensure!(
            t_align == 0 || t_align.is_power_of_two(),
            "PT_TLS has non-power-of-two p_align (0x{t_align:x})"
        );
        if t_memsz > 0 && t_align > 1 && !opts.has_custom_phdrs {
            ensure!(
                (t_vaddr % t_align) == (t_offset % t_align),
                "PT_TLS p_vaddr (0x{t_vaddr:x}) and p_offset (0x{t_offset:x}) are not congruent modulo p_align (0x{t_align:x})"
            );
        }

        if t_filesz > 0 && !loads.is_empty() && !opts.has_custom_phdrs {
            ensure!(
                loads.iter().any(|load| {
                    load.contains_vaddr_range(t_vaddr, t_filesz)
                        && load.contains_file_range(t_offset, t_filesz)
                }),
                "PT_TLS initialized data (vaddr=0x{t_vaddr:x}, off=0x{t_offset:x}, filesz=0x{t_filesz:x}) not covered by any PT_LOAD"
            );
        }

        for (sec_idx, sec) in sections.enumerate() {
            let sh_flags = sec.sh_flags(e).0;
            if (sh_flags & SHF_ALLOC.0) == 0 || (sh_flags & SHF_TLS.0) == 0 {
                continue;
            }
            let sh_addr: u64 = sec.sh_addr(e).into();
            let sh_offset: u64 = sec.sh_offset(e).into();
            let sh_size: u64 = sec.sh_size(e).into();
            if sh_size == 0 {
                continue;
            }
            let sec_end = sh_addr.saturating_add(sh_size);
            if sec.sh_type(e) == SHT_NOBITS {
                ensure!(
                    sh_addr >= t_vaddr + t_filesz && sec_end <= t_vaddr + t_memsz,
                    "TLS NOBITS section #{} (`{}`: 0x{sh_addr:x}..0x{sec_end:x}) outside PT_TLS bss range 0x{:x}..0x{:x}",
                    sec_idx.0,
                    section_display_name::<C>(sections, sec_idx),
                    t_vaddr + t_filesz,
                    t_vaddr + t_memsz
                );
                if !opts.has_custom_phdrs {
                    ensure!(
                        sh_offset >= t_offset && (sh_offset - t_offset) == (sh_addr - t_vaddr),
                        "TLS NOBITS section #{} (`{}`) sh_offset=0x{sh_offset:x} not congruent with PT_TLS (p_offset=0x{t_offset:x}, delta=0x{:x})",
                        sec_idx.0,
                        section_display_name::<C>(sections, sec_idx),
                        sh_addr - t_vaddr
                    );
                }
            } else {
                ensure!(
                    sh_addr >= t_vaddr
                        && sec_end <= t_vaddr + t_filesz
                        && sh_offset >= t_offset
                        && sh_offset + sh_size <= t_offset + t_filesz
                        && sh_addr - t_vaddr == sh_offset - t_offset,
                    "TLS PROGBITS section #{} (`{}`) does not match PT_TLS file range",
                    sec_idx.0,
                    section_display_name::<C>(sections, sec_idx)
                );
            }
        }
    }

    // C4.5: PT_INTERP kernel contract (`fs/binfmt_elf.c`).
    if let Some(interp) = interp_phdr {
        let i_offset: u64 = interp.p_offset(e).into();
        let i_vaddr: u64 = interp.p_vaddr(e).into();
        let i_filesz: u64 = interp.p_filesz(e).into();

        ensure!(
            (2..=4096).contains(&i_filesz),
            "PT_INTERP p_filesz={i_filesz} out of kernel bounds 2..=4096"
        );
        let slice = &file_bytes[i_offset as usize..(i_offset + i_filesz) as usize];
        ensure!(
            slice.last() == Some(&0),
            "PT_INTERP string is not NUL-terminated"
        );
        ensure!(
            !slice[..slice.len() - 1].contains(&0),
            "PT_INTERP contains an embedded NUL byte before p_filesz - 1"
        );
        if !loads.is_empty() && !opts.has_custom_phdrs {
            ensure!(
                loads.iter().any(|load| {
                    load.contains_vaddr_range(i_vaddr, i_filesz)
                        && load.contains_file_range(i_offset, i_filesz)
                }),
                "PT_INTERP is not contained in any PT_LOAD"
            );
        }
    }

    // C4.5: PT_PHDR kernel contract (`fs/binfmt_elf.c`).
    if let Some(phdr_seg) = phdr_phdr
        && !opts.has_custom_phdrs
    {
        let e_phoff: u64 = header.e_phoff(e).into();
        let expected_size = u64::from(header.e_phnum(e)) * u64::from(header.e_phentsize(e));
        let p_offset: u64 = phdr_seg.p_offset(e).into();
        let p_vaddr: u64 = phdr_seg.p_vaddr(e).into();
        let p_filesz: u64 = phdr_seg.p_filesz(e).into();
        let p_memsz: u64 = phdr_seg.p_memsz(e).into();

        ensure!(
            e_phoff > 0 && p_offset == e_phoff && p_filesz == expected_size && p_memsz == p_filesz,
            "PT_PHDR (off=0x{p_offset:x}, filesz=0x{p_filesz:x}, memsz=0x{p_memsz:x}) does not match ELF header phdr table (off=0x{e_phoff:x}, size=0x{expected_size:x})"
        );
        if !loads.is_empty() && !opts.has_custom_phdrs {
            ensure!(
                loads.iter().any(|load| {
                    load.contains_vaddr_range(p_vaddr, p_filesz)
                        && load.contains_file_range(p_offset, p_filesz)
                        && p_vaddr - load.vaddr == p_offset - load.offset
                }),
                "PT_PHDR is not properly mapped inside any PT_LOAD"
            );
        }
    }

    // PT_DYNAMIC containment.
    if let Some(dyn_seg) = dynamic_phdr {
        let d_offset: u64 = dyn_seg.p_offset(e).into();
        let d_vaddr: u64 = dyn_seg.p_vaddr(e).into();
        let d_filesz: u64 = dyn_seg.p_filesz(e).into();
        if d_filesz > 0 && !loads.is_empty() && !opts.has_custom_phdrs {
            ensure!(
                loads.iter().any(|load| {
                    load.contains_vaddr_range(d_vaddr, d_filesz)
                        && load.contains_file_range(d_offset, d_filesz)
                }),
                "PT_DYNAMIC is not contained in any PT_LOAD"
            );
        }
    }

    Ok(loads)
}

fn vma_to_file_slice<'a>(
    file_bytes: &'a [u8],
    loads: &[LoadSegment],
    vaddr: u64,
    size: u64,
) -> Result<&'a [u8]> {
    if size == 0 {
        return Ok(&[]);
    }
    let Some(load) = loads.iter().copied().find(|load| {
        load.contains_vaddr_range(vaddr, size)
            && (vaddr - load.vaddr)
                .checked_add(size)
                .is_some_and(|end_in_seg| end_in_seg <= load.filesz)
    }) else {
        bail!(
            "VMA range 0x{vaddr:x}..0x{:x} is not file-backed in any PT_LOAD",
            vaddr.saturating_add(size)
        );
    };
    let file_off = (load.offset + (vaddr - load.vaddr)) as usize;
    let len = size as usize;
    file_bytes
        .get(file_off..file_off + len)
        .ok_or_else(|| elyld_error::error!("File range 0x{file_off:x}+0x{len:x} out of bounds"))
}

fn find_load_for_vaddr(loads: &[LoadSegment], vaddr: u64) -> Option<LoadSegment> {
    loads
        .iter()
        .copied()
        .find(|load| vaddr >= load.vaddr && vaddr < load.vaddr_end())
}

/// C5.1–C5.5, C5.8, C4.4: Validate `.dynamic`, `DT_RELACOUNT`/`DT_RELCOUNT`, `DT_RELR`,
/// `DT_TEXTREL`/`DF_TEXTREL`, `R_*_COPY`, GNU symbol versioning, and `DT_*_ARRAY`.
fn validate_dynamic_and_relocations<C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    file_bytes: &[u8],
    sections: &elf::SectionTable<'_, C>,
    loads: &[LoadSegment],
    opts: &ValidationOptions,
) -> Result {
    let e = LittleEndian;
    let Some((_, dyn_sec)) = sections
        .enumerate()
        .find(|(_, sec)| sec.sh_type(e) == SHT_DYNAMIC)
    else {
        return Ok(());
    };
    if dyn_sec.sh_size(e).into() == 0 {
        return Ok(());
    }

    let entries: &[elf::DynamicEntry<C>] = dyn_sec
        .data_as_array(e, file_bytes)
        .context("Invalid SHT_DYNAMIC table")?;

    let mut found_null = false;
    let mut dt_rela: Option<u64> = None;
    let mut dt_relasz: Option<u64> = None;
    let mut dt_relaent: Option<u64> = None;
    let mut dt_relacount: Option<u64> = None;
    let mut dt_rel: Option<u64> = None;
    let mut dt_relsz: Option<u64> = None;
    let mut dt_relent: Option<u64> = None;
    let mut dt_relcount: Option<u64> = None;
    let mut dt_pltgot: Option<u64> = None;
    let mut dt_jmprel: Option<u64> = None;
    let mut dt_pltrelsz: Option<u64> = None;
    let mut dt_pltrel: Option<u64> = None;
    let mut dt_relr: Option<u64> = None;
    let mut dt_relrsz: Option<u64> = None;
    let mut dt_relrent: Option<u64> = None;
    let mut dt_textrel = false;
    let mut dt_flags: u64 = 0;
    let mut dt_verdefnum: Option<u64> = None;
    let mut dt_verneednum: Option<u64> = None;
    let mut dt_init_array: Option<u64> = None;
    let mut dt_init_arraysz: Option<u64> = None;
    let mut dt_fini_array: Option<u64> = None;
    let mut dt_fini_arraysz: Option<u64> = None;
    let mut dt_preinit_array: Option<u64> = None;
    let mut dt_preinit_arraysz: Option<u64> = None;

    for entry in entries {
        let tag: DynamicTag = entry.d_tag(e);
        let val: u64 = entry.d_val(e).into();
        if tag == DT_NULL {
            found_null = true;
            break;
        }
        match tag {
            DT_RELA => dt_rela = Some(val),
            DT_RELASZ => dt_relasz = Some(val),
            DT_RELAENT => dt_relaent = Some(val),
            DT_RELACOUNT => dt_relacount = Some(val),
            DT_REL => dt_rel = Some(val),
            DT_RELSZ => dt_relsz = Some(val),
            DT_RELENT => dt_relent = Some(val),
            DT_RELCOUNT => dt_relcount = Some(val),
            DT_PLTGOT => dt_pltgot = Some(val),
            DT_JMPREL => dt_jmprel = Some(val),
            DT_PLTRELSZ => dt_pltrelsz = Some(val),
            DT_PLTREL => dt_pltrel = Some(val),
            DT_RELR | DT_ANDROID_RELR => dt_relr = Some(val),
            DT_RELRSZ | DT_ANDROID_RELRSZ => dt_relrsz = Some(val),
            DT_RELRENT | DT_ANDROID_RELRENT => dt_relrent = Some(val),
            DT_TEXTREL => dt_textrel = true,
            DT_FLAGS => dt_flags |= val,
            DT_VERDEFNUM => dt_verdefnum = Some(val),
            DT_VERNEEDNUM => dt_verneednum = Some(val),
            DT_INIT_ARRAY => dt_init_array = Some(val),
            DT_INIT_ARRAYSZ => dt_init_arraysz = Some(val),
            DT_FINI_ARRAY => dt_fini_array = Some(val),
            DT_FINI_ARRAYSZ => dt_fini_arraysz = Some(val),
            DT_PREINIT_ARRAY => dt_preinit_array = Some(val),
            DT_PREINIT_ARRAYSZ => dt_preinit_arraysz = Some(val),
            _ => {}
        }
    }

    ensure!(found_null, "SHT_DYNAMIC missing DT_NULL terminator");

    if let Some(pltgot) = dt_pltgot
        && !loads.is_empty()
    {
        ensure!(
            find_load_for_vaddr(loads, pltgot).is_some(),
            "DT_PLTGOT (0x{pltgot:x}) does not point into any PT_LOAD segment"
        );
    }

    // C5.1: -z nocombreloc must omit DT_RELACOUNT / DT_RELCOUNT.
    if !opts.z_combreloc {
        ensure!(
            dt_relacount.is_none() && dt_relcount.is_none(),
            "DT_REL(A)COUNT emitted despite -z nocombreloc"
        );
    }

    // Load .dynsym / .dynstr and optional .symtab / .strtab for relocation & COPY checks.
    let dynsym_info = load_symtab::<C>(file_bytes, sections, SHT_DYNSYM)?;
    let symtab_info = load_symtab::<C>(file_bytes, sections, SHT_SYMTAB)?;

    let relative_type = A::get_dynamic_relocation_type(DynamicRelocationKind::Relative);
    let copy_type = A::get_dynamic_relocation_type(DynamicRelocationKind::Copy);

    let mut has_ro_dynamic_reloc = false;

    // Validate DT_RELA table.
    if let (Some(addr), Some(sz)) = (dt_rela, dt_relasz) {
        let ent = dt_relaent.unwrap_or(0);
        ensure!(
            ent == size_of::<elf::Rela<C>>() as u64,
            "DT_RELAENT ({ent}) != sizeof(Rela) ({})",
            size_of::<elf::Rela<C>>()
        );
        ensure!(
            sz.is_multiple_of(ent),
            "DT_RELASZ (0x{sz:x}) not divisible by DT_RELAENT ({ent})"
        );
        let bytes = vma_to_file_slice(file_bytes, loads, addr, sz)
            .context("DT_RELA range not file-backed")?;
        let relas: &[elf::Rela<C>] = object::slice_from_all_bytes(bytes)
            .map_err(|_| elyld_error::error!("Failed to cast DT_RELA slice"))?;

        validate_dyn_reloc_slice::<C>(
            relas
                .iter()
                .map(|r| (r.r_offset(e).into(), r.r_sym(e, false), r.r_type(e, false))),
            relas.len(),
            dt_relacount,
            relative_type,
            copy_type,
            loads,
            sections,
            dynsym_info.as_ref(),
            symtab_info.as_ref(),
            opts,
            &mut has_ro_dynamic_reloc,
            "DT_RELA",
        )?;
    }

    // Validate DT_REL table.
    if let (Some(addr), Some(sz)) = (dt_rel, dt_relsz) {
        let ent = dt_relent.unwrap_or(0);
        ensure!(
            ent == size_of::<elf::Rel<C>>() as u64,
            "DT_RELENT ({ent}) != sizeof(Rel) ({})",
            size_of::<elf::Rel<C>>()
        );
        ensure!(
            sz.is_multiple_of(ent),
            "DT_RELSZ (0x{sz:x}) not divisible by DT_RELENT ({ent})"
        );
        let bytes = vma_to_file_slice(file_bytes, loads, addr, sz)
            .context("DT_REL range not file-backed")?;
        let rels: &[elf::Rel<C>] = object::slice_from_all_bytes(bytes)
            .map_err(|_| elyld_error::error!("Failed to cast DT_REL slice"))?;

        validate_dyn_reloc_slice::<C>(
            rels.iter()
                .map(|r| (r.r_offset(e).into(), r.r_sym(e), r.r_type(e))),
            rels.len(),
            dt_relcount,
            relative_type,
            copy_type,
            loads,
            sections,
            dynsym_info.as_ref(),
            symtab_info.as_ref(),
            opts,
            &mut has_ro_dynamic_reloc,
            "DT_REL",
        )?;
    }

    // Validate DT_JMPREL (.rela.plt / .rel.plt).
    if let (Some(addr), Some(sz)) = (dt_jmprel, dt_pltrelsz) {
        let bytes = vma_to_file_slice(file_bytes, loads, addr, sz)
            .context("DT_JMPREL range not file-backed")?;
        let pltrel = dt_pltrel.unwrap_or(if C::USE_REL_FOR_DYNAMIC {
            DT_REL.0 as u64
        } else {
            DT_RELA.0 as u64
        });
        if pltrel == DT_RELA.0 as u64 {
            let relas: &[elf::Rela<C>] = object::slice_from_all_bytes(bytes).map_err(|_| {
                elyld_error::error!("DT_JMPREL size not a multiple of sizeof(Rela)")
            })?;
            validate_dyn_reloc_slice::<C>(
                relas
                    .iter()
                    .map(|r| (r.r_offset(e).into(), r.r_sym(e, false), r.r_type(e, false))),
                relas.len(),
                None,
                relative_type,
                copy_type,
                loads,
                sections,
                dynsym_info.as_ref(),
                symtab_info.as_ref(),
                opts,
                &mut has_ro_dynamic_reloc,
                "DT_JMPREL(RELA)",
            )?;
        } else if pltrel == DT_REL.0 as u64 {
            let rels: &[elf::Rel<C>] = object::slice_from_all_bytes(bytes)
                .map_err(|_| elyld_error::error!("DT_JMPREL size not a multiple of sizeof(Rel)"))?;
            validate_dyn_reloc_slice::<C>(
                rels.iter()
                    .map(|r| (r.r_offset(e).into(), r.r_sym(e), r.r_type(e))),
                rels.len(),
                None,
                relative_type,
                copy_type,
                loads,
                sections,
                dynsym_info.as_ref(),
                symtab_info.as_ref(),
                opts,
                &mut has_ro_dynamic_reloc,
                "DT_JMPREL(REL)",
            )?;
        } else {
            bail!("Unexpected DT_PLTREL value: {pltrel}");
        }
    }

    // C5.2: Validate DT_RELR using the textbook glibc `elf_dynamic_do_Relr` decoder.
    if let (Some(addr), Some(sz)) = (dt_relr, dt_relrsz) {
        let ent = dt_relrent.unwrap_or(0);
        ensure!(
            ent == C::RELR_ENTRY_SIZE,
            "DT_RELRENT ({ent}) != {}",
            C::RELR_ENTRY_SIZE
        );
        ensure!(
            sz.is_multiple_of(ent),
            "DT_RELRSZ (0x{sz:x}) not divisible by DT_RELRENT ({ent})"
        );
        let bytes = vma_to_file_slice(file_bytes, loads, addr, sz)
            .context("DT_RELR range not file-backed")?;
        validate_relr_stream::<C>(bytes, loads, &mut has_ro_dynamic_reloc)?;
    }

    // C5.5: DT_TEXTREL / DF_TEXTREL consistency with actual dynamic relocations.
    let df_textrel = (dt_flags & DF_TEXTREL.0) != 0;
    ensure!(
        dt_textrel == df_textrel,
        "DT_TEXTREL ({dt_textrel}) and DT_FLAGS::DF_TEXTREL ({df_textrel}) disagree"
    );
    if !opts.has_custom_phdrs {
        ensure!(
            has_ro_dynamic_reloc == dt_textrel,
            "DT_TEXTREL={dt_textrel} disagrees with dynamic relocations in non-writable PT_LOAD ({has_ro_dynamic_reloc})"
        );
    }

    // C4.4: DT_{INIT,FINI,PREINIT}_ARRAY{,SZ} consistency.
    for (name, arr, arrsz) in [
        ("DT_INIT_ARRAY", dt_init_array, dt_init_arraysz),
        ("DT_FINI_ARRAY", dt_fini_array, dt_fini_arraysz),
        ("DT_PREINIT_ARRAY", dt_preinit_array, dt_preinit_arraysz),
    ] {
        ensure!(
            arr.is_some() == arrsz.is_some(),
            "{name} and {name}SZ presence mismatch"
        );
        if let (Some(addr), Some(sz)) = (arr, arrsz) {
            ensure!(
                sz.is_multiple_of(C::ADDRESS_SIZE),
                "{name}SZ (0x{sz:x}) not a multiple of address size ({})",
                C::ADDRESS_SIZE
            );
            if sz > 0 && !loads.is_empty() {
                ensure!(
                    loads.iter().any(|l| l.contains_vaddr_range(addr, sz)),
                    "{name} range 0x{addr:x}..0x{:x} not covered by any PT_LOAD",
                    addr.saturating_add(sz)
                );
            }
        }
    }

    // C5.4: GNU Symbol Versioning consistency (VERSYM / VERDEF / VERNEED).
    validate_gnu_versions::<C>(
        file_bytes,
        sections,
        dynsym_info.as_ref().map(|d| d.syms.len()),
        dt_verdefnum,
        dt_verneednum,
    )?;

    Ok(())
}

struct SymtabView<'a, C: ElfClass> {
    syms: &'a [elf::SymtabEntry<C>],
    strtab: &'a [u8],
}

fn load_symtab<'a, C: ElfClass>(
    file_bytes: &'a [u8],
    sections: &elf::SectionTable<'a, C>,
    sh_type: SectionType,
) -> Result<Option<SymtabView<'a, C>>> {
    let e = LittleEndian;
    let Some((_, sec)) = sections
        .enumerate()
        .find(|(_, sec)| sec.sh_type(e) == sh_type)
    else {
        return Ok(None);
    };
    let syms: &[elf::SymtabEntry<C>] = sec.data_as_array(e, file_bytes)?;
    let strtab_sec = sections.section(object::SectionIndex(sec.sh_link(e) as usize))?;
    let strtab = strtab_sec.data(e, file_bytes)?;
    Ok(Some(SymtabView { syms, strtab }))
}

#[allow(clippy::too_many_arguments)]
fn validate_dyn_reloc_slice<C: ElfClass>(
    relocs: impl Iterator<Item = (u64, u32, RelocationType)>,
    total_len: usize,
    dt_relcount: Option<u64>,
    relative_type: RelocationType,
    copy_type: RelocationType,
    loads: &[LoadSegment],
    sections: &elf::SectionTable<'_, C>,
    dynsym: Option<&SymtabView<'_, C>>,
    symtab: Option<&SymtabView<'_, C>>,
    opts: &ValidationOptions,
    has_ro_dynamic_reloc: &mut bool,
    table_name: &str,
) -> Result {
    let e = LittleEndian;

    if let Some(count) = dt_relcount {
        ensure!(
            count <= total_len as u64,
            "{table_name}: DT_REL(A)COUNT ({count}) exceeds table length ({total_len})"
        );
    }

    for (idx, (r_offset, r_sym, r_type)) in relocs.enumerate() {
        // C5.1 & C5.3: DT_REL(A)COUNT exact prefix check.
        if let Some(count) = dt_relcount {
            let count_usize = count as usize;
            if idx < count_usize {
                ensure!(
                    r_type == relative_type,
                    "{table_name}[{idx}] inside DT_REL(A)COUNT ({count}) has r_type={}, expected RELATIVE ({})",
                    r_type.0,
                    relative_type.0
                );
            } else if !opts.is_incremental {
                ensure!(
                    r_type != relative_type,
                    "{table_name}[{idx}] after DT_REL(A)COUNT ({count}) has RELATIVE relocation"
                );
            }
        }

        if r_type.0 == 0 {
            continue;
        }

        // Check symbol index bounds against .dynsym.
        if r_sym != 0 {
            let ds = dynsym.ok_or_else(|| {
                elyld_error::error!("{table_name}[{idx}] references r_sym={r_sym} without .dynsym")
            })?;
            ensure!(
                (r_sym as usize) < ds.syms.len(),
                "{table_name}[{idx}] r_sym={r_sym} >= .dynsym len ({})",
                ds.syms.len()
            );
        }

        // Track non-writable PT_LOAD targets for DT_TEXTREL validation.
        if !loads.is_empty() {
            let load = find_load_for_vaddr(loads, r_offset).ok_or_else(|| {
                elyld_error::error!(
                    "{table_name}[{idx}] r_offset=0x{r_offset:x} does not fall in any PT_LOAD"
                )
            })?;
            if !load.is_writable() {
                *has_ro_dynamic_reloc = true;
            }
        }

        // C5.8: COPY relocation target must match .dynsym st_value and .symtab st_shndx/st_value.
        if r_type == copy_type {
            let ds = dynsym.ok_or_else(|| {
                elyld_error::error!("{table_name}[{idx}] COPY relocation without .dynsym")
            })?;
            ensure!(
                r_sym > 0 && (r_sym as usize) < ds.syms.len(),
                "{table_name}[{idx}] COPY relocation has invalid r_sym={r_sym}"
            );
            let dsym = &ds.syms[r_sym as usize];
            let dsym_val: u64 = dsym.st_value(e).into();
            ensure!(
                dsym_val == r_offset,
                "{table_name}[{idx}] COPY r_offset=0x{r_offset:x} != .dynsym[{r_sym}].st_value=0x{dsym_val:x}"
            );

            if let Some(st) = symtab {
                let dname = cstr_at(ds.strtab, dsym.st_name(e) as usize)?;
                for (si, ssym) in st.syms.iter().enumerate().skip(1) {
                    if ssym.st_bind() == STB_LOCAL || ssym.st_shndx(e) == SHN_UNDEF {
                        continue;
                    }
                    let sname = cstr_at(st.strtab, ssym.st_name(e) as usize)?;
                    if sname == dname {
                        let s_val: u64 = ssym.st_value(e).into();
                        ensure!(
                            s_val == r_offset,
                            "COPY symbol `{}` .symtab[{si}].st_value=0x{s_val:x} != COPY r_offset=0x{r_offset:x}",
                            String::from_utf8_lossy(dname)
                        );
                        let raw_shndx = ssym.st_shndx(e);
                        if raw_shndx.0 > 0 && raw_shndx.0 < SHN_LORESERVE {
                            let target_sec =
                                sections.section(object::SectionIndex(usize::from(raw_shndx.0)))?;
                            let sec_addr: u64 = target_sec.sh_addr(e).into();
                            let sec_end = sec_addr.saturating_add(target_sec.sh_size(e).into());
                            ensure!(
                                r_offset >= sec_addr && r_offset < sec_end,
                                "COPY symbol `{}` .symtab[{si}] st_shndx={} (0x{sec_addr:x}..0x{sec_end:x}) does not contain r_offset=0x{r_offset:x}",
                                String::from_utf8_lossy(dname),
                                raw_shndx.0
                            );
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

/// C5.2: Textbook `glibc` `elf_dynamic_do_Relr` decoder check over `.relr.dyn`.
fn validate_relr_stream<C: ElfClass>(
    bytes: &[u8],
    loads: &[LoadSegment],
    has_ro_dynamic_reloc: &mut bool,
) -> Result {
    let word_size = C::RELR_ENTRY_SIZE;
    let word_bits = word_size * 8;
    let mut where_addr: Option<u64> = None;

    for (idx, chunk) in bytes.chunks_exact(word_size as usize).enumerate() {
        let entry: u64 = if word_size == 8 {
            u64::from_le_bytes(chunk.try_into().unwrap())
        } else {
            u64::from(u32::from_le_bytes(chunk.try_into().unwrap()))
        };

        if (entry & 1) == 0 {
            if !loads.is_empty() {
                let load = find_load_for_vaddr(loads, entry).ok_or_else(|| {
                    elyld_error::error!(
                        "DT_RELR[{idx}] address 0x{entry:x} does not fall in any PT_LOAD"
                    )
                })?;
                if !load.is_writable() {
                    *has_ro_dynamic_reloc = true;
                }
            }
            where_addr = Some(
                entry
                    .checked_add(word_size)
                    .ok_or_else(|| elyld_error::error!("DT_RELR[{idx}] address overflow"))?,
            );
        } else {
            let base = where_addr.ok_or_else(|| {
                elyld_error::error!("DT_RELR[{idx}] bitmap 0x{entry:x} without preceding address")
            })?;
            ensure!(
                entry != 1,
                "DT_RELR[{idx}] emitted an empty bitmap entry (0x1)"
            );
            let mut bitmap = entry >> 1;
            let mut bit = 0u64;
            while bitmap != 0 {
                if (bitmap & 1) != 0 {
                    let addr = base.checked_add(bit * word_size).ok_or_else(|| {
                        elyld_error::error!("DT_RELR[{idx}] bitmap address overflow")
                    })?;
                    if !loads.is_empty() {
                        let load = find_load_for_vaddr(loads, addr).ok_or_else(|| {
                            elyld_error::error!(
                                "DT_RELR[{idx}] bitmap target 0x{addr:x} does not fall in any PT_LOAD"
                            )
                        })?;
                        if !load.is_writable() {
                            *has_ro_dynamic_reloc = true;
                        }
                    }
                }
                bitmap >>= 1;
                bit += 1;
            }
            where_addr = Some(
                base.checked_add((word_bits - 1) * word_size)
                    .ok_or_else(|| elyld_error::error!("DT_RELR[{idx}] cursor overflow"))?,
            );
        }
    }

    Ok(())
}

/// C5.4: Validate GNU Symbol Versioning (`SHT_GNU_VERSYM`, `SHT_GNU_VERDEF`, `SHT_GNU_VERNEED`).
fn validate_gnu_versions<C: ElfClass>(
    file_bytes: &[u8],
    sections: &elf::SectionTable<'_, C>,
    dynsym_len: Option<usize>,
    dt_verdefnum: Option<u64>,
    dt_verneednum: Option<u64>,
) -> Result {
    let e = LittleEndian;
    let mut versym_slice: Option<&[elf::Versym]> = None;
    let mut valid_versions: HashSet<u16> = HashSet::new();

    for (_, sec) in sections.enumerate() {
        match sec.sh_type(e) {
            SHT_GNU_VERSYM => {
                let entries: &[elf::Versym] = sec
                    .data_as_array(e, file_bytes)
                    .context("Invalid SHT_GNU_VERSYM data")?;
                if let Some(ds_len) = dynsym_len {
                    ensure!(
                        entries.len() == ds_len,
                        "SHT_GNU_VERSYM entry count ({}) != .dynsym len ({ds_len})",
                        entries.len()
                    );
                }
                versym_slice = Some(entries);
            }
            SHT_GNU_VERDEF => {
                let data = sec.data(e, file_bytes)?;
                let expected_sh_info = u64::from(sec.sh_info(e));
                let mut count = 0u64;
                let mut offset = 0usize;
                if !data.is_empty() {
                    loop {
                        ensure!(
                            offset + size_of::<elf::Verdef>() <= data.len(),
                            "SHT_GNU_VERDEF truncated at offset 0x{offset:x}"
                        );
                        let (vd, _) = object::from_bytes::<elf::Verdef>(&data[offset..])
                            .map_err(|_| elyld_error::error!("Invalid Verdef alignment/size"))?;
                        count += 1;
                        let vd_ndx = vd.vd_ndx.get(e).0 & VERSYM_VERSION;
                        valid_versions.insert(vd_ndx);

                        let vd_cnt = vd.vd_cnt.get(e);
                        ensure!(vd_cnt >= 1, "SHT_GNU_VERDEF entry #{count} has vd_cnt == 0");
                        let mut aux_off = offset
                            .checked_add(vd.vd_aux.get(e) as usize)
                            .ok_or_else(|| elyld_error::error!("SHT_GNU_VERDEF vd_aux overflow"))?;
                        for a in 0..vd_cnt {
                            ensure!(
                                aux_off + size_of::<elf::Verdaux>() <= data.len(),
                                "SHT_GNU_VERDEF Verdaux #{a} out of bounds"
                            );
                            let (vda, _) = object::from_bytes::<elf::Verdaux>(&data[aux_off..])
                                .map_err(|_| elyld_error::error!("Invalid Verdaux"))?;
                            let next = vda.vda_next.get(e) as usize;
                            if a + 1 < vd_cnt {
                                ensure!(next > 0, "SHT_GNU_VERDEF Verdaux chain ended early");
                                aux_off = aux_off
                                    .checked_add(next)
                                    .ok_or_else(|| elyld_error::error!("Verdaux next overflow"))?;
                            }
                        }

                        let next = vd.vd_next.get(e) as usize;
                        if next == 0 {
                            break;
                        }
                        offset = offset.checked_add(next).ok_or_else(|| {
                            elyld_error::error!("SHT_GNU_VERDEF vd_next overflow")
                        })?;
                        ensure!(
                            count <= expected_sh_info + 1,
                            "SHT_GNU_VERDEF cycle/overflow"
                        );
                    }
                }
                ensure!(
                    count == expected_sh_info,
                    "SHT_GNU_VERDEF count ({count}) != sh_info ({expected_sh_info})"
                );
                if let Some(dt_num) = dt_verdefnum {
                    ensure!(
                        count == dt_num,
                        "SHT_GNU_VERDEF count ({count}) != DT_VERDEFNUM ({dt_num})"
                    );
                }
            }
            SHT_GNU_VERNEED => {
                let data = sec.data(e, file_bytes)?;
                let expected_sh_info = u64::from(sec.sh_info(e));
                let mut count = 0u64;
                let mut offset = 0usize;
                if !data.is_empty() {
                    loop {
                        ensure!(
                            offset + size_of::<elf::Verneed>() <= data.len(),
                            "SHT_GNU_VERNEED truncated at offset 0x{offset:x}"
                        );
                        let (vn, _) = object::from_bytes::<elf::Verneed>(&data[offset..])
                            .map_err(|_| elyld_error::error!("Invalid Verneed alignment/size"))?;
                        count += 1;

                        let vn_cnt = vn.vn_cnt.get(e);
                        let mut aux_off = offset
                            .checked_add(vn.vn_aux.get(e) as usize)
                            .ok_or_else(|| {
                                elyld_error::error!("SHT_GNU_VERNEED vn_aux overflow")
                            })?;
                        for a in 0..vn_cnt {
                            ensure!(
                                aux_off + size_of::<elf::Vernaux>() <= data.len(),
                                "SHT_GNU_VERNEED Vernaux #{a} out of bounds"
                            );
                            let (vna, _) = object::from_bytes::<elf::Vernaux>(&data[aux_off..])
                                .map_err(|_| elyld_error::error!("Invalid Vernaux"))?;
                            let vna_other = vna.vna_other.get(e).0 & VERSYM_VERSION;
                            valid_versions.insert(vna_other);
                            let next = vna.vna_next.get(e) as usize;
                            if a + 1 < vn_cnt {
                                ensure!(next > 0, "SHT_GNU_VERNEED Vernaux chain ended early");
                                aux_off = aux_off
                                    .checked_add(next)
                                    .ok_or_else(|| elyld_error::error!("Vernaux next overflow"))?;
                            }
                        }

                        let next = vn.vn_next.get(e) as usize;
                        if next == 0 {
                            break;
                        }
                        offset = offset.checked_add(next).ok_or_else(|| {
                            elyld_error::error!("SHT_GNU_VERNEED vn_next overflow")
                        })?;
                        ensure!(
                            count <= expected_sh_info + 1,
                            "SHT_GNU_VERNEED cycle/overflow"
                        );
                    }
                }
                ensure!(
                    count == expected_sh_info,
                    "SHT_GNU_VERNEED count ({count}) != sh_info ({expected_sh_info})"
                );
                if let Some(dt_num) = dt_verneednum {
                    ensure!(
                        count == dt_num,
                        "SHT_GNU_VERNEED count ({count}) != DT_VERNEEDNUM ({dt_num})"
                    );
                }
            }
            _ => {}
        }
    }

    if let Some(versyms) = versym_slice {
        for (i, v) in versyms.iter().enumerate().skip(1) {
            let idx = v.0.get(e).0 & VERSYM_VERSION;
            if idx >= 2 {
                ensure!(
                    valid_versions.contains(&idx),
                    ".gnu.version[{i}] references unknown version index {idx}"
                );
            }
        }
    }

    Ok(())
}

/// C5.7: Validate partial-link `ET_REL` (`-r`) object invariants.
fn validate_relocatable<C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    file_bytes: &[u8],
    header: &elf::FileHeader<C>,
    sections: &elf::SectionTable<'_, C>,
    phdrs: &[elf::ProgramHeader<C>],
) -> Result {
    let e = LittleEndian;
    ensure!(
        header.e_phnum(e) == 0 && phdrs.is_empty(),
        "ET_REL output must not contain program headers (e_phnum={})",
        header.e_phnum(e)
    );

    let num_sections = sections.len();

    for (sec_idx, sec) in sections.enumerate() {
        let sh_type = sec.sh_type(e);
        if sh_type != SHT_RELA && sh_type != SHT_REL {
            continue;
        }

        let symtab_idx = sec.sh_link(e) as usize;
        ensure!(
            symtab_idx > 0 && symtab_idx < num_sections,
            "Relocation section #{} has invalid sh_link={symtab_idx}",
            sec_idx.0
        );
        let symtab_sec = sections.section(object::SectionIndex(symtab_idx))?;
        ensure!(
            symtab_sec.sh_type(e) == SHT_SYMTAB,
            "Relocation section #{} sh_link={symtab_idx} is not SHT_SYMTAB",
            sec_idx.0
        );
        let symtab_len = (symtab_sec.sh_size(e).into() / C::SYMTAB_ENTRY_SIZE) as u32;

        let target_idx = sec.sh_info(e) as usize;
        ensure!(
            target_idx > 0 && target_idx < num_sections,
            "Relocation section #{} has invalid sh_info={target_idx}",
            sec_idx.0
        );
        let target_sec = sections.section(object::SectionIndex(target_idx))?;
        let target_size: u64 = target_sec.sh_size(e).into();
        let target_compressed = (target_sec.sh_flags(e).0 & SHF_COMPRESSED.0) != 0;

        let check_reloc = |idx: usize,
                           r_offset: u64,
                           r_sym: u32,
                           r_type: RelocationType|
         -> Result {
            if r_type.0 == 0 {
                return Ok(());
            }
            let allows_zero_sym = A::relocation_from_raw(r_type).is_ok_and(|info| {
                matches!(info.kind, RelocationKind::None | RelocationKind::Alignment)
            });
            if !allows_zero_sym {
                ensure!(
                    r_sym > 0,
                    "ET_REL relocation section #{}[{idx}] has active r_type={} with r_sym == 0",
                    sec_idx.0,
                    r_type.0
                );
            }
            ensure!(
                r_sym < symtab_len,
                "ET_REL relocation section #{}[{idx}] r_sym={r_sym} >= .symtab len ({symtab_len})",
                sec_idx.0
            );
            if !target_compressed && target_size > 0 {
                ensure!(
                    r_offset < target_size,
                    "ET_REL relocation section #{}[{idx}] r_offset=0x{r_offset:x} >= target section #{} size 0x{target_size:x}",
                    sec_idx.0,
                    target_idx
                );
            }
            Ok(())
        };

        if sh_type == SHT_RELA {
            let relas: &[elf::Rela<C>] = sec.data_as_array(e, file_bytes)?;
            for (idx, r) in relas.iter().enumerate() {
                check_reloc(
                    idx,
                    r.r_offset(e).into(),
                    r.r_sym(e, false),
                    r.r_type(e, false),
                )?;
            }
        } else {
            let rels: &[elf::Rel<C>] = sec.data_as_array(e, file_bytes)?;
            for (idx, r) in rels.iter().enumerate() {
                check_reloc(idx, r.r_offset(e).into(), r.r_sym(e), r.r_type(e))?;
            }
        }
    }

    Ok(())
}

fn cstr_at(strtab: &[u8], offset: usize) -> Result<&[u8]> {
    ensure!(
        offset < strtab.len(),
        "String table offset 0x{offset:x} out of bounds (0x{:x})",
        strtab.len()
    );
    let tail = &strtab[offset..];
    let nul = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| elyld_error::error!("Unterminated string at offset 0x{offset:x}"))?;
    Ok(&tail[..nul])
}

fn section_display_name<C: ElfClass>(
    sections: &elf::SectionTable<'_, C>,
    index: object::SectionIndex,
) -> String {
    sections
        .section(index)
        .and_then(|sec| sections.section_name(LittleEndian, sec))
        .map_or_else(
            |_| format!("<section #{}>", index.0),
            |name| String::from_utf8_lossy(name).into_owned(),
        )
}

/// Checks that what we actually wrote to our output file matches what we intended to write in
/// `layout` (C6.2 fixed-address GOT verification).
fn validate_object<C: ElfClass>(object: &elf::File<'_, C>, layout: &ElfLayout<C>) -> Result {
    if !layout.symbol_db.output_kind.has_fixed_load_address() || layout.args().only_keep_debug() {
        return Ok(());
    }
    let Some((_, got)) = object.section_by_name(GOT_SECTION_NAME_STR) else {
        return Ok(());
    };

    let got_data = got.data(LittleEndian, object.data)?;

    for (symbol_name, symbol_id) in layout.symbol_db.all_unversioned_symbols() {
        match layout.local_symbol_resolution(*symbol_id) {
            None => {}
            Some(resolution) => {
                <elf::Elf<C> as Platform>::validate_resolution(
                    symbol_name.bytes(),
                    resolution,
                    got,
                    got_data,
                )?;
            }
        }
    }
    for group in &layout.group_layouts {
        for file in &group.files {
            if let elyld_layout::FileLayout::Object(obj) = file {
                for (sec_index, _sec) in obj.object.sections.enumerate() {
                    if let Some(resolution) = obj.section_resolutions[sec_index.0].full_resolution()
                    {
                        <elf::Elf<C> as Platform>::validate_resolution(
                            obj.object.section_name(sec_index)?,
                            &resolution,
                            got,
                            got_data,
                        )?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf_i386::ElfI386;
    use crate::elf_x86_64::ElfX86_64;
    use crate::{Class32, Class64};
    use object::elf::{
        DF_TEXTREL, DT_FLAGS, DT_NULL, DT_RELA, DT_RELACOUNT, DT_RELAENT, DT_RELASZ, DT_RELR,
        DT_RELRENT, DT_RELRSZ, DT_TEXTREL, DT_VERNEEDNUM, Dyn64, ELFCLASS32, ELFCLASS64,
        ELFDATA2LSB, ELFMAG, ELFOSABI_NONE, EM_386, EM_X86_64, ET_DYN, ET_REL, EV_CURRENT,
        FileHeader32, FileHeader64, PF_R, PF_W, PF_X, PT_DYNAMIC, PT_GNU_RELRO, PT_INTERP, PT_LOAD,
        PT_PHDR, ProgramHeader64, R_X86_64_64, R_X86_64_GLOB_DAT, R_X86_64_NONE, R_X86_64_RELATIVE,
        Rela64, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_DYNAMIC, SHT_DYNSYM, SHT_GNU_HASH,
        SHT_GNU_VERNEED, SHT_GNU_VERSYM, SHT_NOBITS, SHT_NULL, SHT_PROGBITS, SHT_RELA, SHT_RELR,
        SHT_STRTAB, SHT_SYMTAB, STB_GLOBAL, STB_LOCAL, STT_FUNC, STT_OBJECT, STV_DEFAULT,
        STV_HIDDEN, SectionFlags, SectionHeader32, SectionHeader64, Sym64, VER_NDX_GLOBAL, Vernaux,
        Verneed, VersionFlags, VersionIndex,
    };
    use object::{I64, LittleEndian as LE, U16, U32, U64};

    fn as_bytes<T: object::Pod>(val: &T) -> &[u8] {
        object::bytes_of(val)
    }

    struct SyntheticDyn64 {
        bytes: Vec<u8>,
        phdr_off: usize,
        shdr_off: usize,
        interp_off: usize,
        gnu_hash_off: usize,
        dynsym_off: usize,
        versym_off: usize,
        rela_off: usize,
        relr_off: usize,
        dynamic_off: usize,
        gnu_hash_shdr_idx: usize,
        dynsym_shdr_idx: usize,
        relro_phdr_idx: usize,
        load_rw_phdr_idx: usize,
        phdr_phdr_idx: usize,
    }

    fn build_valid_dyn64() -> SyntheticDyn64 {
        let mut img = vec![0u8; 0x5000];
        let phdr_count: u16 = 8;
        let phdr_off: usize = size_of::<FileHeader64<LE>>();
        let phdr_size = usize::from(phdr_count) * size_of::<ProgramHeader64<LE>>();

        let interp_off = 0x280usize;
        let interp_bytes = b"/lib64/ld-linux.so.2\0";
        img[interp_off..interp_off + interp_bytes.len()].copy_from_slice(interp_bytes);

        let dynstr_off = 0x2c0usize;
        let dynstr_bytes = b"\0foo\0libc.so.6\0GLIBC_2.2.5\0";
        img[dynstr_off..dynstr_off + dynstr_bytes.len()].copy_from_slice(dynstr_bytes);
        let foo_name_off = 1u32;
        let libc_name_off = 5u32;
        let ver_name_off = 15u32;

        let dynsym_off = 0x300usize;
        let dynsyms = [
            Sym64::<LE>::default(),
            Sym64 {
                st_name: U32::new(LE, foo_name_off),
                st_info: SymbolInfo((STB_GLOBAL.0 << 4) | STT_FUNC.0),
                st_other: STV_DEFAULT.into(),
                st_shndx: U16::new(LE, SymbolSection(10)), // .text
                st_value: U64::new(LE, 0x1000),
                st_size: U64::new(LE, 16),
            },
        ];
        for (i, s) in dynsyms.iter().enumerate() {
            let o = dynsym_off + i * size_of::<Sym64<LE>>();
            img[o..o + size_of::<Sym64<LE>>()].copy_from_slice(as_bytes(s));
        }

        let gnu_hash_off = 0x340usize;
        let foo_hash = object::elf::gnu_hash(b"foo");
        let bit1 = 1u64 << (foo_hash % 64);
        let bit2 = 1u64 << ((foo_hash >> 6) % 64);
        let mut gh = Vec::new();
        gh.extend_from_slice(&1u32.to_le_bytes());
        gh.extend_from_slice(&1u32.to_le_bytes());
        gh.extend_from_slice(&1u32.to_le_bytes());
        gh.extend_from_slice(&6u32.to_le_bytes());
        gh.extend_from_slice(&(bit1 | bit2).to_le_bytes());
        gh.extend_from_slice(&1u32.to_le_bytes());
        gh.extend_from_slice(&(foo_hash | 1).to_le_bytes());
        let gnu_hash_size = gh.len();
        img[gnu_hash_off..gnu_hash_off + gnu_hash_size].copy_from_slice(&gh);

        let versym_off = 0x380usize;
        img[versym_off..versym_off + 2].copy_from_slice(&0u16.to_le_bytes());
        img[versym_off + 2..versym_off + 4].copy_from_slice(&VER_NDX_GLOBAL.0.to_le_bytes());

        let verneed_off = 0x3a0usize;
        let vn = Verneed::<LE> {
            vn_version: U16::new(LE, 1),
            vn_cnt: U16::new(LE, 1),
            vn_file: U32::new(LE, libc_name_off),
            vn_aux: U32::new(LE, size_of::<Verneed<LE>>() as u32),
            vn_next: U32::new(LE, 0),
        };
        let vna = Vernaux::<LE> {
            vna_hash: U32::new(LE, object::elf::hash(b"GLIBC_2.2.5")),
            vna_flags: U16::new(LE, VersionFlags(0)),
            vna_other: U16::new(LE, VersionIndex(2)),
            vna_name: U32::new(LE, ver_name_off),
            vna_next: U32::new(LE, 0),
        };
        let verneed_size = size_of::<Verneed<LE>>() + size_of::<Vernaux<LE>>();
        img[verneed_off..verneed_off + size_of::<Verneed<LE>>()].copy_from_slice(as_bytes(&vn));
        img[verneed_off + size_of::<Verneed<LE>>()..verneed_off + verneed_size]
            .copy_from_slice(as_bytes(&vna));

        let rela_off = 0x3e0usize;
        let relas = [
            Rela64::<LE> {
                r_offset: U64::new(LE, 0x2200),
                r_info: U64::new(LE, u64::from(R_X86_64_RELATIVE.0)),
                r_addend: I64::new(LE, 0x1000),
            },
            Rela64::<LE> {
                r_offset: U64::new(LE, 0x2208),
                r_info: U64::new(LE, (1u64 << 32) | u64::from(R_X86_64_GLOB_DAT.0)),
                r_addend: I64::new(LE, 0),
            },
        ];
        let rela_size = relas.len() * size_of::<Rela64<LE>>();
        for (i, r) in relas.iter().enumerate() {
            let o = rela_off + i * size_of::<Rela64<LE>>();
            img[o..o + size_of::<Rela64<LE>>()].copy_from_slice(as_bytes(r));
        }

        let relr_off = 0x420usize;
        let relr_entries = [0x2210u64, 0b11u64];
        let relr_size = relr_entries.len() * 8;
        for (i, &w) in relr_entries.iter().enumerate() {
            img[relr_off + i * 8..relr_off + (i + 1) * 8].copy_from_slice(&w.to_le_bytes());
        }

        let text_off = 0x1000usize;
        img[text_off..text_off + 16].fill(0x90);

        let dynamic_off = 0x2000usize;
        let dyns = [
            Dyn64 {
                d_tag: I64::new(LE, DT_RELA),
                d_val: U64::new(LE, rela_off as u64),
            },
            Dyn64 {
                d_tag: I64::new(LE, DT_RELASZ),
                d_val: U64::new(LE, rela_size as u64),
            },
            Dyn64 {
                d_tag: I64::new(LE, DT_RELAENT),
                d_val: U64::new(LE, size_of::<Rela64<LE>>() as u64),
            },
            Dyn64 {
                d_tag: I64::new(LE, DT_RELACOUNT),
                d_val: U64::new(LE, 1),
            },
            Dyn64 {
                d_tag: I64::new(LE, DT_RELR),
                d_val: U64::new(LE, relr_off as u64),
            },
            Dyn64 {
                d_tag: I64::new(LE, DT_RELRSZ),
                d_val: U64::new(LE, relr_size as u64),
            },
            Dyn64 {
                d_tag: I64::new(LE, DT_RELRENT),
                d_val: U64::new(LE, 8),
            },
            Dyn64 {
                d_tag: I64::new(LE, DT_VERNEEDNUM),
                d_val: U64::new(LE, 1),
            },
            Dyn64 {
                d_tag: I64::new(LE, DT_FLAGS),
                d_val: U64::new(LE, 0),
            },
            Dyn64 {
                d_tag: I64::new(LE, DT_NULL),
                d_val: U64::new(LE, 0),
            },
        ];
        let dynamic_size = dyns.len() * size_of::<Dyn64<LE>>();
        for (i, d) in dyns.iter().enumerate() {
            let o = dynamic_off + i * size_of::<Dyn64<LE>>();
            img[o..o + size_of::<Dyn64<LE>>()].copy_from_slice(as_bytes(d));
        }

        let data_off = 0x3000usize;
        let shstrtab_off = 0x3100usize;
        let shstrtab = b"\0.interp\0.dynstr\0.dynsym\0.gnu.hash\0.gnu.version\0.gnu.version_r\0.rela.dyn\0.relr.dyn\0.text\0.dynamic\0.got\0.relro_padding\0.data\0.shstrtab\0";
        img[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(shstrtab);

        let phdrs = [
            ProgramHeader64::<LE> {
                p_type: U32::new(LE, PT_PHDR),
                p_flags: U32::new(LE, PF_R),
                p_offset: U64::new(LE, phdr_off as u64),
                p_vaddr: U64::new(LE, phdr_off as u64),
                p_paddr: U64::new(LE, phdr_off as u64),
                p_filesz: U64::new(LE, phdr_size as u64),
                p_memsz: U64::new(LE, phdr_size as u64),
                p_align: U64::new(LE, 8),
            },
            ProgramHeader64::<LE> {
                p_type: U32::new(LE, PT_INTERP),
                p_flags: U32::new(LE, PF_R),
                p_offset: U64::new(LE, interp_off as u64),
                p_vaddr: U64::new(LE, interp_off as u64),
                p_paddr: U64::new(LE, interp_off as u64),
                p_filesz: U64::new(LE, interp_bytes.len() as u64),
                p_memsz: U64::new(LE, interp_bytes.len() as u64),
                p_align: U64::new(LE, 1),
            },
            ProgramHeader64::<LE> {
                p_type: U32::new(LE, PT_LOAD),
                p_flags: U32::new(LE, PF_R),
                p_offset: U64::new(LE, 0),
                p_vaddr: U64::new(LE, 0),
                p_paddr: U64::new(LE, 0),
                p_filesz: U64::new(LE, 0x500),
                p_memsz: U64::new(LE, 0x500),
                p_align: U64::new(LE, 0x1000),
            },
            ProgramHeader64::<LE> {
                p_type: U32::new(LE, PT_LOAD),
                p_flags: U32::new(LE, ProgramFlags(PF_R.0 | PF_X.0)),
                p_offset: U64::new(LE, 0x1000),
                p_vaddr: U64::new(LE, 0x1000),
                p_paddr: U64::new(LE, 0x1000),
                p_filesz: U64::new(LE, 0x10),
                p_memsz: U64::new(LE, 0x10),
                p_align: U64::new(LE, 0x1000),
            },
            ProgramHeader64::<LE> {
                p_type: U32::new(LE, PT_LOAD),
                p_flags: U32::new(LE, ProgramFlags(PF_R.0 | PF_W.0)),
                p_offset: U64::new(LE, 0x2000),
                p_vaddr: U64::new(LE, 0x2000),
                p_paddr: U64::new(LE, 0x2000),
                p_filesz: U64::new(LE, 0x300),
                p_memsz: U64::new(LE, 0x1000),
                p_align: U64::new(LE, 0x1000),
            },
            ProgramHeader64::<LE> {
                p_type: U32::new(LE, PT_LOAD),
                p_flags: U32::new(LE, ProgramFlags(PF_R.0 | PF_W.0)),
                p_offset: U64::new(LE, 0x3000),
                p_vaddr: U64::new(LE, 0x3000),
                p_paddr: U64::new(LE, 0x3000),
                p_filesz: U64::new(LE, 0x10),
                p_memsz: U64::new(LE, 0x10),
                p_align: U64::new(LE, 0x1000),
            },
            ProgramHeader64::<LE> {
                p_type: U32::new(LE, PT_GNU_RELRO),
                p_flags: U32::new(LE, PF_R),
                p_offset: U64::new(LE, 0x2000),
                p_vaddr: U64::new(LE, 0x2000),
                p_paddr: U64::new(LE, 0x2000),
                p_filesz: U64::new(LE, 0x300),
                p_memsz: U64::new(LE, 0x1000),
                p_align: U64::new(LE, 1),
            },
            ProgramHeader64::<LE> {
                p_type: U32::new(LE, PT_DYNAMIC),
                p_flags: U32::new(LE, ProgramFlags(PF_R.0 | PF_W.0)),
                p_offset: U64::new(LE, dynamic_off as u64),
                p_vaddr: U64::new(LE, dynamic_off as u64),
                p_paddr: U64::new(LE, dynamic_off as u64),
                p_filesz: U64::new(LE, dynamic_size as u64),
                p_memsz: U64::new(LE, dynamic_size as u64),
                p_align: U64::new(LE, 8),
            },
        ];
        for (i, p) in phdrs.iter().enumerate() {
            let o = phdr_off + i * size_of::<ProgramHeader64<LE>>();
            img[o..o + size_of::<ProgramHeader64<LE>>()].copy_from_slice(as_bytes(p));
        }

        let shdr_off = 0x3800usize;
        let mk_sh = |ty: SectionType,
                     flags: u64,
                     addr: u64,
                     off: u64,
                     size: u64,
                     link: u32,
                     info: u32,
                     align: u64,
                     entsize: u64| SectionHeader64::<LE> {
            sh_name: U32::new(LE, 0),
            sh_type: U32::new(LE, ty),
            sh_flags: U64::new(LE, SectionFlags(flags)),
            sh_addr: U64::new(LE, addr),
            sh_offset: U64::new(LE, off),
            sh_size: U64::new(LE, size),
            sh_link: U32::new(LE, link),
            sh_info: U32::new(LE, info),
            sh_addralign: U64::new(LE, align),
            sh_entsize: U64::new(LE, entsize),
        };
        let shdrs = [
            mk_sh(SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0),
            mk_sh(
                SHT_PROGBITS,
                SHF_ALLOC.0,
                interp_off as u64,
                interp_off as u64,
                interp_bytes.len() as u64,
                0,
                0,
                1,
                0,
            ),
            mk_sh(
                SHT_STRTAB,
                SHF_ALLOC.0,
                dynstr_off as u64,
                dynstr_off as u64,
                dynstr_bytes.len() as u64,
                0,
                0,
                1,
                0,
            ),
            mk_sh(
                SHT_DYNSYM,
                SHF_ALLOC.0,
                dynsym_off as u64,
                dynsym_off as u64,
                (dynsyms.len() * size_of::<Sym64<LE>>()) as u64,
                2,
                1,
                8,
                size_of::<Sym64<LE>>() as u64,
            ),
            mk_sh(
                SHT_GNU_HASH,
                SHF_ALLOC.0,
                gnu_hash_off as u64,
                gnu_hash_off as u64,
                gnu_hash_size as u64,
                3,
                0,
                8,
                0,
            ),
            mk_sh(
                SHT_GNU_VERSYM,
                SHF_ALLOC.0,
                versym_off as u64,
                versym_off as u64,
                4,
                3,
                0,
                2,
                2,
            ),
            mk_sh(
                SHT_GNU_VERNEED,
                SHF_ALLOC.0,
                verneed_off as u64,
                verneed_off as u64,
                verneed_size as u64,
                2,
                1,
                8,
                0,
            ),
            mk_sh(
                SHT_RELA,
                SHF_ALLOC.0,
                rela_off as u64,
                rela_off as u64,
                rela_size as u64,
                3,
                0,
                8,
                size_of::<Rela64<LE>>() as u64,
            ),
            mk_sh(
                SHT_RELR,
                SHF_ALLOC.0,
                relr_off as u64,
                relr_off as u64,
                relr_size as u64,
                0,
                0,
                8,
                8,
            ),
            mk_sh(
                SHT_DYNAMIC,
                SHF_ALLOC.0 | SHF_WRITE.0,
                dynamic_off as u64,
                dynamic_off as u64,
                dynamic_size as u64,
                2,
                0,
                8,
                size_of::<Dyn64<LE>>() as u64,
            ),
            mk_sh(
                SHT_PROGBITS,
                SHF_ALLOC.0 | SHF_EXECINSTR.0,
                text_off as u64,
                text_off as u64,
                16,
                0,
                0,
                16,
                0,
            ),
            mk_sh(
                SHT_PROGBITS,
                SHF_ALLOC.0 | SHF_WRITE.0,
                0x2200,
                0x2200,
                0x100,
                0,
                0,
                8,
                8,
            ),
            mk_sh(
                SHT_NOBITS,
                SHF_ALLOC.0 | SHF_WRITE.0,
                0x2300,
                0x2300,
                0xd00,
                0,
                0,
                1,
                0,
            ),
            mk_sh(
                SHT_PROGBITS,
                SHF_ALLOC.0 | SHF_WRITE.0,
                data_off as u64,
                data_off as u64,
                16,
                0,
                0,
                8,
                0,
            ),
            mk_sh(
                SHT_STRTAB,
                0,
                0,
                shstrtab_off as u64,
                shstrtab.len() as u64,
                0,
                0,
                1,
                0,
            ),
        ];
        for (i, s) in shdrs.iter().enumerate() {
            let o = shdr_off + i * size_of::<SectionHeader64<LE>>();
            img[o..o + size_of::<SectionHeader64<LE>>()].copy_from_slice(as_bytes(s));
        }

        let ehdr = FileHeader64::<LE> {
            e_ident: object::elf::Ident {
                magic: ELFMAG,
                class: ELFCLASS64,
                data: ELFDATA2LSB,
                version: EV_CURRENT,
                os_abi: ELFOSABI_NONE,
                abi_version: 0,
                padding: [0; 7],
            },
            e_type: U16::new(LE, ET_DYN),
            e_machine: U16::new(LE, EM_X86_64),
            e_version: U32::new(LE, u32::from(EV_CURRENT.0)),
            e_entry: U64::new(LE, 0x1000),
            e_phoff: U64::new(LE, phdr_off as u64),
            e_shoff: U64::new(LE, shdr_off as u64),
            e_flags: U32::new(LE, object::elf::FileFlags(0)),
            e_ehsize: U16::new(LE, size_of::<FileHeader64<LE>>() as u16),
            e_phentsize: U16::new(LE, size_of::<ProgramHeader64<LE>>() as u16),
            e_phnum: U16::new(LE, phdr_count),
            e_shentsize: U16::new(LE, size_of::<SectionHeader64<LE>>() as u16),
            e_shnum: U16::new(LE, shdrs.len() as u16),
            e_shstrndx: U16::new(LE, SymbolSection(14)),
        };
        img[..size_of::<FileHeader64<LE>>()].copy_from_slice(as_bytes(&ehdr));

        SyntheticDyn64 {
            bytes: img,
            phdr_off,
            shdr_off,
            interp_off,
            gnu_hash_off,
            dynsym_off,
            versym_off,
            rela_off,
            relr_off,
            dynamic_off,
            gnu_hash_shdr_idx: 4,
            dynsym_shdr_idx: 3,
            relro_phdr_idx: 6,
            load_rw_phdr_idx: 5,
            phdr_phdr_idx: 0,
        }
    }

    #[test]
    fn valid_synthetic_dyn64_passes_all_invariants() {
        let syn = build_valid_dyn64();
        validate_elf_invariants::<Class64, ElfX86_64>(&syn.bytes, &ValidationOptions::default())
            .expect("valid synthetic ELF64 DYN should pass");
    }

    #[test]
    fn rejects_pt_load_page_incongruence() {
        let mut syn = build_valid_dyn64();
        let off = syn.phdr_off + syn.load_rw_phdr_idx * size_of::<ProgramHeader64<LE>>();
        syn.bytes[off + 16..off + 24].copy_from_slice(&0x3004u64.to_le_bytes());
        let err = validate_elf_invariants::<Class64, ElfX86_64>(
            &syn.bytes,
            &ValidationOptions::default(),
        )
        .unwrap_err();
        assert!(format!("{err:?}").contains("page congruence"), "{err:?}");
    }

    #[test]
    fn rejects_pt_load_filesz_gt_memsz() {
        let mut syn = build_valid_dyn64();
        let off = syn.phdr_off + syn.load_rw_phdr_idx * size_of::<ProgramHeader64<LE>>();
        syn.bytes[off + 32..off + 40].copy_from_slice(&0x20u64.to_le_bytes());
        let err = validate_elf_invariants::<Class64, ElfX86_64>(
            &syn.bytes,
            &ValidationOptions::default(),
        )
        .unwrap_err();
        assert!(format!("{err:?}").contains("p_filesz"), "{err:?}");
    }

    #[test]
    fn rejects_unaligned_relro_end_and_non_relro_overlap() {
        let mut syn = build_valid_dyn64();
        let off = syn.phdr_off + syn.relro_phdr_idx * size_of::<ProgramHeader64<LE>>();
        syn.bytes[off + 40..off + 48].copy_from_slice(&0x300u64.to_le_bytes());
        let err = validate_elf_invariants::<Class64, ElfX86_64>(
            &syn.bytes,
            &ValidationOptions::default(),
        )
        .unwrap_err();
        assert!(format!("{err:?}").contains("PT_GNU_RELRO end"), "{err:?}");

        let mut syn2 = build_valid_dyn64();
        let roff = syn2.phdr_off + syn2.relro_phdr_idx * size_of::<ProgramHeader64<LE>>();
        syn2.bytes[roff + 16..roff + 24].copy_from_slice(&0x2100u64.to_le_bytes());
        syn2.bytes[roff + 40..roff + 48].copy_from_slice(&0xf00u64.to_le_bytes());
        let err2 = validate_elf_invariants::<Class64, ElfX86_64>(
            &syn2.bytes,
            &ValidationOptions::default(),
        )
        .unwrap_err();
        assert!(
            format!("{err2:?}").contains("intersects PT_GNU_RELRO"),
            "{err2:?}"
        );
    }

    #[test]
    fn rejects_interp_embedded_nul_and_bad_pt_phdr() {
        let mut syn = build_valid_dyn64();
        syn.bytes[syn.interp_off + 3] = 0;
        let err = validate_elf_invariants::<Class64, ElfX86_64>(
            &syn.bytes,
            &ValidationOptions::default(),
        )
        .unwrap_err();
        assert!(format!("{err:?}").contains("PT_INTERP"), "{err:?}");

        let mut syn2 = build_valid_dyn64();
        let poff = syn2.phdr_off + syn2.phdr_phdr_idx * size_of::<ProgramHeader64<LE>>();
        syn2.bytes[poff + 32..poff + 40].copy_from_slice(&0x40u64.to_le_bytes());
        syn2.bytes[poff + 40..poff + 48].copy_from_slice(&0x40u64.to_le_bytes());
        let err2 = validate_elf_invariants::<Class64, ElfX86_64>(
            &syn2.bytes,
            &ValidationOptions::default(),
        )
        .unwrap_err();
        assert!(format!("{err2:?}").contains("PT_PHDR"), "{err2:?}");
    }

    #[test]
    fn rejects_dt_relacount_mismatch_and_nocombreloc() {
        let mut syn = build_valid_dyn64();
        let dyn3 = syn.dynamic_off + 3 * size_of::<Dyn64<LE>>();
        syn.bytes[dyn3 + 8..dyn3 + 16].copy_from_slice(&2u64.to_le_bytes());
        let err = validate_elf_invariants::<Class64, ElfX86_64>(
            &syn.bytes,
            &ValidationOptions::default(),
        )
        .unwrap_err();
        assert!(format!("{err:?}").contains("DT_REL(A)COUNT"), "{err:?}");

        let syn2 = build_valid_dyn64();
        let opts = ValidationOptions {
            z_combreloc: false,
            ..ValidationOptions::default()
        };
        let err2 = validate_elf_invariants::<Class64, ElfX86_64>(&syn2.bytes, &opts).unwrap_err();
        assert!(format!("{err2:?}").contains("nocombreloc"), "{err2:?}");
    }

    #[test]
    fn rejects_malformed_relr_and_dt_textrel_mismatch() {
        let mut syn = build_valid_dyn64();
        syn.bytes[syn.relr_off..syn.relr_off + 8].copy_from_slice(&0b11u64.to_le_bytes());
        let err = validate_elf_invariants::<Class64, ElfX86_64>(
            &syn.bytes,
            &ValidationOptions::default(),
        )
        .unwrap_err();
        assert!(format!("{err:?}").contains("DT_RELR"), "{err:?}");

        let mut syn2 = build_valid_dyn64();
        syn2.bytes[syn2.rela_off..syn2.rela_off + 8].copy_from_slice(&0x100u64.to_le_bytes());
        let err2 = validate_elf_invariants::<Class64, ElfX86_64>(
            &syn2.bytes,
            &ValidationOptions::default(),
        )
        .unwrap_err();
        assert!(format!("{err2:?}").contains("DT_TEXTREL"), "{err2:?}");

        let mut syn3 = build_valid_dyn64();
        let dyn8 = syn3.dynamic_off + 8 * size_of::<Dyn64<LE>>();
        syn3.bytes[dyn8 + 8..dyn8 + 16].copy_from_slice(&DF_TEXTREL.0.to_le_bytes());
        let err3 = validate_elf_invariants::<Class64, ElfX86_64>(
            &syn3.bytes,
            &ValidationOptions::default(),
        )
        .unwrap_err();
        assert!(format!("{err3:?}").contains("DF_TEXTREL"), "{err3:?}");
        let _ = DT_TEXTREL;
    }

    #[test]
    fn rejects_bad_gnu_hash_entsize_and_corrupt_bloom() {
        let mut syn = build_valid_dyn64();
        let sh = syn.shdr_off + syn.gnu_hash_shdr_idx * size_of::<SectionHeader64<LE>>();
        syn.bytes[sh + 56..sh + 64].copy_from_slice(&4u64.to_le_bytes());
        let err = validate_elf_invariants::<Class64, ElfX86_64>(
            &syn.bytes,
            &ValidationOptions::default(),
        )
        .unwrap_err();
        assert!(format!("{err:?}").contains("sh_entsize"), "{err:?}");

        let mut syn2 = build_valid_dyn64();
        syn2.bytes[syn2.gnu_hash_off + 16..syn2.gnu_hash_off + 24].fill(0);
        let err2 = validate_elf_invariants::<Class64, ElfX86_64>(
            &syn2.bytes,
            &ValidationOptions::default(),
        )
        .unwrap_err();
        assert!(format!("{err2:?}").contains("bloom filter"), "{err2:?}");
    }

    #[test]
    fn rejects_bad_versym_and_dynsym_invariants() {
        let mut syn = build_valid_dyn64();
        syn.bytes[syn.versym_off + 2..syn.versym_off + 4].copy_from_slice(&99u16.to_le_bytes());
        let err = validate_elf_invariants::<Class64, ElfX86_64>(
            &syn.bytes,
            &ValidationOptions::default(),
        )
        .unwrap_err();
        assert!(
            format!("{err:?}").contains("unknown version index 99"),
            "{err:?}"
        );

        let mut syn2 = build_valid_dyn64();
        let sym1 = syn2.dynsym_off + size_of::<Sym64<LE>>();
        syn2.bytes[sym1 + 5] = STV_HIDDEN.0;
        let err2 = validate_elf_invariants::<Class64, ElfX86_64>(
            &syn2.bytes,
            &ValidationOptions::default(),
        )
        .unwrap_err();
        assert!(format!("{err2:?}").contains("hidden/internal"), "{err2:?}");

        let mut syn3 = build_valid_dyn64();
        let sh = syn3.shdr_off + syn3.dynsym_shdr_idx * size_of::<SectionHeader64<LE>>();
        syn3.bytes[sh + 44..sh + 48].copy_from_slice(&2u32.to_le_bytes());
        let err3 = validate_elf_invariants::<Class64, ElfX86_64>(
            &syn3.bytes,
            &ValidationOptions::default(),
        )
        .unwrap_err();
        assert!(format!("{err3:?}").contains("sh_info"), "{err3:?}");
    }

    #[test]
    fn rejects_et_rel_active_reloc_with_zero_sym_and_accepts_none() {
        let mut img = vec![0u8; 0x1000];
        let text_off = 0x100usize;
        let strtab_off = 0x120usize;
        img[strtab_off..strtab_off + 5].copy_from_slice(b"\0sym\0");
        let symtab_off = 0x140usize;
        let syms = [
            Sym64::<LE>::default(),
            Sym64 {
                st_name: U32::new(LE, 1),
                st_info: SymbolInfo((STB_LOCAL.0 << 4) | STT_OBJECT.0),
                st_other: STV_DEFAULT.into(),
                st_shndx: U16::new(LE, SymbolSection(1)),
                st_value: U64::new(LE, 0),
                st_size: U64::new(LE, 8),
            },
        ];
        for (i, s) in syms.iter().enumerate() {
            let o = symtab_off + i * size_of::<Sym64<LE>>();
            img[o..o + size_of::<Sym64<LE>>()].copy_from_slice(as_bytes(s));
        }

        let rela_off = 0x180usize;
        let rela_valid = Rela64::<LE> {
            r_offset: U64::new(LE, 0),
            r_info: U64::new(LE, u64::from(R_X86_64_NONE.0)),
            r_addend: I64::new(LE, 0),
        };
        img[rela_off..rela_off + size_of::<Rela64<LE>>()].copy_from_slice(as_bytes(&rela_valid));

        let shdr_off = 0x200usize;
        let mk_sh = |ty: SectionType,
                     flags: u64,
                     off: u64,
                     size: u64,
                     link: u32,
                     info: u32,
                     entsize: u64| SectionHeader64::<LE> {
            sh_name: U32::new(LE, 0),
            sh_type: U32::new(LE, ty),
            sh_flags: U64::new(LE, SectionFlags(flags)),
            sh_addr: U64::new(LE, 0),
            sh_offset: U64::new(LE, off),
            sh_size: U64::new(LE, size),
            sh_link: U32::new(LE, link),
            sh_info: U32::new(LE, info),
            sh_addralign: U64::new(LE, 8),
            sh_entsize: U64::new(LE, entsize),
        };
        let shdrs = [
            mk_sh(SHT_NULL, 0, 0, 0, 0, 0, 0),
            mk_sh(SHT_PROGBITS, SHF_ALLOC.0, text_off as u64, 16, 0, 0, 0),
            mk_sh(SHT_STRTAB, 0, strtab_off as u64, 5, 0, 0, 0),
            mk_sh(
                SHT_SYMTAB,
                0,
                symtab_off as u64,
                (syms.len() * size_of::<Sym64<LE>>()) as u64,
                2,
                2,
                size_of::<Sym64<LE>>() as u64,
            ),
            mk_sh(
                SHT_RELA,
                0,
                rela_off as u64,
                size_of::<Rela64<LE>>() as u64,
                3,
                1,
                size_of::<Rela64<LE>>() as u64,
            ),
        ];
        for (i, s) in shdrs.iter().enumerate() {
            let o = shdr_off + i * size_of::<SectionHeader64<LE>>();
            img[o..o + size_of::<SectionHeader64<LE>>()].copy_from_slice(as_bytes(s));
        }

        let ehdr = FileHeader64::<LE> {
            e_ident: object::elf::Ident {
                magic: ELFMAG,
                class: ELFCLASS64,
                data: ELFDATA2LSB,
                version: EV_CURRENT,
                os_abi: ELFOSABI_NONE,
                abi_version: 0,
                padding: [0; 7],
            },
            e_type: U16::new(LE, ET_REL),
            e_machine: U16::new(LE, EM_X86_64),
            e_version: U32::new(LE, u32::from(EV_CURRENT.0)),
            e_entry: U64::new(LE, 0),
            e_phoff: U64::new(LE, 0),
            e_shoff: U64::new(LE, shdr_off as u64),
            e_flags: U32::new(LE, object::elf::FileFlags(0)),
            e_ehsize: U16::new(LE, size_of::<FileHeader64<LE>>() as u16),
            e_phentsize: U16::new(LE, 0),
            e_phnum: U16::new(LE, 0),
            e_shentsize: U16::new(LE, size_of::<SectionHeader64<LE>>() as u16),
            e_shnum: U16::new(LE, shdrs.len() as u16),
            e_shstrndx: U16::new(LE, SymbolSection(2)),
        };
        img[..size_of::<FileHeader64<LE>>()].copy_from_slice(as_bytes(&ehdr));

        validate_elf_invariants::<Class64, ElfX86_64>(&img, &ValidationOptions::default())
            .expect("R_NONE with r_sym=0 should pass");

        let rela_bad = Rela64::<LE> {
            r_offset: U64::new(LE, 0),
            r_info: U64::new(LE, u64::from(R_X86_64_64.0)),
            r_addend: I64::new(LE, 0),
        };
        img[rela_off..rela_off + size_of::<Rela64<LE>>()].copy_from_slice(as_bytes(&rela_bad));
        let err =
            validate_elf_invariants::<Class64, ElfX86_64>(&img, &ValidationOptions::default())
                .unwrap_err();
        assert!(format!("{err:?}").contains("r_sym == 0"), "{err:?}");
    }

    #[test]
    fn enforces_elf32_gnu_hash_entsize_4() {
        let mut img = vec![0u8; 0x400];
        let shstrtab_off = 0x80usize;
        let shdr_off = 0x100usize;
        let mk_sh = |ty: SectionType, off: u32, size: u32, entsize: u32| SectionHeader32::<LE> {
            sh_name: U32::new(LE, 0),
            sh_type: U32::new(LE, ty),
            sh_flags: Default::default(),
            sh_addr: U32::new(LE, 0),
            sh_offset: U32::new(LE, off),
            sh_size: U32::new(LE, size),
            sh_link: U32::new(LE, 0),
            sh_info: U32::new(LE, 0),
            sh_addralign: U32::new(LE, 4),
            sh_entsize: U32::new(LE, entsize),
        };
        let shdrs_ok = [
            mk_sh(SHT_NULL, 0, 0, 0),
            mk_sh(SHT_GNU_HASH, 0, 0, 4),
            mk_sh(SHT_STRTAB, shstrtab_off as u32, 1, 0),
        ];
        for (i, s) in shdrs_ok.iter().enumerate() {
            let o = shdr_off + i * size_of::<SectionHeader32<LE>>();
            img[o..o + size_of::<SectionHeader32<LE>>()].copy_from_slice(as_bytes(s));
        }
        let ehdr = FileHeader32::<LE> {
            e_ident: object::elf::Ident {
                magic: ELFMAG,
                class: ELFCLASS32,
                data: ELFDATA2LSB,
                version: EV_CURRENT,
                os_abi: ELFOSABI_NONE,
                abi_version: 0,
                padding: [0; 7],
            },
            e_type: U16::new(LE, ET_DYN),
            e_machine: U16::new(LE, EM_386),
            e_version: U32::new(LE, u32::from(EV_CURRENT.0)),
            e_entry: U32::new(LE, 0),
            e_phoff: U32::new(LE, 0),
            e_shoff: U32::new(LE, shdr_off as u32),
            e_flags: U32::new(LE, object::elf::FileFlags(0)),
            e_ehsize: U16::new(LE, size_of::<FileHeader32<LE>>() as u16),
            e_phentsize: U16::new(LE, 0),
            e_phnum: U16::new(LE, 0),
            e_shentsize: U16::new(LE, size_of::<SectionHeader32<LE>>() as u16),
            e_shnum: U16::new(LE, shdrs_ok.len() as u16),
            e_shstrndx: U16::new(LE, SymbolSection(2)),
        };
        img[..size_of::<FileHeader32<LE>>()].copy_from_slice(as_bytes(&ehdr));

        validate_elf_invariants::<Class32, ElfI386>(&img, &ValidationOptions::default())
            .expect("ELF32 SHT_GNU_HASH with sh_entsize=4 should pass");

        let sh1 = shdr_off + size_of::<SectionHeader32<LE>>();
        img[sh1 + 36..sh1 + 40].copy_from_slice(&0u32.to_le_bytes());
        let err = validate_elf_invariants::<Class32, ElfI386>(&img, &ValidationOptions::default())
            .unwrap_err();
        assert!(
            format!("{err:?}").contains("expected 4 for ELF32"),
            "{err:?}"
        );
    }
}
