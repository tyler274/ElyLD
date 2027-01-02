use super::symbols::{copy_symbol_version, write_got_plt_syms};
use super::types::{ElfLayout, TableWriter};
use crate as elf;
use crate::writable_elf::{WritableDynamicEntry as _, WritableSymbol as _};
use crate::{
    DynamicEntry, ElfClass, ElfWord as _, GnuHashHeader, NonAddressableCounts, Vernaux, Verneed,
    output_section_id, part_id,
};
use elyld_args::elf::ElfArgs;
use elyld_error::error::{Context as _, Result};
use elyld_error::{bail, ensure, error};
use elyld_layout::file_writer::insufficient_allocation;
use elyld_layout::output_section_id::OutputSectionId;
use elyld_layout::output_section_part_map::OutputSectionPartMap;
use elyld_layout::symbol::UnversionedSymbolName;
use elyld_layout::symbol_db::SymbolId;
use elyld_layout::{DynamicLayout, EpilogueLayout, OutputRecordLayout, verbose_timing_phase};
use elyld_platform::output_section_map::OutputSectionMap;
use elyld_platform::value_flags::ValueFlags;
use elyld_platform::{Arch, Args as _, ObjectFile, OutputKind};
use linker_utils::elf::{DynamicRelocationKind, secnames};
use linker_utils::utils::slice_from_all_bytes_mut;
use object::LittleEndian;
use object::read::elf::Sym as _;
use zerocopy::FromBytes;

pub(crate) fn write_epilogue_dynamic_entries<C: ElfClass>(
    layout: &ElfLayout<C>,
    table_writer: &mut TableWriter<'_, '_, C>,
    epilogue_offsets: &mut EpilogueOffsets,
) -> Result {
    let deferred = layout
        .symbol_db
        .deferred_dt_needed
        .load(std::sync::atomic::Ordering::Relaxed);
    if deferred > 0
        && let Some(name) = layout
            .args()
            .dynamic_linker()
            .and_then(|path| path.file_name())
    {
        let bytes = name.as_encoded_bytes();
        for _ in 0..deferred {
            let offset = table_writer
                .dynsym_writer
                .strtab_writer
                .write_str_reused(bytes);
            table_writer
                .dynamic
                .write(object::elf::DT_NEEDED, u64::from(offset))?;
        }
    }
    if let Some(rpath) = &layout.args().rpath {
        let offset = table_writer
            .dynsym_writer
            .strtab_writer
            .write_str_reused(rpath.as_bytes());
        let rpath_tag = if layout.args().enable_new_dtags {
            object::elf::DT_RUNPATH
        } else {
            object::elf::DT_RPATH
        };
        table_writer.dynamic.write(rpath_tag, offset.into())?;
    }
    if let Some(soname) = layout.args().soname.as_ref() {
        let offset = table_writer
            .dynsym_writer
            .strtab_writer
            .write_str_reused(soname.as_bytes());
        table_writer
            .dynamic
            .write(object::elf::DT_SONAME, offset.into())?;
        epilogue_offsets.soname.replace(offset);
    }
    for aux in &layout.args().auxiliary {
        let offset = table_writer
            .dynsym_writer
            .strtab_writer
            .write_str_reused(aux.as_bytes());
        table_writer
            .dynamic
            .write(object::elf::DT_AUXILIARY, offset.into())?;
    }
    for filter in &layout.args().filter {
        let offset = table_writer
            .dynsym_writer
            .strtab_writer
            .write_str_reused(filter.as_bytes());
        table_writer
            .dynamic
            .write(object::elf::DT_FILTER, offset.into())?;
    }

    let inputs = DynamicEntryInputs {
        incremental: layout.symbol_db.incremental,
        args: layout.args(),
        dt_init: dt_init_fini_address(
            layout,
            layout.args().init_symbol.as_deref(),
            output_section_id::INIT,
        ),
        dt_fini: dt_init_fini_address(
            layout,
            layout.args().fini_symbol.as_deref(),
            output_section_id::FINI,
        ),
        init_array: dt_array_section(
            layout,
            output_section_id::INIT_ARRAY,
            secnames::INIT_ARRAY_SECTION_NAME,
        ),
        fini_array: dt_array_section(
            layout,
            output_section_id::FINI_ARRAY,
            secnames::FINI_ARRAY_SECTION_NAME,
        ),
        preinit_array: dt_array_section(
            layout,
            output_section_id::PREINIT_ARRAY,
            secnames::PREINIT_ARRAY_SECTION_NAME,
        ),
        has_static_tls: layout.has_static_tls,
        has_variant_pcs: layout.has_variant_pcs,
        has_textrel: layout.has_textrel,
        section_layouts: &layout.merged_section_layouts,
        section_part_layouts: &layout.section_part_layouts,
        non_addressable_counts: layout.non_addressable_counts,
        output_kind: layout.symbol_db.output_kind,
        rela_entry_size: C::DYN_REL_ENTRY_SIZE,
        use_rel_for_dynamic: C::USE_REL_FOR_DYNAMIC,
        relr_entry_size: C::RELR_ENTRY_SIZE,
        symtab_entry_size: C::SYMTAB_ENTRY_SIZE,
    };

    let relr_size = inputs.size_of_section(output_section_id::RELR_DYN);
    if relr_size > 0 {
        ensure!(
            checked_relr_entry_count(relr_size, inputs.relr_entry_size).is_some(),
            "Misaligned .relr.dyn section: size {relr_size} is not a multiple of entry size {}",
            inputs.relr_entry_size
        );
    }

    for writer in EPILOGUE_DYNAMIC_ENTRY_WRITERS {
        writer.write(&mut table_writer.dynamic, &inputs)?;
    }

    table_writer.dynamic.write_unused()?;

    Ok(())
}

#[derive(Default)]
pub(crate) struct EpilogueOffsets {
    /// The offset of the shared object name in .dynsym.
    pub(crate) soname: Option<u32>,
}

pub(crate) fn write_sysv_hash_table<C: ElfClass>(
    layout: &ElfLayout<C>,
    epilogue: &EpilogueLayout<elf::Elf<C>>,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
) -> Result {
    let Some(sysv_hash_layout) = epilogue.format_specific.sysv_hash_layout.as_ref() else {
        return Ok(());
    };

    let bucket_count =
        usize::try_from(sysv_hash_layout.bucket_count).context("Too many buckets for .hash")?;
    let chain_count =
        usize::try_from(sysv_hash_layout.chain_count).context("Too many chains for .hash")?;

    if bucket_count == 0 || chain_count == 0 {
        return Ok(());
    }

    let total_words = 2usize
        .checked_add(bucket_count)
        .and_then(|v| v.checked_add(chain_count))
        .context("Insufficient .hash allocation")?;
    let required_bytes = total_words
        .checked_mul(std::mem::size_of::<u32>())
        .context("Insufficient .hash allocation")?;

    let buffer = buffers.get_mut(part_id::SYSV_HASH);
    if buffer.len() < required_bytes {
        return Err(error!("Insufficient .hash allocation"));
    }
    let buffer = &mut buffer[..required_bytes];
    buffer.fill(0);

    let (header_bytes, rest) = buffer.split_at_mut(2 * std::mem::size_of::<u32>());
    header_bytes[..4].copy_from_slice(&sysv_hash_layout.bucket_count.to_le_bytes());
    header_bytes[4..8].copy_from_slice(&sysv_hash_layout.chain_count.to_le_bytes());

    let (buckets, rest) = object::slice_from_bytes_mut::<u32>(rest, bucket_count)
        .map_err(|_| error!("Insufficient bytes for .hash buckets"))?;
    let (chains, rest) = object::slice_from_bytes_mut::<u32>(rest, chain_count)
        .map_err(|_| error!("Insufficient bytes for .hash chains"))?;

    ensure!(
        rest.is_empty(),
        "Unconsumed .hash bytes: {} remaining",
        rest.len()
    );

    buckets.fill(0);
    chains.fill(0);
    let mut last_in_bucket: Vec<Option<usize>> = vec![None; bucket_count];

    for (i, sym_def) in layout.dynamic_symbol_definitions.iter().enumerate() {
        let additional = u32::try_from(i).context("Too many dynamic symbols for .hash")?;
        let sym_index = epilogue
            .dynsym_start_index
            .checked_add(additional)
            .context("Too many dynamic symbols for .hash")?;
        let sym_index_usize =
            usize::try_from(sym_index).context("Too many dynamic symbols for .hash")?;
        let hash = object::elf::hash(sym_def.name);
        let bucket = (hash % sysv_hash_layout.bucket_count) as usize;

        if buckets[bucket] == 0 {
            buckets[bucket] = sym_index;
        } else {
            let last = last_in_bucket[bucket].context("Invalid .hash bucket chain construction")?;
            chains[last] = sym_index;
        }
        last_in_bucket[bucket] = Some(sym_index_usize);
    }

    Ok(())
}

pub(crate) fn write_gnu_hash_tables<C: ElfClass>(
    layout: &ElfLayout<C>,
    epilogue: &EpilogueLayout<elf::Elf<C>>,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
) -> Result {
    let Some(gnu_hash_layout) = epilogue.format_specific.gnu_hash_layout.as_ref() else {
        return Ok(());
    };

    let buffer = buffers.get_mut(part_id::GNU_HASH);
    let (header, rest) = object::from_bytes_mut::<GnuHashHeader>(buffer)
        .map_err(|_| error!("Insufficient .gnu.hash allocation"))?;
    let e = LittleEndian;
    header.bucket_count.set(e, gnu_hash_layout.bucket_count);
    header.bloom_shift.set(e, gnu_hash_layout.bloom_shift);
    header.bloom_count.set(e, gnu_hash_layout.bloom_count);
    header.symbol_base.set(e, gnu_hash_layout.symbol_base);

    let bloom_size = (gnu_hash_layout.bloom_count as usize)
        .checked_mul(C::GNU_HASH_BLOOM_SIZE as usize)
        .context(".gnu.hash bloom filter size overflow")?;
    ensure!(
        rest.len() >= bloom_size,
        "Insufficient bytes for .gnu.hash bloom filter"
    );
    let (bloom, rest) = rest.split_at_mut(bloom_size);
    let bloom = <[elf::Word<C>]>::mut_from_bytes(bloom)
        .map_err(|_| error!("Invalid .gnu.hash bloom filter size"))?;
    let (buckets, rest) =
        object::slice_from_bytes_mut::<u32>(rest, gnu_hash_layout.bucket_count as usize)
            .map_err(|_| error!("Insufficient bytes for .gnu.hash buckets"))?;
    let (chains, rest) =
        object::slice_from_bytes_mut::<u32>(rest, layout.dynamic_symbol_definitions.len())
            .map_err(|_| error!("Insufficient bytes for .gnu.hash chains"))?;

    ensure!(
        rest.is_empty(),
        "Unconsumed .gnu.hash bytes: {} remaining",
        rest.len()
    );

    // Some buckets and bloom entries might not get written below, so fill with zeros to ensure
    // deterministic output if we're editing in-place.
    buckets.fill(0);
    bloom.fill(elf::Word::<C>::from_u64(0)?);

    let mut sym_defs = layout.dynamic_symbol_definitions.iter().peekable();

    let elf_class_bits = C::ADDRESS_SIZE as u32 * 8;

    let mut start_of_chain = true;
    for (i, chain_out) in chains.iter_mut().enumerate() {
        let sym_def = sym_defs.next().unwrap();

        // For each symbol, we set two bits in the bloom filter. This speeds up dynamic loading,
        // since most symbols not defined by the shared object can be rejected just by the bloom
        // filter.
        let hash = sym_def.format_specific.hash;
        let (bloom_index, bloom_mask) = elyld_verify_kernels::gnu_hash::gnu_hash_bloom_entry(
            hash,
            gnu_hash_layout.bloom_count,
            gnu_hash_layout.bloom_shift,
            elf_class_bits,
        );
        let bloom_index = bloom_index as usize;
        bloom[bloom_index] = elf::Word::<C>::from_u64(bloom[bloom_index].into() | bloom_mask)?;

        // Chain values are the hashes for the corresponding symbols (shifted by symbol_base). Bit 0
        // is cleared and then later set to 1 to indicate the end of the chain.
        *chain_out = hash & !1;
        let bucket = gnu_hash_layout.bucket_for_hash(hash);
        if start_of_chain {
            buckets[bucket as usize] = (i as u32) + gnu_hash_layout.symbol_base;
            start_of_chain = false;
        }
        let last_in_chain = sym_defs.peek().is_none_or(|next| {
            gnu_hash_layout.bucket_for_hash(next.format_specific.hash) != bucket
        });
        if last_in_chain {
            *chain_out |= 1;
            start_of_chain = true;
        }
    }
    Ok(())
}

/// An upper-bound on how many dynamic entries we'll write in the epilogue. Some entries are
/// optional, so might not get written. For now, we still allocate space for these optional entries.
pub(crate) const NUM_EPILOGUE_DYNAMIC_ENTRIES: usize = EPILOGUE_DYNAMIC_ENTRY_WRITERS.len();

pub(crate) const EPILOGUE_DYNAMIC_ENTRY_WRITERS: &[DynamicEntryWriter] = &[
    DynamicEntryWriter::optional(
        object::elf::DT_INIT,
        |inputs| inputs.dt_init.is_some(),
        |inputs| inputs.dt_init.unwrap_or(0),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_FINI,
        |inputs| inputs.dt_fini.is_some(),
        |inputs| inputs.dt_fini.unwrap_or(0),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_INIT_ARRAY,
        |inputs| inputs.init_array.is_some(),
        |inputs| inputs.init_array.map_or(0, |(vma, _)| vma),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_INIT_ARRAYSZ,
        |inputs| inputs.init_array.is_some(),
        |inputs| inputs.init_array.map_or(0, |(_, size)| size),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_FINI_ARRAY,
        |inputs| inputs.fini_array.is_some(),
        |inputs| inputs.fini_array.map_or(0, |(vma, _)| vma),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_FINI_ARRAYSZ,
        |inputs| inputs.fini_array.is_some(),
        |inputs| inputs.fini_array.map_or(0, |(_, size)| size),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_PREINIT_ARRAY,
        |inputs| inputs.preinit_array.is_some(),
        |inputs| inputs.preinit_array.map_or(0, |(vma, _)| vma),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_PREINIT_ARRAYSZ,
        |inputs| inputs.preinit_array.is_some(),
        |inputs| inputs.preinit_array.map_or(0, |(_, size)| size),
    ),
    DynamicEntryWriter::new(object::elf::DT_STRTAB, |inputs| {
        inputs.vma_of_section(output_section_id::DYNSTR)
    }),
    DynamicEntryWriter::new(object::elf::DT_STRSZ, |inputs| {
        inputs.size_of_section(output_section_id::DYNSTR)
    }),
    DynamicEntryWriter::new(object::elf::DT_SYMTAB, |inputs| {
        inputs.vma_of_section(output_section_id::DYNSYM)
    }),
    DynamicEntryWriter::new(object::elf::DT_SYMENT, |inputs| inputs.symtab_entry_size),
    DynamicEntryWriter::optional(
        object::elf::DT_VERDEF,
        |inputs| {
            inputs
                .section_part_layouts
                .get(part_id::GNU_VERSION_D)
                .mem_size
                > 0
        },
        |inputs| inputs.vma_of_section(output_section_id::GNU_VERSION_D),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_VERDEFNUM,
        |inputs| {
            inputs
                .section_part_layouts
                .get(part_id::GNU_VERSION_D)
                .mem_size
                > 0
        },
        |inputs| inputs.non_addressable_counts.verdef_count.into(),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_VERNEED,
        |inputs| {
            inputs
                .section_part_layouts
                .get(part_id::GNU_VERSION_R)
                .mem_size
                > 0
        },
        |inputs| inputs.vma_of_section(output_section_id::GNU_VERSION_R),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_VERNEEDNUM,
        |inputs| {
            inputs
                .section_part_layouts
                .get(part_id::GNU_VERSION_R)
                .mem_size
                > 0
        },
        |inputs| inputs.non_addressable_counts.verneed_count,
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_VERSYM,
        |inputs| {
            inputs
                .section_part_layouts
                .get(part_id::GNU_VERSION)
                .mem_size
                > 0
        },
        |inputs| inputs.vma_of_section(output_section_id::GNU_VERSION),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_DEBUG,
        |inputs| {
            // Not sure why, but GNU ld seems to emit this for executables but not for shared
            // objects.
            inputs.output_kind.is_executable()
        },
        |_inputs| 0,
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_JMPREL,
        |inputs| inputs.section_part_layouts.get(part_id::RELA_PLT).mem_size > 0,
        |inputs| inputs.vma_of_section(output_section_id::RELA_PLT),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_PLTGOT,
        |inputs| inputs.has_data_in_section(output_section_id::GOT),
        |inputs| inputs.vma_of_section(output_section_id::GOT),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_PLTREL,
        |inputs| inputs.section_part_layouts.get(part_id::RELA_PLT).mem_size > 0,
        |inputs| {
            if inputs.use_rel_for_dynamic {
                object::elf::DT_REL.0 as u64
            } else {
                object::elf::DT_RELA.0 as u64
            }
        },
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_PLTRELSZ,
        |inputs| inputs.section_part_layouts.get(part_id::RELA_PLT).mem_size > 0,
        |inputs| inputs.section_part_layouts.get(part_id::RELA_PLT).mem_size,
    ),
    DynamicEntryWriter::optional(
        linker_utils::x86_64::DT_X86_64_PLT,
        has_marked_plt,
        |inputs| inputs.section_part_layouts.get(part_id::PLT_GOT).mem_offset,
    ),
    DynamicEntryWriter::optional(
        linker_utils::x86_64::DT_X86_64_PLTSZ,
        has_marked_plt,
        |inputs| inputs.section_part_layouts.get(part_id::PLT_GOT).mem_size,
    ),
    DynamicEntryWriter::optional(
        linker_utils::x86_64::DT_X86_64_PLTENT,
        has_marked_plt,
        |_| elf::PLT_ENTRY_SIZE,
    ),
    DynamicEntryWriter::optional_rel_or_rela(
        object::elf::DT_REL,
        object::elf::DT_RELA,
        has_rela_dyn,
        |inputs| inputs.vma_of_section(output_section_id::RELA_DYN_RELATIVE),
    ),
    DynamicEntryWriter::optional_rel_or_rela(
        object::elf::DT_RELSZ,
        object::elf::DT_RELASZ,
        has_rela_dyn,
        |inputs| {
            inputs.size_of_section(output_section_id::RELA_DYN_RELATIVE)
                + inputs.size_of_section(output_section_id::RELA_DYN_GENERAL)
        },
    ),
    DynamicEntryWriter::optional_rel_or_rela(
        object::elf::DT_RELENT,
        object::elf::DT_RELAENT,
        has_rela_dyn,
        |inputs| inputs.rela_entry_size,
    ),
    // Note, rel/rela-count is just the count of the relative relocations and doesn't include any
    // glob-dat relocations. This is as opposed to rel/rela-size, which includes both.
    DynamicEntryWriter::optional_rel_or_rela(
        object::elf::DT_RELCOUNT,
        object::elf::DT_RELACOUNT,
        |inputs| inputs.args.z_combreloc && (!inputs.use_rel_for_dynamic || has_rela_dyn(inputs)),
        |inputs| {
            if inputs.incremental {
                // Incremental updates can leave R_NONE slots among the relative relocations.
                return 0;
            }
            inputs
                .section_part_layouts
                .get(part_id::RELA_DYN_RELATIVE)
                .mem_size
                / inputs.rela_entry_size
        },
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_RELR,
        |inputs| {
            inputs.has_data_in_section(output_section_id::RELR_DYN)
                && !has_android_relr_tags(inputs)
        },
        |inputs| inputs.vma_of_section(output_section_id::RELR_DYN),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_RELRSZ,
        |inputs| {
            inputs.has_data_in_section(output_section_id::RELR_DYN)
                && !has_android_relr_tags(inputs)
        },
        |inputs| inputs.size_of_section(output_section_id::RELR_DYN),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_RELRENT,
        |inputs| {
            inputs.has_data_in_section(output_section_id::RELR_DYN)
                && !has_android_relr_tags(inputs)
        },
        |inputs| inputs.relr_entry_size,
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_ANDROID_RELR,
        |inputs| {
            inputs.has_data_in_section(output_section_id::RELR_DYN) && has_android_relr_tags(inputs)
        },
        |inputs| inputs.vma_of_section(output_section_id::RELR_DYN),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_ANDROID_RELRSZ,
        |inputs| {
            inputs.has_data_in_section(output_section_id::RELR_DYN) && has_android_relr_tags(inputs)
        },
        |inputs| inputs.size_of_section(output_section_id::RELR_DYN),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_ANDROID_RELRENT,
        |inputs| {
            inputs.has_data_in_section(output_section_id::RELR_DYN) && has_android_relr_tags(inputs)
        },
        |inputs| inputs.relr_entry_size,
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_HASH,
        |inputs| inputs.has_data_in_section(output_section_id::HASH),
        |inputs| inputs.vma_of_section(output_section_id::HASH),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_GNU_HASH,
        |inputs| inputs.has_data_in_section(output_section_id::GNU_HASH),
        |inputs| inputs.vma_of_section(output_section_id::GNU_HASH),
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_FLAGS,
        |inputs| inputs.args.enable_new_dtags && inputs.dt_flags().0 != 0,
        |inputs| inputs.dt_flags().0,
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_FLAGS_1,
        |inputs| inputs.dt_flags_1().0 != 0,
        |inputs| inputs.dt_flags_1().0,
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_BIND_NOW,
        |inputs| {
            !inputs.args.enable_new_dtags && inputs.dt_flags().contains(object::elf::DF_BIND_NOW)
        },
        |_inputs| 0,
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_SYMBOLIC,
        |inputs| {
            !inputs.args.enable_new_dtags && inputs.dt_flags().contains(object::elf::DF_SYMBOLIC)
        },
        |_inputs| 0,
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_TEXTREL,
        |inputs| inputs.dt_flags().contains(object::elf::DF_TEXTREL),
        |_inputs| 0,
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_AARCH64_VARIANT_PCS,
        |inputs| {
            inputs.has_variant_pcs
                && inputs.args.architecture() == elyld_util::arch::Architecture::AArch64
        },
        |_inputs| 0,
    ),
    DynamicEntryWriter::optional(
        object::elf::DT_RISCV_VARIANT_CC,
        |inputs| {
            inputs.has_variant_pcs
                && matches!(
                    inputs.args.architecture(),
                    elyld_util::arch::Architecture::RiscV64
                        | elyld_util::arch::Architecture::RiscV32
                )
        },
        |_inputs| 0,
    ),
    DynamicEntryWriter::new(object::elf::DT_NULL, |_inputs| 0),
];

pub(crate) enum DynamicEntryTag {
    Fixed(object::elf::DynamicTag),
    RelOrRela {
        rel: object::elf::DynamicTag,
        rela: object::elf::DynamicTag,
    },
}

pub(crate) struct DynamicEntryWriter {
    pub(crate) tag: DynamicEntryTag,
    pub(crate) is_present_cb: fn(&DynamicEntryInputs) -> bool,
    pub(crate) cb: fn(&DynamicEntryInputs) -> u64,
}

pub(crate) struct DynamicEntryInputs<'layout> {
    pub(crate) incremental: bool,
    pub(crate) args: &'layout ElfArgs,
    pub(crate) dt_init: Option<u64>,
    pub(crate) dt_fini: Option<u64>,
    pub(crate) init_array: Option<(u64, u64)>,
    pub(crate) fini_array: Option<(u64, u64)>,
    pub(crate) preinit_array: Option<(u64, u64)>,
    pub(crate) has_static_tls: bool,
    pub(crate) has_variant_pcs: bool,
    pub(crate) has_textrel: bool,
    pub(crate) section_layouts: &'layout OutputSectionMap<OutputRecordLayout>,
    pub(crate) section_part_layouts: &'layout OutputSectionPartMap<OutputRecordLayout>,
    pub(crate) non_addressable_counts: NonAddressableCounts,
    pub(crate) output_kind: OutputKind,
    pub(crate) rela_entry_size: u64,
    pub(crate) use_rel_for_dynamic: bool,
    pub(crate) relr_entry_size: u64,
    pub(crate) symtab_entry_size: u64,
}

impl DynamicEntryInputs<'_> {
    fn needs_bind_now(&self) -> bool {
        // ElyLD emits eager-only `.plt.got` entries (no lazy PLT resolver stubs) whose GOT slots
        // sit inside RELRO. Whenever `.rela.plt` (`DT_JMPREL`) is non-empty (canonical PLT
        // `JUMP_SLOT`, `IRELATIVE`, or `-z mark-plt`), `ld.so` must resolve it eagerly at load
        // time (`DF_BIND_NOW` / `DF_1_NOW`); otherwise lazy processing on non-PIE `ET_EXEC`
        // (`l_addr == 0`) leaves those GOT slots zeroed and crashes at runtime.
        self.args.bind_now || self.section_part_layouts.get(part_id::RELA_PLT).mem_size > 0
    }

    pub(crate) fn dt_flags(&self) -> object::elf::DynamicFlags {
        let mut flags = object::elf::DynamicFlags(0);
        if self.needs_bind_now() {
            flags |= object::elf::DF_BIND_NOW;
        }

        if !self.output_kind.is_executable() && self.has_static_tls {
            flags |= object::elf::DF_STATIC_TLS;
        }

        if self.args.needs_origin_handling {
            flags |= object::elf::DF_ORIGIN;
        }

        if self.has_textrel {
            flags |= object::elf::DF_TEXTREL;
        }

        flags
    }

    pub(crate) fn dt_flags_1(&self) -> object::elf::DynamicFlags1 {
        let mut flags = object::elf::DynamicFlags1(0);
        if self.needs_bind_now() {
            flags |= object::elf::DF_1_NOW;
        }

        if self.output_kind.is_executable() && self.output_kind.is_position_independent() {
            flags |= object::elf::DF_1_PIE;
        }

        if self.args.needs_origin_handling {
            flags |= object::elf::DF_1_ORIGIN;
        }

        if self.output_kind.is_shared_object() {
            if self.args.needs_nodelete_handling {
                flags |= object::elf::DF_1_NODELETE;
            }

            if self.args.z_nodlopen {
                flags |= object::elf::DF_1_NOOPEN;
            }

            if self.args.z_initfirst {
                flags |= object::elf::DF_1_INITFIRST;
            }

            if self.args.z_interpose {
                flags |= object::elf::DF_1_INTERPOSE;
            }
        }

        flags
    }

    pub(crate) fn vma_of_section(&self, section_id: OutputSectionId) -> u64 {
        self.section_layouts.get(section_id).mem_offset
    }

    pub(crate) fn size_of_section(&self, section_id: OutputSectionId) -> u64 {
        self.section_layouts.get(section_id).file_size as u64
    }

    pub(crate) fn has_data_in_section(&self, id: OutputSectionId) -> bool {
        self.size_of_section(id) > 0
    }
}

fn dt_array_section<C: ElfClass>(
    layout: &ElfLayout<C>,
    builtin_id: OutputSectionId,
    section_name: &[u8],
) -> Option<(u64, u64)> {
    let builtin = layout.merged_section_layouts.get(builtin_id);
    if builtin.file_size > 0 {
        return Some((builtin.mem_offset, builtin.file_size as u64));
    }
    // Under replacing SECTIONS scripts, orphan or script-defined `.init_array` / `.fini_array` /
    // `.preinit_array` sections get a custom OutputSectionId instead of the built-in one. GNU ld
    // matches these dynamic tags by section name (so custom `TYPE = SHT_INIT_ARRAY` sections with
    // other names do not emit `DT_INIT_ARRAY`).
    layout.output_sections.ids_with_info().find_map(|(id, _)| {
        if layout.output_sections.merge_target(id).is_some()
            || layout.output_sections.name(id) != Some(elyld_platform::SectionName(section_name))
        {
            return None;
        }
        let section = layout.merged_section_layouts.get(id);
        (section.file_size > 0).then_some((section.mem_offset, section.file_size as u64))
    })
}

/// GNU `-init`/`-fini` name a symbol for `DT_INIT`/`DT_FINI`. Otherwise use the `.init`/`.fini`
/// section VMA when those sections have contents, matching previous Wild behaviour.
fn dt_init_fini_address<C: ElfClass>(
    layout: &ElfLayout<C>,
    named: Option<&str>,
    section_id: OutputSectionId,
) -> Option<u64> {
    if let Some(name) = named {
        return named_symbol_address(layout, name.as_bytes());
    }
    let section = layout.merged_section_layouts.get(section_id);
    (section.file_size > 0).then_some(section.mem_offset)
}

fn named_symbol_address<C: ElfClass>(layout: &ElfLayout<C>, name: &[u8]) -> Option<u64> {
    let symbol_id = layout
        .symbol_db
        .get_unversioned(&UnversionedSymbolName::prehashed(name))?;
    let symbol_id = layout.symbol_db.definition(symbol_id);
    Some(layout.local_symbol_resolution(symbol_id)?.raw_value)
}

impl DynamicEntryWriter {
    const fn new(
        tag: object::elf::DynamicTag,
        cb: fn(&DynamicEntryInputs) -> u64,
    ) -> DynamicEntryWriter {
        DynamicEntryWriter {
            tag: DynamicEntryTag::Fixed(tag),
            is_present_cb: |_| true,
            cb,
        }
    }

    const fn optional(
        tag: object::elf::DynamicTag,
        is_present_cb: fn(&DynamicEntryInputs) -> bool,
        cb: fn(&DynamicEntryInputs) -> u64,
    ) -> DynamicEntryWriter {
        DynamicEntryWriter {
            tag: DynamicEntryTag::Fixed(tag),
            is_present_cb,
            cb,
        }
    }

    const fn optional_rel_or_rela(
        rel: object::elf::DynamicTag,
        rela: object::elf::DynamicTag,
        is_present_cb: fn(&DynamicEntryInputs) -> bool,
        cb: fn(&DynamicEntryInputs) -> u64,
    ) -> DynamicEntryWriter {
        DynamicEntryWriter {
            tag: DynamicEntryTag::RelOrRela { rel, rela },
            is_present_cb,
            cb,
        }
    }

    pub(crate) fn is_present(&self, inputs: &DynamicEntryInputs) -> bool {
        (self.is_present_cb)(inputs)
    }

    pub(crate) fn write<C: ElfClass>(
        &self,
        out: &mut DynamicEntriesWriter<'_, C>,
        inputs: &DynamicEntryInputs,
    ) -> Result {
        if !self.is_present(inputs) {
            return Ok(());
        }
        let tag = match self.tag {
            DynamicEntryTag::Fixed(tag) => tag,
            DynamicEntryTag::RelOrRela { rel, rela } => {
                if inputs.use_rel_for_dynamic {
                    rel
                } else {
                    rela
                }
            }
        };
        let value = (self.cb)(inputs);
        out.write(tag, value)
    }
}

pub(crate) struct DynamicEntriesWriter<'out, C: ElfClass> {
    pub(crate) out: &'out mut [DynamicEntry<C>],
}

impl<'out, C: ElfClass> DynamicEntriesWriter<'out, C> {
    pub(crate) fn new(buffer: &'out mut [u8]) -> DynamicEntriesWriter<'out, C> {
        DynamicEntriesWriter {
            out: slice_from_all_bytes_mut(buffer),
        }
    }

    pub(crate) fn write(&mut self, tag: object::elf::DynamicTag, value: u64) -> Result {
        let entry = self
            .out
            .split_off_first_mut()
            .ok_or_else(|| insufficient_allocation(".dynamic"))?;
        entry.set_tag(tag)?;
        entry.set_value(value)?;
        Ok(())
    }

    /// Some dynamic entries aren't used, but we currently allocate space for them anyway. This
    /// makes sure that they're written with zeros.
    pub(crate) fn write_unused(&mut self) -> Result {
        loop {
            let Some(entry) = self.out.split_off_first_mut() else {
                return Ok(());
            };
            entry.set_tag(object::elf::DT_NULL)?;
            entry.set_value(0)?;
        }
    }
}

pub(crate) fn write_dynamic_file<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    object: &DynamicLayout<'data, elf::Elf<C>>,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
    table_writer: &mut TableWriter<'_, '_, C>,
    layout: &ElfLayout<'data, C>,
) -> Result {
    verbose_timing_phase!("Write dynamic");

    if !layout.args().only_keep_debug() {
        write_so_name(
            object,
            table_writer,
            lib_is_interpreter(layout, object.lib_name),
        )?;
        write_copy_relocations::<C, A>(object, buffers, table_writer, layout)?;
    }

    let emit_symtab = !layout.args().should_strip_all();
    for ((symbol_id, resolution), symbol) in layout
        .resolutions_in_range(object.symbol_id_range)
        .zip(object.object.symbols.iter())
    {
        if layout.args().should_emit_got_plt_syms() {
            write_got_plt_syms(layout, &mut table_writer.debug_symbol_writer, symbol_id)?;
        }
        if let Some(res) = resolution {
            let name = object.object.symbol_name(symbol)?;

            if res.flags.needs_copy_relocation() {
                // Symbol needs a copy relocation, which means that the dynamic symbol will be
                // written by the epilogue not by us. However, we do need to write a regular
                // symtab entry.
                if emit_symtab {
                    let section_index = object
                        .object
                        .symbol_section(symbol, symbol_id.to_input(object.symbol_id_range))?
                        .context("Copy relocation for undefined symbol")?;
                    let section_id = crate::output::copy::copy_relocation_output_section(
                        object.object.section_name(section_index)?,
                    );
                    table_writer.debug_symbol_writer.copy_symbol(
                        symbol,
                        name,
                        section_id,
                        res.value(),
                        ValueFlags::empty(),
                    )?;
                }
            } else if !res.flags.needs_canonical_plt() {
                let symbol_type = if symbol.st_type() == object::elf::STT_GNU_IFUNC {
                    // An undefined reference to an IFUNC needs to be emitted as type FUNC.
                    object::elf::STT_FUNC
                } else {
                    symbol.st_type()
                };

                if !layout.args().only_keep_debug() {
                    let entry = table_writer.dynsym_writer.undefined_symbol(false, name)?;
                    let binding =
                        super::symbols::undefined_symbol_binding(res.flags, symbol.st_bind());
                    entry.set_binding_and_type(binding, symbol_type);
                }

                if !layout.args().only_keep_debug()
                    && let Some(versym) = table_writer.version_writer.versym.as_mut()
                {
                    copy_symbol_version(
                        object.object.symbol_versions(),
                        object.symbol_id_range.id_to_offset(symbol_id),
                        &object.format_specific.version_mapping,
                        versym,
                    )?;
                }

                // Match GNU ld: undefined dynamic symbols also appear in .symtab so
                // `nm -an` prints blank-address `U` lines (needed by nixpkgs blas-3).
                if emit_symtab {
                    let symtab_entry = table_writer
                        .debug_symbol_writer
                        .undefined_symbol(false, name)?;
                    symtab_entry.set_binding_and_type(symbol.st_bind(), symbol_type);
                }
            }

            table_writer
                .process_resolution::<A>(Some(layout), layout.args(), res)
                .with_context(|| format!("Failed to write {}", layout.symbol_debug(symbol_id)))?;
        }
    }

    if !layout.args().only_keep_debug()
        && let Some(verneed_info) = &object.format_specific.verneed_info
    {
        let mut verdefs = verneed_info.defs.clone();
        let e = LittleEndian;

        let strings = object.object.sections.strings(
            e,
            object.object.data,
            verneed_info.string_table_index,
        )?;

        let ver_need = table_writer.version_writer.take_verneed()?;

        let next_verneed_offset = if object.format_specific.is_last_verneed {
            0
        } else {
            checked_verneed_next_offset(
                size_of::<Verneed>(),
                size_of::<Vernaux>(),
                verneed_info.version_count,
            )
            .context(".gnu.version_r entry offset overflow")?
        };

        ver_need.vn_version.set(e, 1);
        ver_need.vn_cnt.set(e, verneed_info.version_count);
        ver_need.vn_aux.set(e, size_of::<Verneed>() as u32);
        ver_need.vn_next.set(e, next_verneed_offset);

        let auxes = table_writer
            .version_writer
            .take_auxes(verneed_info.version_count)?;
        let mut aux_index = 0;

        while let Some((verdef, mut aux_iterator)) = verdefs.next()? {
            let input_version = verdef.vd_ndx.get(e);
            let flags = verdef.vd_flags.get(e);
            let is_base = flags.contains(object::elf::VER_FLG_BASE);

            if is_base {
                let name_offset = table_writer
                    .dynsym_writer
                    .strtab_writer
                    .write_str(object.lib_name);

                ver_need.vn_file.set(e, name_offset);
                continue;
            }

            if input_version.is_local() {
                bail!("Invalid version index");
            }

            let output_version = object
                .format_specific
                .version_mapping
                .get(usize::from(input_version - object::elf::VER_NDX_GLOBAL))
                .copied()
                .unwrap_or_default();

            if !output_version.is_global() {
                // Every VERDEF entry should have at least one AUX entry.
                let aux_in = aux_iterator.next()?.context("VERDEF with no AUX entry")?;
                let name = aux_in.name(e, strings)?;
                let name_offset = table_writer.dynsym_writer.strtab_writer.write_str(name);
                let sysv_name_hash = object::elf::hash(name);
                let is_last_aux = aux_index + 1 == auxes.len();

                let aux_out = auxes
                    .get_mut(aux_index)
                    .context("Insufficient vernaux allocation")?;

                let vna_next = if is_last_aux {
                    0
                } else {
                    size_of::<Vernaux>() as u32
                };

                aux_out.vna_next.set(e, vna_next);
                aux_out.vna_other.set(e, output_version);
                aux_out.vna_name.set(e, name_offset);
                aux_out.vna_hash.set(e, sysv_name_hash);
                aux_out.vna_flags.set(e, object::elf::VersionFlags(0));
                aux_index += 1;
            }
        }
        ensure!(
            aux_index == auxes.len(),
            ".gnu.version_r vernaux count mismatch: emitted {aux_index}, allocated {}",
            auxes.len()
        );
    }

    Ok(())
}

/// Write dynamic entry to indicate name of shared object to load.
///
/// The interpreter's `DT_NEEDED` is written by the epilogue so it follows
/// libraries that were passed on the link line. GNU ld records `ld-linux` last.
/// File groups are written in parallel, so this function skips the interpreter
/// instead of trying to hand its string offset to the epilogue.
pub(crate) fn write_so_name<'data, C: ElfClass>(
    object: &DynamicLayout<'data, elf::Elf<C>>,
    table_writer: &mut TableWriter<'_, '_, C>,
    defer: bool,
) -> Result {
    if defer {
        return Ok(());
    }
    let needed_offset = table_writer
        .dynsym_writer
        .strtab_writer
        .write_str(object.lib_name);
    table_writer
        .dynamic
        .write(object::elf::DT_NEEDED, needed_offset.into())?;
    Ok(())
}

fn lib_is_interpreter<C: ElfClass>(layout: &ElfLayout<C>, lib_name: &[u8]) -> bool {
    layout
        .args()
        .dynamic_linker()
        .and_then(|path| path.file_name())
        .is_some_and(|name| name.as_encoded_bytes() == lib_name)
}

pub(crate) fn write_copy_relocations<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    object: &DynamicLayout<'data, elf::Elf<C>>,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
    table_writer: &mut TableWriter<'_, '_, C>,
    layout: &ElfLayout<C>,
) -> Result {
    for &symbol_id in &object.format_specific.copy_relocation_symbols {
        write_copy_relocation_for_symbol::<C, A>(object, symbol_id, buffers, table_writer, layout)
            .with_context(|| {
                format!(
                    "Failed to write copy relocation for {}",
                    layout.symbol_debug(symbol_id)
                )
            })?;
    }

    Ok(())
}

pub(crate) fn write_copy_relocation_for_symbol<
    'data,
    C: ElfClass,
    A: Arch<Platform = elf::Elf<C>>,
>(
    object: &DynamicLayout<'data, elf::Elf<C>>,
    symbol_id: SymbolId,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
    table_writer: &mut TableWriter<'_, '_, C>,
    layout: &ElfLayout<C>,
) -> Result {
    let slot = crate::output::copy::copy_relocation_slot(
        object.object,
        object.symbol_id_range,
        symbol_id,
    )?;
    let primary = layout
        .output_sections
        .primary_output_section(slot.section_id);
    if layout.output_sections.has_data_in_file(primary) {
        let part_id = slot
            .section_id
            .part_id_with_alignment::<elf::Elf<C>>(slot.alignment);
        let buf = buffers.get_mut(part_id);
        let slot_size = slot.aligned_size as usize;
        let out = buf
            .split_off_mut(..slot_size)
            .ok_or_else(|| insufficient_allocation("copy relocation slot"))?;
        out.fill(0);
    }

    let res = layout
        .local_symbol_resolution(symbol_id)
        .context("Internal error: Missing resolution for copy-relocated symbol")?;

    table_writer.write_rela_dyn_general(
        res.raw_value,
        res.dynamic_symbol_index()?,
        A::get_dynamic_relocation_type(DynamicRelocationKind::Copy),
        0,
    )
}

pub(crate) fn has_rela_dyn(inputs: &DynamicEntryInputs) -> bool {
    let relative = inputs.section_part_layouts.get(part_id::RELA_DYN_RELATIVE);
    let general = inputs.section_part_layouts.get(part_id::RELA_DYN_GENERAL);
    relative.mem_size > 0 || general.mem_size > 0
}

fn has_marked_plt(inputs: &DynamicEntryInputs) -> bool {
    inputs.args.is_plt_marking_enabled()
        && inputs.section_part_layouts.get(part_id::PLT_GOT).mem_size > 0
}

pub(crate) fn has_android_relr_tags(inputs: &DynamicEntryInputs) -> bool {
    inputs.args.use_android_relr_tags
}

pub(crate) const fn checked_verneed_next_offset(
    verneed_bytes: usize,
    vernaux_bytes: usize,
    version_count: u16,
) -> Option<u32> {
    let Some(aux_total) = vernaux_bytes.checked_mul(version_count as usize) else {
        return None;
    };
    let Some(total) = verneed_bytes.checked_add(aux_total) else {
        return None;
    };
    if total > u32::MAX as usize {
        None
    } else {
        Some(total as u32)
    }
}

pub(crate) const fn checked_relr_entry_count(mem_size: u64, entry_size: u64) -> Option<u64> {
    if entry_size != 4 && entry_size != 8 {
        return None;
    }
    if !mem_size.is_multiple_of(entry_size) {
        return None;
    }
    Some(mem_size / entry_size)
}

#[cfg(test)]
mod dynamic_bounds_tests {
    use super::{checked_relr_entry_count, checked_verneed_next_offset};

    #[test]
    fn verneed_next_offset_checks_overflow() {
        assert_eq!(checked_verneed_next_offset(16, 16, 0), Some(16));
        assert_eq!(checked_verneed_next_offset(16, 16, 5), Some(96));
        assert_eq!(checked_verneed_next_offset(usize::MAX, 16, 1), None);
        assert_eq!(checked_verneed_next_offset(0, u32::MAX as usize, 2), None);
    }

    #[test]
    fn relr_entry_count_enforces_entry_size_and_alignment() {
        assert_eq!(checked_relr_entry_count(0, 8), Some(0));
        assert_eq!(checked_relr_entry_count(24, 8), Some(3));
        assert_eq!(checked_relr_entry_count(12, 4), Some(3));
        assert_eq!(checked_relr_entry_count(10, 8), None);
        assert_eq!(checked_relr_entry_count(16, 0), None);
        assert_eq!(checked_relr_entry_count(16, 16), None);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{checked_relr_entry_count, checked_verneed_next_offset};

    #[kani::proof]
    fn kani_relr_and_verneed_bounds() {
        let mem_size: u64 = kani::any();
        let entry_size: u64 = kani::any();
        if let Some(count) = checked_relr_entry_count(mem_size, entry_size) {
            assert!(entry_size == 4 || entry_size == 8);
            assert!(count * entry_size == mem_size);
        }
        let version_count: u16 = kani::any();
        if let Some(off) = checked_verneed_next_offset(16, 16, version_count) {
            assert!(off as u64 == 16 + 16 * (version_count as u64));
        }
    }
}
