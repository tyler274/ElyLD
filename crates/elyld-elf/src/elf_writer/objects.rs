use super::{
    ElfLayout, SymbolSection, SymbolTableWriter, TableWriter, apply_debug_relocations,
    apply_relocations, input_section_reloc_scratch, should_reverse_contents, write_eh_frame_data,
    write_rela_section, write_rela_sections, write_section_raw, write_symbols,
};
use crate as elf;
use crate::ElfClass;
use crate::writable_elf::WritableSymbol as _;
use elyld_error::ensure;
use elyld_error::error::{Context as _, Result};
use elyld_layout::output_section_part_map::OutputSectionPartMap;
use elyld_layout::output_trace::TraceOutput;
use elyld_layout::part_id::PartId;
use elyld_layout::resolution::SectionSlot;
use elyld_layout::{ObjectLayout, PartialLinkSingleton, Section, verbose_timing_phase};
use elyld_platform::value_flags::ValueFlags;
use elyld_platform::{Arch, Args as _, ObjectFile, SectionFlags as _};
use object::LittleEndian;
use object::read::elf::{Crel, SectionHeader as _, Sym as _};
use std::collections::BTreeMap;
use tracing::debug_span;
use zerocopy::{FromBytes, IntoBytes as _};

pub fn write_fixed_section<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    layout: &ElfLayout<'data, C>,
    section_index: object::SectionIndex,
    symbol_sizes: &hashbrown::HashMap<elyld_layout::symbol_db::SymbolId, u64>,
    out: &mut [u8],
    relocations: &mut Vec<elf::DynRel<C>>,
) -> Result {
    let mut buffers = OutputSectionPartMap::default();
    let mut tables = TableWriter::from_layout(layout, 0, 0, &mut buffers, 0)?;
    tables.symbol_size_overrides = Some(symbol_sizes);
    tables.incremental_relocations = Some(relocations);
    let trace = TraceOutput::new(false, layout.args().output());

    let SectionSlot::Loaded(section) = object.sections[section_index.0] else {
        unreachable!("Retained allocations must have loaded sections");
    };

    let part_id = object.section_part_id(section_index, &layout.symbol_db.section_part_ids);
    let out = super::epilogue::copy_input_section_data::<C, A>(
        object,
        layout,
        section,
        section_index,
        part_id,
        out,
    )?;

    if !layout.args().should_output_partial_object()
        && should_reverse_contents(
            section_index,
            part_id,
            object.object,
            &layout.output_sections,
        )
    {
        return write_section_reversed::<C, A>(
            object,
            layout,
            section_index,
            &mut tables,
            &trace,
            out,
        );
    }

    let rels = object.relocations(section_index)?;
    match rels {
        elf::RelocationList::Rela(rela) => apply_relocations::<C, A, elf::ElfRela<C>, _>(
            object,
            out,
            section_index,
            rela.iter().map(|rela| Ok(elf::ElfRela::new(*rela))),
            layout,
            &mut tables,
            &trace,
        ),
        elf::RelocationList::Rel(rels) => apply_relocations::<C, A, elf::ElfRel<C>, _>(
            object,
            out,
            section_index,
            rels.iter().copied().map(Ok),
            layout,
            &mut tables,
            &trace,
        ),
        elf::RelocationList::Crel(crel_iter) => apply_relocations::<C, A, elf::ElfCrel<C>, _>(
            object,
            out,
            section_index,
            crel_iter.map(|r| r.map(elf::ElfCrel::new)),
            layout,
            &mut tables,
            &trace,
        ),
    }
}

pub fn write_fixed_eh_frame<'data>(
    object: &ObjectLayout<'data, elf::Elf64>,
    layout: &ElfLayout<'data, elf::Class64>,
    section_index: object::SectionIndex,
    address: u64,
    out: &mut [u8],
    symbol_sizes: &hashbrown::HashMap<elyld_layout::symbol_db::SymbolId, u64>,
    relocations: &mut Vec<elf::Rela<elf::Class64>>,
) -> Result<Vec<elf::EhFrameHdrEntry>> {
    let header_count = if layout
        .section_layouts
        .get(crate::output_section_id::EH_FRAME_HDR)
        .file_size
        > 0
    {
        out.len() / 8
    } else {
        0
    };

    ensure!(
        !layout.args().should_write_eh_frame_hdr || header_count != 0,
        "Incremental .eh_frame_hdr capacity exhausted"
    );

    let mut header = vec![
        elf::EhFrameHdrEntry {
            frame_ptr: 0,
            frame_info_ptr: 0,
        };
        header_count
    ];

    let mut buffers = OutputSectionPartMap::default();
    let capacity = out.len();
    *buffers.get_mut(crate::part_id::EH_FRAME) = &mut *out;
    *buffers.get_mut(crate::part_id::EH_FRAME_HDR) = header.as_mut_slice().as_mut_bytes();
    let mut tables = TableWriter::from_layout(layout, 0, 0, &mut buffers, address)?;
    tables.symbol_size_overrides = Some(symbol_sizes);
    tables.incremental_relocations = Some(relocations);
    let trace = TraceOutput::new(false, layout.args().output());

    let last_record = write_eh_frame_data::<elf::Class64, crate::elf_x86_64::ElfX86_64>(
        object,
        section_index,
        &mut buffers,
        layout,
        &[],
        &mut tables,
        &trace,
    )?;

    let used = capacity - tables.eh_frame.len();
    let header_used = header_count - tables.eh_frame_hdr.len() / size_of::<elf::EhFrameHdrEntry>();
    elf::pad_frame_data(out, used, last_record)?;
    header.truncate(header_used);
    Ok(header)
}

pub fn write_fixed_got<C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    layout: &ElfLayout<C>,
    resolution: &elyld_layout::Resolution<elf::Elf<C>>,
    got: &mut [u8],
    plt: &mut [u8],
    relocations: &mut Vec<elf::DynRel<C>>,
) -> Result {
    let mut buffers = OutputSectionPartMap::default();
    *buffers.get_mut(crate::part_id::GOT) = got;
    *buffers.get_mut(crate::part_id::PLT_GOT) = plt;
    let mut tables = TableWriter::from_layout(layout, 0, 0, &mut buffers, 0)?;
    tables.incremental_relocations = Some(relocations);
    tables.process_resolution::<A>(Some(layout), layout.args(), resolution)
}

pub(crate) fn write_object<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
    table_writer: &mut TableWriter<'_, '_, C>,
    layout: &ElfLayout<'data, C>,
    trace: &TraceOutput,
    sym_index_map: &[Option<u32>],
) -> Result {
    verbose_timing_phase!("Write object", file_id = object.file_id.as_u32());

    let _span = debug_span!("write_file", filename = %object.input).entered();
    let _file_span = elyld_layout::span_for_file(layout.args(), object.file_id);

    for (i, sec) in object.sections.iter().enumerate() {
        let section_index = object::SectionIndex(i);
        crate::elf_aarch64::ElfAArch64::write_thunk_landing_pads(
            object,
            buffers,
            layout,
            section_index,
        )?;

        match sec {
            SectionSlot::Loaded(sec)
            | SectionSlot::PartialLinkSingleton(PartialLinkSingleton { section: sec, .. }) => {
                table_writer.reset_relr_run();
                let input_header = object.object.section(section_index)?;

                if layout.args().should_output_partial_object()
                    && input_header.sh_type(LittleEndian) == object::elf::SHT_GROUP
                {
                    write_group_section::<C, A>(object, *sec, section_index, buffers, layout)?;
                } else if layout.args().should_output_partial_object()
                    && matches!(
                        input_header.sh_type(LittleEndian),
                        object::elf::SHT_RELA | object::elf::SHT_REL
                    )
                {
                    write_rela_section(
                        object,
                        *sec,
                        section_index,
                        buffers,
                        layout,
                        sym_index_map,
                    )?;
                } else {
                    write_object_section::<C, A>(
                        object,
                        layout,
                        *sec,
                        section_index,
                        buffers,
                        table_writer,
                        trace,
                    )?;
                }
            }
            SectionSlot::LoadedDebugInfo(sec) => {
                write_debug_section::<C, A>(object, layout, *sec, section_index, buffers)?;
            }
            SectionSlot::FrameData(section_index) => {
                write_eh_frame_data::<C, A>(
                    object,
                    *section_index,
                    buffers,
                    layout,
                    sym_index_map,
                    table_writer,
                    trace,
                )?;
            }
            _ => (),
        }
    }

    for (symbol_id, resolution) in layout.resolutions_in_range(object.symbol_id_range) {
        let _span = tracing::trace_span!("Symbol", %symbol_id).entered();
        if let Some(res) = resolution {
            table_writer
                .process_resolution::<A>(Some(layout), layout.args(), res)
                .with_context(|| {
                    format!(
                        "Failed to process `{}` with resolution {res:?}",
                        layout.symbol_debug(symbol_id)
                    )
                })?;

            // Dynamic symbols that we define are handled by the epilogue so that they can be
            // written in the correct order. Here, we only need to handle weak symbols that we
            // reference that aren't defined by any shared objects we're linking against.
            if res.flags.is_dynamic() && !layout.args().only_keep_debug() {
                let symbol = object
                    .object
                    .symbol(object.symbol_id_range.id_to_input(symbol_id))?;
                let name = object.object.symbol_name(symbol)?;
                let entry = table_writer.dynsym_writer.copy_symbol_shndx(
                    symbol,
                    name,
                    0,
                    0,
                    ValueFlags::empty(),
                )?;
                let binding = super::symbols::undefined_symbol_binding(res.flags, symbol.st_bind());
                entry.set_binding_and_type(binding, symbol.st_type());
                if layout.gnu_version_enabled() {
                    table_writer
                        .version_writer
                        .set_next_symbol_version(object::elf::VER_NDX_GLOBAL)?;
                }
            }
        }
    }

    if !layout.args().should_strip_all() || layout.args().should_output_partial_object() {
        write_symbols(
            object,
            &mut table_writer.debug_symbol_writer,
            layout,
            |sym_index, flags| (object.symbol_id_range.input_to_id(sym_index), flags),
        )?;
    }
    if layout.args().emit_relocs() && !layout.args().should_output_partial_object() {
        write_rela_sections::<C, A>(object, buffers, layout, sym_index_map)?;
    }
    if object.owns_thunk_block
        && let Some(addresses) = layout
            .thunk_block_addresses
            .get(object.thunk_block_id.as_usize())
    {
        write_thunks::<C, A>(
            addresses,
            buffers,
            layout,
            &mut table_writer.debug_symbol_writer,
        )?;
    }

    Ok(())
}

/// When partial-linking (`-r`) REL objects (e.g. i386), relocations against `STT_SECTION`
/// symbols carry their addend implicitly in the target section bytes. Adjust those in-place
/// addends by each referenced input section's offset within its merged output section.
fn adjust_partial_link_rel_addends<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    out: &mut [u8],
    section_index: object::SectionIndex,
) -> Result {
    use elyld_platform::Relocation as _;
    use object::read::elf::Sym as _;

    let elf::RelocationList::Rel(rels) = object.relocations(section_index)? else {
        return Ok(());
    };
    for rel in rels {
        let Some(sym) = rel.symbol() else {
            continue;
        };
        let sym_entry = object.object.symbol(sym)?;
        if sym_entry.st_type() != object::elf::STT_SECTION {
            continue;
        }
        let Some(target_sec_idx) = object.object.symbol_section(sym_entry, sym)? else {
            continue;
        };
        if object.sections[target_sec_idx.0].singleton().is_some() {
            continue;
        }
        let Some(sec_offset) = object.section_resolutions[target_sec_idx.0].address() else {
            continue;
        };
        if sec_offset == 0 {
            continue;
        }
        let rel_info = A::relocation_from_raw(rel.raw_type())?;
        let offset = rel.offset() as usize;
        match rel_info.size {
            linker_utils::elf::RelocationSize::ByteSize(4) if offset + 4 <= out.len() => {
                let current = u32::from_le_bytes(out[offset..offset + 4].try_into().unwrap());
                out[offset..offset + 4]
                    .copy_from_slice(&current.wrapping_add(sec_offset as u32).to_le_bytes());
            }
            linker_utils::elf::RelocationSize::ByteSize(2) if offset + 2 <= out.len() => {
                let current = u16::from_le_bytes(out[offset..offset + 2].try_into().unwrap());
                out[offset..offset + 2]
                    .copy_from_slice(&current.wrapping_add(sec_offset as u16).to_le_bytes());
            }
            linker_utils::elf::RelocationSize::ByteSize(1) if offset < out.len() => {
                out[offset] = out[offset].wrapping_add(sec_offset as u8);
            }
            _ => {}
        }
    }
    Ok(())
}

fn write_group_section<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    section: Section,
    section_index: object::SectionIndex,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
    layout: &ElfLayout<'data, C>,
) -> Result {
    let out = write_section_raw::<C, A>(object, layout, section, section_index, buffers, true)?;
    for word in out.as_chunks_mut::<4>().0.iter_mut().skip(1) {
        let input_index = object::SectionIndex(u32::from_le_bytes(*word) as usize);
        let output_index = super::headers::partial_link_output_index_for_input_section(
            object,
            input_index,
            layout,
        )
        .context("Missing output group member")?;
        *word = output_index.to_le_bytes();
    }
    Ok(())
}

/// Write thunk instructions for a set of (SymbolId -> thunk_address) mappings.
///
/// Thunks are sorted by SymbolId for determinism and written consecutively into the primary
/// function part buffer. Space must already have been reserved during `finalise_sizes`.
pub(crate) fn write_thunks<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    thunk_addresses: &BTreeMap<elyld_layout::symbol_db::SymbolId, u64>,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
    layout: &ElfLayout<'data, C>,
    symbol_writer: &mut SymbolTableWriter<'_, '_, C>,
) -> Result {
    if thunk_addresses.is_empty() {
        return Ok(());
    }

    let config = A::thunk_config().expect("write_thunks called without thunk config");
    let thunk_size = config.thunk_size as usize;
    let primary_part_id = config.primary_function_part_id;
    let emit_symbols = !layout.args().should_strip_all();

    let text_section_id = primary_part_id.output_section_id::<elf::Elf<C>>();
    let text_shndx = layout
        .output_sections
        .output_index_of_section(text_section_id)
        .unwrap_or(0);

    for (symbol_id, &thunk_address) in thunk_addresses {
        debug_assert_ne!(thunk_address, 0, "Thunk address should have been assigned");

        let res = layout
            .merged_symbol_resolution(*symbol_id)
            .with_context(|| {
                format!(
                    "No resolution for symbol {} needed by thunk",
                    layout.symbol_db.symbol_name_for_display(*symbol_id)
                )
            })?;

        let target_address = layout
            .thunk_landing_pad_addresses
            .get(symbol_id)
            .copied()
            .unwrap_or_else(|| elf::plt_address(res).unwrap_or(res.raw_value));

        if !layout.args().only_keep_debug() {
            let buf = buffers.get_mut(primary_part_id);
            let thunk_buf = buf.split_off_mut(..thunk_size).ok_or_else(|| {
                elyld_layout::file_writer::insufficient_allocation("thunk space in .text")
            })?;
            A::write_thunk(thunk_address, target_address, thunk_buf);
        }

        if emit_symbols {
            let orig_name = layout
                .symbol_db
                .symbol_name(*symbol_id)
                .map(|n| n.bytes().to_vec())
                .unwrap_or_default();
            let mut thunk_name = crate::THUNK_SYMBOL_PREFIX.as_bytes().to_vec();
            thunk_name.extend_from_slice(&orig_name);
            let entry = symbol_writer.define_symbol(
                true,
                SymbolSection::Index(text_shndx),
                thunk_address,
                thunk_size as u64,
                Some(&thunk_name),
            )?;
            entry.set_binding_and_type(object::elf::STB_LOCAL, object::elf::STT_FUNC);
        }
    }

    Ok(())
}

pub(crate) fn write_object_section<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    layout: &ElfLayout<'data, C>,
    section: Section,
    section_index: object::SectionIndex,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
    table_writer: &mut TableWriter<'_, '_, C>,
    trace: &TraceOutput,
) -> Result {
    let part_id = object.section_part_id(section_index, &layout.symbol_db.section_part_ids);
    // Script-assigned debug sections may be Loaded, not LoadedDebugInfo.
    // Their compressed, relocated contents are already assigned to the epilogue.
    if layout
        .compressed_debug_sections
        .get(part_id.output_section_id::<elf::Elf<C>>())
        .is_some()
    {
        return Ok(());
    }
    if layout.args().should_copy_input_relocs() {
        let input_header = object.object.section(section_index)?;
        let input_type = input_header.sh_type(LittleEndian);
        if input_type == object::elf::SHT_RELA || input_type == object::elf::SHT_REL {
            return Ok(());
        }
    }
    if layout.args().only_keep_debug() {
        let primary = layout
            .output_sections
            .primary_output_section(part_id.output_section_id::<elf::Elf<C>>());
        let attrs = &layout
            .output_sections
            .output_info(primary)
            .section_attributes;
        if crate::only_keep_debug::should_hollow_section(attrs.flags.is_alloc(), attrs.ty) {
            return Ok(());
        }
    }
    let skip_payload = layout.skip_incremental_payload(object.file_id);
    let out = write_section_raw::<C, A>(
        object,
        layout,
        section,
        section_index,
        buffers,
        !skip_payload,
    )?;
    // Skip copies of unchanged section bytes, but still emit `.rela.dyn` / `.relr.dyn`
    // entries so TableWriter stays in lockstep with layout. Relocations are applied
    // to a scratch copy of the input; UpdateInPlace keeps the previous output pages.
    let mut scratch;
    let reloc_out: &mut [u8] = if skip_payload && !out.is_empty() {
        scratch = input_section_reloc_scratch::<C, A>(object, layout, section, section_index)?;
        &mut scratch
    } else {
        out
    };

    // We need to reverse the contents and adjust relocations because .ctors/.dtors are executed in
    // reverse order while .init_array/.fini_array are executed in forward order.
    if !layout.args().should_output_partial_object()
        && should_reverse_contents(
            section_index,
            part_id,
            object.object,
            &layout.output_sections,
        )
    {
        return write_section_reversed::<C, A>(
            object,
            layout,
            section_index,
            table_writer,
            trace,
            reloc_out,
        );
    }

    if layout.args().should_output_partial_object() {
        adjust_partial_link_rel_addends::<C, A>(object, reloc_out, section_index)?;
        return Ok(());
    }

    let relocations = object.relocations(section_index)?;
    let result = match relocations {
        elf::RelocationList::Rela(rela) => apply_relocations::<C, A, elf::ElfRela<C>, _>(
            object,
            reloc_out,
            section_index,
            rela.iter().map(|rela| Ok(elf::ElfRela::new(*rela))),
            layout,
            table_writer,
            trace,
        ),
        elf::RelocationList::Rel(rels) => apply_relocations::<C, A, elf::ElfRel<C>, _>(
            object,
            reloc_out,
            section_index,
            rels.iter().copied().map(Ok),
            layout,
            table_writer,
            trace,
        ),
        elf::RelocationList::Crel(crel_iter) => apply_relocations::<C, A, elf::ElfCrel<C>, _>(
            object,
            reloc_out,
            section_index,
            crel_iter.map(|r| r.map(elf::ElfCrel::new)),
            layout,
            table_writer,
            trace,
        ),
    };
    result.with_context(|| {
        format!(
            "Failed to apply relocations in section `{}` of {}",
            object.object.section_display_name(section_index),
            object.input
        )
    })?;
    Ok(())
}

pub(crate) fn write_section_reversed<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    layout: &ElfLayout<'data, C>,
    section_index: object::SectionIndex,
    table_writer: &mut TableWriter<'_, '_, C>,
    trace: &TraceOutput,
    out: &mut [u8],
) -> Result {
    let word_size = C::ADDRESS_SIZE as usize;

    if !out.is_empty() {
        ensure!(
            out.len().is_multiple_of(word_size),
            "Section size is not a multiple of word size"
        );

        let pointers: &mut [elf::Word<C>] = <[elf::Word<C>]>::mut_from_bytes(out).unwrap();
        pointers.reverse();
    }

    // For reversed sections, we need to adjust relocation offsets.
    // The offset transformation is: new_offset = section_size - old_offset - word_size
    let section_size = out.len() as u64;

    let relocations = object.relocations(section_index)?;

    let result = match relocations {
        elf::RelocationList::Rela(rela) => apply_relocations::<C, A, elf::ElfCrel<C>, _>(
            object,
            out,
            section_index,
            rela.iter().map(|r| {
                let mut crel = Crel::from_rela(r, LittleEndian, false);
                crel.r_offset = section_size.saturating_sub(crel.r_offset + word_size as u64);
                Ok(elf::ElfCrel::new(crel))
            }),
            layout,
            table_writer,
            trace,
        ),
        elf::RelocationList::Rel(_) => Ok(()),
        elf::RelocationList::Crel(crel_iter) => apply_relocations::<C, A, elf::ElfCrel<C>, _>(
            object,
            out,
            section_index,
            crel_iter.map(|r| {
                r.map(|mut crel| {
                    crel.r_offset = section_size.saturating_sub(crel.r_offset + word_size as u64);
                    elf::ElfCrel::new(crel)
                })
            }),
            layout,
            table_writer,
            trace,
        ),
    };

    result.with_context(|| {
        format!(
            "Failed to apply relocations in section `{}` of {}",
            object.object.section_display_name(section_index),
            object.input
        )
    })?;

    Ok(())
}

pub(crate) fn write_debug_section<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    layout: &ElfLayout<'data, C>,
    section: Section,
    section_index: object::SectionIndex,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
) -> Result {
    let part_id = object.section_part_id(section_index, &layout.symbol_db.section_part_ids);
    let section_id = part_id.output_section_id::<elf::Elf<C>>();

    if layout.compressed_debug_sections.get(section_id).is_some() {
        // Compressed debug sections are written by the epilogue.
        return Ok(());
    }

    if layout.args().only_keep_debug() {
        let primary = layout
            .output_sections
            .primary_output_section(part_id.output_section_id::<elf::Elf<C>>());
        let attrs = &layout
            .output_sections
            .output_info(primary)
            .section_attributes;
        if crate::only_keep_debug::should_hollow_section(attrs.flags.is_alloc(), attrs.ty) {
            return Ok(());
        }
    }
    let skip_payload = layout.skip_incremental_payload(object.file_id);
    let out = write_section_raw::<C, A>(
        object,
        layout,
        section,
        section_index,
        buffers,
        !skip_payload,
    )?;
    if skip_payload {
        return Ok(());
    }
    let relocations = object.relocations(section_index)?;
    let result = match relocations {
        elf::RelocationList::Rela(rela) => apply_debug_relocations::<C, A, elf::ElfRela<C>, _>(
            object,
            out,
            section_index,
            rela.iter().map(|rela| Ok(elf::ElfRela::new(*rela))),
            layout,
        ),
        elf::RelocationList::Rel(rels) => apply_debug_relocations::<C, A, elf::ElfRel<C>, _>(
            object,
            out,
            section_index,
            rels.iter().copied().map(Ok),
            layout,
        ),
        elf::RelocationList::Crel(crel_iter) => {
            apply_debug_relocations::<C, A, elf::ElfCrel<C>, _>(
                object,
                out,
                section_index,
                crel_iter.map(|r| r.map(elf::ElfCrel::new)),
                layout,
            )
        }
    };
    result.with_context(|| {
        format!(
            "Failed to apply relocations in section `{}` of {}",
            object.object.section_display_name(section_index),
            object.input
        )
    })?;
    Ok(())
}

pub(crate) fn input_section_buffer_split<C: ElfClass>(
    remaining: usize,
    sec: Section,
    part_id: PartId,
    layout: &ElfLayout<C>,
    file_id: elyld_platform::FileId,
) -> (usize, usize) {
    if layout
        .output_sections
        .uses_input_order(part_id.output_section_id::<elf::Elf<C>>())
    {
        let part_layout = layout.section_part_layouts.get(part_id);
        let group_idx = file_id.group();
        let mut group_start = part_layout.mem_offset;
        for group in layout.group_layouts.iter().take(group_idx) {
            group_start += group.mem_sizes.get(part_id);
        }
        let group_file_size = layout.group_layouts[group_idx].file_sizes.get(part_id);
        let written_in_group = group_file_size.saturating_sub(remaining);
        let current_vma = group_start + written_in_group as u64;
        let aligned_vma = sec.alignment.align_up(current_vma);
        let leading_pad = (aligned_vma - current_vma) as usize;
        (leading_pad, leading_pad + sec.size as usize)
    } else {
        (0, sec.capacity(part_id, &layout.output_sections) as usize)
    }
}

/// GNU concatenates `SORT*` inputs in harvest order, aligning each to its
/// `sh_addralign`. Nested name+alignment sorts share the MIN part, so the writer
/// must insert that padding instead of using per-alignment `capacity`.
pub(crate) fn script_sorted_buffer_split<C: ElfClass>(
    remaining: usize,
    sec: Section,
    part_id: PartId,
    layout: &ElfLayout<C>,
) -> (usize, usize) {
    let epilogue_idx = layout.group_layouts.len() - 1;
    let part_layout = layout.section_part_layouts.get(part_id);
    let mut group_start = part_layout.mem_offset;
    for group in layout.group_layouts.iter().take(epilogue_idx) {
        group_start += group.mem_sizes.get(part_id);
    }
    let group_file_size = layout.group_layouts[epilogue_idx].file_sizes.get(part_id);
    let written_in_group = group_file_size.saturating_sub(remaining);
    let current_vma = group_start + written_in_group as u64;
    let aligned_vma = sec.alignment.align_up(current_vma);
    let leading_pad = (aligned_vma - current_vma) as usize;
    (leading_pad, leading_pad + sec.size as usize)
}
