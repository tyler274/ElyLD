use super::{
    ElfLayout, EpilogueOffsets, ProgramHeaderWriter, SymbolTableWriter, TableWriter,
    input_section_buffer_split, populate_file_header, script_sorted_buffer_split,
    write_dynamic_symbol_definitions, write_epilogue_dynamic_entries, write_gnu_hash_tables,
    write_got_plt_syms, write_internal_symbols, write_object_section, write_program_headers,
    write_section_headers, write_symbol_table_entries, write_sysv_hash_table, write_verdef,
};
use crate as elf;
use crate::writable_elf::WritableNoteHeader as _;
use crate::{ElfClass, ElfWord as _, GNU_NOTE_NAME, RiscVAttribute, output_section_id, part_id};
use elyld_args::elf::ElfArgs;
use elyld_error::error::{Context as _, Result};
use elyld_error::{bail, error};
use elyld_layout::output_section_id::{
    OutputOrder, OutputSectionId, OutputSections, SectionOutputInfo,
};
use elyld_layout::output_section_part_map::OutputSectionPartMap;
use elyld_layout::output_trace::TraceOutput;
use elyld_layout::parsing::SymbolLoc;
use elyld_layout::part_id::PartId;
use elyld_layout::resolution::SectionSlot;
use elyld_layout::{
    EpilogueLayout, InternalSymbols, LinkerScriptLayoutState, ObjectLayout, PreludeLayout,
    Resolution, Section, SyntheticSymbolsLayout, timing_phase, verbose_timing_phase,
};
use elyld_platform::output_section_map::OutputSectionMap;
use elyld_platform::value_flags::ValueFlags;
use elyld_platform::{Arch, Args as _, ObjectFile, OutputKind, Platform, SectionFlags as _};
use elyld_util::alignment;
use elyld_util::sharding::ShardKey;
use linker_utils::elf::riscvattr::{
    TAG_RISCV_ARCH, TAG_RISCV_PRIV_SPEC, TAG_RISCV_PRIV_SPEC_MINOR, TAG_RISCV_PRIV_SPEC_REVISION,
    TAG_RISCV_STACK_ALIGN, TAG_RISCV_UNALIGNED_ACCESS, TAG_RISCV_WHOLE_FILE,
};
use linker_utils::elf::{RISCV_ATTRIBUTE_VENDOR_NAME, secnames};
use object::elf::NT_GNU_PROPERTY_TYPE_0;
use object::from_bytes_mut;
use rayon::iter::{IntoParallelRefMutIterator as _, ParallelBridge as _, ParallelIterator as _};
use std::io::{Cursor, Write};
use zerocopy::transmute_mut;

pub(crate) fn write_section_raw<'out, 'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    layout: &ElfLayout<C>,
    sec: Section,
    section_index: object::SectionIndex,
    buffers: &'out mut OutputSectionPartMap<&mut [u8]>,
    copy: bool,
) -> Result<&'out mut [u8]> {
    let part_id = object.section_part_id(section_index, &layout.symbol_db.section_part_ids);
    let primary = layout
        .output_sections
        .primary_output_section(part_id.output_section_id::<elf::Elf<C>>());
    if layout.output_sections.has_data_in_file(primary) {
        let section_buffer = buffers.get_mut(part_id);
        let (leading_pad, allocation_size) = if matches!(
            object.sections.get(section_index.0),
            Some(SectionSlot::Sorted(_))
        ) && sec.alignment
            > layout
                .output_sections
                .part_alignment::<elf::Elf<C>>(part_id)
        {
            script_sorted_buffer_split(section_buffer.len(), sec, part_id, layout)
        } else {
            input_section_buffer_split(section_buffer.len(), sec, part_id, layout, object.file_id)
        };
        if section_buffer.len() < allocation_size {
            bail!(
                "Insufficient space allocated to section `{}`. Tried to take {} bytes, but only {} remain",
                object.object.section_display_name(section_index),
                allocation_size,
                section_buffer.len()
            );
        }
        let out = section_buffer.split_off_mut(..allocation_size).unwrap();
        let (leading, out) = out.split_at_mut(leading_pad);
        let object_section = object.object.section(section_index)?;
        let section_size = object.object.section_size(object_section)? as usize;
        if !copy {
            let n = section_size.min(out.len());
            return Ok(&mut out[..n]);
        }
        let section_info = layout
            .output_sections
            .output_info(part_id.output_section_id::<elf::Elf<C>>());
        fill_section_padding::<C, A>(leading, section_info);
        copy_input_section_data::<C, A>(object, layout, sec, section_index, part_id, out)
    } else {
        Ok(&mut [])
    }
}

/// Copy an input section into `out` the same way a full write does, including relaxation
/// compaction. Used when applying relocations to a scratch buffer during an incremental skip.
pub(crate) fn copy_input_section_data<'out, 'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    layout: &ElfLayout<C>,
    sec: Section,
    section_index: object::SectionIndex,
    part_id: PartId,
    out: &'out mut [u8],
) -> Result<&'out mut [u8]> {
    let object_section = object.object.section(section_index)?;
    let relax_deltas = object.section_relax_deltas.get(section_index.0);
    let section_info = layout
        .output_sections
        .output_info(part_id.output_section_id::<elf::Elf<C>>());
    match relax_deltas {
        None => {
            let section_size = object.object.section_size(object_section)?;
            let (out, padding) = out.split_at_mut(section_size as usize);
            object.object.copy_section_data(object_section, out)?;
            fill_section_padding::<C, A>(padding, section_info);
            Ok(out)
        }
        Some(deltas) => {
            let input_data = object.object.raw_section_data(object_section)?;
            let effective_size = sec.size as usize;

            let mut input_pos: usize = 0;
            let mut output_pos: usize = 0;

            for delta in deltas.deltas() {
                let skip_start = delta.input_offset as usize;
                let copy_len = skip_start - input_pos;
                if copy_len > 0 {
                    out[output_pos..output_pos + copy_len]
                        .copy_from_slice(&input_data[input_pos..skip_start]);
                    output_pos += copy_len;
                }
                input_pos = skip_start + delta.bytes_deleted as usize;
            }

            let remaining = input_data.len() - input_pos;
            if remaining > 0 {
                out[output_pos..output_pos + remaining].copy_from_slice(&input_data[input_pos..]);
                output_pos += remaining;
            }
            fill_section_padding::<C, A>(&mut out[output_pos..], section_info);

            Ok(&mut out[..effective_size])
        }
    }
}

/// Input-section bytes for relocation application without writing the output mapping.
pub(crate) fn input_section_reloc_scratch<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    layout: &ElfLayout<C>,
    sec: Section,
    section_index: object::SectionIndex,
) -> Result<Vec<u8>> {
    let part_id = object.section_part_id(section_index, &layout.symbol_db.section_part_ids);
    let object_section = object.object.section(section_index)?;
    let len = if object.section_relax_deltas.get(section_index.0).is_some() {
        sec.size as usize
    } else {
        object.object.section_size(object_section)? as usize
    };
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; len];
    copy_input_section_data::<C, A>(object, layout, sec, section_index, part_id, &mut buf)?;
    Ok(buf)
}

pub(crate) fn write_prelude<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    prelude: &PreludeLayout<elf::Elf<C>>,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
    table_writer: &mut TableWriter<'_, '_, C>,
    layout: &ElfLayout<'data, C>,
    sym_index_map: &[Option<u32>],
) -> Result {
    let gdb_buf = buffers.take(part_id::GDB_INDEX);
    let (a, b) = rayon::join(
        || {
            if let Some(scan) = &layout.gdb_index_data {
                timing_phase!("Write GDB index");
                crate::gdb_index::write_gdb_index(gdb_buf, layout, scan)
            } else {
                Ok(())
            }
        },
        || {
            write_prelude_except_gdb_index::<C, A>(
                prelude,
                buffers,
                table_writer,
                layout,
                sym_index_map,
            )
        },
    );
    a.and(b)
}

pub(crate) fn write_prelude_except_gdb_index<
    'data,
    C: ElfClass,
    A: Arch<Platform = elf::Elf<C>>,
>(
    prelude: &PreludeLayout<elf::Elf<C>>,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
    table_writer: &mut TableWriter<'_, '_, C>,
    layout: &ElfLayout<'data, C>,
    sym_index_map: &[Option<u32>],
) -> Result {
    verbose_timing_phase!("Write prelude");

    let header: &mut elf::FileHeader<C> =
        from_bytes_mut(buffers.get_mut(elyld_layout::part_id::FILE_HEADER))
            .map_err(|_| error!("Invalid file header allocation"))?
            .0;
    populate_file_header::<C, A>(layout, &prelude.header_info, header)?;

    let mut program_headers =
        ProgramHeaderWriter::<C>::new(buffers.get_mut(part_id::PROGRAM_HEADERS));
    write_program_headers(&mut program_headers, layout)?;
    elyld_error::ensure!(
        program_headers.headers.is_empty(),
        "Unconsumed program header slots: {} remaining",
        program_headers.headers.len()
    );

    write_section_headers(
        std::mem::take(buffers.get_mut(part_id::SECTION_HEADERS)),
        std::mem::take(buffers.get_mut(part_id::SHSTRTAB)),
        layout,
        sym_index_map,
    )?;

    // Symbol and string index zero must be reserved before emitting any GOT/PLT names.
    if !layout.args().should_strip_all() {
        write_symbol_table_entries(prelude, &mut table_writer.debug_symbol_writer, layout)?;
    }

    if !layout.args().only_keep_debug() {
        write_plt_got_entries::<C, A>(prelude, layout, table_writer)?;
    } else if layout.args().should_emit_got_plt_syms() {
        write_internal_symbols_plt_got_entries::<C, A>(
            &prelude.internal_symbols,
            table_writer,
            layout,
        )?;
    }

    if layout.args().should_write_eh_frame_hdr
        && !layout.args().only_keep_debug()
        && layout
            .section_layouts
            .get(output_section_id::EH_FRAME_HDR)
            .mem_size
            > 0
    {
        write_eh_frame_hdr(table_writer, layout)?;
    }

    write_merged_strings(prelude, buffers, layout);

    if !layout.args().only_keep_debug() {
        write_interp(prelude, buffers);
    }

    // If we're emitting symbol versions, we should have only one - symbol 0 - the undefined
    // symbol. It needs to be set as local.
    if layout.gnu_version_enabled() && !layout.args().only_keep_debug() {
        table_writer
            .version_writer
            .set_next_symbol_version(object::elf::VER_NDX_GLOBAL)?;
    }

    // Define the null dynamic symbol. A `/DISCARD/` of `.dynsym` allocates none.
    if layout.symbol_db.output_kind.needs_dynsym()
        && !layout.symbol_db.discard_dynamic_sections
        && !layout.args().only_keep_debug()
    {
        table_writer.dynsym_writer.undefined_symbol(false, &[])?;
    }

    Ok(())
}

pub(crate) fn write_interp<C: ElfClass>(
    prelude: &PreludeLayout<elf::Elf<C>>,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
) {
    if let Some(dynamic_linker) = prelude.dynamic_linker.as_ref() {
        buffers
            .get_mut(part_id::INTERP)
            .copy_from_slice(dynamic_linker.as_bytes_with_nul());
    }
}

pub(crate) fn write_merged_strings<C: ElfClass>(
    prelude: &PreludeLayout<elf::Elf<C>>,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
    layout: &ElfLayout<C>,
) {
    layout.merged_strings.for_each(|section_id, merged| {
        let primary = layout.output_sections.primary_output_section(section_id);
        let attrs = &layout
            .output_sections
            .output_info(primary)
            .section_attributes;
        if layout.args().only_keep_debug()
            && crate::only_keep_debug::should_hollow_section(attrs.flags.is_alloc(), attrs.ty)
        {
            return;
        }
        if !merged.is_empty() {
            let buffer = buffers.get_mut(
                section_id.part_id_with_alignment::<elf::Elf<C>>(elyld_util::alignment::MIN),
            );

            write_merged_strings_to_buffer(merged, buffer);
        }
    });

    if layout.args().should_write_linker_identity {
        // Write linker identity into .comment section.
        let comment_buffer = buffers.get_mut(
            output_section_id::COMMENT.part_id_with_alignment::<elf::Elf<C>>(alignment::MIN),
        );
        comment_buffer
            .split_off_mut(..prelude.identity.len())
            .unwrap()
            .copy_from_slice(prelude.identity.as_bytes());
    }
}

pub(crate) fn write_merged_strings_to_buffer(
    merged: &elyld_layout::string_merging::MergedStringsSection,
    buffer: &mut &mut [u8],
) {
    let leading = merged.leading_pad();
    if leading > 0 {
        buffer.split_off_mut(..leading).unwrap().fill(0);
    }
    merged
        .buckets
        .iter()
        .map(|b| (b, buffer.split_off_mut(..b.len()).unwrap()))
        .par_bridge()
        .for_each(|(bucket, buffer)| {
            bucket.write_to(buffer);
        });
}

pub(crate) fn write_plt_got_entries<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    prelude: &PreludeLayout<elf::Elf<C>>,
    layout: &ElfLayout<'data, C>,
    table_writer: &mut TableWriter<'_, '_, C>,
) -> Result {
    for index in 0..prelude.format_specific.got_plt_header_entries {
        let value = if index == 0 && A::GOT_PLT_HEADER_ENTRY_0_IS_DYNAMIC {
            layout
                .section_layouts
                .get(output_section_id::DYNAMIC)
                .mem_offset
        } else {
            0
        };
        *table_writer.take_next_got_entry()? = elf::Word::<C>::from_u64(value)?;
    }

    // Write a pair of GOT entries for use by any TLSLD or TLSGD relocations.
    if let Some(got_address) = prelude.format_specific.tlsld_got_entry {
        let mut raw_value = 0;

        if layout.symbol_db.output_kind.is_executable() {
            table_writer.process_resolution::<A>(
                Some(layout),
                layout.args(),
                &Resolution {
                    raw_value: crate::CURRENT_EXE_TLS_MOD,
                    dynamic_symbol_index: None,
                    format_specific: crate::ResolutionExt {
                        got_address: Some(got_address),
                        plt_address: None,
                    },
                    flags: ValueFlags::GOT | ValueFlags::ABSOLUTE,
                },
            )?;

            // The second TLSLD slot depends on the architecture's TLS convention.
            raw_value = A::executable_tlsld_offset(layout);
        } else {
            *table_writer.take_next_got_entry()? = elf::Word::<C>::from_u64(0)?;
            table_writer.write_dtpmod_relocation::<A>(got_address.get(), 0)?;
        }

        table_writer.process_resolution::<A>(
            Some(layout),
            layout.args(),
            &Resolution {
                raw_value,
                dynamic_symbol_index: None,
                format_specific: crate::ResolutionExt {
                    got_address: Some(got_address.saturating_add(C::GOT_ENTRY_SIZE)),
                    plt_address: None,
                },
                flags: ValueFlags::GOT | ValueFlags::ABSOLUTE,
            },
        )?;
    }

    write_internal_symbols_plt_got_entries::<C, A>(
        &prelude.internal_symbols,
        table_writer,
        layout,
    )?;
    Ok(())
}

pub(crate) fn write_linker_script_state<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    script: &LinkerScriptLayoutState<elf::Elf<C>>,
    table_writer: &mut TableWriter<'_, '_, C>,
    layout: &ElfLayout<'data, C>,
) -> Result {
    verbose_timing_phase!("Write linker script state");

    write_internal_symbols(
        &script.internal_symbols,
        layout,
        &mut table_writer.debug_symbol_writer,
    )?;

    write_internal_symbols_plt_got_entries::<C, A>(&script.internal_symbols, table_writer, layout)?;

    Ok(())
}

pub(crate) fn write_synthetic_symbols<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    syn: &SyntheticSymbolsLayout<elf::Elf<C>>,
    table_writer: &mut TableWriter<'_, '_, C>,
    layout: &ElfLayout<'data, C>,
) -> Result {
    verbose_timing_phase!("Write synthetic symbols");

    write_internal_symbols_plt_got_entries::<C, A>(&syn.internal_symbols, table_writer, layout)?;

    if !layout.args().should_strip_all() {
        write_internal_symbols(
            &syn.internal_symbols,
            layout,
            &mut table_writer.debug_symbol_writer,
        )?;
    }

    Ok(())
}

pub(crate) fn write_epilogue<C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    epilogue: &EpilogueLayout<elf::Elf<C>>,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
    table_writer: &mut TableWriter<'_, '_, C>,
    layout: &ElfLayout<C>,
    trace: &TraceOutput,
) -> Result {
    verbose_timing_phase!("Write epilogue");

    let mut epilogue_offsets = EpilogueOffsets::default();

    // Symbol names land in .dynstr before DT_RUNPATH / DT_SONAME. Those tags reuse an identical
    // C string when one already exists; patchelf treats a second copy as private and taints it.

    let got_relr_layout = layout.section_part_layouts.get(part_id::GOT_RELR);
    let got_relr_n = got_relr_layout.mem_size / C::GOT_ENTRY_SIZE;
    if got_relr_n > 0 && !layout.args().only_keep_debug() {
        table_writer.write_got_relr_bitmap(got_relr_n, got_relr_layout.mem_offset)?;
    }
    if !layout.args().only_keep_debug() {
        write_sysv_hash_table(layout, epilogue, buffers)?;
        write_gnu_hash_tables(layout, epilogue, buffers)?;
        write_dynamic_symbol_definitions::<C, A>(table_writer, layout)?;
    }

    if layout.symbol_db.output_kind.needs_dynamic()
        && !layout.symbol_db.discard_dynamic_sections
        && !layout.args().only_keep_debug()
    {
        write_epilogue_dynamic_entries(layout, table_writer, &mut epilogue_offsets)?;
    }

    if !layout.format_specific.gnu_property_notes.is_empty() {
        write_gnu_property_notes(layout, buffers)?;
    }
    if layout.format_specific.riscv_attributes.section_size != 0 {
        write_riscv_attributes(layout, buffers)?;
    }

    if let Some(verdefs) = &epilogue.format_specific.verdefs
        && !layout.args().only_keep_debug()
    {
        write_verdef(
            verdefs,
            table_writer,
            layout.args().soname.as_ref().map(|s| s.as_bytes()),
            &epilogue_offsets,
        )?;
    }
    if epilogue.format_specific.needs_eh_frame_terminator && !layout.args().only_keep_debug() {
        table_writer.write_eh_frame_terminator();
    }

    // The actual build-id will be filled in later once all writing has completed. It's important
    // that we fill it with zeros now however, since if we're overwriting an existing file, there
    // might be other data there and we don't zero it, then the build ID will be hashing that data.
    if let Some(dest_part) = layout.output_sections.gnu_build_id_dest_part() {
        let build_id_buffer = buffers.get_mut(dest_part);
        let note_size = epilogue
            .format_specific
            .gnu_build_id_note_section_size::<C>()
            .unwrap_or(0) as usize;
        let len = build_id_buffer.len();
        if note_size > 0 && len >= note_size {
            build_id_buffer[len - note_size..].fill(0);
        } else {
            build_id_buffer.fill(0);
        }
    }

    for sorted_section in &layout.script_sorted_sections {
        let elyld_layout::FileLayout::Object(object) = layout.file_layout(sorted_section.file_id)
        else {
            unreachable!();
        };

        if let SectionSlot::Sorted(sec) = &object.sections[sorted_section.section_index.0] {
            if sec.is_debug_info {
                super::objects::write_debug_section::<C, A>(
                    object,
                    layout,
                    sec.section,
                    sorted_section.section_index,
                    buffers,
                )?;
                continue;
            }

            table_writer.reset_relr_run();

            write_object_section::<C, A>(
                object,
                layout,
                sec.section,
                sorted_section.section_index,
                buffers,
                table_writer,
                trace,
            )?;
        }
    }

    write_compressed_debug_sections(layout, buffers);
    Ok(())
}

pub(crate) fn write_compressed_debug_sections<C: ElfClass>(
    layout: &ElfLayout<C>,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
) {
    verbose_timing_phase!("Write compressed debug sections");

    let mut work = Vec::new();

    for (section_id, _section_info) in layout.output_sections.ids_with_info() {
        if let Some(compressed_section) = layout.compressed_debug_sections.get(section_id) {
            let part_id = section_id.part_id_with_alignment::<elf::Elf<C>>(alignment::MIN);
            let buffer = buffers.get_mut(part_id);
            for chunk in &compressed_section.compressed_chunks {
                let out = buffer.split_off_mut(..chunk.len()).unwrap();
                work.push((out, chunk));
            }
        }
    }

    work.par_iter_mut().for_each(|(out, chunk)| {
        verbose_timing_phase!("Copy compressed chunk");
        out.copy_from_slice(chunk);
    });
}

pub(crate) fn write_gnu_property_notes<C: ElfClass>(
    layout: &ElfLayout<C>,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
) -> Result {
    let (note_header, mut rest) =
        from_bytes_mut::<elf::NoteHeader<C>>(buffers.get_mut(part_id::NOTE_GNU_PROPERTY))
            .map_err(|_| error!("Insufficient .note.gnu.property allocation"))?;
    note_header.set_name_size(GNU_NOTE_NAME.len() as u32);
    note_header.set_descriptor_size(
        (layout
            .format_specific
            .gnu_property_notes
            .iter()
            .map(crate::GnuProperty::entry_size::<C>)
            .sum::<u64>())
        .try_into()
        .context(".note.gnu.property descriptor overflowed 32 bits")?,
    );
    note_header.set_type(NT_GNU_PROPERTY_TYPE_0);

    let name_out = rest.split_off_mut(..GNU_NOTE_NAME.len()).unwrap();
    name_out.copy_from_slice(GNU_NOTE_NAME);

    for note in &layout.format_specific.gnu_property_notes {
        let entry = rest
            .split_off_mut(..note.entry_size::<C>() as usize)
            .unwrap();
        entry.fill(0);
        entry[..4].copy_from_slice(&note.ptype.0.to_le_bytes());
        match note.data {
            crate::GnuPropertyData::U32(data) => {
                entry[4..8].copy_from_slice(&4u32.to_le_bytes());
                entry[8..12].copy_from_slice(&data.to_le_bytes());
            }
            crate::GnuPropertyData::AArch64PAuth(pauth) => {
                entry[4..8].copy_from_slice(&16u32.to_le_bytes());
                entry[8..16].copy_from_slice(&pauth.platform.to_le_bytes());
                entry[16..24].copy_from_slice(&pauth.version.to_le_bytes());
            }
        }
    }

    elyld_error::ensure!(
        rest.is_empty(),
        "Unconsumed .note.gnu.property bytes: {} remaining",
        rest.len()
    );
    Ok(())
}

pub(crate) fn write_riscv_attributes<C: ElfClass>(
    layout: &ElfLayout<C>,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
) -> Result {
    let buf = &mut **buffers.get_mut(part_id::RISCV_ATTRIBUTES);
    let buf_len = buf.len();
    let mut writer = Cursor::new(buf);
    writer.write_all(b"A")?;

    let riscv_attributes_length = layout.format_specific.riscv_attributes.section_size as u32;

    writer.write_all((riscv_attributes_length - 1).to_le_bytes().as_slice())?;
    writer.write_all(RISCV_ATTRIBUTE_VENDOR_NAME.as_bytes())?;
    writer.write_all(b"\0")?;
    leb128::write::unsigned(&mut writer, TAG_RISCV_WHOLE_FILE)?;
    writer.write_all(
        (riscv_attributes_length - 1 - 4 - RISCV_ATTRIBUTE_VENDOR_NAME.len() as u32 - 1)
            .to_le_bytes()
            .as_slice(),
    )?;
    for tag in &layout.format_specific.riscv_attributes.attributes {
        match tag {
            &RiscVAttribute::StackAlign(align) => {
                leb128::write::unsigned(&mut writer, TAG_RISCV_STACK_ALIGN)?;
                leb128::write::unsigned(&mut writer, align)?;
            }
            RiscVAttribute::Arch(arch) => {
                leb128::write::unsigned(&mut writer, TAG_RISCV_ARCH)?;
                writer.write_all(arch.to_attribute_string().as_bytes())?;
                writer.write_all(b"\0")?;
            }
            &RiscVAttribute::UnalignedAccess(access) => {
                leb128::write::unsigned(&mut writer, TAG_RISCV_UNALIGNED_ACCESS)?;
                leb128::write::unsigned(&mut writer, u64::from(access))?;
            }
            &RiscVAttribute::PrivilegedSpecMajor(version) => {
                leb128::write::unsigned(&mut writer, TAG_RISCV_PRIV_SPEC)?;
                leb128::write::unsigned(&mut writer, version)?;
            }
            &RiscVAttribute::PrivilegedSpecMinor(version) => {
                leb128::write::unsigned(&mut writer, TAG_RISCV_PRIV_SPEC_MINOR)?;
                leb128::write::unsigned(&mut writer, version)?;
            }
            &RiscVAttribute::PrivilegedSpecRevision(version) => {
                leb128::write::unsigned(&mut writer, TAG_RISCV_PRIV_SPEC_REVISION)?;
                leb128::write::unsigned(&mut writer, version)?;
            }
        }
    }

    elyld_error::ensure!(
        writer.position() as usize == buf_len,
        "Unconsumed .riscv.attributes bytes: wrote {} of {} bytes",
        writer.position(),
        buf_len
    );
    Ok(())
}

pub(crate) fn write_eh_frame_hdr<C: ElfClass>(
    table_writer: &mut TableWriter<'_, '_, C>,
    layout: &ElfLayout<C>,
) -> Result {
    let header = table_writer.take_eh_frame_hdr();
    header.version = 1;

    header.table_encoding = (gimli::DW_EH_PE_sdata4 | gimli::DW_EH_PE_datarel).0;
    header.frame_pointer_encoding = (gimli::DW_EH_PE_sdata4 | gimli::DW_EH_PE_pcrel).0;
    header.frame_pointer = eh_frame_ptr(layout)?;

    header.count_encoding = (gimli::DW_EH_PE_udata4 | gimli::DW_EH_PE_absptr).0;
    header.entry_count = eh_frame_hdr_entry_count(layout)?;

    Ok(())
}

pub(crate) fn eh_frame_hdr_entry_count<C: ElfClass>(layout: &ElfLayout<C>) -> Result<u32> {
    let hdr_sec = layout.section_layouts.get(output_section_id::EH_FRAME_HDR);

    let size = if layout.symbol_db.incremental {
        layout
            .group_layouts
            .iter()
            .map(|group| group.mem_sizes.get(part_id::EH_FRAME_HDR))
            .sum()
    } else {
        hdr_sec.mem_size
    };

    u32::try_from(
        (size - size_of::<elf::EhFrameHdr>() as u64) / size_of::<elf::EhFrameHdrEntry>() as u64,
    )
    .context(".eh_frame_hdr entries overflowed 32 bits")
}

/// Returns the address of .eh_frame relative to the location in .eh_frame_hdr where the frame
/// pointer is stored.
pub(crate) fn eh_frame_ptr<C: ElfClass>(layout: &ElfLayout<C>) -> Result<i32> {
    let eh_frame_address = layout.mem_address_of_built_in(output_section_id::EH_FRAME) as i64;
    let frame_pointer_address = layout.mem_address_of_built_in(output_section_id::EH_FRAME_HDR)
        as i64
        + elf::FRAME_POINTER_FIELD_OFFSET as i64;
    // DW_EH_PE_sdata4 | DW_EH_PE_pcrel. A script that only names `.text` leaves
    // these as orphans, and `.eh_frame` can land before `.eh_frame_hdr`.
    i32::try_from(eh_frame_address - frame_pointer_address)
        .context(".eh_frame more than 2GB away from .eh_frame_hdr")
}

pub(crate) fn write_internal_symbols_plt_got_entries<
    'data,
    C: ElfClass,
    A: Arch<Platform = elf::Elf<C>>,
>(
    internal_symbols: &InternalSymbols<elf::Elf<C>>,
    table_writer: &mut TableWriter<'_, '_, C>,
    layout: &ElfLayout<'data, C>,
) -> Result {
    for i in 0..internal_symbols.symbol_definitions.len() {
        let symbol_id = internal_symbols.start_symbol_id.add_usize(i);
        if !layout.symbol_db.is_canonical(symbol_id) {
            continue;
        }
        if let Some(res) = layout.local_symbol_resolution(symbol_id) {
            table_writer
                .process_resolution::<A>(Some(layout), layout.args(), res)
                .with_context(|| {
                    format!("Failed to process `{}`", layout.symbol_debug(symbol_id))
                })?;
        }

        if layout.args().should_emit_got_plt_syms() {
            write_got_plt_syms(layout, &mut table_writer.debug_symbol_writer, symbol_id)?;
        }
    }
    Ok(())
}

pub(crate) fn verify_resolution_allocation<C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    output_sections: &OutputSections<elf::Elf<C>>,
    output_order: &OutputOrder,
    output_kind: OutputKind,
    mem_sizes: &OutputSectionPartMap<u64>,
    resolution: &Resolution<elf::Elf<C>>,
    args: &ElfArgs,
) -> Result {
    // Allocate however much space was requested.

    let mut total_bytes_allocated = 0;
    elyld_layout::output_section_part_map::output_order_map(
        mem_sizes,
        output_order,
        output_sections,
        |_part_id, alignment, &size| {
            total_bytes_allocated = alignment.align_up(total_bytes_allocated) + size;
        },
    );
    total_bytes_allocated = elyld_util::alignment::USIZE.align_up(total_bytes_allocated);
    let mut all_mem = vec![0_u64; total_bytes_allocated as usize / size_of::<u64>()];
    let mut all_mem: &mut [u8] = transmute_mut!(all_mem.as_mut_slice());
    let mut offset = 0;
    let mut buffers = elyld_layout::output_section_part_map::output_order_map(
        mem_sizes,
        output_order,
        output_sections,
        |_part_id, alignment, &size| {
            let aligned_offset = alignment.align_up(offset);
            all_mem
                .split_off_mut(..(aligned_offset - offset) as usize)
                .unwrap();
            offset = aligned_offset + size;
            all_mem.split_off_mut(..size as usize).unwrap()
        },
    );

    let dynsym_writer = SymbolTableWriter::<C>::new_dynamic(0, &mut buffers, output_sections);
    let debug_symbol_writer = SymbolTableWriter::<C>::new(0, &mut buffers, output_sections, None)?;
    let mut table_writer = TableWriter::<C>::new(
        output_kind,
        0..100,
        &mut buffers,
        dynsym_writer,
        debug_symbol_writer,
        0,
        args.is_relr_enabled(),
        elf::PLT_ENTRY_SIZE as usize,
    );
    table_writer.process_resolution::<A>(None, args, resolution)?;
    table_writer.validate_empty(mem_sizes)
}

/// Returns whether to reverse the contents of a section. This is true for .ctors/.dtors sections.
pub(crate) fn should_reverse_contents<C: ElfClass>(
    section_index: object::SectionIndex,
    part_id: PartId,
    file: &elf::File<'_, C>,
    output_sections: &OutputSections<elf::Elf<C>>,
) -> bool {
    // Getting the section name is expensive, so we only do it when the output section is
    // .init_array / .fini_array.
    let section_id =
        output_sections.primary_output_section(part_id.output_section_id::<elf::Elf<C>>());
    if section_id != output_section_id::INIT_ARRAY && section_id != output_section_id::FINI_ARRAY {
        return false;
    }

    file.section_name(section_index).is_ok_and(|section_name| {
        // .ctors and .dtors sections need their contents reversed when merged into
        // .init_array/.fini_array
        section_name.starts_with(secnames::CTORS_SECTION_NAME)
            || section_name.starts_with(secnames::DTORS_SECTION_NAME)
    })
}

pub(crate) fn link_ids<C: ElfClass>(section_id: OutputSectionId) -> &'static [OutputSectionId] {
    elf::Elf::<C>::built_in_section_details()
        .get(section_id.as_usize())
        .map(|def| def.link)
        .unwrap_or_default()
}

pub(crate) fn fill_section_padding<C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    padding: &mut [u8],
    section_info: &SectionOutputInfo<elf::Elf<C>>,
) {
    if let Some(pattern) = section_info.fill {
        let chunks = padding.chunks_mut(4);
        for chunk in chunks {
            let len = chunk.len();
            chunk.copy_from_slice(&pattern[..len]);
        }
    } else {
        A::fill_section_padding(padding, section_info.section_attributes.flags);
    }
}

pub(crate) fn write_script_output_data<C: ElfClass>(
    layout: &ElfLayout<C>,
    section_buffers: &mut OutputSectionMap<&mut [u8]>,
) -> Result {
    if layout.output_sections.script_output_data.is_empty() {
        return Ok(());
    }

    let sizeof_headers = crate::program_headers_size::<C>(&layout.prelude().header_info)
        + u64::from(C::FILE_HEADER_SIZE);
    let empty_regions = hashbrown::HashMap::new();

    for data in &layout.output_sections.script_output_data {
        let end = layout
            .resolved_location_counters
            .get(data.location_counter_index)
            .and_then(|lc| lc.section_offset)
            .unwrap_or(u64::from(data.width)) as usize;
        let offset = end.saturating_sub(usize::from(data.width));
        let value = elyld_layout::expression_eval::evaluate_expression(
            &data.value,
            &SymbolLoc::None,
            None,
            &layout.section_layouts,
            &layout.output_sections,
            &empty_regions,
            &layout.symbol_db,
            sizeof_headers,
            &layout.resolved_location_counters,
            &OutputSectionPartMap::default(),
            &mut |name| {
                let Some(symbol_id) = layout.symbol_db.get_unversioned(
                    &elyld_layout::symbol::UnversionedSymbolName::prehashed(name),
                ) else {
                    elyld_error::bail!(
                        "undefined symbol `{}` in linker script BYTE/SHORT/LONG/QUAD",
                        String::from_utf8_lossy(name)
                    );
                };
                let canonical = layout.symbol_db.definition(symbol_id);
                layout
                    .symbol_resolutions
                    .get(canonical)
                    .map(|r| elyld_layout::expression_eval::SymbolValue::Absolute(r.raw_value))
                    .with_context(|| {
                        format!(
                            "unresolved symbol `{}` in linker script BYTE/SHORT/LONG/QUAD",
                            String::from_utf8_lossy(name)
                        )
                    })
            },
        )?;
        let buf = section_buffers.get_mut(data.section_id);
        let end = offset + usize::from(data.width);
        if end > buf.len() {
            bail!(
                "BYTE/SHORT/LONG/QUAD at offset {offset} does not fit in section {}",
                layout.output_sections.display_name(data.section_id)
            );
        }
        let bytes = value.to_le_bytes();
        buf[offset..end].copy_from_slice(&bytes[..usize::from(data.width)]);
    }
    Ok(())
}
