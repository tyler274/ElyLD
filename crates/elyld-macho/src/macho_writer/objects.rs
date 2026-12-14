use super::{LE, MachOLayout, MachOSymbolTableWriter, write_symbols};
use crate::{MachO, PLT_ENTRY_SIZE, SectionFlags, output_section_id};
use elyld_error::error::{Context, Result};
use elyld_error::{bail, ensure, error};
use elyld_layout::output_section_part_map::OutputSectionPartMap;
use elyld_layout::output_trace::HexU64;
use elyld_layout::resolution::SectionSlot;
use elyld_layout::symbol_db::SymbolId;
use elyld_layout::{ObjectLayout, Resolution, Section, verbose_timing_phase};
use elyld_platform::value_flags::ValueFlags;
use elyld_platform::{Arch, ObjectFile as _, Relaxation as _};
use elyld_util::alignment::MACHO_PAGE_ALIGNMENT;
use linker_utils::bit_misc::BitExtraction;
use linker_utils::elf::{RelocationKind, RelocationSize, get_page_mask};
use object::SymbolIndex;
use object::macho::{
    ARM64_RELOC_TLVP_LOAD_PAGEOFF12, RelocationInfo, S_THREAD_LOCAL_REGULAR,
    S_THREAD_LOCAL_VARIABLES, S_THREAD_LOCAL_ZEROFILL,
};
use std::ops::BitAnd;
use tracing::debug_span;

pub(crate) fn write_plt_entries<A: Arch<Platform = MachO>>(
    layout: &MachOLayout<'_>,
    plt: &mut [u8],
) -> Result {
    let plt_layout = layout.section_layouts.get(output_section_id::PLT_GOT);

    for imported_symbol in &layout.format_specific.imported_symbols {
        let Some(stub_address) = imported_symbol.plt_address else {
            continue;
        };

        let offset = stub_address
            .get()
            .checked_sub(plt_layout.mem_offset)
            .ok_or_else(|| error!("STUB entry address is before __stubs"))?
            as usize;
        let end = offset + PLT_ENTRY_SIZE as usize;

        let got_address = imported_symbol
            .got_address
            .ok_or("PLT entries must have corresponding GOT entries")?
            .get();

        A::write_plt_entry(&mut plt[offset..end], got_address, stub_address.get())?;
    }

    Ok(())
}

fn write_bind_encoding(ordinal: u64, addend: u64, next: u64) -> Result<[u8; 8]> {
    /* DYLD_CHAINED_PTR_64/DYLD_CHAINED_PTR_64_OFFSET format:
    uint64_t dyld_chained_ptr_64_bind:
      ordinal: 24
      addend: 8 // 0 thru 255
      reserved: 19 // all zeros
      next: 12 // 4-byte stride
      bind: 1 // == 1
    */
    ensure!(
        u8::try_from(addend).is_ok(),
        "Bind addend cannot be encoded inline: {addend:#x}"
    );
    let bind = 1u64 << 63;
    let next = next << 51;
    Ok((bind | next | (addend << 24) | ordinal).to_le_bytes())
}

pub(crate) fn write_chained_fixups(layout: &MachOLayout<'_>, out: &mut [u8]) -> Result {
    let mut fixups = layout.format_specific.fixups.iter().peekable();

    for segment in &layout.segment_layouts.segments {
        let segment_addresses =
            segment.sizes.mem_offset..segment.sizes.mem_offset + segment.sizes.mem_size;

        while let Some(fixup) =
            fixups.next_if(|fixup| segment_addresses.contains(&fixup.fixup_address))
        {
            let offset_in_segment = fixup.fixup_address - segment.sizes.mem_offset;
            let file_offset = segment.sizes.file_offset + usize::try_from(offset_in_segment)?;
            let page_index = offset_in_segment / MACHO_PAGE_ALIGNMENT.value();

            let next_fixup = fixups
                .peek()
                .filter(|next| segment_addresses.contains(&next.fixup_address));
            let next_offset_in_segment =
                next_fixup.map(|fixup| fixup.fixup_address - segment.sizes.mem_offset);
            let next = match next_offset_in_segment {
                Some(next_offset) if next_offset / MACHO_PAGE_ALIGNMENT.value() == page_index => {
                    let distance = next_offset - offset_in_segment;
                    // TODO: Support layouts that don't support divisibility by the four byte
                    // chained fixup stride (e.g. manual assembly or packed
                    // structs).
                    ensure!(
                        distance % 4 == 0,
                        "Fixup distances need to be divisible by 4"
                    );
                    distance / 4
                }
                _ => 0,
            };

            // Relocations have already written S + A.
            let addend = match fixup.relocation_base {
                Some(base) => u64::from_le_bytes(out[file_offset..file_offset + 8].try_into()?)
                    .wrapping_sub(base),
                None => 0,
            };
            let encoding = write_bind_encoding(fixup.ordinal, addend, next)?;
            out[file_offset..file_offset + encoding.len()].copy_from_slice(&encoding);
        }
    }

    ensure!(
        fixups.next().is_none(),
        "Fixups are out of bounds for any segment"
    );
    Ok(())
}

pub(crate) fn write_object<'data, A: Arch<Platform = MachO>>(
    object: &ObjectLayout<'data, MachO>,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
    layout: &MachOLayout<'data>,
    symbol_writer: &mut MachOSymbolTableWriter,
) -> Result {
    verbose_timing_phase!("Write object", file_id = object.file_id.as_u32());

    let _span = debug_span!("write_file", filename = %object.input).entered();
    let _file_span = elyld_layout::span_for_file(layout.args(), object.file_id);
    for (i, sec) in object.sections.iter().enumerate() {
        match sec {
            SectionSlot::Loaded(sec) => {
                write_object_section::<A>(object, layout, *sec, object::SectionIndex(i), buffers)?;
            }
            _ => (),
        }
    }

    write_symbols(object, buffers, layout, symbol_writer)?;

    Ok(())
}

pub(crate) fn write_object_section<'data, A: Arch<Platform = MachO>>(
    object_layout: &ObjectLayout<'data, MachO>,
    layout: &MachOLayout<'data>,
    section: Section,
    section_index: object::SectionIndex,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
) -> Result {
    let out = write_section_raw(object_layout, layout, section, section_index, buffers)?;

    let section_address = object_layout.section_resolutions[section_index.0]
        .address()
        .context("Attempted to apply relocations to a section that we didn't load")?;

    let section_flags = object_layout.object.section(section_index)?.flags.get(LE);

    let mut previous = None;
    for rel in object_layout.relocations(section_index)?.relocations {
        let rel_info = rel.info(LE);
        apply_relocation::<A>(
            object_layout,
            section_address,
            section_flags,
            rel_info,
            layout,
            out,
            previous,
        )?;
        previous = Some(rel_info);
    }

    Ok(())
}

#[inline(always)]
pub(crate) fn apply_relocation<'data, A: Arch<Platform = MachO>>(
    object_layout: &ObjectLayout<'data, MachO>,
    section_address: u64,
    section_flags: SectionFlags,
    rel: RelocationInfo,
    layout: &MachOLayout<'data>,
    out: &mut [u8],
    previous_rel: Option<RelocationInfo>,
) -> Result {
    let mut offset_in_section = u64::from(rel.r_address);
    let place = section_address + offset_in_section;

    let _span = tracing::trace_span!(
        "relocation",
        address = place,
        address_hex = %HexU64::new(place)
    )
    .entered();

    let rel_info = A::relocation_from_raw(rel)?;
    if matches!(
        rel_info.kind,
        RelocationKind::MachoAddition | RelocationKind::MachoSubtraction
    ) {
        return Ok(());
    }

    let (resolution, _symbol_index, local_symbol_id) = get_resolution(rel, object_layout, layout)?;
    let flags = layout.flags_for_symbol(local_symbol_id);
    let output_kind = layout.symbol_db.output_kind;

    let relaxation = A::new_relaxation(
        rel,
        out,
        offset_in_section,
        flags,
        output_kind,
        section_flags,
        None,
        resolution.raw_value,
        section_address,
        0,
        None,
    );

    let rel_info = match relaxation.as_ref() {
        Some(relaxation) => {
            relaxation.apply(out, &mut offset_in_section, &mut 0);
            relaxation.rel_info()
        }
        None if rel.r_type == ARM64_RELOC_TLVP_LOAD_PAGEOFF12 => {
            bail!(
                "TLV relocations are currently only supported for locally-defined, strong, and \
                non-interposable symbols in executables"
            )
        }
        None => rel_info,
    };

    let mut addend = 0;
    if let Some(previous_rel) = previous_rel {
        match A::relocation_from_raw(previous_rel)?.kind {
            RelocationKind::MachoAddition => {
                // lld treats the value as signed 24-bit integral type
                addend = u64::from(previous_rel.r_symbolnum).sign_extend(23);
            }
            RelocationKind::MachoSubtraction => {
                let (subtractor, _, _) = get_resolution(previous_rel, object_layout, layout)?;
                addend = subtractor.raw_value.wrapping_neg();
            }
            _ => {}
        }
    }

    if rel_info.implicit_addend {
        let RelocationSize::ByteSize(byte_size @ (4 | 8)) = rel_info.size else {
            bail!(
                "Unexpected relocation size for implicit addend read: {}",
                rel_info.size
            );
        };
        let byte_size = usize::from(byte_size);
        let bytes = out
            .get(offset_in_section as usize..)
            .and_then(|bytes| bytes.get(..byte_size))
            .context("implicit addend read extends beyond section data")?;
        let mut buffer = [0u8; 8];
        buffer[..byte_size].copy_from_slice(bytes);
        addend = addend.wrapping_add(u64::from_le_bytes(buffer));
    }

    let mask = get_page_mask(rel_info.mask);
    let value = match rel_info.kind {
        RelocationKind::Absolute
            if section_flags.typ() == S_THREAD_LOCAL_VARIABLES
                && flags.has_link_time_address()
                && is_tlv_template_referent(layout, local_symbol_id) =>
        {
            resolution
                .raw_value
                .wrapping_add(addend)
                .wrapping_sub(layout.tlv_data_start_address())
        }
        RelocationKind::Absolute => resolution
            .raw_value
            .wrapping_add(addend)
            .bitand(mask.symbol_plus_addend),
        RelocationKind::AbsoluteLowPart => resolution
            .raw_value
            .wrapping_add(addend)
            .bitand(mask.symbol_plus_addend),
        RelocationKind::Relative => resolution
            .raw_value
            .wrapping_add(addend)
            .bitand(mask.symbol_plus_addend)
            .wrapping_sub(place.bitand(mask.place)),
        RelocationKind::GotRelative => resolution
            .raw_value
            .wrapping_add(addend)
            .bitand(mask.symbol_plus_addend)
            .wrapping_sub(place.bitand(mask.place)),
        RelocationKind::Got => resolution
            .raw_value
            .wrapping_add(addend)
            .bitand(mask.symbol_plus_addend),
        _ => todo!(),
    };

    tracing::trace!(
            %flags,
            ?rel_info.kind,
            %rel_info.size,
            value,
            value_hex = %HexU64::new(value),
            addend,
            symbol_name = %layout.symbol_db.symbol_name_for_display(local_symbol_id),
            "relocation applied");

    rel_info
        .write_to_buffer(value, &mut out[offset_in_section as usize..])
        .with_context(|| {
            format!(
                "Failed to apply relocation {} to {}",
                A::rel_type_to_string(rel),
                layout.symbol_debug(local_symbol_id)
            )
        })?;

    Ok(())
}

fn is_tlv_template_referent(layout: &MachOLayout<'_>, symbol_id: SymbolId) -> bool {
    layout
        .symbol_db
        .output_section_id(layout.symbol_db.definition(symbol_id))
        .map(|id| layout.output_sections.primary_output_section(id))
        .is_some_and(|id| {
            matches!(
                layout.output_sections.section_flags(id).typ(),
                S_THREAD_LOCAL_REGULAR | S_THREAD_LOCAL_ZEROFILL
            )
        })
}

pub(crate) fn write_section_raw<'out, 'data>(
    object: &ObjectLayout<'data, MachO>,
    layout: &MachOLayout,
    sec: Section,
    section_index: object::SectionIndex,
    buffers: &'out mut OutputSectionPartMap<&mut [u8]>,
) -> Result<&'out mut [u8]> {
    let part_id = object.section_part_id(section_index, &layout.symbol_db.section_part_ids);
    if layout
        .output_sections
        .has_data_in_file(part_id.output_section_id::<MachO>())
    {
        let section_buffer = buffers.get_mut(part_id);
        let allocation_size = sec.capacity(part_id, &layout.output_sections) as usize;
        if section_buffer.len() < allocation_size {
            bail!(
                "Insufficient space allocated to section `{}`. Tried to take {} bytes, but only {} remain",
                object.object.section_display_name(section_index),
                allocation_size,
                section_buffer.len()
            );
        }
        let out = section_buffer.split_off_mut(..allocation_size).unwrap();
        let object_section = object.object.section(section_index)?;

        let section_size = object.object.section_size(object_section)?;
        let (out, padding) = out.split_at_mut(section_size as usize);
        object.object.copy_section_data(object_section, out)?;
        padding.fill(0);
        Ok(out)
    } else {
        Ok(&mut [])
    }
}

pub(crate) fn get_resolution<'data>(
    rel: RelocationInfo,
    object_layout: &ObjectLayout<'data, MachO>,
    layout: &MachOLayout,
) -> Result<(Resolution<MachO>, SymbolIndex, SymbolId)> {
    let symbol_index = SymbolIndex(rel.r_symbolnum as usize);
    let local_symbol_id = object_layout.symbol_id_range.input_to_id(symbol_index);
    let sym = object_layout.object.symbol(symbol_index)?;
    let section_index = object_layout.object.symbol_section(sym, symbol_index)?;
    let resolution = layout
        .merged_symbol_resolution(local_symbol_id)
        .or_else(|| {
            section_index.and_then(|section_index| {
                let section_address =
                    object_layout.section_resolutions[section_index.0].address()?;
                Some(Resolution {
                    raw_value: section_address,
                    dynamic_symbol_index: None,
                    flags: ValueFlags::empty(),
                    format_specific: Default::default(),
                })
            })
        })
        .with_context(|| {
            format!(
                "Missing resolution for: {}",
                layout.symbol_debug(local_symbol_id)
            )
        })?;
    Ok((resolution, symbol_index, local_symbol_id))
}
