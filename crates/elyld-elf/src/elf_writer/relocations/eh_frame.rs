use super::super::types::{ElfLayout, TableWriter};
use super::{
    RelocationCache, SectionInfo, apply_relocation, display_relocation, maybe_record_reverse_reloc,
};
use crate as elf;
use crate::writable_elf::WritableRela as _;
use crate::{EhFrameHdrEntry, ElfClass, output_section_id};
use elyld_error::error::{Context as _, Result};
use elyld_error::{bail, ensure, error};
use elyld_layout::ObjectLayout;
use elyld_layout::output_section_part_map::OutputSectionPartMap;
use elyld_layout::output_trace::TraceOutput;
use elyld_layout::resolution::SectionSlot;
use elyld_platform::{Arch, ObjectFile, Platform, Relocation, RelocationList as _};
use hashbrown::{HashMap, HashSet};
use linker_utils::relaxation::opt_input_to_output;
use linker_utils::utils::slice_from_all_bytes_mut;
use object::LittleEndian;
use object::read::elf::{SectionHeader as _, Sym as _};
use std::iter;

pub(crate) fn write_eh_frame_data<'data, C: ElfClass, A: Arch<Platform = elf::Elf<C>>>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    eh_frame_section_index: object::SectionIndex,
    buffers: &mut OutputSectionPartMap<&mut [u8]>,
    layout: &ElfLayout<'data, C>,
    sym_index_map: &[Option<u32>],
    table_writer: &mut TableWriter<'_, '_, C>,
    trace: &TraceOutput,
) -> Result {
    if layout.args().only_keep_debug() {
        return Ok(());
    }
    let eh_frame_section = object.object.section(eh_frame_section_index)?;
    let rela_out: Option<&mut [elf::Rela<C>]> = if layout.args().emit_relocs
        && !layout.args().should_output_partial_object
        && let Some(rela_sec_idx) = <elf::Elf<C> as Platform>::relocation_section(
            &object.relocations,
            eh_frame_section_index,
        )
        && object
            .object
            .section(rela_sec_idx)
            .is_ok_and(|h| h.sh_type(LittleEndian) == object::elf::SHT_RELA)
        && let SectionSlot::Loaded(rela_sec) = object.sections[rela_sec_idx.0]
    {
        let part_id = object.section_part_id(rela_sec_idx, &layout.symbol_db.section_part_ids);
        let allocation_size = rela_sec.capacity(part_id, &layout.output_sections) as usize;
        let num_relocs = object
            .relocations(eh_frame_section_index)?
            .num_relocations();
        let num_bytes = num_relocs * C::RELA_ENTRY_SIZE as usize;
        let part_buf = buffers.get_mut(part_id);
        let out_buf = part_buf
            .split_off_mut(..allocation_size)
            .with_context(|| format!("Insufficient buffer for rela section {rela_sec_idx:?}"))?;
        let (out_buf, padding) = out_buf
            .split_at_mut_checked(num_bytes)
            .with_context(|| format!("Insufficient allocation for rela section {rela_sec_idx:?}"))?;
        padding.fill(0);
        Some(slice_from_all_bytes_mut(out_buf))
    } else {
        None
    };

    match object.relocations(eh_frame_section_index)? {
        elf::RelocationList::Rela(relocations) => {
            write_eh_frame_relocations::<C, A, elf::ElfRela<C>>(
                object,
                layout,
                sym_index_map,
                table_writer,
                trace,
                eh_frame_section_index,
                eh_frame_section,
                relocations.iter().copied().map(elf::ElfRela::new),
                rela_out,
            )
        }
        elf::RelocationList::Rel(relocations) => {
            write_eh_frame_relocations::<C, A, elf::ElfRel<C>>(
                object,
                layout,
                sym_index_map,
                table_writer,
                trace,
                eh_frame_section_index,
                eh_frame_section,
                relocations.iter().copied(),
                rela_out,
            )
        }
        elf::RelocationList::Crel(relocations) => {
            write_eh_frame_relocations::<C, A, elf::ElfCrel<C>>(
                object,
                layout,
                sym_index_map,
                table_writer,
                trace,
                eh_frame_section_index,
                eh_frame_section,
                relocations.filter_map(|r| r.ok().map(elf::ElfCrel::new)),
                rela_out,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write_eh_frame_relocations<
    'data,
    C: ElfClass,
    A: Arch<Platform = elf::Elf<C>>,
    R: Relocation<Platform = elf::Elf<C>>,
>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    layout: &ElfLayout<'data, C>,
    sym_index_map: &[Option<u32>],
    table_writer: &mut TableWriter<'_, '_, C>,
    trace: &TraceOutput,
    eh_frame_section_index: object::SectionIndex,
    eh_frame_section: &elf::SectionHeader<C>,
    relocations: impl Iterator<Item = R> + Clone,
    mut rela_out: Option<&mut [elf::Rela<C>]>,
) -> std::result::Result<(), error::Error> {
    let data = object.object.raw_section_data(eh_frame_section)?;
    let section_flags = eh_frame_section.sh_flags(LittleEndian);
    let relocations = elf::ordered_eh_frame_relocations(relocations);
    let live_cies = live_cie_offsets(object, data, relocations.clone())?;
    let mut relocations = relocations.peekable();
    let mut records = elf::EhFrameRecords::new(data);
    let mut output_pos = 0;
    let mut rela_idx = 0;
    let frame_info_ptr_base = table_writer.eh_frame_start_address;
    let eh_frame_hdr_address = layout.mem_address_of_built_in(output_section_id::EH_FRAME_HDR);
    let shared_cies = layout.format_specific.shared_cies.for_file(object.file_id);

    // Map from input offset of each CIE to the output address of the CIE that our FDEs should
    // reference instead.
    let mut cie_addresses: HashMap<u32, u64> = HashMap::new();

    while let Some(record) = records.next()? {
        let input_pos = record.range.start;
        let next_input_pos = record.range.end;
        let next_output_pos = output_pos + record.range.len();
        let mut should_keep = false;
        let mut output_cie_offset = None;

        if record.cie_id == 0 {
            if live_cies.contains(&(input_pos as u32)) {
                let address = table_writer.eh_frame_start_address + output_pos as u64;
                let shared = shared_cies
                    .binary_search_by_key(&(eh_frame_section_index.0, input_pos as u32), |cie| {
                        (cie.eh_frame_section_index.0, cie.input_offset)
                    })
                    .ok()
                    .map(|i| &shared_cies[i]);
                match shared {
                    Some(shared) if !shared.is_written_here => {
                        cie_addresses.insert(input_pos as u32, shared_cie_address(layout, shared));
                    }
                    _ => {
                        if let Some(shared) = shared {
                            let expected = shared_cie_address(layout, shared);
                            ensure!(
                                expected == address,
                                "Internal error: layout put a shared CIE at {expected:#x}, but \
                                 it's being written at {address:#x}"
                            );
                        }
                        cie_addresses.insert(input_pos as u32, address);
                        should_keep = true;
                    }
                }
            }
        } else if let Some(target) =
            kept_fde_target(object, relocations.peek(), input_pos, next_input_pos)?
        {
            should_keep = true;
            let input_cie_pos = input_cie_position(input_pos, record.cie_id)?;

            if let Some(hdr_out) = table_writer.take_eh_frame_hdr_entry() {
                let output_offset_in_section = opt_input_to_output(
                    object.section_relax_deltas.get(target.section_index.0),
                    target.offset_in_section,
                );
                let frame_ptr =
                    (target.section_address + output_offset_in_section) as i64
                        - eh_frame_hdr_address as i64;
                let frame_info_ptr =
                    (frame_info_ptr_base + output_pos as u64) as i64 - eh_frame_hdr_address as i64;
                *hdr_out = EhFrameHdrEntry {
                    frame_ptr: i32::try_from(frame_ptr).context("32 bit overflow in frame_ptr")?,
                    frame_info_ptr: i32::try_from(frame_info_ptr)
                        .context("32 bit overflow when computing frame_info_ptr")?,
                };
            }

            let cie_address = cie_addresses.get(&input_cie_pos).with_context(|| {
                format!("FDE referenced CIE at {input_cie_pos}, but no CIE at that position")
            })?;
            let cie_pointer_address = table_writer.eh_frame_start_address + output_pos as u64 + 4;
            output_cie_offset = Some(
                cie_pointer_address
                    .checked_sub(*cie_address)
                    .and_then(|distance| u32::try_from(distance).ok())
                    .with_context(|| {
                        format!(
                            "CIE at {cie_address:#x} can't be referenced from FDE at \
                             {cie_pointer_address:#x}"
                        )
                    })?,
            );
        }

        if should_keep {
            let entry_out = table_writer.take_eh_frame_data(next_output_pos - output_pos)?;
            entry_out.copy_from_slice(&data[input_pos..next_input_pos]);
            if let Some(output_cie_offset) = output_cie_offset {
                entry_out[4..8].copy_from_slice(&output_cie_offset.to_le_bytes());
            }
            while let Some(rel) = relocations.peek() {
                let rel_offset = rel.offset();
                if rel_offset >= next_input_pos as u64 {
                    break;
                }
                let offset_in_entry = rel_offset - input_pos as u64;
                let section_info = SectionInfo {
                    section_address: output_pos as u64 + table_writer.eh_frame_start_address,
                    alignment: 1,
                    is_writable: false,
                    section_flags,
                    part_id: output_section_id::EH_FRAME.base_part_id::<elf::Elf<C>>(),
                };
                maybe_record_reverse_reloc(layout, object, rel, section_info, offset_in_entry);
                apply_relocation::<C, A, R, _>(
                    object,
                    offset_in_entry,
                    rel,
                    section_info,
                    layout,
                    entry_out,
                    table_writer,
                    trace,
                    &RelocationCache::default(),
                    &iter::empty(),
                    None,
                )
                .with_context(|| {
                    format!(
                        "Failed to apply eh_frame {}",
                        display_relocation::<C, A, R>(object, rel, layout)
                    )
                })?;
                if let Some(rela_out) = &mut rela_out {
                    let out = &mut rela_out[rela_idx];
                    rela_idx += 1;
                    let target_offset = table_writer.eh_frame_start_address
                        + output_pos as u64
                        + (rel_offset - input_pos as u64);
                    write_eh_frame_reloc::<C, R>(
                        object,
                        layout,
                        sym_index_map,
                        rel,
                        target_offset,
                        out,
                    )?;
                }
                relocations.next();
            }
            output_pos = next_output_pos;
        } else {
            while let Some(rel) = relocations.peek() {
                if rel.offset() < next_input_pos as u64 {
                    if let Some(rela_out) = &mut rela_out {
                        let out = &mut rela_out[rela_idx];
                        rela_idx += 1;
                        out.set_offset(table_writer.eh_frame_start_address)?;
                        out.set_addend(0)?;
                        out.set_info(0, object::elf::RelocationType(0))?;
                    }
                    relocations.next();
                } else {
                    break;
                }
            }
        }
    }

    let remaining = records.remaining();
    if !remaining.is_empty() && !elf::is_eh_frame_terminator(remaining) {
        table_writer
            .take_eh_frame_data(remaining.len())?
            .copy_from_slice(remaining);
        output_pos += remaining.len();
    }

    if let Some(rela_out) = &mut rela_out {
        for _ in relocations {
            let out = &mut rela_out[rela_idx];
            rela_idx += 1;
            out.set_offset(table_writer.eh_frame_start_address)?;
            out.set_addend(0)?;
            out.set_info(0, object::elf::RelocationType(0))?;
        }
    }

    table_writer.eh_frame_start_address += output_pos as u64;

    Ok(())
}

fn write_eh_frame_reloc<'data, C: ElfClass, R: Relocation<Platform = elf::Elf<C>>>(
    object: &ObjectLayout<'data, elf::Elf<C>>,
    layout: &ElfLayout<'data, C>,
    sym_index_map: &[Option<u32>],
    rel: &R,
    target_offset: u64,
    out: &mut elf::Rela<C>,
) -> Result {
    let sym = rel.symbol();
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
        .and_then(|s| {
            let sym_entry = object.object.symbol(s).ok()?;
            if sym_entry.st_type() != object::elf::STT_SECTION {
                return None;
            }
            let sec_idx = object.object.symbol_section(sym_entry, s).ok()??;
            let sec_addr = object.section_resolutions[sec_idx.0].address()?;
            let part_id = object.section_part_id(sec_idx, &layout.symbol_db.section_part_ids);
            let output_sec_id = part_id.output_section_id::<elf::Elf<C>>();
            let primary_id = layout.output_sections.primary_output_section(output_sec_id);
            let base_addr = layout.section_layouts.get(primary_id).mem_offset;
            Some(rel.addend() + sec_addr.saturating_sub(base_addr) as i64)
        })
        .unwrap_or_else(|| rel.addend());

    out.set_offset(target_offset)?;
    out.set_addend(addend)?;
    out.set_info(sym_idx, rel.raw_type())?;
    Ok(())
}

struct KeptFdeTarget {
    section_index: object::SectionIndex,
    section_address: u64,
    offset_in_section: u64,
}

fn kept_fde_target<C: ElfClass, R: Relocation<Platform = elf::Elf<C>>>(
    object: &ObjectLayout<'_, elf::Elf<C>>,
    rel: Option<&R>,
    input_pos: usize,
    next_input_pos: usize,
) -> Result<Option<KeptFdeTarget>> {
    let Some(rel) = rel else {
        return Ok(None);
    };
    let rel_offset = rel.offset();
    if rel_offset >= next_input_pos as u64
        || (rel_offset as usize - input_pos) != elf::FDE_PC_BEGIN_OFFSET
    {
        return Ok(None);
    }
    // A relocatable link can leave a relocation without a symbol (or R_NONE) at pc-begin of an FDE
    // for a discarded section. Layout doesn't load such FDEs, so we drop them too.
    let Some(index) = rel.symbol() else {
        return Ok(None);
    };
    let elf_symbol = &object.object.symbol(index)?;
    let Some(section_index) = object.object.symbol_section(elf_symbol, index)? else {
        bail!(".eh_frame pc-begin refers to symbol that's not defined in file");
    };
    let Some(section_address) = object.section_resolutions[section_index.0].address() else {
        return Ok(None);
    };
    if object
        .object
        .section(section_index)?
        .sh_size(LittleEndian)
        .into()
        == 0
    {
        return Ok(None);
    }
    let offset_in_section =
        (Into::<u64>::into(elf_symbol.st_value(LittleEndian)) as i64 + rel.addend()) as u64;
    Ok(Some(KeptFdeTarget {
        section_index,
        section_address,
        offset_in_section,
    }))
}

fn shared_cie_address<C: ElfClass>(layout: &ElfLayout<'_, C>, cie: &elf::SharedCie) -> u64 {
    let location = cie.location;
    layout.group_layouts[location.group_index as usize]
        .format_specific
        .eh_frame_start_address
        + location.offset_in_group
}

fn input_cie_position(input_pos: usize, cie_pointer: u32) -> Result<u32> {
    let cie_pointer_pos = input_pos as u32 + 4;
    cie_pointer_pos.checked_sub(cie_pointer).with_context(|| {
        format!("CIE pointer is {cie_pointer}, but we're at offset {cie_pointer_pos}")
    })
}

fn live_cie_offsets<C: ElfClass, R: Relocation<Platform = elf::Elf<C>>>(
    object: &ObjectLayout<'_, elf::Elf<C>>,
    data: &[u8],
    relocations: impl Iterator<Item = R>,
) -> Result<HashSet<u32>> {
    let mut relocations = relocations.peekable();
    let mut live_cies = HashSet::new();
    let mut records = elf::EhFrameRecords::new(data);

    while let Some(record) = records.next()? {
        let input_pos = record.range.start;
        let next_input_pos = record.range.end;

        if record.cie_id != 0
            && kept_fde_target(object, relocations.peek(), input_pos, next_input_pos)?.is_some()
        {
            live_cies.insert(input_cie_position(input_pos, record.cie_id)?);
        }
        while relocations
            .next_if(|rel| rel.offset() < next_input_pos as u64)
            .is_some()
        {}
    }

    Ok(live_cies)
}
