use super::super::types::{ElfLayout, TableWriter};
use super::{
    RelocationCache, SectionInfo, callee_st_other, get_pair_subtraction_relocation_value,
    get_resolution, maybe_get_thunk_for_relocation, write_absolute_relocation,
};
use crate as elf;
use crate::ElfClass;
use elyld_error::error::{Context as _, Result};
use elyld_error::{bail, ensure};
use elyld_layout::ObjectLayout;
use elyld_layout::output_trace::{HexU64, TraceOutput};
use elyld_platform::{
    Arch, OutputKind, PreviousRelocationInfo, Relaxation as _, Relocation, SectionFlags as _,
};
use linker_utils::elf::{Bias, RelocationKind, get_page_mask};
use linker_utils::loongarch64::highest_relocation_with_bias;
use linker_utils::relaxation::{RelocationModifier, SectionRelaxDeltas, opt_input_to_output};
use std::ops::BitAnd;

/// Applies the relocation `rel` at `offset_in_section`, where the section bytes are `out`. See "ELF
/// Handling For Thread-Local Storage" for details about some of the TLS-related relocations and
/// transformations that are applied.
#[inline(always)]
pub(crate) fn apply_relocation<
    'data,
    C: ElfClass,
    A: Arch<Platform = elf::Elf<C>>,
    R: Relocation<Platform = elf::Elf<C>>,
    I: Iterator<Item = object::Result<R>> + Clone,
>(
    object_layout: &ObjectLayout<'data, elf::Elf<C>>,
    mut offset_in_section: u64,
    rel: &R,
    section_info: SectionInfo<linker_utils::elf::SectionFlags>,
    layout: &ElfLayout<'data, C>,
    out: &mut [u8],
    table_writer: &mut TableWriter<'_, '_, C>,
    trace: &TraceOutput,
    relocation_cache: &RelocationCache<R>,
    relocation_iterator: &I,
    relax_deltas: Option<&SectionRelaxDeltas>,
) -> Result<RelocationModifier> {
    let section_address = section_info.section_address;
    let original_place = section_address + offset_in_section;
    ensure!(
        offset_in_section <= out.len() as u64,
        "relocation offset {offset_in_section:#x} is outside its section, which is {:#x} bytes",
        out.len(),
    );
    let _span = tracing::trace_span!(
        "relocation",
        address = original_place,
        address_hex = %HexU64::new(original_place)
    )
    .entered();

    let r_type = rel.raw_type();
    let mut addend = rel.addend();

    match A::relocation_from_raw(r_type)?.kind {
        RelocationKind::None => return Ok(RelocationModifier::Normal),
        RelocationKind::Alignment => {
            ensure!(
                addend >= 0,
                "Negative alignment relocation addend {addend} at offset {offset_in_section:#x}"
            );
            let addend = addend as u64;
            let removed_bytes =
                relax_deltas.map_or(0u64, |d| u64::from(d.delta_bytes_at(rel.offset())));
            let padding_bytes = usize::try_from(addend.saturating_sub(removed_bytes))
                .context("Alignment relocation padding overflows usize")?;
            let offset_in_section = offset_in_section as usize;
            let end = offset_in_section
                .checked_add(padding_bytes)
                .filter(|&end| end <= out.len())
                .with_context(|| {
                    format!(
                        "Alignment relocation padding [{offset_in_section:#x}..+{padding_bytes:#x}] exceeds section length {:#x}",
                        out.len()
                    )
                })?;
            A::fill_nop_padding(&mut out[offset_in_section..end]);

            return Ok(RelocationModifier::Normal);
        }
        // A relaxation deleted the instruction that this relocation applies to.
        _ if A::supports_size_reduction_relaxations()
            && relax_deltas.is_some_and(|deltas| deltas.delta_bytes_at(rel.offset()) != 0) =>
        {
            return Ok(RelocationModifier::Normal);
        }
        RelocationKind::Relative if rel.symbol().is_none() => {
            if layout.symbol_db.output_kind.is_position_independent() {
                bail!(
                    "relocation of type {} to absolute address cannot be used in \
                    position-independent output; recompile with -fPIC",
                    rel.raw_type()
                );
            }
            let place = section_info.section_address + offset_in_section;
            let value = (rel.addend() as u64).wrapping_sub(place);
            A::relocation_from_raw(r_type)?
                .write_to_buffer(value, &mut out[offset_in_section as usize..])?;
            return Ok(RelocationModifier::Normal);
        }
        RelocationKind::Absolute | RelocationKind::TpOff => {
            if layout.symbol_db.output_kind.is_shared_object()
                && A::is_disallowed_in_shared_object(r_type)
            {
                bail!(
                    "relocation type {} cannot be used when making a shared object; \
                     recompile with -fPIC",
                    A::rel_type_to_string(r_type)
                );
            } else if rel.symbol().is_none() {
                let info = A::relocation_from_raw(r_type)?;
                let value = (addend as u64).wrapping_add(info.bias.map_or(0, Bias::value));
                info.write_to_buffer(value, &mut out[offset_in_section as usize..])?;
                return Ok(RelocationModifier::Normal);
            }
        }
        _ => {}
    }
    let (resolution, symbol_index, local_symbol_id) = get_resolution(rel, object_layout, layout)?;
    let flags = layout.flags_for_symbol(local_symbol_id);
    let reject_dynamic_direct = layout.symbol_db.output_kind.is_position_independent()
        || A::relocation_from_raw(r_type)?.kind == RelocationKind::TpOff;
    if reject_dynamic_direct
        && (flags.is_interposable() || flags.is_dynamic())
        && !flags.needs_copy_relocation()
        && !flags.needs_plt()
        && A::is_disallowed_for_interposable_symbols(r_type)
    {
        bail!(
            "relocation {} cannot be used against symbol; recompile with -fPIC",
            A::rel_type_to_string(r_type)
        );
    }
    let mut next_modifier = RelocationModifier::Normal;
    let rel_info;
    let output_kind = layout.symbol_db.output_kind;

    let relaxation = A::new_relaxation(
        r_type,
        out,
        offset_in_section,
        flags,
        output_kind,
        section_info.section_flags,
        relax_deltas,
        resolution.raw_value,
        section_address,
        rel.addend(),
        relocation_cache
            .previous
            .as_ref()
            .filter(|r| r.symbol() == rel.symbol())
            .map(|r| PreviousRelocationInfo {
                kind: r.raw_type(),
                offset: r.offset(),
                symbol: r.symbol(),
                addend: r.addend(),
            }),
    )
    .filter(|relaxation| layout.args().relax || relaxation.is_mandatory());

    if let Some(relaxation) = &relaxation {
        rel_info = relaxation.rel_info();
        relaxation.apply(out, &mut offset_in_section, &mut addend);
        next_modifier = relaxation.next_modifier();
    } else {
        rel_info = A::relocation_from_raw(r_type)?;
    }

    // Compute place to which IP-relative relocations will be relative. This is different to
    // `original_place` in that our `offset_in_section` may have been adjusted by a relaxation.
    let place = section_address + offset_in_section;

    let mask = get_page_mask(rel_info.mask);
    let bias = rel_info.bias.map_or(0, Bias::value);
    // Set when a ppc64 branch targets a PLT stub. The stub's first instruction saves r2 and the nop
    // after `bl` has to load it back.
    let mut restore_caller_toc = false;
    let mut value = match rel_info.kind {
        RelocationKind::Absolute => write_absolute_relocation::<C, A>(
            table_writer,
            resolution,
            place,
            addend,
            section_info,
            symbol_index,
            object_layout,
            layout,
        )?,
        RelocationKind::SymbolSize => {
            if section_info.section_flags.is_alloc()
                && resolution.flags.is_interposable()
                && (resolution.flags.is_dynamic() || output_kind.is_shared_object())
            {
                table_writer.write_rela_dyn_general(
                    place,
                    resolution.dynamic_symbol_index()?,
                    r_type,
                    addend,
                )?;
                if C::USE_REL_FOR_DYNAMIC {
                    addend as u64
                } else {
                    0
                }
            } else {
                let canonical = layout.symbol_db.definition(local_symbol_id);
                let size = table_writer
                    .symbol_size_overrides
                    .and_then(|sizes| sizes.get(&canonical).copied())
                    .map_or_else(|| super::canonical_symbol_size(layout, local_symbol_id), Ok)?;
                size.wrapping_add(addend as u64)
            }
        }
        RelocationKind::AbsoluteSet
        | RelocationKind::AbsoluteSetWord6
        | RelocationKind::AbsoluteAddition
        | RelocationKind::AbsoluteAdditionWord6
        | RelocationKind::AbsoluteSubtraction
        | RelocationKind::AbsoluteSubtractionWord6 => elf::value_with_addend(
            resolution,
            addend,
            symbol_index,
            object_layout,
            &layout.symbol_db.section_part_ids,
            &layout.merged_strings,
            &layout.merged_string_start_addresses,
        )?,
        RelocationKind::AbsoluteLowPart => elf::value_with_addend(
            resolution,
            addend,
            symbol_index,
            object_layout,
            &layout.symbol_db.section_part_ids,
            &layout.merged_strings,
            &layout.merged_string_start_addresses,
        )?
        .bitand(mask.symbol_plus_addend),
        RelocationKind::Relative => {
            let mut symbol_plus_addend = elf::value_with_addend(
                resolution,
                addend,
                symbol_index,
                object_layout,
                &layout.symbol_db.section_part_ids,
                &layout.merged_strings,
                &layout.merged_string_start_addresses,
            )?;

            // A function defined in this object resolves to its global entry point. An
            // interposable branch lands on the PLT stub instead, so the stub can load the
            // JMP_SLOT into r12. A hidden reference stays on the local entry point. GCC omits
            // the nop after `bl` when the call is expected to stay in this module. Those sites
            // keep the local entry. A tail `b` does not return, so it can still use the stub.
            if rel_info.size.is_ppc64_branch()
                && flags.needs_plt()
                && flags.is_interposable()
                && flags.has_link_time_address()
                && let Some(plt) = resolution.format_specific.plt_address
            {
                let branch_offset = offset_in_section as usize;
                let call_can_use_plt_stub =
                    out.get(branch_offset..branch_offset + 4)
                        .is_some_and(|branch| {
                            let insn = u32::from_le_bytes(branch.try_into().unwrap());
                            // LK is the low bit. A tail branch has no TOC-restore slot.
                            insn & 1 != 1
                                || out.get(branch_offset + 4..branch_offset + 8).is_some_and(
                                    |next| {
                                        u32::from_le_bytes(next.try_into().unwrap()) == 0x6000_0000
                                    },
                                )
                        });
                if call_can_use_plt_stub {
                    symbol_plus_addend = plt.get().wrapping_add(addend as u64);
                }
            }

            let targets_plt_stub = flags.needs_plt()
                && resolution
                    .format_specific
                    .plt_address
                    .is_some_and(|plt| symbol_plus_addend == plt.get().wrapping_add(addend as u64));
            let local_entry = if rel_info.size.is_ppc64_branch() && !targets_plt_stub {
                A::local_entry_offset(callee_st_other(layout, local_symbol_id))
            } else {
                0
            };
            restore_caller_toc = targets_plt_stub && rel_info.size.is_ppc64_branch();

            symbol_plus_addend
                .wrapping_add(local_entry)
                .wrapping_add(bias)
                .bitand(mask.symbol_plus_addend)
                .wrapping_sub(place.bitand(mask.place))
        }
        RelocationKind::RelativeLoongArchHigh => highest_relocation_with_bias(
            elf::value_with_addend(
                resolution,
                addend,
                symbol_index,
                object_layout,
                &layout.symbol_db.section_part_ids,
                &layout.merged_strings,
                &layout.merged_string_start_addresses,
            )?,
            place,
        ),
        RelocationKind::RelativeRiscVLow12 => {
            // The iterator is used for e.g. R_RISCV_PCREL_HI20 & R_RISCV_PCREL_LO12_I pair of
            // relocations where the later one actually points to a label of the HI20
            // relocations and thus we need to find it. The relocation is typically
            // right before the LO12_* relocation.
            ensure!(
                addend == 0,
                "Unexpected addend for R_RISCV_PCREL_LO12 relocation"
            );
            let hi_offset_in_section = elf::value_with_addend(
                resolution,
                addend,
                symbol_index,
                object_layout,
                &layout.symbol_db.section_part_ids,
                &layout.merged_strings,
                &layout.merged_string_start_addresses,
            )?
            .wrapping_sub(section_address);
            let hi_rel = relocation_cache
                .high_part_symbols
                .get(&hi_offset_in_section)
                .copied()
                .or_else(|| {
                    // It's very unlikely that a high part follows the low part:
                    relocation_iterator.clone().find_map(|r| {
                        if let Ok(r) = r
                            && A::high_part_relocations().contains(&r.raw_type())
                        {
                            let r_output_offset = opt_input_to_output(relax_deltas, r.offset());
                            if r_output_offset == hi_offset_in_section {
                                return Some(r);
                            }
                        }
                        None
                    })
                })
                .context("Missing High relocation connected with R_RISCV_PCREL_LO12")?;

            let hi_rel_info = A::relocation_from_raw(hi_rel.raw_type())?;
            let addend = hi_rel.addend();
            let (resolution, symbol_index, _) = get_resolution(&hi_rel, object_layout, layout)
                .with_context(|| {
                    "Missing High resolution connected to R_RISCV_PCREL_LO12".to_string()
                })?;
            let place = section_address + hi_offset_in_section;

            // Only a subset of relocations is referenced by R_RISCV_PCREL_LO12 relocations.
            match hi_rel_info.kind {
                RelocationKind::Relative => elf::value_with_addend(
                    resolution,
                    addend,
                    symbol_index,
                    object_layout,
                    &layout.symbol_db.section_part_ids[object_layout.section_id_range.as_usize()],
                    &layout.merged_strings,
                    &layout.merged_string_start_addresses,
                )?
                .wrapping_add(bias)
                .wrapping_sub(place),
                RelocationKind::GotRelative => elf::got_address_for_relocation(resolution)?
                    .wrapping_add(addend as u64)
                    .wrapping_add(bias)
                    .wrapping_sub(place),
                RelocationKind::TlsGd => elf::tlsgd_got_address(resolution)?
                    .wrapping_add(addend as u64)
                    .wrapping_add(bias)
                    .wrapping_sub(place),
                RelocationKind::TlsLd => layout
                    .prelude()
                    .format_specific
                    .tlsld_got_entry
                    .unwrap()
                    .get()
                    .wrapping_add(addend as u64)
                    .wrapping_add(bias)
                    .wrapping_sub(place),
                RelocationKind::GotTpOff => elf::got_address(resolution)?
                    .wrapping_add(addend as u64)
                    .wrapping_add(bias)
                    .wrapping_sub(place),
                RelocationKind::TlsDesc => elf::tls_descriptor_got_address(resolution)?
                    .wrapping_add(addend as u64)
                    .wrapping_add(bias)
                    .wrapping_sub(place),
                _ => bail!(
                    "Unsupported high part relocation {:?} connected with R_RISCV_PCREL_LO12",
                    hi_rel_info.kind
                ),
            }
        }
        kind @ (RelocationKind::PairSubtractionULEB128RiscV
        | RelocationKind::PairSubtractionULEB128LoongArch) => {
            let expected_r_type = match kind {
                RelocationKind::PairSubtractionULEB128RiscV => object::elf::R_RISCV_SET_ULEB128,
                RelocationKind::PairSubtractionULEB128LoongArch => object::elf::R_LARCH_ADD_ULEB128,
                _ => unreachable!(),
            };
            get_pair_subtraction_relocation_value::<C, A, R>(
                object_layout,
                rel,
                layout,
                resolution,
                symbol_index,
                addend,
                // It must be the previous relocation
                &relocation_cache.previous.with_context(|| {
                    "Missing previous relocation for PairSubtractionULEB128".to_owned()
                })?,
                expected_r_type,
            )?
        }
        RelocationKind::GotRelative => elf::got_address_for_relocation(resolution)?
            .wrapping_add(bias)
            .wrapping_add(addend as u64)
            .bitand(mask.got_entry)
            .wrapping_sub(place.bitand(mask.place)),
        RelocationKind::GotRelativeLoongArch64 => highest_relocation_with_bias(
            elf::got_address_for_relocation(resolution)?.wrapping_add(addend as u64),
            place,
        ),
        RelocationKind::GotRelGotBase => elf::got_address_for_relocation(resolution)?
            .wrapping_add(addend as u64)
            .wrapping_add(bias)
            .bitand(mask.got_entry)
            .wrapping_sub(layout.got_base().bitand(mask.got)),
        RelocationKind::Got => {
            // The LoongArch64 psABI does not provide a separate GOT Low part relocation for the
            // TLSGD relocation. So we need to distinguish between a classical GOT
            // slot and one corresponding to TLSGD.
            //
            // Note: TLSLD is unsupported by the target (https://github.com/loongson/la-abi-specs/issues/19).
            if resolution.flags.needs_got_tls_module() {
                elf::tlsgd_got_address(resolution)?
            } else {
                elf::got_address_for_relocation(resolution)?
            }
            .wrapping_add(bias)
            .bitand(mask.got_entry)
        }
        RelocationKind::SymRelGotBase => elf::value_with_addend(
            resolution,
            addend,
            symbol_index,
            object_layout,
            &layout.symbol_db.section_part_ids,
            &layout.merged_strings,
            &layout.merged_string_start_addresses,
        )?
        .wrapping_add(bias)
        .bitand(mask.symbol_plus_addend)
        .wrapping_sub(layout.got_base().bitand(mask.got)),
        RelocationKind::PltRelGotBase => elf::plt_address(resolution)?
            .wrapping_add(bias)
            .wrapping_sub(layout.got_base().bitand(mask.got)),
        RelocationKind::PltRelative => elf::plt_address(resolution)?
            .wrapping_add(addend as u64)
            .wrapping_add(bias)
            .wrapping_sub(place.bitand(mask.place)),
        // TLS-related relocations
        RelocationKind::TlsGd => elf::tlsgd_got_address(resolution)?
            .wrapping_add(addend as u64)
            .wrapping_add(bias)
            .bitand(mask.got_entry)
            .wrapping_sub(place.bitand(mask.place)),
        RelocationKind::TlsGdGot => elf::tlsgd_got_address(resolution)?
            .wrapping_add(addend as u64)
            .wrapping_add(bias)
            .bitand(mask.got_entry),
        RelocationKind::TlsGdGotBase => elf::tlsgd_got_address(resolution)?
            .wrapping_add(addend as u64)
            .wrapping_add(bias)
            .bitand(mask.got_entry)
            .wrapping_sub(layout.got_base().bitand(mask.got)),
        RelocationKind::TlsLd => layout
            .prelude()
            .format_specific
            .tlsld_got_entry
            .unwrap()
            .get()
            .wrapping_add(addend as u64)
            .wrapping_add(bias)
            .bitand(mask.got_entry)
            .wrapping_sub(place.bitand(mask.place)),
        RelocationKind::TlsLdGot => layout
            .prelude()
            .format_specific
            .tlsld_got_entry
            .unwrap()
            .get()
            .wrapping_add(addend as u64)
            .wrapping_add(bias)
            .bitand(mask.got_entry),
        RelocationKind::TlsLdGotBase => layout
            .prelude()
            .format_specific
            .tlsld_got_entry
            .unwrap()
            .get()
            .wrapping_add(addend as u64)
            .wrapping_add(bias)
            .bitand(mask.got_entry)
            .wrapping_sub(layout.got_base().bitand(mask.got)),
        RelocationKind::DtpOff => resolution
            .value()
            .wrapping_add(addend as u64)
            .wrapping_add(bias)
            .wrapping_sub(A::dtp_offset_base(
                layout,
                output_kind == OutputKind::SharedObject,
            )),
        RelocationKind::GotTpOff => elf::got_address(resolution)?
            .wrapping_add(addend as u64)
            .wrapping_add(bias)
            .bitand(mask.got_entry)
            .wrapping_sub(place.bitand(mask.place)),
        RelocationKind::GotTpOffLoongArch64 => highest_relocation_with_bias(
            elf::got_address(resolution)?.wrapping_add(addend as u64),
            place,
        ),
        RelocationKind::GotTpOffGot => elf::got_address(resolution)?
            .wrapping_add(addend as u64)
            .wrapping_add(bias)
            .bitand(mask.got_entry),
        RelocationKind::GotTpOffGotBase => elf::got_address(resolution)?
            .wrapping_add(addend as u64)
            .wrapping_add(bias)
            .bitand(mask.got_entry)
            .wrapping_sub(layout.got_base().bitand(mask.got)),
        RelocationKind::TpOff
            if layout
                .symbol_db
                .is_undefined(layout.symbol_db.definition(local_symbol_id)) =>
        {
            // An undefined weak TLS symbol has no offset within the TLS block, so we somewhat
            // arbitrarily give the 0 offset which at least some other linkers also do and most
            // importantly is a value guaranteed to fit within the range of any relocation.
            (addend as u64).wrapping_add(bias)
        }
        RelocationKind::TpOff => resolution
            .value()
            .wrapping_add(addend as u64)
            .wrapping_add(bias)
            .wrapping_sub(A::tp_offset_start(layout)),
        RelocationKind::TlsDesc => elf::tls_descriptor_got_address(resolution)?
            .wrapping_add(addend as u64)
            .wrapping_add(bias)
            .bitand(mask.got_entry)
            .wrapping_sub(place.bitand(mask.place)),
        RelocationKind::TlsDescLoongArch64 => highest_relocation_with_bias(
            elf::tls_descriptor_got_address(resolution)?.wrapping_add(addend as u64),
            place,
        ),
        RelocationKind::TlsDescGot => elf::tls_descriptor_got_address(resolution)?
            .wrapping_add(addend as u64)
            .wrapping_add(bias)
            .bitand(mask.got_entry),
        RelocationKind::TlsDescGotBase => elf::tls_descriptor_got_address(resolution)?
            .wrapping_add(addend as u64)
            .wrapping_add(bias)
            .bitand(mask.got_entry)
            .wrapping_sub(layout.got_base().bitand(mask.got)),
        RelocationKind::None | RelocationKind::TlsDescCall | RelocationKind::TlsMarker => 0,
        RelocationKind::Alignment
        | RelocationKind::MachoAddition
        | RelocationKind::MachoSubtraction => unreachable!(),
    };

    let offset_in_section = offset_in_section as usize;

    // Handle addition and subtraction relocation kinds.
    if matches!(
        rel_info.kind,
        RelocationKind::AbsoluteAddition
            | RelocationKind::AbsoluteAdditionWord6
            | RelocationKind::AbsoluteSubtraction
            | RelocationKind::AbsoluteSetWord6
            | RelocationKind::AbsoluteSubtractionWord6
    ) {
        value = rel_info.adjust_value_based_on_content(value, out, offset_in_section)?;
    }

    if let Some(relaxation) = relaxation {
        trace.emit(original_place, || {
            format!(
                "relaxation applied relaxation={kind:?}, flags={flags},\n\
                rel_kind={rel_kind:?},\n\
                value=0x{value:x}, symbol_name={symbol_name}",
                kind = relaxation.debug_kind(),
                rel_kind = rel_info.kind,
                symbol_name = layout.symbol_db.symbol_name_for_display(local_symbol_id),
            )
        });
        tracing::trace!(
            %flags,
            relaxation_kind = ?relaxation.debug_kind(),
            ?rel_info.kind,
            %rel_info.size,
            value,
            value_hex = %HexU64::new(value),
            symbol_name = %layout.symbol_db.symbol_name_for_display(local_symbol_id),
            "relaxation applied");
    } else {
        trace.emit(original_place, || {
            format!(
                "relocation applied flags={flags},\n\
                rel_kind={rel_kind:?},\n\
                value=0x{value:x}, symbol_name={symbol_name}",
                rel_kind = rel_info.kind,
                symbol_name = layout.symbol_db.symbol_name_for_display(local_symbol_id),
            )
        });
        tracing::trace!(
            %flags,
            ?rel_info.kind,
            %rel_info.size,
            value,
            value_hex = %HexU64::new(value),
            symbol_name = %layout.symbol_db.symbol_name_for_display(local_symbol_id),
            "relocation applied");
    }

    if let Some(thunked_value) = maybe_get_thunk_for_relocation::<C, A>(
        object_layout,
        section_info,
        layout,
        rel_info,
        local_symbol_id,
        place,
        value,
    )? {
        value = thunked_value;
    }

    rel_info.write_to_buffer(value, &mut out[offset_in_section..])?;

    if restore_caller_toc {
        A::restore_toc_after_plt_call(out, offset_in_section)?;
    }

    Ok(next_modifier)
}
