use crate::{
    Class32Rela, Class64, Elf, ElfClass, ElfCrel, ElfRela, PLT_ENTRY_SIZE, RelocationList,
    ordered_relocations,
};
use elyld_error::ensure;
use elyld_error::error::{Context as _, Result};
use elyld_platform::{
    ObjectFile as _, Platform, PreviousRelocationInfo, RelaxSymbolInfo, Relocation,
};
use itertools::Itertools;
use linker_utils::elf::{
    DynamicRelocationKind, RISCV_TLS_DTV_OFFSET, RelocationKind, RelocationKindInfo,
    RiscVInstruction, riscv_rel_type_to_string, shf,
};
use linker_utils::relaxation::{RelaxedRelocation, RelocationModifier, SectionRelaxDeltas};
use linker_utils::riscv::{
    JAL_RANGE, RelaxationKind, relocation_type_from_raw, riscv_align_removed_bytes,
    riscv_call_distance, riscv_distance_fits_cjal_i128, riscv_distance_fits_jal_i128,
    riscv_ui_delta_fits,
};
use object::elf::{EF_RISCV_RV64ILP32, EF_RISCV_RVC, EF_RISCV_RVE};
use object::read::elf::Sym as _;
use std::marker::PhantomData;

pub struct ElfRiscV<C: ElfClass>(PhantomData<C>);

pub type ElfRiscV64 = ElfRiscV<Class64>;
#[allow(dead_code)]
pub type ElfRiscV32 = ElfRiscV<Class32Rela>;

const PLT_ENTRY_TEMPLATE_64: &[u8] = &[
    0x17, 0x0e, 0x0, 0x0, // auipc t3,offset_high(&(.got.plt[n])
    0x03, 0x3e, 0x0e, 0x0, // ld t3,offset_low(&(.got.plt[n])(t3)
    0x67, 0x03, 0x0e, 0x0, // jalr t1,t3
    0x73, 0x0, 0x10, 0x0, // ebreak
];

const PLT_ENTRY_TEMPLATE_32: &[u8] = &[
    0x17, 0x0e, 0x0, 0x0, // auipc t3,offset_high(&(.got.plt[n])
    0x03, 0x2e, 0x0e, 0x0, // lw t3,offset_low(&(.got.plt[n])(t3)
    0x67, 0x03, 0x0e, 0x0, // jalr t1,t3
    0x73, 0x0, 0x10, 0x0, // ebreak
];

const _ASSERTS: () = {
    assert!(PLT_ENTRY_TEMPLATE_64.len() as u64 == PLT_ENTRY_SIZE);
    assert!(PLT_ENTRY_TEMPLATE_32.len() as u64 == PLT_ENTRY_SIZE);
};

macro_rules! rel_info_from_type {
    ($r_type:expr) => {
        const { relocation_type_from_raw($r_type).unwrap() }
    };
}

impl<C: ElfClass> elyld_platform::Arch for ElfRiscV<C> {
    type Relaxation = Relaxation;
    type Platform = Elf<C>;
    const DEFAULT_LOAD_ADDRESS: u64 = 0x10000;

    const NUM_GOT_PLT_HEADER_ENTRIES: u64 = 3;
    const GOT_PLT_HEADER_ENTRY_0_IS_DYNAMIC: bool = true;

    fn arch_identifier() -> <Self::Platform as Platform>::ArchIdentifier {
        object::elf::EM_RISCV
    }

    #[inline(always)]
    fn relocation_from_raw(r_type: object::elf::RelocationType) -> Result<RelocationKindInfo> {
        linker_utils::riscv::relocation_type_from_raw(r_type).with_context(|| {
            format!(
                "Unsupported relocation type {}",
                Self::rel_type_to_string(r_type)
            )
        })
    }

    fn is_disallowed_for_interposable_symbols(r_type: object::elf::RelocationType) -> bool {
        C::ADDRESS_SIZE == 8 && matches!(r_type, object::elf::R_RISCV_32)
    }

    fn get_dynamic_relocation_type(
        relocation: DynamicRelocationKind,
    ) -> object::elf::RelocationType {
        if C::ADDRESS_SIZE == 8 {
            relocation.riscv64_r_type()
        } else {
            relocation.riscv32_r_type()
        }
    }

    fn rel_type_to_string(r_type: object::elf::RelocationType) -> std::borrow::Cow<'static, str> {
        riscv_rel_type_to_string(r_type)
    }

    fn write_plt_entry(
        plt_entry: &mut [u8],
        got_address: u64,
        plt_address: u64,
    ) -> elyld_error::error::Result {
        ensure!(
            plt_entry.len() == PLT_ENTRY_SIZE as usize,
            "Invalid RISC-V PLT entry size: {} (expected {PLT_ENTRY_SIZE})",
            plt_entry.len()
        );
        let delta = riscv_call_distance(got_address, plt_address);
        ensure!(
            riscv_ui_delta_fits(delta),
            "PLT entry at {plt_address:#x} is out of AUIPC+load range of GOT entry at {got_address:#x}"
        );

        if C::ADDRESS_SIZE == 8 {
            plt_entry.copy_from_slice(PLT_ENTRY_TEMPLATE_64);
        } else {
            plt_entry.copy_from_slice(PLT_ENTRY_TEMPLATE_32);
        }
        RiscVInstruction::UiType.write_to_value((delta as i64) as u64, false, &mut plt_entry[0..8]);
        Ok(())
    }

    fn get_dtv_offset() -> u64 {
        RISCV_TLS_DTV_OFFSET
    }

    fn tp_offset_start(layout: &elyld_layout::Layout<Elf<C>>) -> u64 {
        layout.tls_start_address_aligned()
    }

    fn get_property_class(_property_type: u32) -> Option<crate::PropertyClass> {
        None
    }

    fn merge_eflags(
        eflags: impl Iterator<Item = object::elf::FileFlags>,
    ) -> Result<object::elf::FileFlags> {
        let eflags = eflags.collect_vec();
        if eflags.is_empty() {
            return Ok(object::elf::FileFlags(0));
        }

        let or_eflags = eflags
            .iter()
            .fold(object::elf::FileFlags(0), |acc, x| acc | *x);
        ensure!(
            eflags
                .iter()
                .map(|flag| flag.riscv_float_abi())
                .all_equal_value()
                .is_ok(),
            "Float ABI flag mismatch"
        );
        ensure!(
            eflags
                .iter()
                .map(|flag| flag.contains(EF_RISCV_RVE))
                .all_equal_value()
                .is_ok(),
            "RVE flag mismatch"
        );
        ensure!(
            eflags
                .iter()
                .map(|flag| flag.contains(EF_RISCV_RV64ILP32))
                .all_equal_value()
                .is_ok(),
            "RV64ILP32 flag mismatch"
        );

        Ok(or_eflags)
    }

    fn high_part_relocations() -> &'static [object::elf::RelocationType] {
        &[
            object::elf::R_RISCV_HI20,
            object::elf::R_RISCV_PCREL_HI20,
            object::elf::R_RISCV_GOT_HI20,
            object::elf::R_RISCV_TLS_GOT_HI20,
            object::elf::R_RISCV_TLS_GD_HI20,
            object::elf::R_RISCV_TLSDESC_HI20,
            object::elf::R_RISCV_TPREL_HI20,
        ]
    }

    fn fill_nop_padding(buf: &mut [u8]) {
        // Fill with 4-byte NOP.
        let mut i = 0;
        while i + 4 <= buf.len() {
            buf[i..i + 4].copy_from_slice(&0x0000_0013u32.to_le_bytes());
            i += 4;
        }
        // Fill a remaining 2-byte slot with c.nop. This is safe because a 2-byte
        // remainder only arises when the assembler used c.nop in the original sled,
        // which implies the C extension is enabled.
        if i + 2 <= buf.len() {
            buf[i..i + 2].copy_from_slice(&0x0001u16.to_le_bytes());
        }
    }

    fn is_symbol_variant_pcs(
        object: &<Self::Platform as Platform>::File<'_>,
        symbol_index: object::SymbolIndex,
    ) -> bool {
        object
            .symbol(symbol_index)
            .is_ok_and(|sym| sym.st_other().contains(object::elf::STO_RISCV_VARIANT_CC))
    }

    fn relaxed_relocation(
        raw_type: object::elf::RelocationType,
        input_offset: u64,
        _section_bytes: &[u8],
        relax_deltas: Option<&SectionRelaxDeltas>,
        _can_relax: bool,
        _addend: i64,
    ) -> RelaxedRelocation<object::elf::RelocationType> {
        if let Some(deltas) = relax_deltas
            && matches!(
                raw_type,
                object::elf::R_RISCV_CALL | object::elf::R_RISCV_CALL_PLT
            )
        {
            let new_type = if C::ADDRESS_SIZE == 4
                && input_offset
                    .checked_add(2)
                    .is_some_and(|off| deltas.delta_bytes_at(off) == 6)
            {
                object::elf::R_RISCV_RVC_JUMP
            } else if input_offset
                .checked_add(4)
                .is_some_and(|off| deltas.delta_bytes_at(off) == 4)
            {
                object::elf::R_RISCV_JAL
            } else {
                raw_type
            };
            return RelaxedRelocation::unchanged(new_type);
        }
        RelaxedRelocation::unchanged(raw_type)
    }

    #[inline(always)]
    fn new_relaxation(
        relocation_kind: object::elf::RelocationType,
        _section_bytes: &[u8],
        offset_in_section: u64,
        flags: elyld_platform::value_flags::ValueFlags,
        output_kind: elyld_platform::OutputKind,
        section_flags: linker_utils::elf::SectionFlags,
        relax_deltas: Option<&SectionRelaxDeltas>,
        sym_addr: u64,
        _section_address: u64,
        _rel_addend: i64,
        _previous_relocation: Option<PreviousRelocationInfo<object::elf::RelocationType>>,
    ) -> Option<Self::Relaxation>
    where
        Self: std::marker::Sized,
    {
        let mut relocation = Self::relocation_from_raw(relocation_kind).ok()?;
        let interposable = flags.is_interposable();

        // IFuncs cannot be referenced directly, they always need to go via the PLT.
        if flags.is_ifunc() {
            return None;
        }

        // All relaxations below only apply to executable code, so we shouldn't attempt them if a
        // relocation is in a non-executable section.
        if !section_flags.contains(shf::EXECINSTR) {
            return None;
        }

        match relocation_kind {
            object::elf::R_RISCV_CALL | object::elf::R_RISCV_CALL_PLT if !interposable => {
                return if sym_addr != 0 {
                    if let Some(deltas) = relax_deltas {
                        let input_offset = deltas.output_to_input_offset(offset_in_section);
                        if C::ADDRESS_SIZE == 4
                            && input_offset
                                .checked_add(2)
                                .is_some_and(|off| deltas.delta_bytes_at(off) == 6)
                        {
                            // Rewrite auipc into c.jal.
                            return Some(Relaxation {
                                kind: RelaxationKind::CallToCJal,
                                rel_info: rel_info_from_type!(object::elf::R_RISCV_RVC_JUMP),
                                mandatory: output_kind.is_static_executable(),
                            });
                        } else if input_offset
                            .checked_add(4)
                            .is_some_and(|off| deltas.delta_bytes_at(off) == 4)
                        {
                            // Rewrite auipc into jal.
                            return Some(Relaxation {
                                kind: RelaxationKind::CallToJal,
                                rel_info: rel_info_from_type!(object::elf::R_RISCV_JAL),
                                mandatory: output_kind.is_static_executable(),
                            });
                        }
                    }
                    relocation.kind = RelocationKind::Relative;
                    Some(Relaxation {
                        kind: RelaxationKind::NoOp,
                        rel_info: relocation,
                        mandatory: output_kind.is_static_executable(),
                    })
                } else {
                    // Target resolved to zero (e.g. weak undef) - replace with nop.
                    Some(Relaxation {
                        kind: RelaxationKind::ReplaceWithNop,
                        rel_info: rel_info_from_type!(object::elf::R_RISCV_NONE),
                        mandatory: output_kind.is_static_executable(),
                    })
                };
            }
            object::elf::R_RISCV_HI20 => {
                if let Some(deltas) = relax_deltas {
                    let input_offset = deltas.output_to_input_offset(offset_in_section);
                    if input_offset
                        .checked_add(2)
                        .is_some_and(|off| deltas.has_delta_at(off))
                    {
                        return Some(Relaxation {
                            kind: RelaxationKind::Hi20ToCLui,
                            rel_info: RelaxationKind::clui_rel_info(),
                            mandatory: false,
                        });
                    }
                }
            }
            object::elf::R_RISCV_LO12_I | object::elf::R_RISCV_LO12_S => {
                if let Some(deltas) = relax_deltas {
                    let input_offset = deltas.output_to_input_offset(offset_in_section);
                    if deltas.has_delta_at(input_offset) {
                        return Some(Relaxation {
                            kind: RelaxationKind::Lo12Rs1ToZero,
                            rel_info: relocation,
                            mandatory: false,
                        });
                    }
                }
            }

            _ => (),
        }

        None
    }

    fn supports_size_reduction_relaxations() -> bool {
        true
    }

    fn collect_relaxation_deltas(
        object: &<Self::Platform as Platform>::File<'_>,
        section_output_address: u64,
        section_bytes: &[u8],
        relocations: RelocationList<C>,
        existing_deltas: Option<&SectionRelaxDeltas>,
        mut resolve_symbol: impl FnMut(object::SymbolIndex) -> Option<RelaxSymbolInfo>,
        emit_relocs: bool,
    ) -> (Vec<(u64, u32)>, Option<u64>) {
        let rvc = object.eflags.contains(EF_RISCV_RVC);
        match relocations {
            RelocationList::Rela(rela_list) => collect_relaxation_deltas::<C, _>(
                section_output_address,
                section_bytes,
                rela_list.iter().copied().map(ElfRela::new),
                existing_deltas,
                &mut resolve_symbol,
                emit_relocs,
                rvc,
            ),
            RelocationList::Crel(crel_iter) => collect_relaxation_deltas::<C, _>(
                section_output_address,
                section_bytes,
                crel_iter.flatten().map(ElfCrel::new),
                existing_deltas,
                &mut resolve_symbol,
                emit_relocs,
                rvc,
            ),
            RelocationList::Rel(_) => collect_relaxation_deltas::<C, _>(
                section_output_address,
                section_bytes,
                std::iter::empty::<ElfRela<C>>(),
                existing_deltas,
                &mut resolve_symbol,
                emit_relocs,
                rvc,
            ),
        }
    }

    fn collect_relaxation_referenced_symbols(
        relocations: RelocationList<C>,
        existing_deltas: Option<&SectionRelaxDeltas>,
    ) -> Vec<object::SymbolIndex> {
        match relocations {
            RelocationList::Rela(rela_list) => collect_relaxation_referenced_symbols::<C, _>(
                rela_list.iter().copied().map(ElfRela::new),
                existing_deltas,
            ),
            RelocationList::Crel(crel_iter) => collect_relaxation_referenced_symbols::<C, _>(
                crel_iter.flatten().map(ElfCrel::new),
                existing_deltas,
            ),
            RelocationList::Rel(_) => Vec::new(),
        }
    }

    fn get_source_info<'data>(
        object: &<Self::Platform as Platform>::File<'data>,
        relocations: &<Self::Platform as Platform>::RelocationSections,
        section: &<Self::Platform as Platform>::SectionHeader,
        offset_in_section: u64,
    ) -> Result<elyld_platform::SourceInfo> {
        crate::dwarf_address_info::get_source_info::<C, Self>(
            object,
            relocations,
            section,
            offset_in_section,
        )
    }

    fn process_riscv_attributes<'data>(
        object: &<Self::Platform as Platform>::File<'data>,
        format_specific: &mut <Self::Platform as Platform>::ObjectLayoutStateExt<'data>,
        riscv_attributes_section_index: object::SectionIndex,
    ) -> Result {
        format_specific.riscv_attributes =
            crate::process_riscv_attributes(object, riscv_attributes_section_index)
                .context("Cannot parse .riscv.attributes section")?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Relaxation {
    kind: RelaxationKind,
    rel_info: RelocationKindInfo,
    mandatory: bool,
}

impl elyld_platform::Relaxation for Relaxation {
    fn apply(&self, section_bytes: &mut [u8], offset_in_section: &mut u64, addend: &mut i64) {
        self.kind.apply(section_bytes, offset_in_section, addend);
    }

    fn rel_info(&self) -> RelocationKindInfo {
        self.rel_info
    }

    fn debug_kind(&self) -> impl std::fmt::Debug {
        &self.kind
    }

    fn next_modifier(&self) -> RelocationModifier {
        self.kind.next_modifier()
    }

    fn is_mandatory(&self) -> bool {
        self.mandatory
    }
}

/// Scan relocations for call relaxation candidates.
///
/// `section_output_address` is the output address of the section being scanned. `existing_deltas`,
/// if present, is used to skip calls that were already relaxed in a previous pass. `resolve_symbol`
/// returns the output address and interposability of a symbol. `rvc` is whether the input object
/// permits compressed instructions.
fn collect_relaxation_deltas<C: ElfClass, R: Relocation<Platform = Elf<C>>>(
    section_output_address: u64,
    section_bytes: &[u8],
    relocations: impl Iterator<Item = R> + Clone,
    existing_deltas: Option<&SectionRelaxDeltas>,
    mut resolve_symbol: impl FnMut(object::SymbolIndex) -> Option<RelaxSymbolInfo>,
    emit_relocs: bool,
    rvc: bool,
) -> (Vec<(u64, u32)>, Option<u64>) {
    let mut raw_deltas = Vec::new();
    let mut min_unrelaxed_margin: Option<u64> = None;
    let mut prev_call: Option<(u64, object::SymbolIndex)> = None;
    let mut prev_hi20: Option<(u64, object::SymbolIndex, i64)> = None;
    let mut prev_lo12: Option<(u64, object::SymbolIndex, i64)> = None;
    let mut new_cumulative_delta: u64 = 0;

    // We need to find deletions in offset order. Each R_RISCV_RELAX stays after the relocation that
    // it modifies, since they share an offset.
    for rel in ordered_relocations(relocations) {
        match rel.raw_type() {
            object::elf::R_RISCV_ALIGN => {
                let input_offset = rel.offset();
                if rel.addend() <= 0
                    || existing_deltas.is_some_and(|d| d.has_delta_at(input_offset))
                {
                    prev_call = None;
                    prev_hi20 = None;
                    prev_lo12 = None;
                    continue;
                }

                let existing_cum = existing_deltas.map_or(0, |d| {
                    // Cumulative bytes deleted strictly before this input offset.
                    let idx = d
                        .deltas()
                        .partition_point(|e| e.input_offset < input_offset);
                    if idx == 0 {
                        0
                    } else {
                        d.deltas()[idx - 1].cumulative_deleted
                    }
                });
                if let Some(bytes_to_remove) = riscv_align_removed_bytes(
                    section_output_address,
                    input_offset,
                    existing_cum,
                    new_cumulative_delta,
                    rel.addend(),
                ) {
                    raw_deltas.push((input_offset, bytes_to_remove));
                    new_cumulative_delta =
                        new_cumulative_delta.saturating_add(u64::from(bytes_to_remove));
                }

                prev_call = None;
                prev_hi20 = None;
                prev_lo12 = None;
            }
            object::elf::R_RISCV_CALL | object::elf::R_RISCV_CALL_PLT => {
                prev_call = rel.symbol().map(|sym_idx| (rel.offset(), sym_idx));
                prev_hi20 = None;
                prev_lo12 = None;
            }
            object::elf::R_RISCV_HI20 => {
                prev_hi20 = rel
                    .symbol()
                    .map(|sym_idx| (rel.offset(), sym_idx, rel.addend()));
                prev_call = None;
                prev_lo12 = None;
            }
            object::elf::R_RISCV_LO12_I | object::elf::R_RISCV_LO12_S => {
                prev_lo12 = rel
                    .symbol()
                    .map(|sym_idx| (rel.offset(), sym_idx, rel.addend()));
                prev_call = None;
                prev_hi20 = None;
            }
            object::elf::R_RISCV_RELAX => {
                if let Some((call_offset, sym_idx)) = prev_call
                    && rel.offset() == call_offset
                    && let Some(off2) = call_offset.checked_add(2)
                    && let Some(off4) = call_offset.checked_add(4)
                    && !existing_deltas
                        .is_some_and(|d| d.has_delta_at(off2) || d.has_delta_at(off4))
                {
                    if let Some(info) = resolve_symbol(sym_idx)
                        && !info.is_interposable
                        && !info.is_ifunc
                    {
                        let call_output_offset = existing_deltas.map_or(call_offset, |deltas| {
                            deltas.input_to_output_offset(call_offset)
                        });
                        let call_pc = section_output_address.wrapping_add(call_output_offset);
                        let distance = riscv_call_distance(info.output_address, call_pc);
                        let off = call_offset as usize;
                        let rd = if off
                            .checked_add(8)
                            .is_some_and(|end| end <= section_bytes.len())
                        {
                            let jalr_word = u32::from_le_bytes(
                                section_bytes[off + 4..off + 8].try_into().unwrap(),
                            );
                            Some((jalr_word >> 7) & 0x1f)
                        } else {
                            None
                        };
                        if rvc
                            && C::ADDRESS_SIZE == 4
                            && let Some(rd) = rd
                            && rd == 1
                            && riscv_distance_fits_cjal_i128(distance)
                        {
                            // Delete 6 bytes starting at call_offset + 2 (keeps 2 bytes for c.jal).
                            raw_deltas.push((off2, 6));
                            new_cumulative_delta = new_cumulative_delta.saturating_add(6);
                        } else if riscv_distance_fits_jal_i128(distance) {
                            // Delete the jalr instruction (4 bytes at call_offset + 4).
                            raw_deltas.push((off4, 4));
                            new_cumulative_delta = new_cumulative_delta.saturating_add(4);
                        } else {
                            // Record how far this candidate is from the JAL range boundary so the
                            // caller can decide whether a rescan is worthwhile given the total
                            // bytes deleted so far.
                            let jal_max = u128::from(JAL_RANGE.end().unsigned_abs());
                            let margin =
                                u64::try_from(distance.unsigned_abs().saturating_sub(jal_max))
                                    .unwrap_or(u64::MAX);
                            min_unrelaxed_margin =
                                Some(min_unrelaxed_margin.map_or(margin, |m| m.min(margin)));
                        }
                    }
                } else if let Some((hi20_offset, sym_idx, addend)) = prev_hi20
                    && rel.offset() == hi20_offset
                    && let Some(hi20_off2) = hi20_offset.checked_add(2)
                    && !existing_deltas
                        .is_some_and(|d| d.has_delta_at(hi20_offset) || d.has_delta_at(hi20_off2))
                    && let Some(info) = resolve_symbol(sym_idx)
                    && !info.is_interposable
                    && !info.is_ifunc
                {
                    let output_address = info.output_address;
                    let off = hi20_offset as usize;
                    if off
                        .checked_add(4)
                        .is_some_and(|end| end <= section_bytes.len())
                    {
                        let lui_word =
                            u32::from_le_bytes(section_bytes[off..off + 4].try_into().unwrap());
                        let rd = (lui_word >> 7) & 0x1f;
                        let value = output_address.wrapping_add_signed(addend);
                        if !emit_relocs && RelaxationKind::hi20_is_zero(value, C::ADDRESS_SIZE) {
                            raw_deltas.push((hi20_offset, 4));
                            new_cumulative_delta = new_cumulative_delta.saturating_add(4);
                        } else if rvc && !emit_relocs && RelaxationKind::rd_valid_for_clui(rd) {
                            if RelaxationKind::hi20_fits_clui(value) {
                                raw_deltas.push((hi20_off2, 2));
                                new_cumulative_delta = new_cumulative_delta.saturating_add(2);
                            } else {
                                let margin = RelaxationKind::hi20_clui_margin(value);
                                min_unrelaxed_margin =
                                    Some(min_unrelaxed_margin.map_or(margin, |m| m.min(margin)));
                            }
                        }
                    }
                } else if let Some((lo12_offset, sym_idx, addend)) = prev_lo12
                    && rel.offset() == lo12_offset
                    && !emit_relocs
                    && !existing_deltas.is_some_and(|d| d.has_delta_at(lo12_offset))
                    && (lo12_offset as usize)
                        .checked_add(4)
                        .is_some_and(|end| end <= section_bytes.len())
                    && let Some(info) = resolve_symbol(sym_idx)
                    && !info.is_interposable
                    && !info.is_ifunc
                    && RelaxationKind::hi20_is_zero(
                        info.output_address.wrapping_add_signed(addend),
                        C::ADDRESS_SIZE,
                    )
                {
                    raw_deltas.push((lo12_offset, 0));
                }
                prev_call = None;
                prev_hi20 = None;
                prev_lo12 = None;
            }
            _ => {
                prev_call = None;
                prev_hi20 = None;
                prev_lo12 = None;
            }
        }
    }

    (raw_deltas, min_unrelaxed_margin)
}

/// Symbols that `collect_relaxation_deltas` may resolve.
fn collect_relaxation_referenced_symbols<C: ElfClass, R: Relocation<Platform = Elf<C>>>(
    relocations: impl Iterator<Item = R> + Clone,
    existing_deltas: Option<&SectionRelaxDeltas>,
) -> Vec<object::SymbolIndex> {
    let mut symbols = Vec::new();
    let mut prev_call: Option<(u64, object::SymbolIndex)> = None;
    let mut prev_hi20: Option<(u64, object::SymbolIndex)> = None;
    let mut prev_lo12: Option<(u64, object::SymbolIndex)> = None;

    for rel in ordered_relocations(relocations) {
        match rel.raw_type() {
            object::elf::R_RISCV_ALIGN => {
                prev_call = None;
                prev_hi20 = None;
                prev_lo12 = None;
            }
            object::elf::R_RISCV_CALL | object::elf::R_RISCV_CALL_PLT => {
                prev_call = rel.symbol().map(|sym_idx| (rel.offset(), sym_idx));
                prev_hi20 = None;
                prev_lo12 = None;
            }
            object::elf::R_RISCV_HI20 => {
                prev_hi20 = rel.symbol().map(|sym_idx| (rel.offset(), sym_idx));
                prev_call = None;
                prev_lo12 = None;
            }
            object::elf::R_RISCV_LO12_I | object::elf::R_RISCV_LO12_S => {
                prev_lo12 = rel.symbol().map(|sym_idx| (rel.offset(), sym_idx));
                prev_call = None;
                prev_hi20 = None;
            }
            object::elf::R_RISCV_RELAX => {
                if let Some((call_offset, sym_idx)) = prev_call
                    && rel.offset() == call_offset
                    && let Some(off2) = call_offset.checked_add(2)
                    && let Some(off4) = call_offset.checked_add(4)
                    && !existing_deltas
                        .is_some_and(|d| d.has_delta_at(off2) || d.has_delta_at(off4))
                {
                    symbols.push(sym_idx);
                } else if let Some((hi20_offset, sym_idx)) = prev_hi20
                    && rel.offset() == hi20_offset
                    && let Some(hi20_off2) = hi20_offset.checked_add(2)
                    && !existing_deltas
                        .is_some_and(|d| d.has_delta_at(hi20_offset) || d.has_delta_at(hi20_off2))
                {
                    symbols.push(sym_idx);
                } else if let Some((lo12_offset, sym_idx)) = prev_lo12
                    && rel.offset() == lo12_offset
                    && !existing_deltas.is_some_and(|d| d.has_delta_at(lo12_offset))
                {
                    symbols.push(sym_idx);
                }
                prev_call = None;
                prev_hi20 = None;
                prev_lo12 = None;
            }
            _ => {
                prev_call = None;
                prev_hi20 = None;
                prev_lo12 = None;
            }
        }
    }

    symbols
}

#[cfg(test)]
mod tests {
    use super::*;
    use elyld_platform::Arch as _;

    #[test]
    fn write_plt_entry_supports_forward_and_backward_got() {
        let mut entry = [0u8; PLT_ENTRY_SIZE as usize];
        // Forward: got > plt
        ElfRiscV64::write_plt_entry(&mut entry, 0x2000, 0x1000).unwrap();
        let (off, _) = RiscVInstruction::UiType.read_value(&entry[0..8]);
        assert_eq!(0x1000u64.wrapping_add(off), 0x2000);

        // Backward: got < plt
        ElfRiscV64::write_plt_entry(&mut entry, 0x1000, 0x2000).unwrap();
        let (off, _) = RiscVInstruction::UiType.read_value(&entry[0..8]);
        assert_eq!(0x2000u64.wrapping_add(off), 0x1000);

        // Exact lower and upper AUIPC+LD bounds.
        let plt = 0x1_0000_0000u64;
        ElfRiscV64::write_plt_entry(&mut entry, plt - 0x8000_0800, plt).unwrap();
        ElfRiscV64::write_plt_entry(&mut entry, plt + 0x7fff_f7ff, plt).unwrap();

        // Out of range fails closed.
        assert!(ElfRiscV64::write_plt_entry(&mut entry, plt - 0x8000_0801, plt).is_err());
        assert!(ElfRiscV64::write_plt_entry(&mut entry, plt + 0x7fff_f800, plt).is_err());

        // Short buffer fails closed.
        let mut short = [0u8; 8];
        assert!(ElfRiscV64::write_plt_entry(&mut short, 0x2000, 0x1000).is_err());
    }

    #[test]
    fn new_relaxation_unknown_reloc_returns_none() {
        assert!(
            ElfRiscV64::new_relaxation(
                object::elf::RelocationType(0xffff),
                &[],
                0,
                elyld_platform::value_flags::ValueFlags::empty(),
                elyld_platform::OutputKind::StaticExecutable(
                    elyld_platform::cli::RelocationModel::Fixed
                ),
                shf::EXECINSTR,
                None,
                0x1000,
                0x1000,
                0,
                None,
            )
            .is_none()
        );
    }

    #[test]
    fn collect_relaxation_deltas_handles_malformed_align_odd_call_and_neg_clui() {
        use object::LittleEndian;
        use object::elf::Rela64;
        use object::endian::{I64, U64};

        let mk_rela = |offset: u64, sym: u32, r_type: object::elf::RelocationType, addend: i64| {
            ElfRela::new(Rela64 {
                r_offset: U64::new(LittleEndian, offset),
                r_info: U64::new(LittleEndian, (u64::from(sym) << 32) | u64::from(r_type.0)),
                r_addend: I64::new(LittleEndian, addend),
            })
        };

        let rela_align = mk_rela(0, 0, object::elf::R_RISCV_ALIGN, -1);
        let (deltas, _) = collect_relaxation_deltas::<Class64, _>(
            0x1000,
            &[0x13, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00, 0x00],
            std::iter::once(rela_align),
            None,
            |_| None,
            false,
            true,
        );
        assert!(deltas.is_empty());

        // Odd call target within JAL_RANGE must not relax and must not underflow margin.
        let rela_call = mk_rela(0, 1, object::elf::R_RISCV_CALL_PLT, 0);
        let rela_relax = mk_rela(0, 0, object::elf::R_RISCV_RELAX, 0);
        let (deltas, margin) = collect_relaxation_deltas::<Class64, _>(
            0x1000,
            &[0x97, 0x00, 0x00, 0x00, 0xe7, 0x80, 0x00, 0x00],
            [rela_call, rela_relax].into_iter(),
            None,
            |_| {
                Some(RelaxSymbolInfo {
                    output_address: 0x1003,
                    is_interposable: false,
                    is_ifunc: false,
                })
            },
            false,
            true,
        );
        assert!(deltas.is_empty());
        assert_eq!(margin, Some(0));

        // Negative 64-bit sign-extended HI20 in [-32, -1] relaxes to c.lui.
        let rela_hi = mk_rela(0, 1, object::elf::R_RISCV_HI20, 0);
        // `lui a0, 0` (rd = 10, valid for c.lui)
        let lui_a0 = 0x0000_0537u32.to_le_bytes();
        let (deltas, _) = collect_relaxation_deltas::<Class64, _>(
            0x1000,
            &lui_a0,
            [rela_hi, rela_relax].into_iter(),
            None,
            |_| {
                Some(RelaxSymbolInfo {
                    output_address: 0xffff_ffff_ffff_0000,
                    is_interposable: false,
                    is_ifunc: false,
                })
            },
            false,
            true,
        );
        assert_eq!(deltas, vec![(2, 2)]);
    }

    #[test]
    fn high_part_and_tlsdesc_relocations_registered() {
        assert!(ElfRiscV64::high_part_relocations().contains(&object::elf::R_RISCV_TLSDESC_HI20));
        for raw in [
            object::elf::R_RISCV_TLSDESC_HI20,
            object::elf::R_RISCV_TLSDESC_LOAD_LO12,
            object::elf::R_RISCV_TLSDESC_ADD_LO12,
            object::elf::R_RISCV_TLSDESC_CALL,
        ] {
            assert!(ElfRiscV64::relocation_from_raw(raw).is_ok());
        }
    }
}
