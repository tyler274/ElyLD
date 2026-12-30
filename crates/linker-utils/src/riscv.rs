use crate::bit_misc::BitExtraction;
use crate::elf::{
    AllowedRange, RelocationKind, RelocationKindInfo, RelocationSize, RiscVInstruction,
};
use crate::relaxation::RelocationModifier;
use crate::utils::{and_from_slice, or_from_slice, u32_from_slice};

/// Inclusive lower bound for a signed 21-bit 2-byte-aligned JAL displacement.
pub const RISCV_JAL_MIN: i64 = -(1i64 << 20);

/// Inclusive upper bound for a signed 21-bit 2-byte-aligned JAL displacement.
pub const RISCV_JAL_MAX: i64 = (1i64 << 20) - 2;

/// Inclusive lower bound for a signed 12-bit 2-byte-aligned C.JAL displacement.
pub const RISCV_CJAL_MIN: i64 = -(1i64 << 11);

/// Inclusive upper bound for a signed 12-bit 2-byte-aligned C.JAL displacement.
pub const RISCV_CJAL_MAX: i64 = (1i64 << 11) - 2;

/// Inclusive lower bound for a delta representable by `AUIPC + I/S-type` (signed 20/12 split).
pub const RISCV_UI_DELTA_MIN: i128 = -0x8000_0800;

/// Inclusive upper bound for a delta representable by `AUIPC + I/S-type` (signed 20/12 split).
pub const RISCV_UI_DELTA_MAX: i128 = 0x7fff_f7ff;

/// JAL instruction range: signed 21-bit immediate, 2-byte aligned.
pub const JAL_RANGE: std::ops::RangeInclusive<i64> = -(1i64 << 20)..=((1i64 << 20) - 1);

/// C.JAL instruction range: signed 12-bit immediate, 2-byte aligned.
pub const CJAL_RANGE: std::ops::RangeInclusive<i64> = -(1i64 << 11)..=((1i64 << 11) - 1);

#[inline]
#[must_use]
pub const fn riscv_hi20_signed(value: u64) -> i64 {
    (value.wrapping_add(0x800) as i64) >> 12
}

#[inline]
#[must_use]
pub const fn riscv_ui_delta_fits(delta: i128) -> bool {
    delta >= RISCV_UI_DELTA_MIN && delta <= RISCV_UI_DELTA_MAX
}

#[inline]
#[must_use]
pub const fn riscv_call_distance(target_address: u64, pc_address: u64) -> i128 {
    (target_address as i128) - (pc_address as i128)
}

#[inline]
#[must_use]
pub const fn riscv_distance_fits_jal_i128(distance: i128) -> bool {
    (distance & 1) == 0 && distance >= RISCV_JAL_MIN as i128 && distance <= RISCV_JAL_MAX as i128
}

#[inline]
#[must_use]
pub const fn riscv_distance_fits_cjal_i128(distance: i128) -> bool {
    (distance & 1) == 0 && distance >= RISCV_CJAL_MIN as i128 && distance <= RISCV_CJAL_MAX as i128
}

#[inline]
#[must_use]
pub const fn riscv_align_removed_bytes(
    section_output_address: u64,
    input_offset: u64,
    existing_cum: u64,
    new_cum: u64,
    addend: i64,
) -> Option<u32> {
    if addend <= 0 {
        return None;
    }
    let addend_u64 = addend as u64;
    let output_offset = input_offset
        .saturating_sub(existing_cum)
        .saturating_sub(new_cum);
    let Some(p) = section_output_address.checked_add(output_offset) else {
        return None;
    };
    let Some(alignment_seed) = addend_u64.checked_add(1) else {
        return None;
    };
    let Some(alignment) = alignment_seed.checked_next_power_of_two() else {
        return None;
    };
    let Some(desired) = p.checked_next_multiple_of(alignment) else {
        return None;
    };
    let Some(actual) = p.checked_add(addend_u64) else {
        return None;
    };
    if actual <= desired {
        return None;
    }
    let removed = actual - desired;
    if removed > addend_u64 || removed > u32::MAX as u64 {
        return None;
    }
    Some(removed as u32)
}

#[inline]
#[must_use]
pub fn distance_fits_jal(distance: i64) -> bool {
    (distance & 1) == 0 && JAL_RANGE.contains(&distance)
}

#[inline]
#[must_use]
pub fn distance_fits_cjal(distance: i64) -> bool {
    (distance & 1) == 0 && CJAL_RANGE.contains(&distance)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelaxationKind {
    /// Leave the instruction alone. Used when we only want to change the kind of relocation used.
    NoOp,

    /// Replace with nop
    ReplaceWithNop,

    /// Rewrite auipc+jalr to jal.
    CallToJal,

    /// Rewrite auipc+jalr to c.jal (RiscV32 only).
    CallToCJal,

    /// Rewrite 4-byte `lui rd, imm` to 2-byte `c.lui rd, nzimm`.
    Hi20ToCLui,

    /// Delete the `lui` instruction entirely when `%hi(value)` is zero.
    Hi20Delete,

    /// Rewrite the `rs1` field of an I-type or S-type instruction from the deleted `lui`'s `rd` to
    /// `x0`.
    Lo12Rs1ToZero,
}

impl RelaxationKind {
    pub fn apply(self, section_bytes: &mut [u8], offset_in_section: &mut u64, _addend: &mut i64) {
        let offset = *offset_in_section as usize;
        match self {
            RelaxationKind::NoOp => {}
            RelaxationKind::ReplaceWithNop => {
                section_bytes[offset..offset + 4].copy_from_slice(&[
                    0x13, 0x0, 0x0, 0x0, // nop
                ]);
            }
            RelaxationKind::CallToJal => {
                let auipc_word = u32_from_slice(&section_bytes[offset..]);
                let rd = (auipc_word >> 7) & 0x1f;
                let jal_base = 0x6fu32 | (rd << 7);
                section_bytes[offset..offset + 4].copy_from_slice(&jal_base.to_le_bytes());
            }
            RelaxationKind::CallToCJal => {
                let cjal_base = 0x2001u16;
                section_bytes[offset..offset + 2].copy_from_slice(&cjal_base.to_le_bytes());
            }
            RelaxationKind::Hi20ToCLui => {
                let lui_lo = u16::from_le_bytes([section_bytes[offset], section_bytes[offset + 1]]);
                let rd = (lui_lo >> 7) & 0x1f;
                let clui_base: u16 = 0x6001 | (rd << 7);
                section_bytes[offset..offset + 2].copy_from_slice(&clui_base.to_le_bytes());
            }
            RelaxationKind::Hi20Delete => {}
            RelaxationKind::Lo12Rs1ToZero => {
                let word = u32_from_slice(&section_bytes[offset..]);
                let word = word & !RS1_MASK;
                section_bytes[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
            }
        }
    }

    #[must_use]
    pub fn next_modifier(&self) -> RelocationModifier {
        match self {
            RelaxationKind::CallToJal | RelaxationKind::CallToCJal | RelaxationKind::Hi20Delete => {
                RelocationModifier::SkipNextRelocation
            }
            _ => RelocationModifier::Normal,
        }
    }

    /// Returns true if the HI20 value is zero, meaning the `lui` instruction can be deleted
    /// entirely and the following LO12 instruction's rs1 changed to x0.
    #[must_use]
    pub fn hi20_is_zero(value: u64, address_size: u64) -> bool {
        let hi20 = value.wrapping_add(0x800) >> 12;

        if address_size == 4 {
            (hi20 & 0xf_ffff) == 0
        } else {
            hi20 == 0
        }
    }

    /// Returns true if the HI20 value (i.e. `(value + 0x800) >> 12`, sign-extended) fits in the
    /// c.lui 6-bit signed non-zero immediate range: [-32, -1] ∪ [1, 31].
    #[must_use]
    pub fn hi20_fits_clui(value: u64) -> bool {
        let hi20_signed = riscv_hi20_signed(value);
        (-32..=-1).contains(&hi20_signed) || (1..=31).contains(&hi20_signed)
    }

    /// Distance margin (in bytes) from the `c.lui` range boundary when `!hi20_fits_clui(value)`.
    #[must_use]
    pub const fn hi20_clui_margin(value: u64) -> u64 {
        let hi20_signed = riscv_hi20_signed(value);
        if hi20_signed > 31 {
            (hi20_signed as u64 - 31).saturating_mul(0x1000)
        } else if hi20_signed < -32 {
            // Address decreases from relaxation push hi20 further negative.
            u64::MAX
        } else {
            // hi20 == 0: needs to cross one page boundary.
            0x1000
        }
    }

    /// Returns true if the rd register is valid for c.lui.
    #[must_use]
    pub fn rd_valid_for_clui(rd: u32) -> bool {
        rd != 0 && rd != 2
    }

    /// Returns the `RelocationKindInfo` to use when a HI20 relocation has been relaxed to c.lui.
    #[must_use]
    pub fn clui_rel_info() -> RelocationKindInfo {
        RelocationKindInfo {
            kind: RelocationKind::Absolute,
            size: RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::CluiType),
            mask: None,
            range: AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            alignment: 1,
            bias: None,
            thunkable: false,
            implicit_addend: false,
        }
    }
}

#[must_use]
pub const fn relocation_type_from_raw(
    r_type: object::elf::RelocationType,
) -> Option<RelocationKindInfo> {
    // The relocation listing following the order defined in the standard:
    // https://github.com/riscv-non-isa/riscv-elf-psabi-doc/blob/master/riscv-elf.adoc#relocations
    let (kind, size, mask, range, alignment) = match r_type {
        object::elf::R_RISCV_NONE => (
            RelocationKind::None,
            RelocationSize::ByteSize(0),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_32 => (
            RelocationKind::Absolute,
            RelocationSize::ByteSize(4),
            None,
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_64 => (
            RelocationKind::Absolute,
            RelocationSize::ByteSize(8),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_BRANCH => (
            RelocationKind::Relative,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::BType),
            None,
            // Can represent an even signed 13-bit offset (-4096 to +4094).
            AllowedRange::new(-(2i64.pow(12)), 2i64.pow(12) - 1),
            2,
        ),
        object::elf::R_RISCV_JAL => (
            RelocationKind::Relative,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::JType),
            None,
            // Can represent an even signed 21-bit offset (-1MiB to +1MiB-2).
            AllowedRange::new(-(2i64.pow(20)), 2i64.pow(20) - 1),
            2,
        ),
        object::elf::R_RISCV_CALL | object::elf::R_RISCV_CALL_PLT => (
            RelocationKind::PltRelative,
            RelocationSize::bit_mask_riscv(0, 64, RiscVInstruction::UiType),
            None,
            // Can represent signed or unsigned value.
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_GOT_HI20 => (
            RelocationKind::GotRelative,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::UType),
            None,
            // Can represent signed or unsigned value.
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_TLS_GOT_HI20 => (
            RelocationKind::GotTpOff,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::UType),
            None,
            // Can represent signed or unsigned value.
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_TLS_GD_HI20 => (
            RelocationKind::TlsGd,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::UType),
            None,
            // Can represent signed or unsigned value.
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_PCREL_HI20 => (
            RelocationKind::Relative,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::UType),
            None,
            // Can represent signed or unsigned value.
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_PCREL_LO12_I => (
            RelocationKind::RelativeRiscVLow12,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::IType),
            None,
            // Can represent signed or unsigned value.
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_PCREL_LO12_S => (
            RelocationKind::RelativeRiscVLow12,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::SType),
            None,
            // Can represent signed or unsigned value.
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_HI20 => (
            RelocationKind::Absolute,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::UType),
            None,
            // Can represent signed or unsigned value.
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_LO12_I => (
            RelocationKind::Absolute,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::IType),
            None,
            // Can represent signed or unsigned value.
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_LO12_S => (
            RelocationKind::Absolute,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::SType),
            None,
            // Can represent signed or unsigned value.
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_TPREL_HI20 => (
            RelocationKind::TpOff,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::UType),
            None,
            // Can represent signed or unsigned value.
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_TPREL_LO12_I => (
            RelocationKind::TpOff,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::IType),
            None,
            // Can represent signed or unsigned value.
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_TPREL_LO12_S => (
            RelocationKind::TpOff,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::SType),
            None,
            // Can represent signed or unsigned value.
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_TPREL_ADD => (
            RelocationKind::None,
            RelocationSize::ByteSize(0),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_ADD8 => (
            RelocationKind::AbsoluteAddition,
            RelocationSize::ByteSize(1),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_ADD16 => (
            RelocationKind::AbsoluteAddition,
            RelocationSize::ByteSize(2),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_ADD32 => (
            RelocationKind::AbsoluteAddition,
            RelocationSize::ByteSize(4),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_ADD64 => (
            RelocationKind::AbsoluteAddition,
            RelocationSize::ByteSize(8),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_SUB8 => (
            RelocationKind::AbsoluteSubtraction,
            RelocationSize::ByteSize(1),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_SUB16 => (
            RelocationKind::AbsoluteSubtraction,
            RelocationSize::ByteSize(2),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_SUB32 => (
            RelocationKind::AbsoluteSubtraction,
            RelocationSize::ByteSize(4),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_SUB64 => (
            RelocationKind::AbsoluteSubtraction,
            RelocationSize::ByteSize(8),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_GOT32_PCREL => (
            RelocationKind::GotRelative,
            RelocationSize::ByteSize(4),
            None,
            // Can represent signed or unsigned value.
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_ALIGN => (
            RelocationKind::Alignment,
            RelocationSize::ByteSize(0),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_RVC_BRANCH => (
            RelocationKind::Relative,
            RelocationSize::bit_mask_riscv(0, 16, RiscVInstruction::CbType),
            None,
            AllowedRange::new(-(2i64.pow(8)), 2i64.pow(8) - 1),
            2,
        ),
        object::elf::R_RISCV_RVC_JUMP => (
            RelocationKind::Relative,
            RelocationSize::bit_mask_riscv(0, 16, RiscVInstruction::CjType),
            None,
            AllowedRange::new(-(2i64.pow(11)), 2i64.pow(11) - 1),
            2,
        ),
        object::elf::R_RISCV_RELAX => (
            RelocationKind::None,
            RelocationSize::ByteSize(0),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_SUB6 => (
            RelocationKind::AbsoluteSubtractionWord6,
            RelocationSize::ByteSize(1),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_SET6 => (
            RelocationKind::AbsoluteSetWord6,
            RelocationSize::ByteSize(1),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_SET8 => (
            RelocationKind::AbsoluteSet,
            RelocationSize::ByteSize(1),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_SET16 => (
            RelocationKind::AbsoluteSet,
            RelocationSize::ByteSize(2),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_SET32 => (
            RelocationKind::AbsoluteSet,
            RelocationSize::ByteSize(4),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_32_PCREL => (
            RelocationKind::Relative,
            RelocationSize::ByteSize(4),
            None,
            // Can represent signed or unsigned value.
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_PLT32 => (
            RelocationKind::PltRelative,
            RelocationSize::ByteSize(4),
            None,
            // Can represent signed or unsigned value.
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        // We process the subtraction in the SUB_ULEB128 relocation,
        // thus we skip the first relocation in the pair.
        object::elf::R_RISCV_SET_ULEB128 => (
            RelocationKind::Relative,
            RelocationSize::ByteSize(0),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_SUB_ULEB128 => (
            RelocationKind::PairSubtractionULEB128RiscV,
            RelocationSize::ByteSize(8),
            None,
            AllowedRange::no_check(),
            1,
        ),
        // RISC-V psABI TLSDESC sequence:
        //   .Ltlsdesc: auipc a0, %tlsdesc_hi(sym)           (R_RISCV_TLSDESC_HI20 -> sym)
        //              ld    t0, %tlsdesc_load_lo(.Ltlsdesc)(a0)
        //              addi  a0, a0, %tlsdesc_add_lo(.Ltlsdesc)
        //              jalr  t0, 0(t0)                      (R_RISCV_TLSDESC_CALL -> .Ltlsdesc)
        // Only HI20 references the TLS symbol (setting GOT_TLS_DESCRIPTOR).
        // LO12 and CALL reference the local HI20 label, so CALL uses
        // RelocationKind::None to avoid allocating a spurious GOT slot for a label.
        object::elf::R_RISCV_TLSDESC_HI20 => (
            RelocationKind::TlsDesc,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::UType),
            None,
            AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)),
            1,
        ),
        object::elf::R_RISCV_TLSDESC_LOAD_LO12 | object::elf::R_RISCV_TLSDESC_ADD_LO12 => (
            RelocationKind::RelativeRiscVLow12,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::IType),
            None,
            AllowedRange::no_check(),
            1,
        ),
        object::elf::R_RISCV_TLSDESC_CALL => (
            RelocationKind::None,
            RelocationSize::ByteSize(0),
            None,
            AllowedRange::no_check(),
            1,
        ),
        _ => return None,
    };

    Some(RelocationKindInfo {
        kind,
        size,
        mask,
        range,
        alignment,
        bias: None,
        thunkable: false,
        implicit_addend: false,
    })
}

/// Mask for the rs1 field (bits [19:15]) in R/I/S/B-type instructions.
const RS1_MASK: u32 = 0x1f << 15;

const UTYPE_IMMEDIATE_MASK: u32 = 0b0000_0000_0000_0000_0000_1111_1111_1111;
const ITYPE_IMMEDIATE_MASK: u32 = 0b0000_0000_0000_1111_1111_1111_1111_1111;
const STYPE_IMMEDIATE_MASK: u32 = 0b0000_0001_1111_1111_1111_0000_0111_1111;
const BTYPE_IMMEDIATE_MASK: u32 = 0b0000_0001_1111_1111_1111_0000_0111_1111;
const JTYPE_IMMEDIATE_MASK: u32 = 0b0000_0000_0000_0000_0000_1111_1111_1111;

const CBTYPE_IMMEDIATE_MASK: u16 = 0b1110_0011_1000_0011;
const CJTYPE_IMMEDIATE_MASK: u16 = 0b1110_0000_0000_0011;
// c.lui: [15:13]=funct3 [12]=nzimm[5] [11:7]=rd [6:2]=nzimm[4:0] [1:0]=op
const CLUITYPE_IMMEDIATE_MASK: u16 = 0b1110_1111_1000_0011;

impl RiscVInstruction {
    // Encode computed relocation value and store it based on the encoding of an instruction.
    // A handy page where one can easily find instruction encoding:
    // https://msyksphinz-self.github.io/riscv-isadoc/html/index.html.

    // During the build of the static libc.a, there are various places where the immediate operand
    // of an instruction is already filled up. Thus, we zero the bits before a relocation value is
    // applied.
    pub fn write_to_value(self, extracted_value: u64, _negative: bool, dest: &mut [u8]) {
        match self {
            RiscVInstruction::UiType => {
                RiscVInstruction::UType.write_to_value(extracted_value, _negative, &mut dest[..4]);
                RiscVInstruction::IType.write_to_value(extracted_value, _negative, &mut dest[4..]);
            }
            RiscVInstruction::UType => {
                // A final address calculation is represented as addition of HI20 and LO12, where
                // we must prevent add 0x800 in order to not make HI20 a huge negative if the final
                // value is a small negative value.
                // For instance, -10i32 (0xfffffff6) should become 0x0 (HI20) and 0xff6 (LO12).
                let mask = (extracted_value
                    .wrapping_add(0x800)
                    .extract_bit_range(12..32) as u32)
                    << 12;
                and_from_slice(dest, UTYPE_IMMEDIATE_MASK.to_le_bytes().as_slice());
                or_from_slice(dest, &mask.to_le_bytes());
            }
            RiscVInstruction::IType => {
                let mask = extracted_value << 20;
                and_from_slice(dest, ITYPE_IMMEDIATE_MASK.to_le_bytes().as_slice());
                or_from_slice(dest, &(mask as u32).to_le_bytes());
            }
            RiscVInstruction::SType => {
                let mut mask = extracted_value.extract_bit_range(0..5) << 7;
                mask |= extracted_value.extract_bit_range(5..12) << 25;
                and_from_slice(dest, STYPE_IMMEDIATE_MASK.to_le_bytes().as_slice());
                or_from_slice(dest, &(mask as u32).to_le_bytes());
            }
            RiscVInstruction::BType => {
                let mut mask = extracted_value.extract_bit(11) << 7;
                mask |= extracted_value.extract_bit_range(1..5) << 8;
                mask |= extracted_value.extract_bit_range(5..11) << 25;
                mask |= extracted_value.extract_bit(12) << 31;
                and_from_slice(dest, BTYPE_IMMEDIATE_MASK.to_le_bytes().as_slice());
                or_from_slice(dest, &(mask as u32).to_le_bytes());
            }
            RiscVInstruction::JType => {
                let mut mask = extracted_value.extract_bit_range(12..20) << 12;
                mask |= extracted_value.extract_bit(11) << 20;
                mask |= extracted_value.extract_bit_range(1..11) << 21;
                mask |= extracted_value.extract_bit(20) << 31;
                and_from_slice(dest, JTYPE_IMMEDIATE_MASK.to_le_bytes().as_slice());
                or_from_slice(dest, &(mask as u32).to_le_bytes());
            }
            RiscVInstruction::CbType => {
                let mut mask = extracted_value.extract_bit(5) << 2;
                mask |= extracted_value.extract_bit_range(1..3) << 3;
                mask |= extracted_value.extract_bit_range(6..8) << 5;
                // rs1' register takes 3 bits here
                mask |= extracted_value.extract_bit_range(3..5) << 10;
                mask |= extracted_value.extract_bit(8) << 12;
                // The compressed instruction only takes 2 bytes.
                and_from_slice(dest, CBTYPE_IMMEDIATE_MASK.to_le_bytes().as_slice());
                or_from_slice(dest, &mask.to_le_bytes()[..2]);
            }
            RiscVInstruction::CjType => {
                let mut mask = extracted_value.extract_bit(5) << 2;
                mask |= extracted_value.extract_bit_range(1..4) << 3;
                mask |= extracted_value.extract_bit(7) << 6;
                mask |= extracted_value.extract_bit(6) << 7;
                mask |= extracted_value.extract_bit(10) << 8;
                mask |= extracted_value.extract_bit_range(8..10) << 9;
                mask |= extracted_value.extract_bit(4) << 11;
                mask |= extracted_value.extract_bit(11) << 12;
                // The compressed instruction only takes 2 bytes.
                and_from_slice(dest, CJTYPE_IMMEDIATE_MASK.to_le_bytes().as_slice());
                or_from_slice(dest, &mask.to_le_bytes()[..2]);
            }
            RiscVInstruction::CluiType => {
                let hi20 = extracted_value.wrapping_add(0x800) >> 12;
                let mut mask = (hi20 & 0x1f) << 2; // nzimm[4:0]
                mask |= ((hi20 >> 5) & 1) << 12; // nzimm[5]
                and_from_slice(dest, CLUITYPE_IMMEDIATE_MASK.to_le_bytes().as_slice());
                or_from_slice(dest, &(mask as u16).to_le_bytes());
            }
        }
    }

    /// The inverse of `write_to_value`. Returns `(extracted_value, negative)`. Supplied `bytes`
    /// must be at least 4 bytes, otherwise we panic.
    #[must_use]
    pub fn read_value(self, bytes: &[u8]) -> (u64, bool) {
        match self {
            RiscVInstruction::UiType => {
                let hi_word = u32_from_slice(&bytes[..4]);
                let hi_imm = (hi_word & 0xffff_f000) as i32;
                let (lo, _) = RiscVInstruction::IType.read_value(&bytes[4..]);
                let combined = i64::from(hi_imm) + (lo as i64);
                (combined as u64, combined < 0)
            }
            RiscVInstruction::UType => {
                let value = u32_from_slice(bytes);
                let imm = (value >> 12) & 0xfffff;
                let adjusted = ((imm as i32) << 12) >> 12;
                ((adjusted as u64).wrapping_sub(0x800), false)
            }
            RiscVInstruction::IType => {
                let value = u32_from_slice(bytes);
                let imm = (value >> 20) & 0xfff;
                let sign_extended = ((imm as i32) << 20) >> 20;
                (sign_extended as u64, sign_extended < 0)
            }
            RiscVInstruction::SType => {
                let value = u32_from_slice(bytes);
                let imm_low = (value >> 7) & 0x1f;
                let imm_high = (value >> 25) & 0x7f;
                let imm = (imm_high << 5) | imm_low;
                let sign_extended = ((imm as i32) << 20) >> 20;
                (sign_extended as u64, sign_extended < 0)
            }
            RiscVInstruction::BType => {
                let value = u32_from_slice(bytes);
                let imm11 = (value >> 7) & 0x1;
                let imm1_4 = (value >> 8) & 0xf;
                let imm5_10 = (value >> 25) & 0x3f;
                let imm12 = (value >> 31) & 0x1;

                let imm = (imm12 << 12) | (imm11 << 11) | (imm5_10 << 5) | (imm1_4 << 1);
                let sign_extended = ((imm as i32) << 19) >> 19;
                (sign_extended as u64, sign_extended < 0)
            }
            RiscVInstruction::JType => {
                let value = u32_from_slice(bytes);
                let imm12_19 = (value >> 12) & 0xff;
                let imm11 = (value >> 20) & 0x1;
                let imm1_10 = (value >> 21) & 0x3ff;
                let imm20 = (value >> 31) & 0x1;

                let imm = (imm20 << 20) | (imm12_19 << 12) | (imm11 << 11) | (imm1_10 << 1);
                let sign_extended = ((imm as i32) << 11) >> 11;
                (sign_extended as u64, sign_extended < 0)
            }
            RiscVInstruction::CbType => {
                let value = u16::from_le_bytes([bytes[0], bytes[1]]);
                let imm5 = (value >> 2) & 0x1;
                let imm1_2 = (value >> 3) & 0x3;
                let imm6_7 = (value >> 5) & 0x3;
                let imm3_4 = (value >> 10) & 0x3;
                let imm8 = (value >> 12) & 0x1;

                let imm = (imm8 << 8) | (imm6_7 << 6) | (imm5 << 5) | (imm3_4 << 3) | (imm1_2 << 1);
                let sign_extended = (i32::from(imm) << 23) >> 23;
                (sign_extended as u64, sign_extended < 0)
            }
            RiscVInstruction::CjType => {
                let value = u16::from_le_bytes([bytes[0], bytes[1]]);
                let imm5 = (value >> 2) & 0x1;
                let imm1_3 = (value >> 3) & 0x7;
                let imm7 = (value >> 6) & 0x1;
                let imm6 = (value >> 7) & 0x1;
                let imm10 = (value >> 8) & 0x1;
                let imm8_9 = (value >> 9) & 0x3;
                let imm4 = (value >> 11) & 0x1;
                let imm11 = (value >> 12) & 0x1;

                let imm = (imm11 << 11)
                    | (imm10 << 10)
                    | (imm8_9 << 8)
                    | (imm7 << 7)
                    | (imm6 << 6)
                    | (imm5 << 5)
                    | (imm4 << 4)
                    | (imm1_3 << 1);
                let sign_extended = (i32::from(imm) << 20) >> 20;
                (sign_extended as u64, sign_extended < 0)
            }
            RiscVInstruction::CluiType => {
                let value = u16::from_le_bytes([bytes[0], bytes[1]]);
                let nzimm4_0 = (value >> 2) & 0x1f;
                let nzimm5 = (value >> 12) & 0x1;
                let nzimm = (nzimm5 << 5) | nzimm4_0;
                let hi20 = ((i32::from(nzimm) << 26) >> 26) as u64;
                let extracted = (hi20 << 12).wrapping_sub(0x800);
                (extracted, (hi20 as i64) < 0)
            }
        }
    }
}

#[test]
fn test_riscv_insn_immediate_mask() {
    for (mask, insn) in &[
        (UTYPE_IMMEDIATE_MASK, RiscVInstruction::UType),
        (ITYPE_IMMEDIATE_MASK, RiscVInstruction::IType),
        (STYPE_IMMEDIATE_MASK, RiscVInstruction::SType),
        (BTYPE_IMMEDIATE_MASK, RiscVInstruction::BType),
        (JTYPE_IMMEDIATE_MASK, RiscVInstruction::JType),
    ] {
        let mut dest = [0u8; 4];
        let value = if matches!(insn, RiscVInstruction::UType) {
            u64::MAX.wrapping_sub(0x800)
        } else {
            u64::MAX
        };
        insn.write_to_value(value, false, &mut dest);
        assert_eq!(!mask, u32::from_le_bytes(dest));
    }
}

#[test]
fn test_riscv_insn_rvcimmediate_mask() {
    for (mask, insn) in &[
        (CBTYPE_IMMEDIATE_MASK, RiscVInstruction::CbType),
        (CJTYPE_IMMEDIATE_MASK, RiscVInstruction::CjType),
    ] {
        let mut dest = [0u8; 2];
        insn.write_to_value(u64::from(u16::MAX), false, &mut dest);
        assert_eq!(!mask, u16::from_le_bytes(dest));
    }
}

#[test]
fn test_riscv_branch_and_clui_bounds() {
    assert!(distance_fits_jal(RISCV_JAL_MIN));
    assert!(distance_fits_jal(RISCV_JAL_MAX));
    assert!(!distance_fits_jal(RISCV_JAL_MIN - 2));
    assert!(!distance_fits_jal(RISCV_JAL_MAX + 2));
    assert!(!distance_fits_jal(3));
    assert!(!distance_fits_jal(-1));
    assert!(!distance_fits_jal((1 << 20) - 1));

    assert!(distance_fits_cjal(RISCV_CJAL_MIN));
    assert!(distance_fits_cjal(RISCV_CJAL_MAX));
    assert!(!distance_fits_cjal(RISCV_CJAL_MIN - 2));
    assert!(!distance_fits_cjal(RISCV_CJAL_MAX + 2));
    assert!(!distance_fits_cjal(1));

    assert!(RelaxationKind::hi20_fits_clui(0x0000_0000_0000_0800));
    assert!(RelaxationKind::hi20_fits_clui(0x0000_0000_0001_f7ff));
    assert!(!RelaxationKind::hi20_fits_clui(0x0000_0000_0001_f800));
    assert!(RelaxationKind::hi20_fits_clui(0xffff_ffff_ffff_f7ff));
    assert!(RelaxationKind::hi20_fits_clui(0xffff_ffff_ffff_0000));
    assert!(RelaxationKind::hi20_fits_clui(0xffff_ffff_fffd_f800));
    assert!(!RelaxationKind::hi20_fits_clui(0xffff_ffff_fffd_f7ff));
    assert!(!RelaxationKind::hi20_fits_clui(0x0000_0001_0001_0000));
    assert!(!RelaxationKind::hi20_fits_clui(0));

    assert_eq!(RelaxationKind::hi20_clui_margin(0), 0x1000);
    assert_eq!(RelaxationKind::hi20_clui_margin(0x0002_0000), 0x1000);
    assert_eq!(
        RelaxationKind::hi20_clui_margin(0xffff_ffff_fffd_f000),
        u64::MAX
    );

    assert!(riscv_ui_delta_fits(RISCV_UI_DELTA_MIN));
    assert!(riscv_ui_delta_fits(RISCV_UI_DELTA_MAX));
    assert!(!riscv_ui_delta_fits(RISCV_UI_DELTA_MIN - 1));
    assert!(!riscv_ui_delta_fits(RISCV_UI_DELTA_MAX + 1));

    assert_eq!(riscv_call_distance(u64::MAX, 0), i128::from(u64::MAX));
    assert_eq!(riscv_call_distance(0, u64::MAX), -i128::from(u64::MAX));
    assert!(riscv_distance_fits_jal_i128(0));
    assert!(!riscv_distance_fits_jal_i128(1));
    assert!(!riscv_distance_fits_jal_i128(i128::from(u64::MAX)));

    assert_eq!(riscv_align_removed_bytes(0x1000, 0, 0, 0, -1), None);
    assert_eq!(riscv_align_removed_bytes(0x1000, 0, 0, 0, 0), None);
    assert_eq!(riscv_align_removed_bytes(0, 0, 0, 0, i64::MAX), None);
    assert_eq!(
        riscv_align_removed_bytes(0x1000, 0, 0, 0, i64::MAX),
        Some(4095)
    );
    assert_eq!(riscv_align_removed_bytes(u64::MAX, 16, 0, 0, 14), None);
    assert_eq!(riscv_align_removed_bytes(0x1000, 0, 0, 0, 14), Some(14));
    assert_eq!(riscv_align_removed_bytes(0x1004, 0, 0, 0, 14), Some(2));
    assert_eq!(riscv_align_removed_bytes(0x1000, 2, 10, 4, 14), Some(14));
}

#[test]
fn riscv_tlsdesc_relocations_match_psabi() {
    let hi = relocation_type_from_raw(object::elf::R_RISCV_TLSDESC_HI20)
        .expect("R_RISCV_TLSDESC_HI20 must be supported");
    assert_eq!(hi.kind, RelocationKind::TlsDesc);
    assert_eq!(
        hi.size,
        RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::UType)
    );
    assert_eq!(hi.alignment, 1);
    assert_eq!(hi.range, AllowedRange::new(-(2i64.pow(31)), 2i64.pow(32)));

    for raw in [
        object::elf::R_RISCV_TLSDESC_LOAD_LO12,
        object::elf::R_RISCV_TLSDESC_ADD_LO12,
    ] {
        let lo = relocation_type_from_raw(raw).expect("TLSDESC LO12 reloc must be supported");
        assert_eq!(lo.kind, RelocationKind::RelativeRiscVLow12);
        assert_eq!(
            lo.size,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::IType)
        );
        assert_eq!(lo.alignment, 1);
        assert_eq!(lo.range, AllowedRange::no_check());
    }

    // R_RISCV_TLSDESC_CALL references the local HI20 code label, not the TLS symbol,
    // so it must not allocate a GOT_TLS_DESCRIPTOR slot.
    let call = relocation_type_from_raw(object::elf::R_RISCV_TLSDESC_CALL)
        .expect("R_RISCV_TLSDESC_CALL must be supported");
    assert_eq!(call.kind, RelocationKind::None);
    assert_eq!(call.size, RelocationSize::ByteSize(0));
    assert_eq!(call.alignment, 1);

    // Check AUIPC+I-type sign wrap at +/-0x800 and small negative offset (-10).
    for delta in [-10i64, -0x800, 0, 0x7ff, 0x800] {
        let mut buf = [0x17, 0x05, 0x00, 0x00, 0x03, 0x32, 0x05, 0x00];
        RiscVInstruction::UiType.write_to_value(delta as u64, false, &mut buf);
        let (decoded, is_neg) = RiscVInstruction::UiType.read_value(&buf);
        assert_eq!(decoded as i64, delta);
        assert_eq!(is_neg, delta < 0);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_riscv_jal_and_cjal_even_and_bounded() {
        let distance: i64 = kani::any();
        if distance_fits_jal(distance) {
            assert!((distance & 1) == 0);
            assert!(distance >= RISCV_JAL_MIN);
            assert!(distance <= RISCV_JAL_MAX);
        }
        if distance_fits_cjal(distance) {
            assert!(distance_fits_jal(distance));
            assert!(distance >= RISCV_CJAL_MIN);
            assert!(distance <= RISCV_CJAL_MAX);
        }
    }

    #[kani::proof]
    fn kani_riscv_ui_delta_reconstructs() {
        let delta: i128 = kani::any();
        if riscv_ui_delta_fits(delta) {
            let d = delta as i64;
            let hi = d.wrapping_add(0x800) >> 12;
            let lo = d - (hi << 12);
            assert!((-0x8_0000..=0x7_ffff).contains(&hi));
            assert!((-2048..=2047).contains(&lo));
            assert_eq!((hi << 12) + lo, d);
        }
    }

    #[kani::proof]
    fn kani_riscv_clui_range_sound() {
        let value: u64 = kani::any();
        let hi20 = riscv_hi20_signed(value);
        if RelaxationKind::hi20_fits_clui(value) {
            assert!(hi20 != 0);
            assert!((-32..=31).contains(&hi20));
        } else {
            let _ = RelaxationKind::hi20_clui_margin(value);
        }
    }

    #[kani::proof]
    fn kani_riscv_align_removed_bytes_safe_and_bounded() {
        let base: u64 = kani::any();
        let input_offset: u64 = kani::any();
        let existing_cum: u64 = kani::any();
        let new_cum: u64 = kani::any();
        let addend: i64 = kani::any();
        if let Some(removed) =
            riscv_align_removed_bytes(base, input_offset, existing_cum, new_cum, addend)
        {
            assert!(addend > 0);
            assert!(u64::from(removed) <= addend as u64);
        }
    }

    #[kani::proof]
    fn kani_riscv_ui_type_roundtrip() {
        let delta: i128 = kani::any();
        if riscv_ui_delta_fits(delta) {
            let mut buf = [0x17, 0x0e, 0x00, 0x00, 0x03, 0x3e, 0x0e, 0x00];
            RiscVInstruction::UiType.write_to_value((delta as i64) as u64, false, &mut buf);
            let (read_back, is_neg) = RiscVInstruction::UiType.read_value(&buf);
            assert_eq!(read_back as i64 as i128, delta);
            assert_eq!(is_neg, delta < 0);
        }
    }

    #[kani::proof]
    fn kani_riscv_call_distance_no_overflow() {
        let target: u64 = kani::any();
        let pc: u64 = kani::any();
        let d = riscv_call_distance(target, pc);
        if riscv_distance_fits_cjal_i128(d) {
            assert!(riscv_distance_fits_jal_i128(d));
        }
        if riscv_distance_fits_jal_i128(d) {
            assert!((d & 1) == 0);
            assert!(d >= RISCV_JAL_MIN as i128);
            assert!(d <= RISCV_JAL_MAX as i128);
        }
    }

    #[kani::proof]
    fn kani_riscv_tlsdesc_reloc_contract() {
        let hi = relocation_type_from_raw(object::elf::R_RISCV_TLSDESC_HI20).unwrap();
        assert_eq!(hi.kind, RelocationKind::TlsDesc);
        assert_eq!(
            hi.size,
            RelocationSize::bit_mask_riscv(0, 32, RiscVInstruction::UType)
        );
        let load = relocation_type_from_raw(object::elf::R_RISCV_TLSDESC_LOAD_LO12).unwrap();
        assert_eq!(load.kind, RelocationKind::RelativeRiscVLow12);
        let add = relocation_type_from_raw(object::elf::R_RISCV_TLSDESC_ADD_LO12).unwrap();
        assert_eq!(add.kind, RelocationKind::RelativeRiscVLow12);
        let call = relocation_type_from_raw(object::elf::R_RISCV_TLSDESC_CALL).unwrap();
        assert_eq!(call.kind, RelocationKind::None);
        assert_eq!(call.size, RelocationSize::ByteSize(0));
    }

    #[kani::proof]
    fn kani_riscv_tlsdesc_hi20_lo12_split_exact() {
        let delta: i128 = kani::any();
        if riscv_ui_delta_fits(delta) {
            let mut buf = [0x17, 0x05, 0x00, 0x00, 0x03, 0x32, 0x05, 0x00];
            RiscVInstruction::UType.write_to_value((delta as i64) as u64, false, &mut buf[..4]);
            RiscVInstruction::IType.write_to_value((delta as i64) as u64, false, &mut buf[4..]);
            let (read_back, is_neg) = RiscVInstruction::UiType.read_value(&buf);
            assert_eq!(read_back as i64 as i128, delta);
            assert_eq!(is_neg, delta < 0);
        }
    }
}
