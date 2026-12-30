use crate::arch::{Arch, Class, Class32, Class64, Instruction, Relaxation, RelaxationByteRange};
use crate::asm_diff::BasicValueKind;
use crate::utils::decode_insn_with_objdump;
use crate::{ArchKind, Result};
use itertools::Itertools;
use linker_utils::elf::{DynamicRelocationKind, RelocationKindInfo, riscv_rel_type_to_string};
use linker_utils::relaxation::RelocationModifier;
use linker_utils::riscv::RelaxationKind;
use linker_utils::utils::u32_from_slice;
use std::fmt::Display;
use std::marker::PhantomData;

pub(crate) type RiscV64 = RiscV<Class64>;
pub(crate) type RiscV32 = RiscV<Class32>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct RiscV<C: Class>(PhantomData<C>);

impl<C: Class> Arch for RiscV<C> {
    type RType = RType<C>;

    type RelaxationKind = RelaxationKind;

    type RawInstruction = Option<String>;

    const MAX_RELAX_MODIFY_BEFORE: u64 = 0;
    const MAX_RELAX_MODIFY_AFTER: u64 = 4;

    fn possible_relaxations_do(
        r_type: Self::RType,
        _section_kind: object::SectionKind,
        mut cb: impl FnMut(crate::arch::Relaxation<Self>),
    ) {
        let mut relax = |relaxation_kind, new_r_type| {
            cb(Relaxation {
                relaxation_kind,
                new_r_type: RType(new_r_type, PhantomData),
                alt_r_type: None,
            });
        };

        match r_type.0 {
            object::elf::R_RISCV_CALL | object::elf::R_RISCV_CALL_PLT => {
                relax(RelaxationKind::CallToCJal, object::elf::R_RISCV_RVC_JUMP);
                relax(RelaxationKind::CallToJal, object::elf::R_RISCV_JAL);
                relax(RelaxationKind::ReplaceWithNop, object::elf::R_RISCV_NONE);
            }
            object::elf::R_RISCV_HI20 => {
                relax(RelaxationKind::Hi20Delete, object::elf::R_RISCV_NONE);
                relax(RelaxationKind::Hi20ToCLui, object::elf::R_RISCV_HI20);
            }
            object::elf::R_RISCV_LO12_I => {
                relax(RelaxationKind::Lo12Rs1ToZero, object::elf::R_RISCV_LO12_I);
            }
            object::elf::R_RISCV_LO12_S => {
                relax(RelaxationKind::Lo12Rs1ToZero, object::elf::R_RISCV_LO12_S);
            }
            _ => {}
        }

        relax(RelaxationKind::NoOp, r_type.0);
    }

    fn relaxation_byte_range(relaxation: Relaxation<Self>) -> RelaxationByteRange {
        let num_bytes = match relaxation.relaxation_kind {
            RelaxationKind::CallToCJal => 2,
            _ => 4,
        };
        RelaxationByteRange {
            offset_shift: 0,
            num_bytes,
        }
    }

    fn apply_relaxation(
        relaxation_kind: Self::RelaxationKind,
        section_bytes: &mut [u8],
        offset_in_section: &mut u64,
        addend: &mut i64,
    ) -> Result<()> {
        relaxation_kind.apply(section_bytes, offset_in_section, addend);
        Ok(())
    }

    fn next_relocation_modifier(relaxation_kind: Self::RelaxationKind) -> RelocationModifier {
        relaxation_kind.next_modifier()
    }

    fn instruction_to_string(instruction: &Instruction<Self>) -> String {
        if let Some(str) = instruction.raw_instruction.as_ref() {
            return str.to_owned();
        }
        String::new()
    }

    fn decode_instructions_in_range(
        section_bytes: &[u8],
        section_address: u64,
        _function_offset_in_section: u64,
        range: std::ops::Range<u64>,
    ) -> Vec<crate::arch::Instruction<'_, Self>> {
        let mut offset = range.start & !3;

        let mut instructions = Vec::new();

        let arch_kind = if C::ADDRESS_SIZE == 8 {
            ArchKind::RiscV64
        } else {
            ArchKind::RiscV32
        };

        while offset < range.end {
            if offset as usize + 4 > section_bytes.len() {
                break;
            }
            let bytes = &section_bytes[offset as usize..offset as usize + 4];
            let address = section_address + offset;

            let raw_instruction = decode_insn_with_objdump(bytes, address, arch_kind).ok();

            instructions.push(crate::arch::Instruction {
                raw_instruction,
                address,
                bytes,
            });

            offset += 4;
        }

        instructions
    }

    fn decode_plt_entry(
        plt_entry: &[u8],
        plt_base: u64,
        plt_offset: u64,
    ) -> Option<crate::arch::PltEntry> {
        decode_plt_entry_riscv(plt_entry, plt_base, plt_offset)
    }

    fn should_chain_relocations(chain_prefix: &[Self::RType]) -> bool {
        CHAINS.iter().any(|full_chain| {
            full_chain.len() >= chain_prefix.len()
                && full_chain.iter().zip(chain_prefix).all(|(a, b)| *a == b.0)
        })
    }

    fn get_relocation_base_mask(_relocation_info: &RelocationKindInfo) -> u64 {
        // RISC-V doesn't use page-based addressing like AArch64
        u64::MAX
    }

    fn relocation_to_pc_offset(_relocation_info: &RelocationKindInfo) -> u64 {
        // RISC-V PC-relative addressing is relative to the instruction being executed
        0
    }

    fn is_complete_chain(chain: impl Iterator<Item = Self::RType>) -> bool {
        let chain = chain.map(|r| r.0).collect_vec();
        for candidate in CHAINS {
            if candidate.starts_with(&chain) && *candidate != chain {
                return false;
            }
        }

        // Most RISC-V relocations that have HI/LO in their name can't be used by themselves
        const NOT_IN_ISOLATION: &[object::elf::RelocationType] = &[
            object::elf::R_RISCV_PCREL_HI20,
            object::elf::R_RISCV_PCREL_LO12_I,
            object::elf::R_RISCV_PCREL_LO12_S,
            object::elf::R_RISCV_HI20,
            object::elf::R_RISCV_LO12_I,
            object::elf::R_RISCV_LO12_S,
            object::elf::R_RISCV_GOT_HI20,
            object::elf::R_RISCV_TLS_GOT_HI20,
            object::elf::R_RISCV_TLS_GD_HI20,
            object::elf::R_RISCV_TLSDESC_HI20,
            object::elf::R_RISCV_TLSDESC_LOAD_LO12,
            object::elf::R_RISCV_TLSDESC_ADD_LO12,
            object::elf::R_RISCV_TLSDESC_CALL,
            object::elf::R_RISCV_TPREL_HI20,
            object::elf::R_RISCV_TPREL_LO12_I,
            object::elf::R_RISCV_TPREL_LO12_S,
        ];

        match chain.as_slice() {
            [r_type] => !NOT_IN_ISOLATION.contains(r_type),
            _ => true,
        }
    }

    fn get_basic_value_for_tp_offset() -> crate::asm_diff::BasicValueKind {
        BasicValueKind::TlsOffset
    }
}

// Common RISC-V relocation chains
const CHAINS: &[&[object::elf::RelocationType]] = &[
    // PC-relative addressing
    &[
        object::elf::R_RISCV_PCREL_HI20,
        object::elf::R_RISCV_PCREL_LO12_I,
    ],
    &[
        object::elf::R_RISCV_PCREL_HI20,
        object::elf::R_RISCV_PCREL_LO12_S,
    ],
    // Absolute addressing
    &[object::elf::R_RISCV_HI20, object::elf::R_RISCV_LO12_I],
    &[object::elf::R_RISCV_HI20, object::elf::R_RISCV_LO12_S],
    // GOT access
    &[
        object::elf::R_RISCV_GOT_HI20,
        object::elf::R_RISCV_PCREL_LO12_I,
    ],
    // TLS
    &[
        object::elf::R_RISCV_TLS_GOT_HI20,
        object::elf::R_RISCV_PCREL_LO12_I,
    ],
    &[
        object::elf::R_RISCV_TLS_GD_HI20,
        object::elf::R_RISCV_PCREL_LO12_I,
    ],
    &[
        object::elf::R_RISCV_TLSDESC_HI20,
        object::elf::R_RISCV_TLSDESC_LOAD_LO12,
        object::elf::R_RISCV_TLSDESC_ADD_LO12,
        object::elf::R_RISCV_TLSDESC_CALL,
    ],
    &[
        object::elf::R_RISCV_TLSDESC_HI20,
        object::elf::R_RISCV_TLSDESC_ADD_LO12,
        object::elf::R_RISCV_TLSDESC_LOAD_LO12,
        object::elf::R_RISCV_TLSDESC_CALL,
    ],
    &[
        object::elf::R_RISCV_TPREL_HI20,
        object::elf::R_RISCV_TPREL_LO12_I,
    ],
    &[
        object::elf::R_RISCV_TPREL_HI20,
        object::elf::R_RISCV_TPREL_LO12_S,
    ],
    &[
        object::elf::R_RISCV_TPREL_HI20,
        object::elf::R_RISCV_TPREL_ADD,
        object::elf::R_RISCV_TPREL_LO12_I,
    ],
    &[
        object::elf::R_RISCV_TPREL_HI20,
        object::elf::R_RISCV_TPREL_ADD,
        object::elf::R_RISCV_TPREL_LO12_S,
    ],
];

fn decode_plt_entry_riscv(
    plt_entry: &[u8],
    plt_base: u64,
    plt_offset: u64,
) -> Option<crate::arch::PltEntry> {
    // PLT entry format:
    // auipc  t3, %hi(.got.plt entry)
    // l[w|d] t3, %lo(.got.plt entry)(t3)
    // jalr   t1, t3
    // nop

    if plt_entry.len() < 16 {
        return None;
    }

    let insn1 = u32_from_slice(&plt_entry[0..4]);
    let insn2 = u32_from_slice(&plt_entry[4..8]);
    let insn3 = u32_from_slice(&plt_entry[8..12]);
    let insn4 = u32_from_slice(&plt_entry[12..16]);

    // auipc t3, imm - opcode: 0x17, rd: 28 (t3)
    if (insn1 & 0x7f) != 0x17 || ((insn1 >> 7) & 0x1f) != 28 {
        return None;
    }

    // l[w|d] t3, offset(t3) - opcode: 0x03, rd: 28 (t3), rs1: 28 (t3)
    if (insn2 & 0x7f) != 0x03 || ((insn2 >> 7) & 0x1f) != 28 || ((insn2 >> 15) & 0x1f) != 28 {
        return None;
    }

    // jalr t1, t3 - opcode: 0x67, rd: 6 (t1), rs1: 28 (t3), funct3: 0
    if (insn3 & 0x7f) != 0x67
        || ((insn3 >> 7) & 0x1f) != 6
        || ((insn3 >> 15) & 0x1f) != 28
        || ((insn3 >> 12) & 0x7) != 0
    {
        return None;
    }

    // nop (addi x0, x0, 0) = 0x00000013 or ebreak = 0x00100073
    if insn4 != 0x0000_0013 && insn4 != 0x0010_0073 {
        return None;
    }

    let hi_imm = (insn1 & 0xffff_f000) as i32;
    let lo_imm = (insn2 as i32) >> 20;

    let plt_entry_address = plt_base.wrapping_add(plt_offset);
    let offset = i64::from(hi_imm) + i64::from(lo_imm);
    let got_plt_entry = plt_entry_address.wrapping_add_signed(offset);

    Some(crate::arch::PltEntry::DerefJmp(got_plt_entry))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RType<C: Class>(object::elf::RelocationType, PhantomData<C>);

impl<C: Class> crate::arch::RType for RType<C> {
    fn from_raw(raw: object::elf::RelocationType) -> Self {
        RType(raw, PhantomData)
    }

    fn from_dynamic_relocation_kind(kind: DynamicRelocationKind) -> Self {
        Self::from_raw(match C::ADDRESS_SIZE {
            8 => kind.riscv64_r_type(),
            4 => kind.riscv32_r_type(),
            other => unreachable!("Unsupported RISC-V address size: {other}"),
        })
    }

    fn opt_relocation_info(self) -> Option<RelocationKindInfo> {
        linker_utils::riscv::relocation_type_from_raw(self.0)
    }

    fn dynamic_relocation_kind(self) -> Option<DynamicRelocationKind> {
        DynamicRelocationKind::from_riscv_r_type(self.0)
    }

    fn should_ignore_when_computing_referent(self) -> bool {
        false
    }
}

impl<C: Class> Display for RType<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Display::fmt(&riscv_rel_type_to_string(self.0), f)
    }
}

impl crate::arch::RelaxationKind for RelaxationKind {
    fn is_no_op(self) -> bool {
        matches!(self, RelaxationKind::NoOp)
    }

    fn is_replace_with_no_op(self) -> bool {
        matches!(self, RelaxationKind::ReplaceWithNop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::{PltEntry, RType as _};

    #[test]
    fn decode_plt_entry_accepts_nop_and_ebreak_and_negative_offset() {
        let auipc = 0x0000_1e17u32; // auipc t3, 0x1
        let ld = 0x3f0e_3e03u32; // ld t3, 0x3f0(t3)
        let jalr = 0x000e_0367u32; // jalr t1, t3
        let nop = 0x0000_0013u32;
        let ebreak = 0x0010_0073u32;

        for tail in [nop, ebreak] {
            let mut bytes = [0u8; 16];
            bytes[0..4].copy_from_slice(&auipc.to_le_bytes());
            bytes[4..8].copy_from_slice(&ld.to_le_bytes());
            bytes[8..12].copy_from_slice(&jalr.to_le_bytes());
            bytes[12..16].copy_from_slice(&tail.to_le_bytes());
            assert!(matches!(
                decode_plt_entry_riscv(&bytes, 0x1600, 0),
                Some(PltEntry::DerefJmp(0x29f0))
            ));
        }

        // Negative offset: got (0x1000) < plt (0x2000), delta = -0x1000
        let auipc_neg = 0xffff_fe17u32; // auipc t3, -1
        let ld_neg = 0x000e_3e03u32; // ld t3, 0(t3)
        let mut bytes = [0u8; 16];
        bytes[0..4].copy_from_slice(&auipc_neg.to_le_bytes());
        bytes[4..8].copy_from_slice(&ld_neg.to_le_bytes());
        bytes[8..12].copy_from_slice(&jalr.to_le_bytes());
        bytes[12..16].copy_from_slice(&ebreak.to_le_bytes());
        assert!(matches!(
            decode_plt_entry_riscv(&bytes, 0x2000, 0),
            Some(PltEntry::DerefJmp(0x1000))
        ));
    }

    #[test]
    fn relocation_chains_cover_got_and_tls_sequences() {
        let rt = |raw| RType::<Class64>::from_raw(raw);
        assert!(RiscV64::should_chain_relocations(&[
            rt(object::elf::R_RISCV_TLS_GD_HI20),
            rt(object::elf::R_RISCV_PCREL_LO12_I),
        ]));
        assert!(RiscV64::should_chain_relocations(&[
            rt(object::elf::R_RISCV_TLS_GOT_HI20),
            rt(object::elf::R_RISCV_PCREL_LO12_I),
        ]));
        assert!(RiscV64::should_chain_relocations(&[
            rt(object::elf::R_RISCV_TPREL_HI20),
            rt(object::elf::R_RISCV_TPREL_ADD),
            rt(object::elf::R_RISCV_TPREL_LO12_S),
        ]));
        assert!(!RiscV64::should_chain_relocations(&[
            rt(object::elf::R_RISCV_TPREL_HI20),
            rt(object::elf::R_RISCV_PCREL_LO12_I),
        ]));
        assert!(!RiscV64::is_complete_chain(
            [rt(object::elf::R_RISCV_TLS_GD_HI20)].into_iter()
        ));
        assert!(RiscV64::is_complete_chain(
            [
                rt(object::elf::R_RISCV_TLS_GD_HI20),
                rt(object::elf::R_RISCV_PCREL_LO12_I),
            ]
            .into_iter()
        ));
        assert!(!RiscV64::is_complete_chain(
            [rt(object::elf::R_RISCV_TLSDESC_HI20)].into_iter()
        ));
        assert!(RiscV64::should_chain_relocations(&[
            rt(object::elf::R_RISCV_TLSDESC_HI20),
            rt(object::elf::R_RISCV_TLSDESC_LOAD_LO12),
            rt(object::elf::R_RISCV_TLSDESC_ADD_LO12),
        ]));
        assert!(RiscV64::is_complete_chain(
            [
                rt(object::elf::R_RISCV_TLSDESC_HI20),
                rt(object::elf::R_RISCV_TLSDESC_LOAD_LO12),
                rt(object::elf::R_RISCV_TLSDESC_ADD_LO12),
                rt(object::elf::R_RISCV_TLSDESC_CALL),
            ]
            .into_iter()
        ));
        assert!(RiscV64::is_complete_chain(
            [
                rt(object::elf::R_RISCV_TLSDESC_HI20),
                rt(object::elf::R_RISCV_TLSDESC_ADD_LO12),
                rt(object::elf::R_RISCV_TLSDESC_LOAD_LO12),
                rt(object::elf::R_RISCV_TLSDESC_CALL),
            ]
            .into_iter()
        ));
    }
}
