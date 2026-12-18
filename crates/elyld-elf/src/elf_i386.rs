//! i386-specific code for the ELF linker.
//!
//! i386 is similar to x86-64 but lacks PC-relative memory access instructions, so PIC code
//! obtains the GOT address via a `__x86.get_pc_thunk.*` call (or uses the GOT-relative
//! addressing with %ebx). PLT entries use %ebx for PIC and absolute addresses otherwise.
//!
//! Reference: <https://github.com/rui314/psabi/blob/main/i386.pdf>
//!
//! Relocations are of the REL type: addends live in the relocated locations rather than in
//! the relocation entries. The engine converts input REL sections to implicit addends by
//! reading the section bytes (see `Rel` handling in the file reader), so the relocation
//! kinds here line up with the x86-64 kinds where the formula is the same.

use crate::{Elf32, PropertyClass};
use elyld_error::error;
use elyld_error::error::Result;
use elyld_platform::{OutputKind, Platform, PreviousRelocationInfo, ValueFlags};
use linker_utils::elf::{DynamicRelocationKind, RelocationKindInfo, SectionFlags};
use linker_utils::i386::relocation_from_raw;
use linker_utils::relaxation::RelocationModifier;

pub struct ElfI386;

pub(crate) const PLT_ENTRY_TEMPLATE_PIC: &[u8] = &[
    0xff, 0xa3, 0, 0, 0, 0, // jmp *foo@GOT(%ebx)
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // (padding)
];

pub(crate) const PLT_ENTRY_TEMPLATE_NON_PIC: &[u8] = &[
    0xff, 0x25, 0, 0, 0, 0, // jmp *foo@GOT
    0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, // (padding)
];

const _ASSERTS: () = {
    assert!(PLT_ENTRY_TEMPLATE_PIC.len() as u64 == crate::PLT_ENTRY_SIZE);
    assert!(PLT_ENTRY_TEMPLATE_NON_PIC.len() as u64 == crate::PLT_ENTRY_SIZE);
};

impl elyld_platform::Arch for ElfI386 {
    type Relaxation = Relaxation;
    type Platform = Elf32;

    const NUM_GOT_PLT_HEADER_ENTRIES: u64 = 3;
    const GOT_PLT_HEADER_ENTRY_0_IS_DYNAMIC: bool = true;

    fn arch_identifier() -> <Self::Platform as Platform>::ArchIdentifier {
        object::elf::EM_386
    }

    #[inline(always)]
    fn relocation_from_raw(r_type: object::elf::RelocationType) -> Result<RelocationKindInfo> {
        relocation_from_raw(r_type).ok_or_else(|| {
            error!(
                "Unsupported relocation type {}",
                Self::rel_type_to_string(r_type)
            )
        })
    }

    fn is_disallowed_for_interposable_symbols(r_type: object::elf::RelocationType) -> bool {
        matches!(
            r_type,
            object::elf::R_386_PC32
                | object::elf::R_386_8
                | object::elf::R_386_16
                | object::elf::R_386_PC8
                | object::elf::R_386_PC16
        )
    }

    fn is_disallowed_in_shared_object(r_type: object::elf::RelocationType) -> bool {
        matches!(r_type, object::elf::R_386_8 | object::elf::R_386_16)
    }

    fn get_dynamic_relocation_type(
        relocation: DynamicRelocationKind,
    ) -> object::elf::RelocationType {
        relocation.i386_r_type()
    }

    fn write_plt_entry(plt_entry: &mut [u8], got_address: u64, plt_address: u64) -> Result {
        let _ = plt_address;
        plt_entry.copy_from_slice(PLT_ENTRY_TEMPLATE_NON_PIC);
        let addr: u32 = got_address
            .try_into()
            .map_err(|_| error!("GOT address 0x{got_address:x} does not fit in ELF32"))?;
        plt_entry[2..6].copy_from_slice(&addr.to_le_bytes());
        Ok(())
    }

    fn write_plt_entry_for_output(
        plt_entry: &mut [u8],
        got_address: u64,
        plt_address: u64,
        got_base: u64,
        output_kind: OutputKind,
        _toc_base: u64,
        _bti_enabled: bool,
    ) -> Result {
        if output_kind.is_position_independent() {
            let _ = plt_address;
            plt_entry.copy_from_slice(PLT_ENTRY_TEMPLATE_PIC);
            let offset: i32 = (got_address.wrapping_sub(got_base) as i64)
                .try_into()
                .map_err(|_| error!("GOT entry offset is out of i32 range"))?;
            plt_entry[2..6].copy_from_slice(&offset.to_le_bytes());
            Ok(())
        } else {
            Self::write_plt_entry(plt_entry, got_address, plt_address)
        }
    }

    fn rel_type_to_string(r_type: object::elf::RelocationType) -> std::borrow::Cow<'static, str> {
        linker_utils::elf::i386_rel_type_to_string(r_type)
    }

    fn tp_offset_start(layout: &elyld_layout::Layout<Elf32>) -> u64 {
        layout.tls_end_address()
    }

    fn get_property_class(property_type: u32) -> Option<crate::PropertyClass> {
        // i386 uses the same x86 GNU property types.
        match property_type {
            object::elf::GNU_PROPERTY_X86_UINT32_AND_LO
                ..=object::elf::GNU_PROPERTY_X86_UINT32_AND_HI => Some(PropertyClass::And),
            object::elf::GNU_PROPERTY_X86_UINT32_OR_LO
                ..=object::elf::GNU_PROPERTY_X86_UINT32_OR_HI => Some(PropertyClass::Or),
            object::elf::GNU_PROPERTY_X86_UINT32_OR_AND_LO
                ..=object::elf::GNU_PROPERTY_X86_UINT32_OR_AND_HI => Some(PropertyClass::AndOr),
            object::elf::GNU_PROPERTY_UINT32_AND_LO..=object::elf::GNU_PROPERTY_UINT32_AND_HI => {
                Some(PropertyClass::And)
            }
            object::elf::GNU_PROPERTY_UINT32_OR_LO..=object::elf::GNU_PROPERTY_UINT32_OR_HI => {
                Some(PropertyClass::Or)
            }
            _ => None,
        }
    }

    fn merge_eflags(
        _eflags: impl Iterator<Item = object::elf::FileFlags>,
    ) -> Result<object::elf::FileFlags> {
        Ok(object::elf::FileFlags(0))
    }

    fn high_part_relocations() -> &'static [object::elf::RelocationType] {
        &[]
    }

    #[inline(always)]
    fn new_relaxation(
        relocation_kind: object::elf::RelocationType,
        section_bytes: &[u8],
        offset_in_section: u64,
        flags: ValueFlags,
        output_kind: OutputKind,
        section_flags: SectionFlags,
        _relax_deltas: Option<&linker_utils::relaxation::SectionRelaxDeltas>,
        _sym_addr: u64,
        _section_address: u64,
        rel_addend: i64,
        _previous_relocation: Option<PreviousRelocationInfo<object::elf::RelocationType>>,
    ) -> Option<Self::Relaxation> {
        // IFUNCs must always be called via their PLT stub, never directly.
        if flags.is_ifunc() {
            return match relocation_kind {
                object::elf::R_386_PC32 => Some(Relaxation {
                    kind: RelaxationKind::NoOp,
                    rel_info: const { relocation_from_raw(object::elf::R_386_PLT32).unwrap() },
                    mandatory: true,
                }),
                _ => None,
            };
        }

        if !section_flags.contains(linker_utils::elf::shf::EXECINSTR) {
            return None;
        }

        let interposable = flags.is_interposable();
        let offset = offset_in_section as usize;

        match relocation_kind {
            // Direct call/jump to a non-interposable, non-IFUNC defined symbol: bypass PLT/GOT.
            // Essential for `-static-pie` startup (before `_dl_relocate_static_pie` populates GOT)
            // and for hand-written i386 assembly calling internal functions without `%ebx = GOT`.
            object::elf::R_386_PLT32 if !interposable => Some(Relaxation {
                kind: RelaxationKind::NoOp,
                rel_info: const { relocation_from_raw(object::elf::R_386_PC32).unwrap() },
                mandatory: output_kind.is_static_executable(),
            }),
            // Relax `mov sym@GOT(%base), %reg` (0x8b, mod=2 disp32, no SIB) ->
            // `lea sym@GOTOFF(%base), %reg` (0x8d) for non-interposable symbols with a link-time
            // address. Needed for `-static-pie` code that loads local addresses before GOT relocs.
            object::elf::R_386_GOT32X
                if !interposable
                    && flags.has_link_time_address()
                    && rel_addend == 0
                    && offset >= 2 =>
            {
                let opcode = section_bytes[offset - 2];
                let modrm = section_bytes[offset - 1];
                if opcode == 0x8b && (modrm & 0xc0) == 0x80 && (modrm & 0x07) != 4 {
                    Some(Relaxation {
                        kind: RelaxationKind::MovIndirectToLea,
                        rel_info: const { relocation_from_raw(object::elf::R_386_GOTOFF).unwrap() },
                        mandatory: output_kind.is_static_executable(),
                    })
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn get_source_info<'data>(
        object: &<Self::Platform as Platform>::File<'data>,
        relocations: &<Self::Platform as Platform>::RelocationSections,
        section: &<Self::Platform as Platform>::SectionHeader,
        offset_in_section: u64,
    ) -> Result<elyld_platform::SourceInfo> {
        crate::dwarf_address_info::get_source_info::<crate::Class32, Self>(
            object,
            relocations,
            section,
            offset_in_section,
        )
    }

    fn fill_nop_padding(buf: &mut [u8]) {
        buf.fill(0xcc);
    }

    fn fill_section_padding(buf: &mut [u8], section_flags: object::elf::SectionFlags) {
        if section_flags.contains(object::elf::SHF_EXECINSTR) {
            Self::fill_nop_padding(buf);
        } else {
            buf.fill(0);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelaxationKind {
    /// Keep instruction bytes unchanged and only change the relocation kind (e.g. PLT32 -> PC32).
    NoOp,
    /// Rewrite `mov sym@GOT(%base), %reg` (0x8b) to `lea sym@GOTOFF(%base), %reg` (0x8d).
    MovIndirectToLea,
}

pub struct Relaxation {
    kind: RelaxationKind,
    rel_info: RelocationKindInfo,
    mandatory: bool,
}

impl elyld_platform::Relaxation for Relaxation {
    fn apply(&self, section_bytes: &mut [u8], offset_in_section: &mut u64, _addend: &mut i64) {
        match self.kind {
            RelaxationKind::NoOp => {}
            RelaxationKind::MovIndirectToLea => {
                let offset = *offset_in_section as usize;
                debug_assert_eq!(section_bytes[offset - 2], 0x8b);
                section_bytes[offset - 2] = 0x8d;
            }
        }
    }

    fn rel_info(&self) -> RelocationKindInfo {
        self.rel_info
    }

    fn debug_kind(&self) -> impl std::fmt::Debug {
        self.kind
    }

    fn next_modifier(&self) -> RelocationModifier {
        RelocationModifier::Normal
    }

    fn is_mandatory(&self) -> bool {
        self.mandatory
    }

    fn needs_got_fallback(&self) -> bool {
        self.rel_info.kind == linker_utils::elf::RelocationKind::Absolute
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Class32, Class64, ElfClass as _};
    use elyld_platform::{Arch as _, OutputKind, RelocationModel};

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn class32_uses_rel_for_dynamic_relocations() {
        assert!(Class32::USE_REL_FOR_DYNAMIC);
        assert_eq!(Class32::DYN_REL_ENTRY_SIZE, 8);
        assert_eq!(Class32::DYN_REL_SECTION_TYPE, linker_utils::elf::sht::REL);
        assert_eq!(Class32::DYN_REL_SECTION_NAME, b".rel.dyn");
        assert_eq!(Class32::PLT_REL_SECTION_NAME, b".rel.plt");

        assert!(!Class64::USE_REL_FOR_DYNAMIC);
        assert_eq!(Class64::DYN_REL_ENTRY_SIZE, 24);
        assert_eq!(Class64::DYN_REL_SECTION_TYPE, linker_utils::elf::sht::RELA);
        assert_eq!(Class64::DYN_REL_SECTION_NAME, b".rela.dyn");
        assert_eq!(Class64::PLT_REL_SECTION_NAME, b".rela.plt");
    }

    #[test]
    fn r_386_32_allowed_in_shared_objects() {
        assert!(!ElfI386::is_disallowed_for_interposable_symbols(
            object::elf::R_386_32
        ));
        assert!(!ElfI386::is_disallowed_in_shared_object(
            object::elf::R_386_32
        ));
        assert!(ElfI386::is_disallowed_for_interposable_symbols(
            object::elf::R_386_PC32
        ));
        assert!(ElfI386::is_disallowed_in_shared_object(
            object::elf::R_386_16
        ));
        assert!(ElfI386::is_disallowed_in_shared_object(
            object::elf::R_386_8
        ));
    }

    #[test]
    fn elf32_word_accepts_signed_tls_offsets() {
        use crate::ElfWord as _;
        assert_eq!(u32::from_u64(0).unwrap(), 0);
        assert_eq!(u32::from_u64(0xffff_ffff).unwrap(), 0xffff_ffff);
        assert_eq!(u32::from_u64((-12i64) as u64).unwrap(), (-12i32) as u32);
        assert!(u32::from_u64(0x1_0000_0000).is_err());
        assert!(u32::from_u64(0x8000_0000_0000_0000).is_err());
    }

    #[test]
    fn plt_entry_pic_and_non_pic() {
        let mut pic_entry = [0u8; 16];
        ElfI386::write_plt_entry_for_output(
            &mut pic_entry,
            0x28ac,
            0x1500,
            0x2890,
            OutputKind::SharedObject,
            0,
            false,
        )
        .unwrap();
        // jmp *0x1c(%ebx) followed by 0xcc padding, without clobbering %ecx.
        assert_eq!(&pic_entry[..2], &[0xff, 0xa3]);
        assert_eq!(
            i32::from_le_bytes(pic_entry[2..6].try_into().unwrap()),
            0x1c
        );
        assert!(pic_entry[6..].iter().all(|&b| b == 0xcc));

        let mut nopie_entry = [0u8; 16];
        ElfI386::write_plt_entry_for_output(
            &mut nopie_entry,
            0x4028ac,
            0x401500,
            0x402890,
            OutputKind::DynamicExecutable(RelocationModel::Fixed),
            0,
            false,
        )
        .unwrap();
        // jmp *0x4028ac followed by 0xcc padding, without clobbering %ecx.
        assert_eq!(&nopie_entry[..2], &[0xff, 0x25]);
        assert_eq!(
            u32::from_le_bytes(nopie_entry[2..6].try_into().unwrap()),
            0x4028ac
        );
        assert!(nopie_entry[6..].iter().all(|&b| b == 0xcc));
    }

    #[test]
    fn plt32_and_got32x_relaxations() {
        use elyld_platform::Relaxation as _;
        use linker_utils::elf::{RelocationKind, shf};

        let exec = shf::ALLOC.with(shf::EXECINSTR);
        let static_pie = OutputKind::StaticExecutable(RelocationModel::PositionIndependent);
        let local_flags = ValueFlags::NON_INTERPOSABLE;

        // R_386_PLT32 to non-interposable non-IFUNC relaxes to direct R_386_PC32.
        let call_bytes = [0xe8u8, 0xfc, 0xff, 0xff, 0xff];
        let relax = ElfI386::new_relaxation(
            object::elf::R_386_PLT32,
            &call_bytes,
            1,
            local_flags,
            static_pie,
            exec,
            None,
            0x1000,
            0x1000,
            -4,
            None,
        )
        .expect("PLT32 to local symbol should relax");
        assert_eq!(relax.rel_info().kind, RelocationKind::Relative);
        assert!(relax.is_mandatory());

        // R_386_PLT32 to interposable symbol must NOT relax.
        assert!(
            ElfI386::new_relaxation(
                object::elf::R_386_PLT32,
                &call_bytes,
                1,
                ValueFlags::empty(),
                OutputKind::SharedObject,
                exec,
                None,
                0x1000,
                0x1000,
                -4,
                None,
            )
            .is_none()
        );

        // R_386_PLT32 to IFUNC must NOT relax; R_386_PC32 to IFUNC forces PLT32.
        let ifunc_flags = ValueFlags::NON_INTERPOSABLE | ValueFlags::IFUNC;
        assert!(
            ElfI386::new_relaxation(
                object::elf::R_386_PLT32,
                &call_bytes,
                1,
                ifunc_flags,
                static_pie,
                exec,
                None,
                0x1000,
                0x1000,
                -4,
                None,
            )
            .is_none()
        );
        let ifunc_pc32 = ElfI386::new_relaxation(
            object::elf::R_386_PC32,
            &call_bytes,
            1,
            ifunc_flags,
            static_pie,
            exec,
            None,
            0x1000,
            0x1000,
            -4,
            None,
        )
        .expect("PC32 to IFUNC must force PLT32");
        assert_eq!(ifunc_pc32.rel_info().kind, RelocationKind::PltRelative);
        assert!(ifunc_pc32.is_mandatory());

        // R_386_GOT32X `mov sym@GOT(%ebx), %eax` relaxes to `lea sym@GOTOFF(%ebx), %eax`.
        let mut mov_bytes = [0x8bu8, 0x83, 0x00, 0x00, 0x00, 0x00];
        let got_relax = ElfI386::new_relaxation(
            object::elf::R_386_GOT32X,
            &mov_bytes,
            2,
            local_flags,
            static_pie,
            exec,
            None,
            0x2000,
            0x1000,
            0,
            None,
        )
        .expect("GOT32X mov disp32(%ebx) should relax to lea");
        assert_eq!(got_relax.rel_info().kind, RelocationKind::SymRelGotBase);
        assert!(got_relax.is_mandatory());
        let mut off = 2u64;
        let mut addend = 0i64;
        got_relax.apply(&mut mov_bytes, &mut off, &mut addend);
        assert_eq!(mov_bytes[0], 0x8d);
    }
}
