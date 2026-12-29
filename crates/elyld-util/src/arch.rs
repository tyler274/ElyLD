use elyld_error::bail;
use elyld_error::error::Result;
use object::elf::{EM_386, EM_AARCH64, EM_LOONGARCH, EM_PPC64, EM_RISCV, EM_X86_64};
use std::fmt::Display;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Architecture {
    X86_64,
    X86,
    AArch64,
    RiscV64,
    RiscV32,
    LoongArch64,
    Ppc64,
    Unsupported,
}

impl TryFrom<object::elf::Machine> for Architecture {
    type Error = elyld_error::error::Error;

    fn try_from(arch: object::elf::Machine) -> Result<Self, Self::Error> {
        match arch {
            EM_X86_64 => Ok(Self::X86_64),
            EM_386 => Ok(Self::X86),
            EM_AARCH64 => Ok(Self::AArch64),
            EM_RISCV => Ok(Self::RiscV64),
            EM_LOONGARCH => Ok(Self::LoongArch64),
            EM_PPC64 => Ok(Self::Ppc64),
            _ => bail!("Unsupported architecture: 0x{:x}", arch),
        }
    }
}

impl Display for Architecture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let arch = match self {
            Architecture::X86_64 => "x86_64",
            Architecture::X86 => "x86",
            Architecture::AArch64 => "aarch64",
            Architecture::RiscV64 => "riscv64",
            Architecture::RiscV32 => "riscv32",
            Architecture::LoongArch64 => "loongarch64",
            Architecture::Ppc64 => "ppc64",
            Architecture::Unsupported => "unsupported",
        };
        write!(f, "{arch}")
    }
}

impl Architecture {
    pub fn from_elf_machine(is_64_bit: bool, arch: object::elf::Machine) -> Result<Self> {
        match (is_64_bit, arch) {
            (true, EM_X86_64) => Ok(Self::X86_64),
            (false, EM_386) => Ok(Self::X86),
            (true, EM_AARCH64) => Ok(Self::AArch64),
            (true, EM_RISCV) => Ok(Self::RiscV64),
            (false, EM_RISCV) => Ok(Self::RiscV32),
            (true, EM_LOONGARCH) => Ok(Self::LoongArch64),
            (true, EM_PPC64) => Ok(Self::Ppc64),
            _ => bail!("Unsupported architecture: 0x{arch:x} (64-bit={is_64_bit})"),
        }
    }

    pub fn elf_machine(self) -> Result<object::elf::Machine> {
        match self {
            Self::X86_64 => Ok(EM_X86_64),
            Self::X86 => Ok(EM_386),
            Self::AArch64 => Ok(EM_AARCH64),
            Self::RiscV64 | Self::RiscV32 => Ok(EM_RISCV),
            Self::LoongArch64 => Ok(EM_LOONGARCH),
            Self::Ppc64 => Ok(EM_PPC64),
            Self::Unsupported => bail!("Unsupported ELF machine for architecture {self}"),
        }
    }

    pub fn parse_output_format(format: &[u8]) -> Self {
        if let Some(format) = format.strip_prefix(b"elf64-") {
            match format {
                b"x86-64" => Self::X86_64,
                b"aarch64" | b"littleaarch64" => Self::AArch64,
                b"littleriscv" => Self::RiscV64,
                b"loongarch" => Self::LoongArch64,
                b"powerpcle" => Self::Ppc64,
                _ => Self::Unsupported,
            }
        } else if let Some(format) = format.strip_prefix(b"elf32-") {
            match format {
                b"i386" => Self::X86,
                b"littleriscv" => Self::RiscV32,
                _ => Self::Unsupported,
            }
        } else {
            Self::Unsupported
        }
    }

    /// BFD `OUTPUT_ARCH` names used by kernel `vmlinux.lds` and GNU ld.
    pub fn parse_output_arch(arch: &[u8]) -> Self {
        match arch {
            b"i386:x86-64" | b"x86-64" => Self::X86_64,
            b"i386" | b"i386:x86" | b"i486" | b"i586" | b"i686" => Self::X86,
            b"aarch64" => Self::AArch64,
            b"riscv" | b"riscv:rv64" => Self::RiscV64,
            b"riscv:rv32" => Self::RiscV32,
            b"loongarch" => Self::LoongArch64,
            b"powerpc:common64" => Self::Ppc64,
            _ => Self::Unsupported,
        }
    }
}

pub const SUPPORTED_TARGETS: &str = "elf64-x86-64 elf32-i386 elf64-littleaarch64 elf64-littleriscv elf32-littleriscv elf64-loongarch elf64-powerpcle";

#[cfg(test)]
mod tests {
    use super::Architecture;

    #[test]
    fn output_arch_kernel_names() {
        assert_eq!(
            Architecture::parse_output_arch(b"i386:x86-64"),
            Architecture::X86_64
        );
        assert_eq!(
            Architecture::parse_output_arch(b"aarch64"),
            Architecture::AArch64
        );
        assert_eq!(
            Architecture::parse_output_arch(b"riscv"),
            Architecture::RiscV64
        );
        assert_eq!(
            Architecture::parse_output_arch(b"riscv:rv64"),
            Architecture::RiscV64
        );
        assert_eq!(
            Architecture::parse_output_arch(b"riscv:rv32"),
            Architecture::RiscV32
        );
        assert_eq!(
            Architecture::parse_output_arch(b"loongarch"),
            Architecture::LoongArch64
        );
        assert_eq!(
            Architecture::parse_output_arch(b"powerpc:common64"),
            Architecture::Ppc64
        );
        assert_eq!(Architecture::parse_output_arch(b"i386"), Architecture::X86);
        assert_eq!(Architecture::parse_output_arch(b"i686"), Architecture::X86);
        assert_eq!(
            Architecture::parse_output_arch(b"powerpc:common"),
            Architecture::Unsupported
        );
    }
}
