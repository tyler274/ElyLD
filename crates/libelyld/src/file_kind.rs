//! Sniffs file bytes to identify what sort of file we're dealing with.
//!
//! The `FileKind` enum lives in `elyld-platform` so format crates can name it without depending on
//! this crate. Identification stays here because it parses ELF headers.

use crate::error::Result;
use crate::{bail, ensure};
use object::elf::{FileHeader32, FileHeader64};
use object::read::elf::{FileHeader, SectionHeader, Sym as _};
use object::read::macho::MachHeader;
use object::{Endian, Endianness, LittleEndian, macho};
pub(crate) use elyld_platform::FileKind;
use zerocopy::IntoBytes;

pub(crate) fn identify_bytes(bytes: &[u8]) -> Result<FileKind> {
    if bytes.starts_with(&object::archive::MAGIC) {
        Ok(FileKind::Archive)
    } else if bytes.starts_with(&object::archive::THIN_MAGIC) {
        Ok(FileKind::ThinArchive)
    } else if bytes.starts_with(&object::elf::ELFMAG) {
        // e_ident is at the same offset in both ELFCLASS32 and ELFCLASS64 files. We need to know
        // the class before we can pick the right header type, so just peek at the ident bytes.
        if bytes.len() < 7 {
            bail!("Invalid ELF file");
        }
        let is_32bit = bytes[4] == object::elf::ELFCLASS32.0;
        let is_64bit = bytes[4] == object::elf::ELFCLASS64.0;
        ensure!(
            is_32bit || is_64bit,
            "Unsupported ELF class {}",
            bytes[4]
        );
        ensure!(
            bytes[5] == object::elf::ELFDATA2LSB.0,
            "Only little endian is currently supported"
        );
        if is_64bit {
            const HEADER_LEN: usize = size_of::<FileHeader64<LittleEndian>>();
            if bytes.len() < HEADER_LEN {
                bail!("Invalid ELF file");
            }
            let header: &FileHeader64<LittleEndian> =
                object::from_bytes(&bytes[..HEADER_LEN]).unwrap().0;
            match_ident_elf(bytes, header.e_type.get(LittleEndian).0)
        } else {
            const HEADER_LEN: usize = size_of::<object::elf::FileHeader32<LittleEndian>>();
            if bytes.len() < HEADER_LEN {
                bail!("Invalid ELF file");
            }
            let header: &object::elf::FileHeader32<LittleEndian> =
                object::from_bytes(&bytes[..HEADER_LEN]).unwrap().0;
            match_ident_elf(bytes, header.e_type.get(LittleEndian).0)
        }
    } else if bytes.starts_with(macho::MH_MAGIC_64.as_bytes())
        || bytes.starts_with(&macho::MH_MAGIC_64.to_be_bytes())
    {
        determine_macho_kind(bytes)
    } else if bytes.starts_with(b"\0asm") {
        // Wasm binary magic number is `\0asm` followed by a 4-byte version.
        ensure!(bytes.len() >= 8, "Invalid Wasm file (too short)");
        Ok(FileKind::WasmObject)
    } else if bytes.starts_with(&macho::FAT_MAGIC.to_be_bytes())
        || bytes.starts_with(&macho::FAT_MAGIC_64.to_be_bytes())
    {
        Ok(FileKind::FatMachOObject)
    } else if bytes.starts_with(b"--- !tapi-tbd") || bytes.starts_with(b"tbd-version:") {
        Ok(FileKind::MachOStubLibrary)
    } else if bytes.is_ascii() {
        Ok(FileKind::Text)
    } else if bytes.starts_with(b"BC") {
        Ok(FileKind::LlvmIr)
    } else if let Some(start) = bytes.get(..4) {
        bail!("Couldn't identify file type starting with {start:x?}");
    } else {
        bail!("Input file is only {} bytes", bytes.len());
    }
}

fn match_ident_elf(bytes: &[u8], e_type: u16) -> Result<FileKind> {
    match e_type {
        t if t == object::elf::ET_REL.0 => {
            if is_gcc_bitcode_any_class(bytes).unwrap_or(false) {
                Ok(FileKind::GccIr)
            } else if is_llvm_bitcode_any_class(bytes).unwrap_or(false) {
                Ok(FileKind::LlvmIr)
            } else {
                Ok(FileKind::ElfObject)
            }
        }
        t if t == object::elf::ET_DYN.0 => Ok(FileKind::ElfDynamic),
        t => bail!("Unsupported ELF kind {t}"),
    }
}

/// Scans the section header string table for GCC LTO sections, working for either ELF class.
fn is_gcc_bitcode_any_class(bytes: &[u8]) -> Option<bool> {
    let class = *bytes.get(4)?;
    if class == object::elf::ELFCLASS64.0 {
        let header: &FileHeader64<LittleEndian> =
            object::from_bytes(&bytes[..size_of::<FileHeader64<LittleEndian>>()])
                .ok()?
                .0;
        is_gcc_bitcode(bytes, header)
    } else if class == object::elf::ELFCLASS32.0 {
        let header: &object::elf::FileHeader32<LittleEndian> =
            object::from_bytes(&bytes[..size_of::<object::elf::FileHeader32<LittleEndian>>()])
                .ok()?
                .0;
        // Same heuristic as the 64-bit path, but with 32-bit section headers.
        let e = LittleEndian;
        if !crate::host::linker_plugin::SUPPORTED {
            return Some(false);
        }
        let section_headers = header.section_headers(e, bytes).ok()?;
        let sh_str_index = header.shstrndx(e, bytes).ok()?;
        let strings_section_header = section_headers.get(sh_str_index as usize)?;
        let start_offset = strings_section_header.sh_offset(e) as usize;
        let len = strings_section_header.sh_size(e) as usize;
        const START: usize = 100;
        const MAX_SCAN: usize = 200;
        let strings = bytes.get(start_offset + START..start_offset + (START + MAX_SCAN).min(len))?;
        Some(memchr::memmem::find(strings, b"\0.gnu.lto_.").is_some())
    } else {
        None
    }
}

/// Returns whether the file contains LLVM IR bitcode sections, working for either ELF class.
fn is_llvm_bitcode_any_class(bytes: &[u8]) -> Option<bool> {
    if !crate::host::linker_plugin::SUPPORTED {
        return Some(false);
    }
    let class = *bytes.get(4)?;
    let e = LittleEndian;
    if class == object::elf::ELFCLASS64.0 {
        let header: &FileHeader64<LittleEndian> =
            object::from_bytes(&bytes[..size_of::<FileHeader64<LittleEndian>>()])
                .ok()?
                .0;
        let section_headers = header.section_headers(e, bytes).ok()?;
        Some(section_headers.iter().any(|s| s.sh_type(e) == SHT_LLVM_LTO))
    } else if class == object::elf::ELFCLASS32.0 {
        let header: &object::elf::FileHeader32<LittleEndian> =
            object::from_bytes(&bytes[..size_of::<object::elf::FileHeader32<LittleEndian>>()])
                .ok()?
                .0;
        let section_headers = header.section_headers(e, bytes).ok()?;
        Some(section_headers.iter().any(|s| s.sh_type(e) == SHT_LLVM_LTO))
    } else {
        None
    }
}

fn determine_macho_kind(bytes: &[u8]) -> Result<FileKind> {
    let header = macho::MachHeader64::<object::Endianness>::parse(bytes, 0)?;

    ensure!(
        header.endian()?.is_little_endian(),
        "Only little endian is currently supported"
    );

    ensure!(
        header.cputype(Endianness::Little) == macho::CPU_TYPE_ARM64,
        "Only ARM64 is currently supported"
    );

    match header.filetype(Endianness::Little) {
        macho::MH_OBJECT => Ok(FileKind::MachOObject),
        macho::MH_DYLIB => Ok(FileKind::MachODylib),
        other => bail!("Unsupported MachO input file type {other:?}"),
    }
}

/// Returns whether the supplied file contents is GCC IR. Scanning the entire section table would be
/// expensive. Instead, we assume that we'll find a GCC LTO section within the first few sections,
/// so just scan part of the section header strings table. It's unfortunate that GCC didn't tag
/// these objects in some fast-to-check way.
fn is_gcc_bitcode(data: &[u8], header: &FileHeader64<LittleEndian>) -> Option<bool> {
    // If we don't have plugin support, then we skip checking if the file contains GCC IR. If it is,
    // then we'll figure that out later on and report an error. We do this because this code has a
    // measurable performance impact.
    if !crate::host::linker_plugin::SUPPORTED {
        return Some(false);
    }
    let e = LittleEndian;
    let section_headers = header.section_headers(e, data).ok()?;
    let sh_str_index = header.shstrndx(e, data).ok()?;
    let strings_section_header = section_headers.get(sh_str_index as usize)?;
    let start_offset = strings_section_header.sh_offset(e) as usize;
    let len = strings_section_header.sh_size(e) as usize;
    // In observed GCC IR files, the LTO section names start at offset 44 and end at 454. We want to
    // scan roughly the middle of this range.
    const START: usize = 100;
    // The longest GCC LTO section name is 47 bytes. We scan a bit more in case the first LTO
    // section started later than START.
    const MAX_SCAN: usize = 200;
    let strings = data.get(start_offset + START..start_offset + (START + MAX_SCAN).min(len))?;
    Some(memchr::memmem::find(strings, b"\0.gnu.lto_.").is_some())
}

/// `-ffat-lto-objects` files contain both IL and native ELF. GNU ld uses the
/// native side when no linker plugin is supplied.
pub(crate) fn is_fat_lto_object(data: &[u8], kind: FileKind) -> bool {
    if !crate::host::linker_plugin::SUPPORTED {
        return false;
    }
    if !data.starts_with(&object::elf::ELFMAG) {
        return false;
    }
    let Some(&class) = data.get(4) else {
        return false;
    };
    if class == object::elf::ELFCLASS64.0 {
        const HEADER_LEN: usize = size_of::<FileHeader64<LittleEndian>>();
        let Some(header_bytes) = data.get(..HEADER_LEN) else {
            return false;
        };
        let Ok((header, _)) = object::from_bytes::<FileHeader64<LittleEndian>>(header_bytes) else {
            return false;
        };
        elf_is_fat_lto_object(header, data, kind)
    } else if class == object::elf::ELFCLASS32.0 {
        const HEADER_LEN: usize = size_of::<FileHeader32<LittleEndian>>();
        let Some(header_bytes) = data.get(..HEADER_LEN) else {
            return false;
        };
        let Ok((header, _)) = object::from_bytes::<FileHeader32<LittleEndian>>(header_bytes) else {
            return false;
        };
        elf_is_fat_lto_object(header, data, kind)
    } else {
        false
    }
}

fn elf_is_fat_lto_object<H: FileHeader<Endian = LittleEndian>>(
    header: &H,
    data: &[u8],
    kind: FileKind,
) -> bool {
    let e = LittleEndian;
    if header.e_type(e) != object::elf::ET_REL {
        return false;
    }
    let Ok(sections) = header.sections(e, data) else {
        return false;
    };
    // GCC emits `__gnu_lto_slim` in `.symtab` for every slim LTO object
    // (`-fno-fat-lto-objects`, including empty TUs) and never emits it for
    // `-ffat-lto-objects` (even when the native `.text`/`.data`/`.bss` are empty).
    if kind == FileKind::GccIr
        && let Some((symtab_idx, _)) = sections
            .enumerate()
            .find(|(_, sec)| sec.sh_type(e) == object::elf::SHT_SYMTAB)
        && let Ok(symtab) = sections.symbol_table_by_index(e, data, symtab_idx)
    {
        return !symtab
            .symbols()
            .iter()
            .any(|sym| sym.name(e, symtab.strings()) == Ok(b"__gnu_lto_slim"));
    }
    let alloc = object::elf::SHF_ALLOC;
    for section in sections.iter() {
        if !section.sh_flags(e).contains(alloc)
            || section.sh_size(e).into() == 0
            || section.sh_type(e) == object::elf::SHT_NOTE
        {
            continue;
        }
        if section.sh_type(e) == SHT_LLVM_LTO {
            continue;
        }
        let Ok(name) = sections.section_name(e, section) else {
            continue;
        };
        if name.starts_with(b".gnu.lto_") || name == b".llvmbc" || name == b".llvm.lto" {
            continue;
        }
        return true;
    }
    false
}

// TODO: Use object crate once a new version is up.
const SHT_LLVM_LTO: object::elf::SectionType = object::elf::SectionType(0x6fff4c0c);
