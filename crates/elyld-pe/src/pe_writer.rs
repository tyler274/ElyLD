//! PE32+ binary serializer and PE checksum computation.

use crate::layout::{
    FILE_ALIGNMENT, NT_HEADERS_SIZE, PE_HEADER_OFFSET, SECTION_ALIGNMENT, SECTION_HEADER_SIZE,
    checked_align_up_u32, has_wx_violation, is_aligned_u32, validate_section_characteristics,
};
use crate::reloc::RelocatedImage;
use crate::resolve::ResolvedImage;
use elyld_args::coff::{CoffArgs, Subsystem};
use elyld_error::error::{Context as _, Result};
use elyld_fs::fs::{FileReplacementMode, FileSystem, OutputFileData, OutputOptions};
use elyld_platform::Args as _;
use object::pe;
use std::sync::Arc;

/// Byte offset of `OptionalHeader.CheckSum` within every emitted PE32+ image (`e_lfanew` + 4 + 20
/// + 64 = `0xD8`).
pub const CHECKSUM_OFFSET: usize = (PE_HEADER_OFFSET + 4 + 20 + 64) as usize;

/// Minimal section metadata needed to plan and verify PE32+ header & section bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionLayoutMeta {
    pub rva: u32,
    pub virtual_size: u32,
    pub raw_data_size: u32,
    pub characteristics: u32,
}

/// Verified header and file-offset plan for a PE32+ image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeHeaderPlan {
    pub num_sections: u16,
    pub size_of_headers: u32,
    pub size_of_image: u32,
    pub total_file_size: u32,
    pub size_of_code: u32,
    pub size_of_init_data: u32,
    pub size_of_uninit_data: u32,
    pub base_of_code: u32,
}

/// Failure modes caught by [`plan_pe_headers`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PePlanError {
    EmptySections,
    TooManySections,
    HeadersExceedFirstSection,
    WxViolation(usize),
    UnalignedSectionRva(usize),
    SectionRvaOverlap(usize),
    SectionRvaOverflow(usize),
    UnalignedRawDataSize(usize),
    FileSizeOverflow(usize),
    InvalidEntryPoint,
    InvalidDataDirectory,
}

impl core::fmt::Display for PePlanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::EmptySections => write!(f, "PE32+ image has no sections"),
            Self::TooManySections => write!(f, "too many PE32+ sections"),
            Self::HeadersExceedFirstSection => {
                write!(
                    f,
                    "PE32+ headers exceed first section RVA (0x{SECTION_ALIGNMENT:x})"
                )
            }
            Self::WxViolation(i) => {
                write!(
                    f,
                    "PE32+ W^X violation in section index {i} (both WRITE and EXECUTE set)"
                )
            }
            Self::UnalignedSectionRva(i) => {
                write!(
                    f,
                    "PE32+ section {i} RVA is not aligned to 0x{SECTION_ALIGNMENT:x}"
                )
            }
            Self::SectionRvaOverlap(i) => {
                write!(
                    f,
                    "PE32+ section {i} RVA overlaps or precedes previous section"
                )
            }
            Self::SectionRvaOverflow(i) => write!(f, "PE32+ section {i} RVA range overflows u32"),
            Self::UnalignedRawDataSize(i) => {
                write!(
                    f,
                    "PE32+ section {i} raw size is not aligned to 0x{FILE_ALIGNMENT:x}"
                )
            }
            Self::FileSizeOverflow(i) => {
                write!(f, "PE32+ file size overflows u32 at section {i}")
            }
            Self::InvalidEntryPoint => {
                write!(
                    f,
                    "PE32+ AddressOfEntryPoint does not fall inside an executable section"
                )
            }
            Self::InvalidDataDirectory => {
                write!(f, "PE32+ data directory range exceeds image bounds")
            }
        }
    }
}

/// Linker flags controlling `OptionalHeader.DllCharacteristics`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DllCharacteristicsConfig {
    pub fixed: bool,
    pub dynamic_base: bool,
    pub high_entropy_va: bool,
    pub nxcompat: bool,
}

/// Computes `OptionalHeader.DllCharacteristics` from link options.
#[must_use]
pub const fn compute_dll_characteristics(cfg: DllCharacteristicsConfig) -> u16 {
    let mut dll_chars: u16 = 0;
    if !cfg.fixed {
        if cfg.dynamic_base {
            dll_chars |= pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.0;
        }
        if cfg.high_entropy_va {
            dll_chars |= pe::IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA.0;
        }
    }
    if cfg.nxcompat {
        dll_chars |= pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT.0;
    }
    dll_chars
}

/// Validates PE32+ section invariants (`W^X`, page/file alignment, non-overlapping RVAs, checked
/// image/file sizes, executable entry point, and data directory bounds) and computes file offsets
/// into `out_raw_offsets`.
///
/// `out_raw_offsets.len()` must equal `sections.len()`.
pub fn plan_pe_headers(
    sections: &[SectionLayoutMeta],
    entry_rva: u32,
    base_reloc_dir: Option<(u32, u32)>,
    exception_dir: Option<(u32, u32)>,
    out_raw_offsets: &mut [u32],
) -> core::result::Result<PeHeaderPlan, PePlanError> {
    if sections.is_empty() {
        return Err(PePlanError::EmptySections);
    }
    if sections.len() != out_raw_offsets.len() {
        return Err(PePlanError::TooManySections);
    }
    let Ok(num_sections) = u16::try_from(sections.len()) else {
        return Err(PePlanError::TooManySections);
    };
    let Some(section_table_bytes) = u32::from(num_sections).checked_mul(SECTION_HEADER_SIZE) else {
        return Err(PePlanError::HeadersExceedFirstSection);
    };
    let Some(unaligned_headers) =
        (PE_HEADER_OFFSET + NT_HEADERS_SIZE).checked_add(section_table_bytes)
    else {
        return Err(PePlanError::HeadersExceedFirstSection);
    };
    let Some(size_of_headers) = checked_align_up_u32(unaligned_headers, FILE_ALIGNMENT) else {
        return Err(PePlanError::HeadersExceedFirstSection);
    };
    if size_of_headers > SECTION_ALIGNMENT {
        return Err(PePlanError::HeadersExceedFirstSection);
    }

    let mut min_next_rva = SECTION_ALIGNMENT;
    let mut file_cursor = size_of_headers;
    let mut size_of_code: u32 = 0;
    let mut size_of_init_data: u32 = 0;
    let mut size_of_uninit_data: u32 = 0;
    let mut base_of_code: u32 = 0;
    let mut entry_in_exec_section = false;

    let mut idx = 0;
    while idx < sections.len() {
        let sec = sections[idx];

        if has_wx_violation(sec.characteristics) {
            return Err(PePlanError::WxViolation(idx));
        }
        if !is_aligned_u32(sec.rva, SECTION_ALIGNMENT) {
            return Err(PePlanError::UnalignedSectionRva(idx));
        }
        if sec.rva < min_next_rva {
            return Err(PePlanError::SectionRvaOverlap(idx));
        }
        let Some(rva_end) = sec.rva.checked_add(sec.virtual_size) else {
            return Err(PePlanError::SectionRvaOverflow(idx));
        };
        let Some(next_rva) = checked_align_up_u32(rva_end, SECTION_ALIGNMENT) else {
            return Err(PePlanError::SectionRvaOverflow(idx));
        };
        if sec.virtual_size == 0 {
            return Err(PePlanError::SectionRvaOverlap(idx));
        }
        min_next_rva = next_rva;

        if (sec.characteristics & pe::IMAGE_SCN_MEM_EXECUTE.0) != 0
            && entry_rva >= sec.rva
            && entry_rva < rva_end
        {
            entry_in_exec_section = true;
        }

        if (sec.characteristics & pe::IMAGE_SCN_CNT_CODE.0) != 0 {
            if base_of_code == 0 {
                base_of_code = sec.rva;
            }
            size_of_code = size_of_code.saturating_add(sec.raw_data_size);
        }
        if (sec.characteristics & pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0) != 0 {
            size_of_init_data = size_of_init_data.saturating_add(sec.raw_data_size);
        }
        if (sec.characteristics & pe::IMAGE_SCN_CNT_UNINITIALIZED_DATA.0) != 0 {
            size_of_uninit_data = size_of_uninit_data.saturating_add(sec.virtual_size);
        }

        if sec.raw_data_size > 0 {
            if !is_aligned_u32(sec.raw_data_size, FILE_ALIGNMENT) {
                return Err(PePlanError::UnalignedRawDataSize(idx));
            }
            out_raw_offsets[idx] = file_cursor;
            let Some(next_file) = file_cursor.checked_add(sec.raw_data_size) else {
                return Err(PePlanError::FileSizeOverflow(idx));
            };
            file_cursor = next_file;
        } else {
            out_raw_offsets[idx] = 0;
        }

        idx += 1;
    }

    let size_of_image = min_next_rva;
    if entry_rva < SECTION_ALIGNMENT || entry_rva >= size_of_image || !entry_in_exec_section {
        return Err(PePlanError::InvalidEntryPoint);
    }

    if let Some((rva, size)) = base_reloc_dir {
        let Some(end) = rva.checked_add(size) else {
            return Err(PePlanError::InvalidDataDirectory);
        };
        if rva < SECTION_ALIGNMENT || end > size_of_image {
            return Err(PePlanError::InvalidDataDirectory);
        }
    }
    if let Some((rva, size)) = exception_dir {
        let Some(end) = rva.checked_add(size) else {
            return Err(PePlanError::InvalidDataDirectory);
        };
        if rva < SECTION_ALIGNMENT || end > size_of_image {
            return Err(PePlanError::InvalidDataDirectory);
        }
    }

    Ok(PeHeaderPlan {
        num_sections,
        size_of_headers,
        size_of_image,
        total_file_size: file_cursor,
        size_of_code,
        size_of_init_data,
        size_of_uninit_data,
        base_of_code,
    })
}

/// Standard 128-byte DOS header + minimal stub pointing `e_lfanew` at `0x80`.
const DOS_STUB: [u8; 128] = {
    let mut buf = [0u8; 128];
    // DOS magic "MZ"
    buf[0] = b'M';
    buf[1] = b'Z';
    // Bytes on last page = 0x90, pages in file = 3, header size in paragraphs = 4
    buf[2] = 0x90;
    buf[4] = 0x03;
    buf[8] = 0x04;
    buf[10] = 0xFF;
    buf[11] = 0xFF;
    buf[16] = 0xB8;
    buf[24] = 0x40;
    // e_lfanew = 0x80 (little-endian u32 at offset 0x3C)
    buf[0x3C] = PE_HEADER_OFFSET as u8;
    // Minimal 16-bit DOS stub: print "This program cannot be run in DOS mode.\r\n$" and exit 1
    let stub: &[u8] = &[
        0x0E, 0x1F, 0xBA, 0x0E, 0x00, 0xB4, 0x09, 0xCD, 0x21, 0xB8, 0x01, 0x4C, 0xCD, 0x21, b'T',
        b'h', b'i', b's', b' ', b'p', b'r', b'o', b'g', b'r', b'a', b'm', b' ', b'c', b'a', b'n',
        b'n', b'o', b't', b' ', b'b', b'e', b' ', b'r', b'u', b'n', b' ', b'i', b'n', b' ', b'D',
        b'O', b'S', b' ', b'm', b'o', b'd', b'e', b'.', b'\r', b'\n', b'$',
    ];
    let mut i = 0;
    while i < stub.len() {
        buf[0x40 + i] = stub[i];
        i += 1;
    }
    buf
};

const _: () = {
    assert!(DOS_STUB.len() == PE_HEADER_OFFSET as usize);
    assert!(DOS_STUB[0] == b'M' && DOS_STUB[1] == b'Z');
    assert!(DOS_STUB[0x3C] == 0x80);
    assert!(CHECKSUM_OFFSET == 0xD8);
    assert!(CHECKSUM_OFFSET.is_multiple_of(4));
};

/// Serializes a relocated image into a complete PE32+ executable byte buffer with valid headers,
/// section table, data directories (`.reloc`, `.pdata`), and PE checksum.
pub fn emit_pe32_plus(
    args: &CoffArgs,
    resolved: &ResolvedImage,
    image: &RelocatedImage,
) -> Result<Vec<u8>> {
    let _span = tracing::info_span!("Emit PE32+ image").entered();

    for sec in &image.sections {
        validate_section_characteristics(&sec.name, sec.characteristics)?;
    }

    let metas: Vec<SectionLayoutMeta> = image
        .sections
        .iter()
        .map(|sec| SectionLayoutMeta {
            rva: sec.rva,
            virtual_size: sec.virtual_size,
            raw_data_size: sec.raw_data_size,
            characteristics: sec.characteristics,
        })
        .collect();
    let mut section_raw_offsets = vec![0u32; image.sections.len()];
    let plan = plan_pe_headers(
        &metas,
        image.entry_rva,
        image.base_reloc_dir,
        image.exception_dir,
        &mut section_raw_offsets,
    )
    .map_err(|e| elyld_error::error!("{e}"))?;

    let total_file_size = usize::try_from(plan.total_file_size)
        .map_err(|_| elyld_error::error!("PE32+ output size exceeds host address space"))?;
    let mut buf = vec![0u8; total_file_size];

    // 1. DOS Header + Stub
    buf[..DOS_STUB.len()].copy_from_slice(&DOS_STUB);

    // 2. PE Signature (`PE\0\0`)
    let mut pos = PE_HEADER_OFFSET as usize;
    buf[pos..pos + 4].copy_from_slice(b"PE\0\0");
    pos += 4;

    // 3. COFF File Header (20 bytes)
    let mut characteristics =
        pe::IMAGE_FILE_EXECUTABLE_IMAGE.0 | pe::IMAGE_FILE_LARGE_ADDRESS_AWARE.0;
    if args.fixed {
        characteristics |= pe::IMAGE_FILE_RELOCS_STRIPPED.0;
    }
    if args.is_dll {
        characteristics |= pe::IMAGE_FILE_DLL.0;
    }

    write_u16(&mut buf, &mut pos, resolved.machine.pe_machine_id());
    write_u16(&mut buf, &mut pos, plan.num_sections);
    write_u32(&mut buf, &mut pos, 0); // TimeDateStamp (deterministic)
    write_u32(&mut buf, &mut pos, 0); // PointerToSymbolTable
    write_u32(&mut buf, &mut pos, 0); // NumberOfSymbols
    write_u16(&mut buf, &mut pos, 240); // SizeOfOptionalHeader (PE32+)
    write_u16(&mut buf, &mut pos, characteristics);

    // 4. PE32+ Optional Header (240 bytes)
    let opt_start = pos;
    let subsystem = args.subsystem.unwrap_or(Subsystem::Console);
    let (os_major, os_minor, sub_major, sub_minor) = if subsystem.is_uefi() {
        let (maj, min) = args.subsystem_version.unwrap_or((0, 0));
        (0u16, 0u16, maj, min)
    } else {
        let (maj, min) = args.subsystem_version.unwrap_or((6, 0));
        (6u16, 0u16, maj, min)
    };

    let dll_chars = compute_dll_characteristics(DllCharacteristicsConfig {
        fixed: args.fixed,
        dynamic_base: args.dynamic_base,
        high_entropy_va: args.high_entropy_va,
        nxcompat: args.nxcompat,
    });

    write_u16(&mut buf, &mut pos, pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC); // Magic 0x020B
    write_u8(&mut buf, &mut pos, 14); // MajorLinkerVersion
    write_u8(&mut buf, &mut pos, 0); // MinorLinkerVersion
    write_u32(&mut buf, &mut pos, plan.size_of_code);
    write_u32(&mut buf, &mut pos, plan.size_of_init_data);
    write_u32(&mut buf, &mut pos, plan.size_of_uninit_data);
    write_u32(&mut buf, &mut pos, image.entry_rva);
    write_u32(&mut buf, &mut pos, plan.base_of_code);
    write_u64(&mut buf, &mut pos, image.image_base);
    write_u32(&mut buf, &mut pos, SECTION_ALIGNMENT);
    write_u32(&mut buf, &mut pos, FILE_ALIGNMENT);
    write_u16(&mut buf, &mut pos, os_major);
    write_u16(&mut buf, &mut pos, os_minor);
    write_u16(&mut buf, &mut pos, 0); // MajorImageVersion
    write_u16(&mut buf, &mut pos, 0); // MinorImageVersion
    write_u16(&mut buf, &mut pos, sub_major);
    write_u16(&mut buf, &mut pos, sub_minor);
    write_u32(&mut buf, &mut pos, 0); // Win32VersionValue
    write_u32(&mut buf, &mut pos, plan.size_of_image);
    write_u32(&mut buf, &mut pos, plan.size_of_headers);
    let checksum_offset = pos;
    debug_assert_eq!(checksum_offset, CHECKSUM_OFFSET);
    write_u32(&mut buf, &mut pos, 0); // CheckSum (filled after all payloads are written)
    write_u16(&mut buf, &mut pos, subsystem.pe_value());
    write_u16(&mut buf, &mut pos, dll_chars);
    write_u64(&mut buf, &mut pos, 0x10_0000); // SizeOfStackReserve (1 MiB)
    write_u64(&mut buf, &mut pos, 0x1000); // SizeOfStackCommit (4 KiB)
    write_u64(&mut buf, &mut pos, 0x10_0000); // SizeOfHeapReserve (1 MiB)
    write_u64(&mut buf, &mut pos, 0x1000); // SizeOfHeapCommit (4 KiB)
    write_u32(&mut buf, &mut pos, 0); // LoaderFlags
    write_u32(&mut buf, &mut pos, 16); // NumberOfRvaAndSizes

    // 16 Data Directories (8 bytes each = 128 bytes)
    let mut dirs = [(0u32, 0u32); 16];
    if let Some((rva, size)) = image.exception_dir {
        dirs[pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION] = (rva, size);
    }
    if let Some((rva, size)) = image.base_reloc_dir {
        dirs[pe::IMAGE_DIRECTORY_ENTRY_BASERELOC] = (rva, size);
    }
    for (rva, size) in dirs {
        write_u32(&mut buf, &mut pos, rva);
        write_u32(&mut buf, &mut pos, size);
    }
    debug_assert_eq!(pos - opt_start, 240);

    // 5. Section Headers (40 bytes each)
    for (sec, &raw_off) in image.sections.iter().zip(&section_raw_offsets) {
        let mut name_bytes = [0u8; 8];
        let src = sec.name.as_bytes();
        let copy_len = src.len().min(8);
        name_bytes[..copy_len].copy_from_slice(&src[..copy_len]);
        buf[pos..pos + 8].copy_from_slice(&name_bytes);
        pos += 8;

        write_u32(&mut buf, &mut pos, sec.virtual_size);
        write_u32(&mut buf, &mut pos, sec.rva);
        write_u32(&mut buf, &mut pos, sec.raw_data_size);
        write_u32(&mut buf, &mut pos, raw_off);
        write_u32(&mut buf, &mut pos, 0); // PointerToRelocations
        write_u32(&mut buf, &mut pos, 0); // PointerToLinenumbers
        write_u16(&mut buf, &mut pos, 0); // NumberOfRelocations
        write_u16(&mut buf, &mut pos, 0); // NumberOfLinenumbers
        write_u32(&mut buf, &mut pos, sec.characteristics);
    }

    // 6. Section Payloads
    for (sec, &raw_off) in image.sections.iter().zip(&section_raw_offsets) {
        if sec.raw_data_size == 0 || sec.data.is_empty() {
            continue;
        }
        let dst = raw_off as usize;
        buf[dst..dst + sec.data.len()].copy_from_slice(&sec.data);
    }

    // 7. Standard PE32+ CheckSum (16-bit fold-with-carry + file length)
    let checksum = compute_pe_checksum(&buf, checksum_offset);
    buf[checksum_offset..checksum_offset + 4].copy_from_slice(&checksum.to_le_bytes());

    Ok(buf)
}

/// Computes the standard Windows / UEFI PE checksum (excluding the 4-byte checksum field itself).
#[must_use]
pub fn compute_pe_checksum(image: &[u8], checksum_offset: usize) -> u32 {
    let mut sum: u64 = 0;
    let mut i = 0;
    while i < image.len() {
        if i == checksum_offset || i == checksum_offset + 2 {
            i += 2;
            continue;
        }
        let lo = u64::from(image[i]);
        let hi = if i + 1 < image.len() {
            u64::from(image[i + 1])
        } else {
            0
        };
        sum += lo | (hi << 8);
        sum = (sum & 0xFFFF) + (sum >> 16);
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    (sum as u32).wrapping_add(image.len() as u32)
}

/// Persists the serialized PE32+ image through the active [`FileSystem`].
pub fn write_output<F: FileSystem>(args: &CoffArgs, file_system: &F, image: &[u8]) -> Result {
    let output_path: Arc<std::path::Path> = Arc::clone(args.output());
    let options = OutputOptions {
        size: image.len() as u64,
        file_replacement_mode: args
            .file_replacement_mode()
            .unwrap_or(FileReplacementMode::UnlinkAndReplace),
        write_mode: args.file_write_mode(),
        fallocate: args.fallocate_output_file(),
        madvise_huge_pages: args.madvise_huge_pages(),
    };
    let mut out = file_system
        .create_output(Arc::clone(&output_path), options)
        .with_context(|| format!("Failed to create PE output `{}`", output_path.display()))?;
    out.bytes_mut().copy_from_slice(image);
    out.finish_writing()
        .with_context(|| format!("Failed to finish writing `{}`", output_path.display()))?;
    out.commit();
    Ok(())
}

fn write_u8(buf: &mut [u8], pos: &mut usize, val: u8) {
    buf[*pos] = val;
    *pos += 1;
}

fn write_u16(buf: &mut [u8], pos: &mut usize, val: u16) {
    buf[*pos..*pos + 2].copy_from_slice(&val.to_le_bytes());
    *pos += 2;
}

fn write_u32(buf: &mut [u8], pos: &mut usize, val: u32) {
    buf[*pos..*pos + 4].copy_from_slice(&val.to_le_bytes());
    *pos += 4;
}

fn write_u64(buf: &mut [u8], pos: &mut usize, val: u64) {
    buf[*pos..*pos + 8].copy_from_slice(&val.to_le_bytes());
    *pos += 8;
}
