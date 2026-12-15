//! PE32+ binary serializer and PE checksum computation.

use crate::layout::{
    FILE_ALIGNMENT, NT_HEADERS_SIZE, PE_HEADER_OFFSET, SECTION_ALIGNMENT, SECTION_HEADER_SIZE,
    align_up_u32,
};
use crate::reloc::RelocatedImage;
use crate::resolve::ResolvedImage;
use elyld_args::coff::{CoffArgs, Subsystem};
use elyld_error::ensure;
use elyld_error::error::{Context as _, Result};
use elyld_fs::fs::{FileReplacementMode, FileSystem, OutputFileData, OutputOptions};
use elyld_platform::Args as _;
use object::pe;
use std::sync::Arc;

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
};

/// Serializes a relocated image into a complete PE32+ executable byte buffer with valid headers,
/// section table, data directories (`.reloc`, `.pdata`), and PE checksum.
pub fn emit_pe32_plus(
    args: &CoffArgs,
    resolved: &ResolvedImage,
    image: &RelocatedImage,
) -> Result<Vec<u8>> {
    let _span = tracing::info_span!("Emit PE32+ image").entered();

    let num_sections = u16::try_from(image.sections.len())
        .map_err(|_| elyld_error::error!("too many PE sections ({})", image.sections.len()))?;
    let unaligned_headers =
        PE_HEADER_OFFSET + NT_HEADERS_SIZE + u32::from(num_sections) * SECTION_HEADER_SIZE;
    let size_of_headers = align_up_u32(unaligned_headers, FILE_ALIGNMENT);
    ensure!(
        size_of_headers <= SECTION_ALIGNMENT,
        "PE headers ({size_of_headers} bytes) exceed first section RVA (0x{SECTION_ALIGNMENT:x})"
    );

    // Assign file offsets for each section and compute total file length & image metrics.
    let mut file_cursor = size_of_headers;
    let mut section_raw_offsets = Vec::with_capacity(image.sections.len());
    let mut size_of_code: u32 = 0;
    let mut size_of_init_data: u32 = 0;
    let mut size_of_uninit_data: u32 = 0;
    let mut base_of_code: u32 = 0;

    for sec in &image.sections {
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
            section_raw_offsets.push(file_cursor);
            file_cursor = file_cursor
                .checked_add(sec.raw_data_size)
                .ok_or_else(|| elyld_error::error!("PE32+ file size exceeded 4 GiB"))?;
        } else {
            section_raw_offsets.push(0);
        }
    }

    let size_of_image = image.sections.last().map_or(SECTION_ALIGNMENT, |last| {
        align_up_u32(last.rva + last.virtual_size, SECTION_ALIGNMENT)
    });

    let total_file_size = usize::try_from(file_cursor)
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
    write_u16(&mut buf, &mut pos, num_sections);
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

    let mut dll_chars: u16 = 0;
    if !args.fixed {
        if args.dynamic_base {
            dll_chars |= pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.0;
        }
        if args.high_entropy_va {
            dll_chars |= pe::IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA.0;
        }
    }
    if args.nxcompat {
        dll_chars |= pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT.0;
    }

    write_u16(&mut buf, &mut pos, pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC); // Magic 0x020B
    write_u8(&mut buf, &mut pos, 14); // MajorLinkerVersion
    write_u8(&mut buf, &mut pos, 0); // MinorLinkerVersion
    write_u32(&mut buf, &mut pos, size_of_code);
    write_u32(&mut buf, &mut pos, size_of_init_data);
    write_u32(&mut buf, &mut pos, size_of_uninit_data);
    write_u32(&mut buf, &mut pos, image.entry_rva);
    write_u32(&mut buf, &mut pos, base_of_code);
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
    write_u32(&mut buf, &mut pos, size_of_image);
    write_u32(&mut buf, &mut pos, size_of_headers);
    let checksum_offset = pos;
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
