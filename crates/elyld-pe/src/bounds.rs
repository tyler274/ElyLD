// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Overflow-free bounds validation for PE/COFF headers, sections, relocations, and data
//! directories.

/// Byte size of one COFF section header (`IMAGE_SECTION_HEADER`).
pub const COFF_SECTION_HEADER_SIZE: u64 = 40;
/// Byte size of one PE import descriptor (`IMAGE_IMPORT_DESCRIPTOR`).
pub const PE_IMPORT_DESCRIPTOR_SIZE: usize = 20;

/// Errors returned when validating untrusted PE/COFF structural bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeBoundsError {
    /// Header + optional header + section table overflows or exceeds file length.
    HeaderTruncated,
    /// Section raw pointer + raw size overflows or exceeds file length.
    RawSectionOutOfBounds,
    /// Section virtual or raw range overflows 32-bit bounds.
    SectionRangeOverflow,
    /// Two sections overlap in virtual address space (RVA).
    VirtualRangeOverlap,
    /// Two file-backed sections overlap in raw file offset space.
    RawRangeOverlap,
    /// Relocation offset + patch width overflows or falls outside its section.
    RelocationOutOfBounds,
    /// Relocation references a symbol index beyond the COFF symbol table.
    RelocationSymbolOutOfBounds,
    /// PE data directory RVA + size overflows or exceeds `SizeOfImage`.
    DataDirectoryOutOfBounds,
    /// Import descriptor table is truncated or overflows size calculation.
    ImportTableTruncated,
}

/// Validates that a COFF file header, optional header, and section table fit within `file_len`.
pub const fn validate_coff_header_bounds(
    file_len: u64,
    header_size: u64,
    size_of_optional_header: u16,
    section_count: u16,
) -> Result<u64, PeBoundsError> {
    let Some(opt_end) = header_size.checked_add(size_of_optional_header as u64) else {
        return Err(PeBoundsError::HeaderTruncated);
    };
    let Some(table_bytes) = (section_count as u64).checked_mul(COFF_SECTION_HEADER_SIZE) else {
        return Err(PeBoundsError::HeaderTruncated);
    };
    let Some(table_end) = opt_end.checked_add(table_bytes) else {
        return Err(PeBoundsError::HeaderTruncated);
    };
    if table_end > file_len {
        return Err(PeBoundsError::HeaderTruncated);
    }
    Ok(table_end)
}

/// Validates that a COFF section's raw byte slice (`ptr_to_raw..ptr_to_raw+raw_size`) fits within
/// `file_len`.
///
/// Uninitialized (BSS) or zero-sized raw sections are allowed to have `ptr_to_raw == 0`.
pub const fn validate_coff_raw_section(
    file_len: u64,
    ptr_to_raw: u32,
    raw_size: u32,
    is_uninit: bool,
) -> Result<(), PeBoundsError> {
    if is_uninit || raw_size == 0 {
        return Ok(());
    }
    let Some(end) = (ptr_to_raw as u64).checked_add(raw_size as u64) else {
        return Err(PeBoundsError::RawSectionOutOfBounds);
    };
    if end > file_len {
        return Err(PeBoundsError::RawSectionOutOfBounds);
    }
    Ok(())
}

/// Half-open virtual/raw extent of one PE section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeSectionExtent {
    pub rva: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
}

const fn ranges_overlap_u64(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

/// Validates that every section's RVA and raw extents do not overflow `u32` and do not overlap
/// any other section in either RVA space or file-offset space.
pub fn validate_section_ranges_disjoint(sections: &[PeSectionExtent]) -> Result<(), PeBoundsError> {
    for (i, a) in sections.iter().enumerate() {
        let a_vsize = a.virtual_size.max(a.raw_size);
        let a_vend = a
            .rva
            .checked_add(a_vsize)
            .ok_or(PeBoundsError::SectionRangeOverflow)?;
        let a_rend = if a.raw_size > 0 {
            Some(
                a.raw_offset
                    .checked_add(a.raw_size)
                    .ok_or(PeBoundsError::SectionRangeOverflow)?,
            )
        } else {
            None
        };

        for b in &sections[i + 1..] {
            let b_vsize = b.virtual_size.max(b.raw_size);
            let b_vend = b
                .rva
                .checked_add(b_vsize)
                .ok_or(PeBoundsError::SectionRangeOverflow)?;

            if a_vsize > 0
                && b_vsize > 0
                && ranges_overlap_u64(
                    u64::from(a.rva),
                    u64::from(a_vend),
                    u64::from(b.rva),
                    u64::from(b_vend),
                )
            {
                return Err(PeBoundsError::VirtualRangeOverlap);
            }

            if let Some(a_rend) = a_rend
                && b.raw_size > 0
            {
                let b_rend = b
                    .raw_offset
                    .checked_add(b.raw_size)
                    .ok_or(PeBoundsError::SectionRangeOverflow)?;
                if ranges_overlap_u64(
                    u64::from(a.raw_offset),
                    u64::from(a_rend),
                    u64::from(b.raw_offset),
                    u64::from(b_rend),
                ) {
                    return Err(PeBoundsError::RawRangeOverlap);
                }
            }
        }
    }
    Ok(())
}

/// Validates that a COFF relocation targets an in-bounds section slice and valid symbol index.
pub const fn validate_coff_reloc_bounds(
    reloc_offset: u32,
    reloc_width: u32,
    section_size: u32,
    symbol_index: usize,
    num_symbols: usize,
) -> Result<(), PeBoundsError> {
    if symbol_index >= num_symbols {
        return Err(PeBoundsError::RelocationSymbolOutOfBounds);
    }
    let Some(end) = reloc_offset.checked_add(reloc_width) else {
        return Err(PeBoundsError::RelocationOutOfBounds);
    };
    if end > section_size {
        return Err(PeBoundsError::RelocationOutOfBounds);
    }
    Ok(())
}

/// Validates that a PE data directory `(dir_rva, dir_size)` fits within `size_of_image`.
pub const fn validate_data_dir_bounds(
    dir_rva: u32,
    dir_size: u32,
    size_of_image: u32,
) -> Result<(), PeBoundsError> {
    if dir_rva == 0 && dir_size == 0 {
        return Ok(());
    }
    let Some(end) = dir_rva.checked_add(dir_size) else {
        return Err(PeBoundsError::DataDirectoryOutOfBounds);
    };
    if end > size_of_image {
        return Err(PeBoundsError::DataDirectoryOutOfBounds);
    }
    Ok(())
}

/// Validates that an import descriptor table holds `entry_count` descriptors plus its terminating
/// zero descriptor without overflowing or exceeding `table_len`.
pub const fn validate_import_descriptor_table(
    table_len: usize,
    entry_count: usize,
) -> Result<usize, PeBoundsError> {
    let Some(total_entries) = entry_count.checked_add(1) else {
        return Err(PeBoundsError::ImportTableTruncated);
    };
    let Some(required) = total_entries.checked_mul(PE_IMPORT_DESCRIPTOR_SIZE) else {
        return Err(PeBoundsError::ImportTableTruncated);
    };
    if required > table_len {
        return Err(PeBoundsError::ImportTableTruncated);
    }
    Ok(required)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_truncated_coff_header_and_raw_section() {
        assert_eq!(
            validate_coff_header_bounds(59, 20, 0, 1),
            Err(PeBoundsError::HeaderTruncated)
        );
        assert_eq!(validate_coff_header_bounds(60, 20, 0, 1), Ok(60));
        assert_eq!(
            validate_coff_header_bounds(u64::MAX, u64::MAX, 16, 1),
            Err(PeBoundsError::HeaderTruncated)
        );
        assert_eq!(
            validate_coff_raw_section(100, 90, 20, false),
            Err(PeBoundsError::RawSectionOutOfBounds)
        );
        assert_eq!(
            validate_coff_raw_section(100, u32::MAX, 16, false),
            Err(PeBoundsError::RawSectionOutOfBounds)
        );
        assert_eq!(validate_coff_raw_section(0, 0, 4096, true), Ok(()));
    }

    #[test]
    fn detects_virtual_and_raw_section_overlaps() {
        let ok = [
            PeSectionExtent {
                rva: 0x1000,
                virtual_size: 0x200,
                raw_offset: 0x400,
                raw_size: 0x200,
            },
            PeSectionExtent {
                rva: 0x2000,
                virtual_size: 0x200,
                raw_offset: 0x600,
                raw_size: 0x200,
            },
        ];
        assert_eq!(validate_section_ranges_disjoint(&ok), Ok(()));

        let v_overlap = [
            ok[0],
            PeSectionExtent {
                rva: 0x1100,
                virtual_size: 0x200,
                raw_offset: 0x600,
                raw_size: 0x200,
            },
        ];
        assert_eq!(
            validate_section_ranges_disjoint(&v_overlap),
            Err(PeBoundsError::VirtualRangeOverlap)
        );

        let r_overlap = [
            ok[0],
            PeSectionExtent {
                rva: 0x2000,
                virtual_size: 0x200,
                raw_offset: 0x500,
                raw_size: 0x200,
            },
        ];
        assert_eq!(
            validate_section_ranges_disjoint(&r_overlap),
            Err(PeBoundsError::RawRangeOverlap)
        );
    }

    #[test]
    fn rejects_corrupt_relocs_and_data_dirs() {
        assert_eq!(
            validate_coff_reloc_bounds(12, 8, 16, 0, 2),
            Err(PeBoundsError::RelocationOutOfBounds)
        );
        assert_eq!(
            validate_coff_reloc_bounds(u32::MAX, 4, u32::MAX, 0, 2),
            Err(PeBoundsError::RelocationOutOfBounds)
        );
        assert_eq!(
            validate_coff_reloc_bounds(0, 4, 16, 2, 2),
            Err(PeBoundsError::RelocationSymbolOutOfBounds)
        );
        assert_eq!(
            validate_data_dir_bounds(0x2000, 0x1000, 0x2800),
            Err(PeBoundsError::DataDirectoryOutOfBounds)
        );
        assert_eq!(
            validate_import_descriptor_table(39, 1),
            Err(PeBoundsError::ImportTableTruncated)
        );
        assert_eq!(validate_import_descriptor_table(40, 1), Ok(40));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_pe_header_and_raw_bounds_never_overflow() {
        let file_len: u64 = kani::any();
        let header_size: u64 = kani::any();
        let opt_size: u16 = kani::any();
        let sec_count: u16 = kani::any();
        if let Ok(end) = validate_coff_header_bounds(file_len, header_size, opt_size, sec_count) {
            assert!(end <= file_len);
            assert!(end >= header_size);
        }

        let ptr: u32 = kani::any();
        let raw_size: u32 = kani::any();
        let is_uninit: bool = kani::any();
        if validate_coff_raw_section(file_len, ptr, raw_size, is_uninit).is_ok()
            && !is_uninit
            && raw_size > 0
        {
            assert!((ptr as u64) + (raw_size as u64) <= file_len);
        }
    }

    #[kani::proof]
    fn kani_pe_reloc_and_datadir_bounds_safe() {
        let offset: u32 = kani::any();
        let width: u32 = kani::any();
        let sec_size: u32 = kani::any();
        let sym_idx: usize = kani::any();
        let num_syms: usize = kani::any();
        if validate_coff_reloc_bounds(offset, width, sec_size, sym_idx, num_syms).is_ok() {
            assert!(sym_idx < num_syms);
            assert!((offset as u64) + (width as u64) <= (sec_size as u64));
        }

        let rva: u32 = kani::any();
        let dir_size: u32 = kani::any();
        let image_size: u32 = kani::any();
        if validate_data_dir_bounds(rva, dir_size, image_size).is_ok()
            && !(rva == 0 && dir_size == 0)
        {
            assert!((rva as u64) + (dir_size as u64) <= (image_size as u64));
        }
    }
}
