//! Pure PE32+ header/section layout invariants, strict `W^X` validation, `.reloc` base-relocation
//! framing, and PE checksum computation — shared with `elyld-pe` and formally verified with Kani.

use object::pe;

/// Standard PE32+ / UEFI page alignment (4 KiB).
pub const SECTION_ALIGNMENT: u32 = 0x1000;
/// Standard PE32+ file alignment (512 bytes).
pub const FILE_ALIGNMENT: u32 = 0x200;
/// DOS header + stub size (`e_lfanew`).
pub const PE_HEADER_OFFSET: u32 = 0x80;
/// Size of `PE\0\0` signature + COFF header + PE32+ Optional Header (`4 + 20 + 240`).
pub const NT_HEADERS_SIZE: u32 = 4 + 20 + 240;
/// Size of a single PE section header (`IMAGE_SECTION_HEADER`).
pub const SECTION_HEADER_SIZE: u32 = 40;
/// Byte offset of `OptionalHeader.CheckSum` within every emitted PE32+ image (`e_lfanew` + 4 + 20
/// + 64 = `0xD8`).
pub const CHECKSUM_OFFSET: usize = (PE_HEADER_OFFSET + 4 + 20 + 64) as usize;
/// Combined mask of `IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE` used to enforce strict `W^X`.
pub const IMAGE_SCN_WX_MASK: u32 = pe::IMAGE_SCN_MEM_WRITE.0 | pe::IMAGE_SCN_MEM_EXECUTE.0;

const _: () = {
    assert!(SECTION_ALIGNMENT.is_power_of_two());
    assert!(FILE_ALIGNMENT.is_power_of_two());
    assert!(SECTION_ALIGNMENT >= FILE_ALIGNMENT);
    assert!(PE_HEADER_OFFSET == 0x80);
    assert!(NT_HEADERS_SIZE == 264);
    assert!(SECTION_HEADER_SIZE == 40);
    assert!(CHECKSUM_OFFSET == 0xD8);
    assert!((CHECKSUM_OFFSET & 3) == 0);
};

/// Returns `true` if `align` is a non-zero power of two and `val` is a multiple of `align`.
#[must_use]
pub const fn is_aligned_u32(val: u32, align: u32) -> bool {
    align != 0 && align.is_power_of_two() && (val & (align - 1)) == 0
}

/// Rounds `val` up to the next multiple of power-of-two `align`, returning `None` on overflow or
/// non-power-of-two alignment.
#[must_use]
pub const fn checked_align_up_u32(val: u32, align: u32) -> Option<u32> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }
    if align == 1 {
        return Some(val);
    }
    let mask = align - 1;
    match val.checked_add(mask) {
        Some(sum) => Some(sum & !mask),
        None => None,
    }
}

/// Returns `true` if `characteristics` marks a section both writable and executable (`W|X`).
#[must_use]
pub const fn has_wx_violation(characteristics: u32) -> bool {
    (characteristics & IMAGE_SCN_WX_MASK) == IMAGE_SCN_WX_MASK
}

/// Returns `true` if `name` is a UEFI/Authenticode metadata section that must remain strictly
/// read-only (neither writable nor executable).
#[must_use]
pub const fn is_readonly_metadata_section(name: &str) -> bool {
    matches!(
        name.as_bytes(),
        [b'.', b's', b'b', b'a', b't']
            | [b'.', b'o', b's', b'r', b'e', b'l']
            | [b'.', b'c', b'm', b'd', b'l', b'i', b'n', b'e']
            | [b'.', b'u', b'n', b'a', b'm', b'e']
            | [b'.', b'r', b'e', b'l', b'o', b'c']
    )
}

/// Violation detected by [`check_section_characteristics`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionCharacteristicsError {
    /// Section has both `IMAGE_SCN_MEM_WRITE` and `IMAGE_SCN_MEM_EXECUTE` set.
    WxViolation,
    /// UEFI/Authenticode metadata section (`.sbat`, `.osrel`, `.cmdline`, `.uname`, `.reloc`)
    /// carries `IMAGE_SCN_MEM_WRITE` or `IMAGE_SCN_MEM_EXECUTE`.
    MetadataNotReadOnly,
}

/// Pure, zero-allocation section characteristics validator enforcing strict `W^X` and read-only
/// metadata invariants.
pub fn check_section_characteristics(
    name: &str,
    characteristics: u32,
) -> Result<(), SectionCharacteristicsError> {
    if has_wx_violation(characteristics) {
        return Err(SectionCharacteristicsError::WxViolation);
    }
    if is_readonly_metadata_section(name) && (characteristics & IMAGE_SCN_WX_MASK) != 0 {
        return Err(SectionCharacteristicsError::MetadataNotReadOnly);
    }
    Ok(())
}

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
            Self::SectionRvaOverflow(i) => {
                write!(f, "PE32+ section {i} RVA range overflows u32")
            }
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
) -> Result<PeHeaderPlan, PePlanError> {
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

/// Base relocation entry kind encoded in the upper 4 bits of each `.reloc` `u16` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u16)]
pub enum BaseRelocKind {
    HighLow = pe::IMAGE_REL_BASED_HIGHLOW.0,
    RiscvHigh20 = pe::IMAGE_REL_BASED_RISCV_HIGH20.0,
    RiscvLow12I = pe::IMAGE_REL_BASED_RISCV_LOW12I.0,
    RiscvLow12S = pe::IMAGE_REL_BASED_RISCV_LOW12S.0,
    Dir64 = pe::IMAGE_REL_BASED_DIR64.0,
}

/// A single PE base relocation site collected during COFF relocation application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BaseReloc {
    pub rva: u32,
    pub kind: BaseRelocKind,
}

/// Computes the exact byte length of the PE32+ `.reloc` table for an already-sorted slice of
/// [`BaseReloc`] entries (with duplicate identical entries coalesced and each 4 KiB page block
/// padded to 4-byte alignment).
#[must_use]
pub fn encoded_base_relocations_len(sorted_relocs: &[BaseReloc]) -> usize {
    let mut total: usize = 0;
    let mut i = 0;
    while i < sorted_relocs.len() {
        let page_rva = sorted_relocs[i].rva & !0xFFF;
        let block_start = i;
        while i < sorted_relocs.len() && (sorted_relocs[i].rva & !0xFFF) == page_rva {
            i += 1;
        }
        let mut unique_count: usize = 0;
        let mut prev: Option<BaseReloc> = None;
        let mut k = block_start;
        while k < i {
            let entry = sorted_relocs[k];
            if prev != Some(entry) {
                unique_count += 1;
                prev = Some(entry);
            }
            k += 1;
        }
        let padded_entries = unique_count + (unique_count & 1);
        total += 8 + padded_entries * 2;
    }
    total
}

/// Encodes an already-sorted slice of [`BaseReloc`] entries directly into `out` without heap
/// allocation, returning the number of bytes written (or `None` if `out` is too small).
#[must_use]
pub fn encode_sorted_base_relocations_into(
    sorted_relocs: &[BaseReloc],
    out: &mut [u8],
) -> Option<usize> {
    let mut pos: usize = 0;
    let mut i = 0;
    while i < sorted_relocs.len() {
        let page_rva = sorted_relocs[i].rva & !0xFFF;
        let block_start = i;
        while i < sorted_relocs.len() && (sorted_relocs[i].rva & !0xFFF) == page_rva {
            i += 1;
        }
        let mut unique_count: usize = 0;
        let mut prev: Option<BaseReloc> = None;
        let mut k = block_start;
        while k < i {
            let entry = sorted_relocs[k];
            if prev != Some(entry) {
                unique_count += 1;
                prev = Some(entry);
            }
            k += 1;
        }
        let needs_pad = (unique_count & 1) == 1;
        let total_entries = unique_count + usize::from(needs_pad);
        let block_size_usize = 8 + total_entries * 2;
        if pos.checked_add(block_size_usize)? > out.len() {
            return None;
        }
        let block_size = block_size_usize as u32;

        out[pos..pos + 4].copy_from_slice(&page_rva.to_le_bytes());
        pos += 4;
        out[pos..pos + 4].copy_from_slice(&block_size.to_le_bytes());
        pos += 4;

        prev = None;
        let mut k = block_start;
        while k < i {
            let entry = sorted_relocs[k];
            k += 1;
            if prev == Some(entry) {
                continue;
            }
            prev = Some(entry);
            let word = ((entry.kind as u16) << 12) | ((entry.rva & 0xFFF) as u16);
            out[pos..pos + 2].copy_from_slice(&word.to_le_bytes());
            pos += 2;
        }
        if needs_pad {
            out[pos..pos + 2].copy_from_slice(&0u16.to_le_bytes());
            pos += 2;
        }
    }
    Some(pos)
}

/// Encodes base relocation sites into the PE32+ `.reloc` table format: 4 KiB page-grouped blocks
/// (`[u32 page_rva, u32 block_size, u16 entries...]`) deduplicated and padded to 4-byte block
/// boundaries with `IMAGE_REL_BASED_ABSOLUTE` (`0x0000`).
#[must_use]
pub fn encode_base_relocations(relocs: &mut [BaseReloc]) -> Vec<u8> {
    if relocs.is_empty() {
        return Vec::new();
    }
    relocs.sort_unstable();
    let total_len = encoded_base_relocations_len(relocs);
    let mut out = vec![0u8; total_len];
    let written = encode_sorted_base_relocations_into(relocs, &mut out)
        .expect("precomputed .reloc buffer length is exact");
    debug_assert_eq!(written, total_len);
    out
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

#[cfg(kani)]
mod verify {
    use super::*;

    #[kani::proof]
    fn kani_checked_align_up_u32_sound_and_idempotent() {
        let val: u32 = kani::any();
        let shift: u32 = kani::any();
        if shift > 16 {
            return;
        }
        let align = 1u32 << shift;
        let mask = align - 1;

        match checked_align_up_u32(val, align) {
            Some(aligned) => {
                assert!(val <= u32::MAX - mask);
                assert!(aligned >= val);
                assert!(aligned - val < align);
                assert!(is_aligned_u32(aligned, align));
                assert_eq!(checked_align_up_u32(aligned, align), Some(aligned));
            }
            None => {
                assert!(val > u32::MAX - mask);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn kani_wx_violation_and_readonly_metadata_invariants() {
        let chars: u32 = kani::any();
        let writable = (chars & pe::IMAGE_SCN_MEM_WRITE.0) != 0;
        let executable = (chars & pe::IMAGE_SCN_MEM_EXECUTE.0) != 0;
        assert_eq!(has_wx_violation(chars), writable && executable);

        let check_one = |name: &'static str| {
            let res = check_section_characteristics(name, chars);
            if res.is_ok() {
                assert!(!(writable && executable));
                if is_readonly_metadata_section(name) {
                    assert!(!writable && !executable);
                }
            } else {
                assert!(
                    (writable && executable)
                        || (is_readonly_metadata_section(name) && (writable || executable))
                );
            }
        };

        check_one(".text");
        check_one(".rdata");
        check_one(".data");
        check_one(".bss");
        check_one(".sbat");
        check_one(".osrel");
        check_one(".cmdline");
        check_one(".uname");
        check_one(".reloc");
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_pe_header_and_section_plan_bounds() {
        let count: usize = kani::any();
        if !(1..=3).contains(&count) {
            return;
        }

        let mut secs = [SectionLayoutMeta {
            rva: 0,
            virtual_size: 0,
            raw_data_size: 0,
            characteristics: 0,
        }; 3];

        let mut i = 0;
        while i < count {
            secs[i] = SectionLayoutMeta {
                rva: kani::any(),
                virtual_size: kani::any(),
                raw_data_size: kani::any(),
                characteristics: kani::any(),
            };
            i += 1;
        }

        let entry_rva: u32 = kani::any();
        let has_reloc: bool = kani::any();
        let base_reloc_dir = if has_reloc {
            Some((kani::any(), kani::any()))
        } else {
            None
        };
        let mut raw_offsets = [0u32; 3];

        if let Ok(plan) = plan_pe_headers(
            &secs[..count],
            entry_rva,
            base_reloc_dir,
            None,
            &mut raw_offsets[..count],
        ) {
            assert_eq!(usize::from(plan.num_sections), count);
            assert!(plan.size_of_headers <= SECTION_ALIGNMENT);
            assert!(is_aligned_u32(plan.size_of_headers, FILE_ALIGNMENT));
            assert!(is_aligned_u32(plan.size_of_image, SECTION_ALIGNMENT));
            assert!(is_aligned_u32(plan.total_file_size, FILE_ALIGNMENT));
            assert_eq!(plan.total_file_size & 7, 0);
            assert!(entry_rva >= SECTION_ALIGNMENT && entry_rva < plan.size_of_image);

            let mut prev_rva_end = SECTION_ALIGNMENT;
            let mut prev_file_end = plan.size_of_headers;
            let mut found_entry = false;

            let mut j = 0;
            while j < count {
                let s = secs[j];
                // Strict W^X on every emitted section.
                assert!(!has_wx_violation(s.characteristics));
                // Page alignment and strict non-overlap.
                assert!(is_aligned_u32(s.rva, SECTION_ALIGNMENT));
                assert!(s.rva >= prev_rva_end);
                let rva_end = s.rva + s.virtual_size;
                assert!(rva_end <= plan.size_of_image);
                prev_rva_end = checked_align_up_u32(rva_end, SECTION_ALIGNMENT).unwrap();

                if (s.characteristics & pe::IMAGE_SCN_MEM_EXECUTE.0) != 0
                    && entry_rva >= s.rva
                    && entry_rva < rva_end
                {
                    found_entry = true;
                }

                if s.raw_data_size > 0 {
                    assert!(is_aligned_u32(s.raw_data_size, FILE_ALIGNMENT));
                    assert!(is_aligned_u32(raw_offsets[j], FILE_ALIGNMENT));
                    assert!(raw_offsets[j] >= prev_file_end);
                    prev_file_end = raw_offsets[j] + s.raw_data_size;
                    assert!(prev_file_end <= plan.total_file_size);
                } else {
                    assert_eq!(raw_offsets[j], 0);
                }
                j += 1;
            }
            assert!(found_entry);
            assert_eq!(prev_file_end, plan.total_file_size);

            if let Some((rva, size)) = base_reloc_dir {
                assert!(rva >= SECTION_ALIGNMENT);
                assert!(rva + size <= plan.size_of_image);
            }
        }
    }

    #[kani::proof]
    fn kani_dll_characteristics_nx_and_fixed_invariants() {
        let fixed: bool = kani::any();
        let dynamic_base: bool = kani::any();
        let high_entropy_va: bool = kani::any();
        let nxcompat: bool = kani::any();

        let dc = compute_dll_characteristics(DllCharacteristicsConfig {
            fixed,
            dynamic_base,
            high_entropy_va,
            nxcompat,
        });
        assert_eq!(
            (dc & pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT.0) != 0,
            nxcompat
        );
        if fixed {
            assert_eq!(dc & pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.0, 0);
            assert_eq!(dc & pe::IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA.0, 0);
        } else {
            assert_eq!(
                (dc & pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.0) != 0,
                dynamic_base
            );
            assert_eq!(
                (dc & pe::IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA.0) != 0,
                high_entropy_va
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_base_reloc_block_framing_and_4byte_alignment() {
        let mut relocs = [BaseReloc {
            rva: 0,
            kind: BaseRelocKind::Dir64,
        }; 2];
        let mut i = 0;
        while i < 2 {
            let is_dir64: bool = kani::any();
            let page: u32 = kani::any();
            if !(1..=3).contains(&page) {
                return;
            }
            let off: u32 = kani::any();
            if off >= 0x1000 {
                return;
            }
            relocs[i] = BaseReloc {
                rva: (page << 12) | off,
                kind: if is_dir64 {
                    BaseRelocKind::Dir64
                } else {
                    BaseRelocKind::HighLow
                },
            };
            i += 1;
        }
        if relocs[1] < relocs[0] {
            relocs.swap(0, 1);
        }

        let expected_len = encoded_base_relocations_len(&relocs);
        assert!(expected_len == 12 || expected_len == 24);
        let mut buf = [0u8; 24];
        let written = encode_sorted_base_relocations_into(&relocs, &mut buf).unwrap();
        assert_eq!(written, expected_len);
        let encoded = &buf[..written];
        assert!(!encoded.is_empty());
        assert_eq!(encoded.len() & 3, 0);

        let mut pos = 0usize;
        let mut prev_page: u32 = 0;
        while pos < encoded.len() {
            assert!(pos + 8 <= encoded.len());
            let page_rva = u32::from_le_bytes([
                encoded[pos],
                encoded[pos + 1],
                encoded[pos + 2],
                encoded[pos + 3],
            ]);
            let block_size = u32::from_le_bytes([
                encoded[pos + 4],
                encoded[pos + 5],
                encoded[pos + 6],
                encoded[pos + 7],
            ]);
            assert_eq!(page_rva & 0xFFF, 0);
            assert!(page_rva > prev_page);
            assert!(block_size >= 8);
            assert_eq!(block_size & 3, 0);
            let next_pos = pos + block_size as usize;
            assert!(next_pos <= encoded.len());

            let mut epos = pos + 8;
            while epos < next_pos {
                let word = u16::from_le_bytes([encoded[epos], encoded[epos + 1]]);
                let typ = word >> 12;
                assert!(
                    typ == pe::IMAGE_REL_BASED_ABSOLUTE.0
                        || typ == pe::IMAGE_REL_BASED_HIGHLOW.0
                        || typ == pe::IMAGE_REL_BASED_DIR64.0
                );
                epos += 2;
            }
            prev_page = page_rva;
            pos = next_pos;
        }
        assert_eq!(pos, encoded.len());
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_pe_checksum_ignores_checksum_field_and_is_deterministic() {
        let buf1: [u8; 8] = kani::any();
        let mut buf2 = buf1;
        buf2[4] = kani::any();
        buf2[5] = kani::any();
        buf2[6] = kani::any();
        buf2[7] = kani::any();

        let c1 = compute_pe_checksum(&buf1, 4);
        let c2 = compute_pe_checksum(&buf2, 4);
        assert_eq!(c1, c2);
        assert_eq!(c1, compute_pe_checksum(&buf1, 4));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_align_up_detects_overflow_and_non_power_of_two() {
        assert_eq!(checked_align_up_u32(0, 0x1000), Some(0));
        assert_eq!(checked_align_up_u32(1, 0x1000), Some(0x1000));
        assert_eq!(checked_align_up_u32(0x1000, 0x1000), Some(0x1000));
        assert_eq!(checked_align_up_u32(u32::MAX, 0x1000), None);
        assert_eq!(checked_align_up_u32(u32::MAX - 0xFFE, 0x1000), None);
        assert_eq!(
            checked_align_up_u32(u32::MAX - 0xFFF, 0x1000),
            Some(0xFFFF_F000)
        );
        assert_eq!(checked_align_up_u32(10, 0), None);
        assert_eq!(checked_align_up_u32(10, 3), None);
    }

    #[test]
    fn wx_and_readonly_metadata_invariants_reject_bad_flags() {
        let rx = pe::IMAGE_SCN_CNT_CODE.0 | pe::IMAGE_SCN_MEM_READ.0 | pe::IMAGE_SCN_MEM_EXECUTE.0;
        let ro = pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0 | pe::IMAGE_SCN_MEM_READ.0;
        let rw = pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0
            | pe::IMAGE_SCN_MEM_READ.0
            | pe::IMAGE_SCN_MEM_WRITE.0;
        let rwx = rx | pe::IMAGE_SCN_MEM_WRITE.0;

        assert!(!has_wx_violation(rx));
        assert!(!has_wx_violation(ro));
        assert!(!has_wx_violation(rw));
        assert!(has_wx_violation(rwx));

        assert!(check_section_characteristics(".text", rx).is_ok());
        assert!(check_section_characteristics(".rdata", ro).is_ok());
        assert!(check_section_characteristics(".data", rw).is_ok());
        assert_eq!(
            check_section_characteristics(".text", rwx),
            Err(SectionCharacteristicsError::WxViolation)
        );

        for meta in [".sbat", ".osrel", ".cmdline", ".uname", ".reloc"] {
            assert!(check_section_characteristics(meta, ro).is_ok());
            assert_eq!(
                check_section_characteristics(meta, rw),
                Err(SectionCharacteristicsError::MetadataNotReadOnly)
            );
            assert_eq!(
                check_section_characteristics(meta, rx),
                Err(SectionCharacteristicsError::MetadataNotReadOnly)
            );
            assert_eq!(
                check_section_characteristics(meta, rwx),
                Err(SectionCharacteristicsError::WxViolation)
            );
        }
    }

    #[test]
    fn plan_pe_headers_enforces_wx_alignment_and_entry_bounds() {
        let rx = pe::IMAGE_SCN_CNT_CODE.0 | pe::IMAGE_SCN_MEM_READ.0 | pe::IMAGE_SCN_MEM_EXECUTE.0;
        let ro = pe::IMAGE_SCN_CNT_INITIALIZED_DATA.0 | pe::IMAGE_SCN_MEM_READ.0;
        let rwx = rx | pe::IMAGE_SCN_MEM_WRITE.0;

        let valid = [
            SectionLayoutMeta {
                rva: 0x1000,
                virtual_size: 0x120,
                raw_data_size: 0x200,
                characteristics: rx,
            },
            SectionLayoutMeta {
                rva: 0x2000,
                virtual_size: 0x200,
                raw_data_size: 0x200,
                characteristics: ro,
            },
        ];
        let mut raw_offs = [0u32; 2];
        let plan = plan_pe_headers(&valid, 0x1000, Some((0x2000, 0x200)), None, &mut raw_offs)
            .expect("valid plan");
        assert!(is_aligned_u32(plan.size_of_headers, FILE_ALIGNMENT));
        assert!(plan.size_of_headers <= SECTION_ALIGNMENT);
        assert_eq!(plan.size_of_image, 0x3000);
        assert_eq!(raw_offs, [0x200, 0x400]);
        assert_eq!(plan.total_file_size, 0x600);

        // Reject W|X section.
        let mut bad_wx = valid;
        bad_wx[0].characteristics = rwx;
        assert_eq!(
            plan_pe_headers(&bad_wx, 0x1000, None, None, &mut raw_offs),
            Err(PePlanError::WxViolation(0))
        );

        // Reject entry point pointing into non-executable `.rdata`.
        assert_eq!(
            plan_pe_headers(&valid, 0x2000, None, None, &mut raw_offs),
            Err(PePlanError::InvalidEntryPoint)
        );

        // Reject overlapping section RVAs.
        let mut overlap = valid;
        overlap[1].rva = 0x1000;
        assert_eq!(
            plan_pe_headers(&overlap, 0x1000, None, None, &mut raw_offs),
            Err(PePlanError::SectionRvaOverlap(1))
        );

        // Reject out-of-bounds base reloc directory.
        assert_eq!(
            plan_pe_headers(&valid, 0x1000, Some((0x2F00, 0x200)), None, &mut raw_offs),
            Err(PePlanError::InvalidDataDirectory)
        );
    }

    #[test]
    fn dll_characteristics_and_checksum_and_reloc_dedup_invariants() {
        let normal = compute_dll_characteristics(DllCharacteristicsConfig {
            fixed: false,
            dynamic_base: true,
            high_entropy_va: true,
            nxcompat: true,
        });
        assert_eq!(
            normal,
            pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE.0
                | pe::IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA.0
                | pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT.0
        );
        let fixed = compute_dll_characteristics(DllCharacteristicsConfig {
            fixed: true,
            dynamic_base: true,
            high_entropy_va: true,
            nxcompat: true,
        });
        assert_eq!(fixed, pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT.0);

        let mut buf1 = [0x11u8, 0x22, 0x33, 0x44, 0xAA, 0xBB, 0xCC, 0xDD];
        let buf2 = [0x11u8, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(compute_pe_checksum(&buf1, 4), compute_pe_checksum(&buf2, 4));
        buf1[4] = 0xFF;
        assert_eq!(compute_pe_checksum(&buf1, 4), compute_pe_checksum(&buf2, 4));

        // Duplicate identical base relocs must deduplicate cleanly.
        let mut dup_relocs = [
            BaseReloc {
                rva: 0x2010,
                kind: BaseRelocKind::Dir64,
            },
            BaseReloc {
                rva: 0x2010,
                kind: BaseRelocKind::Dir64,
            },
        ];
        let encoded = encode_base_relocations(&mut dup_relocs);
        assert_eq!(encoded.len(), 12); // 8B header + 1 entry + 2B pad
    }
}
