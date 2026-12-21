// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pure-safe **`pinsyscalls` / XOM** ELF64 segment and note metadata builder.
//!
//! Builds execute-only (`PF_X` without `PF_R` or `PF_W`) `PT_LOAD` segment descriptors and
//! encodes sorted, deduplicated, bounds-checked `.elysia.pinsyscalls` syscall-site tables and
//! matching ELF64 `PT_NOTE` entries.

/// ELF program header type for a loadable segment.
pub const PT_LOAD: u32 = 1;
/// ELF program header type for auxiliary note metadata.
pub const PT_NOTE: u32 = 4;

/// ELF segment flag: execute permission.
pub const PF_X: u32 = 0x1;
/// ELF segment flag: write permission.
pub const PF_W: u32 = 0x2;
/// ELF segment flag: read permission.
pub const PF_R: u32 = 0x4;
/// Execute-only memory (`XOM`) segment flags: executable with neither read nor write.
pub const PF_XOM: u32 = PF_X;

/// ELF note owner bytes (`"Elysia\0"`).
pub const PIN_NOTE_OWNER: &[u8] = b"Elysia\0";
/// ELF note `n_type` identifying an Elysia syscall-pinning table (`"ELY1"`).
pub const NT_ELYSIA_PINSYSCALLS: u32 = 0x454C_5931;
/// Canonical ELF section name carrying the encoded syscall-site table.
pub const PIN_SECTION_NAME: &str = ".elysia.pinsyscalls";
/// 4-byte magic prefix for `.elysia.pinsyscalls` payloads.
pub const PIN_SECTION_MAGIC: [u8; 4] = *b"EPIN";
/// Wire format version for `.elysia.pinsyscalls` payloads.
pub const PIN_SECTION_VERSION: u16 = 1;
/// Fixed header length in bytes (`magic[4] + version[2] + reserved[2] + count[4] + reserved[4]`).
pub const PIN_SECTION_HEADER_LEN: usize = 16;

/// Errors returned by XOM segment and `pinsyscalls` builders/validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XomError {
    /// Segment size is zero.
    EmptySegment,
    /// Alignment is zero or not a power of two.
    InvalidAlignment,
    /// `p_offset` and `p_vaddr` are not congruent modulo `p_align`.
    AlignmentMismatch,
    /// Arithmetic overflow computing segment end address.
    Overflow,
    /// Segment violates W^X (`PF_W | PF_X`).
    WxViolation,
    /// Segment sets `PF_R` alongside `PF_X` when execute-only (`XOM`) is required.
    ReadableExecutable,
    /// Segment is missing `PF_X`.
    NotExecutable,
    /// A syscall site's `text_offset` falls outside `0..text_size`.
    SyscallOffsetOutOfBounds,
    /// Output slice is too small for the requested table or encoded payload.
    BufferTooSmall,
    /// Input syscall sites are not strictly sorted and unique.
    UnsortedOrDuplicateSites,
}

/// Validated ELF64 `PT_LOAD` segment specification for execute-only text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XomSegmentSpec {
    /// Program header type ([`PT_LOAD`]).
    pub p_type: u32,
    /// Segment flags (strictly [`PF_XOM`] when built via [`build_xom_text_segment`]).
    pub p_flags: u32,
    /// File offset.
    pub p_offset: u64,
    /// Virtual address.
    pub p_vaddr: u64,
    /// Byte size in file.
    pub p_filesz: u64,
    /// Byte size in memory.
    pub p_memsz: u64,
    /// Power-of-two segment alignment.
    pub p_align: u64,
}

/// Constructs an execute-only (`PF_X` without `PF_R` or `PF_W`) `PT_LOAD` segment descriptor.
pub fn build_xom_text_segment(
    offset: u64,
    vaddr: u64,
    size: u64,
    align: u64,
) -> Result<XomSegmentSpec, XomError> {
    if size == 0 {
        return Err(XomError::EmptySegment);
    }
    if align == 0 || !align.is_power_of_two() {
        return Err(XomError::InvalidAlignment);
    }
    let mask = align - 1;
    if (offset & mask) != (vaddr & mask) {
        return Err(XomError::AlignmentMismatch);
    }
    offset.checked_add(size).ok_or(XomError::Overflow)?;
    vaddr.checked_add(size).ok_or(XomError::Overflow)?;

    Ok(XomSegmentSpec {
        p_type: PT_LOAD,
        p_flags: PF_XOM,
        p_offset: offset,
        p_vaddr: vaddr,
        p_filesz: size,
        p_memsz: size,
        p_align: align,
    })
}

/// Validates W^X, alignment congruence, bounds, and optional strict execute-only (`XOM`) flags.
pub fn validate_segment_xom_wx(seg: &XomSegmentSpec, require_xom: bool) -> Result<(), XomError> {
    if seg.p_memsz == 0 || seg.p_filesz > seg.p_memsz {
        return Err(XomError::EmptySegment);
    }
    if seg.p_align == 0 || !seg.p_align.is_power_of_two() {
        return Err(XomError::InvalidAlignment);
    }
    let mask = seg.p_align - 1;
    if (seg.p_offset & mask) != (seg.p_vaddr & mask) {
        return Err(XomError::AlignmentMismatch);
    }
    seg.p_offset
        .checked_add(seg.p_filesz)
        .ok_or(XomError::Overflow)?;
    seg.p_vaddr
        .checked_add(seg.p_memsz)
        .ok_or(XomError::Overflow)?;

    let exec = (seg.p_flags & PF_X) != 0;
    let write = (seg.p_flags & PF_W) != 0;
    let read = (seg.p_flags & PF_R) != 0;

    if write && exec {
        return Err(XomError::WxViolation);
    }
    if require_xom {
        if !exec {
            return Err(XomError::NotExecutable);
        }
        if read {
            return Err(XomError::ReadableExecutable);
        }
    }
    Ok(())
}

/// One permitted syscall instruction site relative to the start of the `.text` segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SyscallSite {
    /// Syscall number permitted at this site.
    pub syscall_nr: u32,
    /// Byte offset inside the execute-only `.text` segment.
    pub text_offset: u32,
}

/// Builds a strictly sorted, deduplicated, bounds-checked syscall-site table in `out`.
///
/// Returns the number of unique entries written to `out[..count]`.
pub fn build_pinsyscalls_table(
    input: &[SyscallSite],
    text_size: u32,
    out: &mut [SyscallSite],
) -> Result<usize, XomError> {
    if out.len() < input.len() {
        return Err(XomError::BufferTooSmall);
    }
    for (i, &site) in input.iter().enumerate() {
        if site.text_offset >= text_size {
            return Err(XomError::SyscallOffsetOutOfBounds);
        }
        out[i] = site;
    }

    let n = input.len();
    // Pure-safe deterministic insertion sort (zero allocation, tiny verifier state).
    let mut i = 1usize;
    while i < n {
        let key = out[i];
        let mut j = i;
        while j > 0 && out[j - 1] > key {
            out[j] = out[j - 1];
            j -= 1;
        }
        out[j] = key;
        i += 1;
    }

    // Deduplicate in place while preserving strict ascending order.
    if n == 0 {
        return Ok(0);
    }
    let mut write_idx = 1usize;
    let mut read_idx = 1usize;
    while read_idx < n {
        if out[read_idx] != out[write_idx - 1] {
            out[write_idx] = out[read_idx];
            write_idx += 1;
        }
        read_idx += 1;
    }
    Ok(write_idx)
}

/// Independently verifies that `sites` is strictly sorted, duplicate-free, and within `text_size`.
#[must_use]
pub fn verify_pinsyscalls_sorted_unique(sites: &[SyscallSite], text_size: u32) -> bool {
    for (i, site) in sites.iter().enumerate() {
        if site.text_offset >= text_size {
            return false;
        }
        if i > 0 && sites[i - 1] >= *site {
            return false;
        }
    }
    true
}

fn is_strictly_sorted(sites: &[SyscallSite]) -> bool {
    let mut i = 1usize;
    while i < sites.len() {
        if sites[i - 1] >= sites[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Encodes a strictly sorted, unique syscall-site slice into `.elysia.pinsyscalls` wire bytes.
pub fn encode_pinsyscalls_section(
    sites: &[SyscallSite],
    out: &mut [u8],
) -> Result<usize, XomError> {
    if !is_strictly_sorted(sites) {
        return Err(XomError::UnsortedOrDuplicateSites);
    }
    let count_u32 = u32::try_from(sites.len()).map_err(|_| XomError::Overflow)?;
    let body_len = sites.len().checked_mul(8).ok_or(XomError::Overflow)?;
    let total_len = PIN_SECTION_HEADER_LEN
        .checked_add(body_len)
        .ok_or(XomError::Overflow)?;
    if out.len() < total_len {
        return Err(XomError::BufferTooSmall);
    }

    out[0..4].copy_from_slice(&PIN_SECTION_MAGIC);
    out[4..6].copy_from_slice(&PIN_SECTION_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&0u16.to_le_bytes());
    out[8..12].copy_from_slice(&count_u32.to_le_bytes());
    out[12..16].copy_from_slice(&0u32.to_le_bytes());

    for (i, site) in sites.iter().enumerate() {
        let off = PIN_SECTION_HEADER_LEN + i * 8;
        out[off..off + 4].copy_from_slice(&site.syscall_nr.to_le_bytes());
        out[off + 4..off + 8].copy_from_slice(&site.text_offset.to_le_bytes());
    }
    Ok(total_len)
}

#[inline]
const fn align4(n: usize) -> Option<usize> {
    match n.checked_add(3) {
        Some(bumped) => Some(bumped & !3),
        None => None,
    }
}

/// Encodes a 4-byte-aligned ELF64 `PT_NOTE` entry wrapping the `.elysia.pinsyscalls` payload.
pub fn encode_pinsyscalls_elf_note(
    sites: &[SyscallSite],
    out: &mut [u8],
) -> Result<usize, XomError> {
    if !is_strictly_sorted(sites) {
        return Err(XomError::UnsortedOrDuplicateSites);
    }
    let namesz = PIN_NOTE_OWNER.len();
    let padded_namesz = align4(namesz).ok_or(XomError::Overflow)?;
    let descsz = PIN_SECTION_HEADER_LEN
        .checked_add(sites.len().checked_mul(8).ok_or(XomError::Overflow)?)
        .ok_or(XomError::Overflow)?;
    let padded_descsz = align4(descsz).ok_or(XomError::Overflow)?;
    let header_len = 12usize;
    let total_len = header_len
        .checked_add(padded_namesz)
        .and_then(|v| v.checked_add(padded_descsz))
        .ok_or(XomError::Overflow)?;
    if out.len() < total_len {
        return Err(XomError::BufferTooSmall);
    }

    let namesz_u32 = u32::try_from(namesz).map_err(|_| XomError::Overflow)?;
    let descsz_u32 = u32::try_from(descsz).map_err(|_| XomError::Overflow)?;

    out[0..4].copy_from_slice(&namesz_u32.to_le_bytes());
    out[4..8].copy_from_slice(&descsz_u32.to_le_bytes());
    out[8..12].copy_from_slice(&NT_ELYSIA_PINSYSCALLS.to_le_bytes());

    let name_end = header_len + namesz;
    out[header_len..name_end].copy_from_slice(PIN_NOTE_OWNER);
    for byte in &mut out[name_end..header_len + padded_namesz] {
        *byte = 0;
    }

    let desc_start = header_len + padded_namesz;
    let written = encode_pinsyscalls_section(sites, &mut out[desc_start..desc_start + descsz])?;
    for byte in &mut out[desc_start + written..total_len] {
        *byte = 0;
    }
    Ok(total_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xom_segment_sets_execute_only_and_validates_wx() {
        let seg = build_xom_text_segment(0x1000, 0x40_1000, 0x2000, 0x1000).unwrap();
        assert_eq!(seg.p_type, PT_LOAD);
        assert_eq!(seg.p_flags, PF_X);
        assert_eq!(seg.p_flags & PF_R, 0);
        assert_eq!(seg.p_flags & PF_W, 0);
        assert!(validate_segment_xom_wx(&seg, true).is_ok());

        let rx = XomSegmentSpec {
            p_flags: PF_R | PF_X,
            ..seg
        };
        assert_eq!(
            validate_segment_xom_wx(&rx, true),
            Err(XomError::ReadableExecutable)
        );
        assert!(validate_segment_xom_wx(&rx, false).is_ok());

        let wx = XomSegmentSpec {
            p_flags: PF_W | PF_X,
            ..seg
        };
        assert_eq!(
            validate_segment_xom_wx(&wx, true),
            Err(XomError::WxViolation)
        );
        assert_eq!(
            validate_segment_xom_wx(&wx, false),
            Err(XomError::WxViolation)
        );

        assert_eq!(
            build_xom_text_segment(0x1000, 0x40_1040, 0x2000, 0x1000),
            Err(XomError::AlignmentMismatch)
        );
        assert_eq!(
            build_xom_text_segment(0x1000, 0x40_1000, 0, 0x1000),
            Err(XomError::EmptySegment)
        );
    }

    #[test]
    fn pinsyscalls_sorts_dedups_and_encodes_section_and_note() {
        let input = [
            SyscallSite {
                syscall_nr: 60,
                text_offset: 0x40,
            },
            SyscallSite {
                syscall_nr: 1,
                text_offset: 0x20,
            },
            SyscallSite {
                syscall_nr: 1,
                text_offset: 0x10,
            },
            SyscallSite {
                syscall_nr: 1,
                text_offset: 0x20,
            },
        ];
        let mut table = [SyscallSite {
            syscall_nr: 0,
            text_offset: 0,
        }; 4];
        let count = build_pinsyscalls_table(&input, 0x100, &mut table).unwrap();
        assert_eq!(count, 3);
        let slice = &table[..count];
        assert!(verify_pinsyscalls_sorted_unique(slice, 0x100));
        assert_eq!(
            slice,
            &[
                SyscallSite {
                    syscall_nr: 1,
                    text_offset: 0x10,
                },
                SyscallSite {
                    syscall_nr: 1,
                    text_offset: 0x20,
                },
                SyscallSite {
                    syscall_nr: 60,
                    text_offset: 0x40,
                },
            ]
        );

        let mut sec_buf = [0u8; 64];
        let sec_len = encode_pinsyscalls_section(slice, &mut sec_buf).unwrap();
        assert_eq!(sec_len, PIN_SECTION_HEADER_LEN + 3 * 8);
        assert_eq!(&sec_buf[0..4], b"EPIN");
        assert_eq!(u16::from_le_bytes([sec_buf[4], sec_buf[5]]), 1);
        assert_eq!(
            u32::from_le_bytes([sec_buf[8], sec_buf[9], sec_buf[10], sec_buf[11]]),
            3
        );
        assert_eq!(
            u32::from_le_bytes([sec_buf[16], sec_buf[17], sec_buf[18], sec_buf[19]]),
            1
        );
        assert_eq!(
            u32::from_le_bytes([sec_buf[20], sec_buf[21], sec_buf[22], sec_buf[23]]),
            0x10
        );

        let mut note_buf = [0u8; 128];
        let note_len = encode_pinsyscalls_elf_note(slice, &mut note_buf).unwrap();
        assert_eq!(note_len % 4, 0);
        assert_eq!(note_len, 12 + 8 + sec_len);
        assert_eq!(
            u32::from_le_bytes([note_buf[8], note_buf[9], note_buf[10], note_buf[11]]),
            NT_ELYSIA_PINSYSCALLS
        );
        assert_eq!(&note_buf[12..19], PIN_NOTE_OWNER);
        assert_eq!(note_buf[19], 0);
        assert_eq!(&note_buf[20..20 + sec_len], &sec_buf[..sec_len]);
    }

    #[test]
    fn pinsyscalls_rejects_oob_and_unsorted_inputs() {
        let oob = [SyscallSite {
            syscall_nr: 1,
            text_offset: 0x100,
        }];
        let mut table = [SyscallSite {
            syscall_nr: 0,
            text_offset: 0,
        }; 1];
        assert_eq!(
            build_pinsyscalls_table(&oob, 0x100, &mut table),
            Err(XomError::SyscallOffsetOutOfBounds)
        );

        let unsorted = [
            SyscallSite {
                syscall_nr: 2,
                text_offset: 0,
            },
            SyscallSite {
                syscall_nr: 1,
                text_offset: 0,
            },
        ];
        let mut buf = [0u8; 64];
        assert_eq!(
            encode_pinsyscalls_section(&unsorted, &mut buf),
            Err(XomError::UnsortedOrDuplicateSites)
        );
        assert_eq!(
            encode_pinsyscalls_elf_note(&unsorted, &mut buf),
            Err(XomError::UnsortedOrDuplicateSites)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_xom_segment_rejects_wx_and_enforces_execute_only() {
        let flags: u32 = kani::any();
        let seg = XomSegmentSpec {
            p_type: PT_LOAD,
            p_flags: flags,
            p_offset: 0x1000,
            p_vaddr: 0x40_1000,
            p_filesz: 0x1000,
            p_memsz: 0x1000,
            p_align: 0x1000,
        };
        let res = validate_segment_xom_wx(&seg, true);
        if (flags & PF_W) != 0 && (flags & PF_X) != 0 {
            assert_eq!(res, Err(XomError::WxViolation));
        } else if (flags & PF_X) == 0 {
            assert_eq!(res, Err(XomError::NotExecutable));
        } else if (flags & PF_R) != 0 {
            assert_eq!(res, Err(XomError::ReadableExecutable));
        } else {
            assert!(res.is_ok());
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_pinsyscalls_sorted_unique_and_in_bounds() {
        let text_size: u32 = kani::any();
        let input = [
            SyscallSite {
                syscall_nr: kani::any(),
                text_offset: kani::any(),
            },
            SyscallSite {
                syscall_nr: kani::any(),
                text_offset: kani::any(),
            },
            SyscallSite {
                syscall_nr: kani::any(),
                text_offset: kani::any(),
            },
            SyscallSite {
                syscall_nr: kani::any(),
                text_offset: kani::any(),
            },
        ];
        let mut out = [SyscallSite {
            syscall_nr: 0,
            text_offset: 0,
        }; 4];
        match build_pinsyscalls_table(&input, text_size, &mut out) {
            Ok(count) => {
                assert!(count >= 1 && count <= 4);
                assert!(verify_pinsyscalls_sorted_unique(&out[..count], text_size));
            }
            Err(XomError::SyscallOffsetOutOfBounds) => {
                assert!(input.iter().any(|s| s.text_offset >= text_size));
            }
            Err(_) => panic!("unexpected error for matching output buffer"),
        }
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn kani_pinsyscalls_encode_bounds_safe() {
        let buf_len: usize = kani::any::<u8>() as usize;
        let sites = [
            SyscallSite {
                syscall_nr: 1,
                text_offset: 0x10,
            },
            SyscallSite {
                syscall_nr: 60,
                text_offset: 0x20,
            },
        ];
        let mut backing = [0u8; 255];
        let expected = PIN_SECTION_HEADER_LEN + sites.len() * 8;
        match encode_pinsyscalls_section(&sites, &mut backing[..buf_len]) {
            Ok(n) => {
                assert_eq!(n, expected);
                assert!(buf_len >= expected);
            }
            Err(XomError::BufferTooSmall) => {
                assert!(buf_len < expected);
            }
            Err(_) => panic!("unexpected error for valid sorted sites"),
        }
    }
}
