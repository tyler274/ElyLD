// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Overflow-free bounds validation for Mach-O 64-bit load commands, segments, and fat binaries.

/// Fixed byte size of a 64-bit Mach-O header (`mach_header_64`).
pub const MACHO_HEADER64_SIZE: u64 = 32;
/// Required alignment of Mach-O 64-bit load commands.
pub const MACHO_CMD_ALIGN_U64: u64 = 8;
/// Minimum valid byte size of a `load_command` header (`cmd` + `cmdsize`).
pub const MACHO_MIN_LOAD_CMD_SIZE: u32 = 8;
/// Upper bound on load command count accepted from untrusted Mach-O headers.
pub const MAX_MACHO_LOAD_COMMANDS: u32 = 4096;
/// Fixed byte size of a universal (fat) binary header (`fat_header`).
pub const MACHO_FAT_HEADER_SIZE: u64 = 8;
/// Fixed byte size of a 32-bit `fat_arch` entry.
pub const MACHO_FAT_ARCH_SIZE: u64 = 20;
/// Fixed byte size of a 64-bit `fat_arch_64` entry.
pub const MACHO_FAT_ARCH64_SIZE: u64 = 32;

/// Errors returned when validating untrusted Mach-O headers, load commands, segments, or fat
/// binary slices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachOBoundsError {
    /// Load command count exceeds [`MAX_MACHO_LOAD_COMMANDS`].
    TooManyLoadCommands,
    /// `sizeofcmds` is not 8-byte aligned.
    UnalignedLoadCommands,
    /// Load commands region overflows or extends past the end of the file.
    LoadCommandsTruncated,
    /// Individual load command has invalid size, alignment, or extends past `cmds_end`.
    InvalidLoadCommandEntry,
    /// Segment `vmaddr + vmsize` wraps around `u64::MAX`.
    SegmentVmWraparound,
    /// Segment `fileoff + filesize` overflows or extends past `file_len`.
    SegmentFileOutOfBounds,
    /// Segment `filesize` exceeds `vmsize`.
    SegmentFileLargerThanVm,
    /// Fat binary header or architecture table overflows or exceeds `file_len`.
    FatHeaderTruncated,
    /// Fat binary `nfat_arch` does not match the provided slice list length.
    FatArchCountMismatch,
    /// Fat binary slice is empty, overflows, or extends past `file_len`.
    FatSliceOutOfBounds,
    /// Fat binary slice overlaps the fat header/architecture table.
    FatSliceOverlapsHeader,
    /// Two fat binary slices overlap each other.
    FatSliceOverlap,
    /// Output load command count or `sizeofcmds` exceeds `u32::MAX`.
    HeaderFieldOverflow,
}

/// Validates that a 64-bit Mach-O header's `ncmds` and `sizeofcmds` fit safely within `file_len`.
pub const fn validate_load_commands_bounds(
    file_len: u64,
    ncmds: u32,
    sizeofcmds: u32,
) -> Result<u64, MachOBoundsError> {
    if ncmds > MAX_MACHO_LOAD_COMMANDS {
        return Err(MachOBoundsError::TooManyLoadCommands);
    }
    if !(sizeofcmds as u64).is_multiple_of(MACHO_CMD_ALIGN_U64) {
        return Err(MachOBoundsError::UnalignedLoadCommands);
    }
    let Some(cmds_end) = MACHO_HEADER64_SIZE.checked_add(sizeofcmds as u64) else {
        return Err(MachOBoundsError::LoadCommandsTruncated);
    };
    if cmds_end > file_len {
        return Err(MachOBoundsError::LoadCommandsTruncated);
    }
    Ok(cmds_end)
}

/// Validates one load command header at `cmd_offset` with size `cmdsize`, returning the next
/// command offset on success.
pub const fn validate_load_command_entry(
    cmd_offset: u64,
    cmdsize: u32,
    cmds_end: u64,
) -> Result<u64, MachOBoundsError> {
    if cmdsize < MACHO_MIN_LOAD_CMD_SIZE || !(cmdsize as u64).is_multiple_of(MACHO_CMD_ALIGN_U64) {
        return Err(MachOBoundsError::InvalidLoadCommandEntry);
    }
    let Some(next) = cmd_offset.checked_add(cmdsize as u64) else {
        return Err(MachOBoundsError::InvalidLoadCommandEntry);
    };
    if next > cmds_end {
        return Err(MachOBoundsError::InvalidLoadCommandEntry);
    }
    Ok(next)
}

/// Validates a Mach-O `LC_SEGMENT_64` against VM wraparound, file OOB, and `filesize > vmsize`.
pub const fn validate_segment_vm_and_file(
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    file_len: u64,
) -> Result<(), MachOBoundsError> {
    if vmaddr.checked_add(vmsize).is_none() {
        return Err(MachOBoundsError::SegmentVmWraparound);
    }
    if filesize > vmsize {
        return Err(MachOBoundsError::SegmentFileLargerThanVm);
    }
    if filesize > 0 {
        let Some(file_end) = fileoff.checked_add(filesize) else {
            return Err(MachOBoundsError::SegmentFileOutOfBounds);
        };
        if file_end > file_len {
            return Err(MachOBoundsError::SegmentFileOutOfBounds);
        }
    }
    Ok(())
}

const fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

/// Validates universal (fat) Mach-O slice offsets and sizes against header truncation, file OOB,
/// header overlap, and pairwise slice overlap.
pub fn validate_fat_arch_slices(
    file_len: u64,
    nfat_arch: u32,
    is_64: bool,
    slices: &[(u64, u64)],
) -> Result<(), MachOBoundsError> {
    if nfat_arch as usize != slices.len() {
        return Err(MachOBoundsError::FatArchCountMismatch);
    }
    let entry_size = if is_64 {
        MACHO_FAT_ARCH64_SIZE
    } else {
        MACHO_FAT_ARCH_SIZE
    };
    let table_bytes = u64::from(nfat_arch)
        .checked_mul(entry_size)
        .ok_or(MachOBoundsError::FatHeaderTruncated)?;
    let header_end = MACHO_FAT_HEADER_SIZE
        .checked_add(table_bytes)
        .ok_or(MachOBoundsError::FatHeaderTruncated)?;
    if header_end > file_len {
        return Err(MachOBoundsError::FatHeaderTruncated);
    }

    for (i, &(off_a, size_a)) in slices.iter().enumerate() {
        if size_a == 0 {
            return Err(MachOBoundsError::FatSliceOutOfBounds);
        }
        let end_a = off_a
            .checked_add(size_a)
            .ok_or(MachOBoundsError::FatSliceOutOfBounds)?;
        if end_a > file_len {
            return Err(MachOBoundsError::FatSliceOutOfBounds);
        }
        if ranges_overlap(off_a, end_a, 0, header_end) {
            return Err(MachOBoundsError::FatSliceOverlapsHeader);
        }
        for &(off_b, size_b) in &slices[i + 1..] {
            let end_b = off_b
                .checked_add(size_b)
                .ok_or(MachOBoundsError::FatSliceOutOfBounds)?;
            if ranges_overlap(off_a, end_a, off_b, end_b) {
                return Err(MachOBoundsError::FatSliceOverlap);
            }
        }
    }
    Ok(())
}

/// Checked conversion for emitted Mach-O header `ncmds` and `sizeofcmds` fields.
pub const fn checked_header_command_fields(
    load_command_count: usize,
    sizeofcmds: u64,
) -> Result<(u32, u32), MachOBoundsError> {
    if load_command_count > u32::MAX as usize || sizeofcmds > 0xFFFF_FFFF {
        return Err(MachOBoundsError::HeaderFieldOverflow);
    }
    Ok((load_command_count as u32, sizeofcmds as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_truncated_or_unaligned_load_commands() {
        assert_eq!(
            validate_load_commands_bounds(64, MAX_MACHO_LOAD_COMMANDS + 1, 0),
            Err(MachOBoundsError::TooManyLoadCommands)
        );
        assert_eq!(
            validate_load_commands_bounds(64, 1, 12),
            Err(MachOBoundsError::UnalignedLoadCommands)
        );
        assert_eq!(
            validate_load_commands_bounds(47, 1, 16),
            Err(MachOBoundsError::LoadCommandsTruncated)
        );
        assert_eq!(validate_load_commands_bounds(48, 1, 16), Ok(48));
        assert_eq!(
            validate_load_command_entry(32, 4, 48),
            Err(MachOBoundsError::InvalidLoadCommandEntry)
        );
        assert_eq!(
            validate_load_command_entry(32, 24, 48),
            Err(MachOBoundsError::InvalidLoadCommandEntry)
        );
        assert_eq!(validate_load_command_entry(32, 16, 48), Ok(48));
    }

    #[test]
    fn rejects_segment_vm_wraparound_and_file_oob() {
        assert_eq!(
            validate_segment_vm_and_file(u64::MAX - 15, 32, 0, 0, 4096),
            Err(MachOBoundsError::SegmentVmWraparound)
        );
        assert_eq!(
            validate_segment_vm_and_file(0x1_0000_0000, 0x100, 0, 0x200, 4096),
            Err(MachOBoundsError::SegmentFileLargerThanVm)
        );
        assert_eq!(
            validate_segment_vm_and_file(0x1_0000_0000, 0x1000, 0x900, 0x800, 0x1000),
            Err(MachOBoundsError::SegmentFileOutOfBounds)
        );
        assert_eq!(
            validate_segment_vm_and_file(0x1_0000_0000, 0x1000, 0x800, 0x800, 0x1000),
            Ok(())
        );
    }

    #[test]
    fn rejects_fat_binary_oob_header_and_slice_overlap() {
        let valid = [(0x1000, 0x2000), (0x4000, 0x1000)];
        assert_eq!(validate_fat_arch_slices(0x6000, 2, false, &valid), Ok(()));
        assert_eq!(
            validate_fat_arch_slices(0x6000, 2, false, &[(16, 0x100), (0x4000, 0x100)]),
            Err(MachOBoundsError::FatSliceOverlapsHeader)
        );
        assert_eq!(
            validate_fat_arch_slices(0x6000, 2, false, &[(0x1000, 0x2000), (0x2800, 0x1000)]),
            Err(MachOBoundsError::FatSliceOverlap)
        );
        assert_eq!(
            validate_fat_arch_slices(0x1000, 2, true, &[(u64::MAX - 8, 16), (0x400, 0x100)]),
            Err(MachOBoundsError::FatSliceOutOfBounds)
        );
    }

    #[test]
    fn checked_header_fields_reject_truncation() {
        assert_eq!(
            checked_header_command_fields(usize::from(u16::MAX), u64::from(u32::MAX) + 1),
            Err(MachOBoundsError::HeaderFieldOverflow)
        );
        assert_eq!(checked_header_command_fields(10, 512), Ok((10, 512)));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_macho_load_commands_never_truncate() {
        let file_len: u64 = kani::any();
        let ncmds: u32 = kani::any();
        let sizeofcmds: u32 = kani::any();
        if let Ok(cmds_end) = validate_load_commands_bounds(file_len, ncmds, sizeofcmds) {
            assert!(ncmds <= MAX_MACHO_LOAD_COMMANDS);
            assert!(cmds_end <= file_len);
            assert!(cmds_end >= MACHO_HEADER64_SIZE);
        }

        let cmd_off: u64 = kani::any();
        let cmdsize: u32 = kani::any();
        let cmds_end: u64 = kani::any();
        if let Ok(next) = validate_load_command_entry(cmd_off, cmdsize, cmds_end) {
            assert!(next > cmd_off);
            assert!(next <= cmds_end);
        }
    }

    #[kani::proof]
    fn kani_macho_segment_and_header_fields_safe() {
        let vmaddr: u64 = kani::any();
        let vmsize: u64 = kani::any();
        let fileoff: u64 = kani::any();
        let filesize: u64 = kani::any();
        let file_len: u64 = kani::any();
        if validate_segment_vm_and_file(vmaddr, vmsize, fileoff, filesize, file_len).is_ok() {
            assert!(vmaddr.checked_add(vmsize).is_some());
            assert!(filesize <= vmsize);
            if filesize > 0 {
                assert!(fileoff.checked_add(filesize).is_some_and(|e| e <= file_len));
            }
        }

        let count: usize = kani::any();
        let size: u64 = kani::any();
        if let Ok((c, s)) = checked_header_command_fields(count, size) {
            assert_eq!(c as usize, count);
            assert_eq!(s as u64, size);
        }
    }
}
