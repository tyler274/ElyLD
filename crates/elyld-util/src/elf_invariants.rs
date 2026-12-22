//! Pure ELF `PT_LOAD` segment security invariants, strict `W^X` enforcement, page congruence,
//! and physical/virtual span disjointness checks — shared with `elyld-elf` and formally verified
//! with Kani.

use object::elf;

/// Standard ELF / kernel page alignment (4 KiB).
pub const DEFAULT_PAGE_SIZE: u64 = 0x1000;
/// ELF `PT_LOAD` program header type.
pub const PT_LOAD: u32 = elf::PT_LOAD.0;
/// Combined mask of `PF_W | PF_X` used to enforce strict `W^X` on `PT_LOAD` segments.
pub const PF_WX_MASK: u32 = elf::PF_W.0 | elf::PF_X.0;

const _: () = {
    assert!(DEFAULT_PAGE_SIZE.is_power_of_two());
    assert!(PF_WX_MASK == (elf::PF_W.0 | elf::PF_X.0));
    assert!(elf::PF_W.0 != 0 && elf::PF_X.0 != 0);
};

/// Minimal `PT_LOAD` program header metadata needed to verify ELF segment security invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtLoadSegmentMeta {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

/// Failure modes caught by [`validate_pt_load_segment`] and [`validate_pt_load_segments`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfSegmentError {
    /// `PT_LOAD` segment has both `PF_W` and `PF_X` set (`W^X` violation).
    WxViolation(usize),
    /// `PT_LOAD` segment has `p_filesz > p_memsz`.
    FileSizeExceedsMemSize(usize),
    /// `PT_LOAD` segment has a non-zero `p_align` that is not a power of two.
    InvalidAlignment(usize),
    /// `PT_LOAD` segment violates ELF page congruence (`p_vaddr % p_align != p_offset % p_align`).
    PageAlignmentMismatch(usize),
    /// `PT_LOAD` segment file range `p_offset + p_filesz` overflows `u64`.
    FileRangeOverflow(usize),
    /// `PT_LOAD` segment virtual range `p_vaddr + p_memsz` overflows `u64`.
    VirtualRangeOverflow(usize),
    /// `PT_LOAD` segment physical range `p_paddr + p_memsz` overflows `u64`.
    PhysicalRangeOverflow(usize),
    /// Two `PT_LOAD` segments have overlapping virtual address spans.
    VirtualSpanOverlap(usize, usize),
    /// Two `PT_LOAD` segments have overlapping physical address spans.
    PhysicalSpanOverlap(usize, usize),
}

impl core::fmt::Display for ElfSegmentError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Self::WxViolation(i) => {
                write!(
                    f,
                    "ELF PT_LOAD segment {i} violates W^X (both PF_W and PF_X set)"
                )
            }
            Self::FileSizeExceedsMemSize(i) => {
                write!(f, "ELF PT_LOAD segment {i} has p_filesz > p_memsz")
            }
            Self::InvalidAlignment(i) => {
                write!(f, "ELF PT_LOAD segment {i} has non-power-of-two p_align")
            }
            Self::PageAlignmentMismatch(i) => {
                write!(
                    f,
                    "ELF PT_LOAD segment {i} violates p_vaddr % p_align == p_offset % p_align"
                )
            }
            Self::FileRangeOverflow(i) => {
                write!(f, "ELF PT_LOAD segment {i} file range overflows u64")
            }
            Self::VirtualRangeOverflow(i) => {
                write!(f, "ELF PT_LOAD segment {i} virtual range overflows u64")
            }
            Self::PhysicalRangeOverflow(i) => {
                write!(f, "ELF PT_LOAD segment {i} physical range overflows u64")
            }
            Self::VirtualSpanOverlap(a, b) => {
                write!(
                    f,
                    "ELF PT_LOAD segments {a} and {b} have overlapping virtual spans"
                )
            }
            Self::PhysicalSpanOverlap(a, b) => {
                write!(
                    f,
                    "ELF PT_LOAD segments {a} and {b} have overlapping physical spans"
                )
            }
        }
    }
}

/// Returns `true` if `p_flags` marks a segment both writable and executable (`PF_W | PF_X`).
#[must_use]
pub const fn has_wx_violation(p_flags: u32) -> bool {
    (p_flags & PF_WX_MASK) == PF_WX_MASK
}

/// Returns `true` if `p_align` is a valid ELF `PT_LOAD` alignment (`0`, `1`, or a power of two).
#[must_use]
pub const fn is_valid_pt_load_alignment(p_align: u64) -> bool {
    p_align == 0 || p_align.is_power_of_two()
}

/// Returns `true` if `p_vaddr` and `p_offset` are congruent modulo `p_align`.
///
/// Assumes `is_valid_pt_load_alignment(p_align)` is `true`; for `p_align <= 1`, no congruence
/// constraint applies.
#[must_use]
pub const fn is_page_congruent(p_vaddr: u64, p_offset: u64, p_align: u64) -> bool {
    if p_align <= 1 {
        return true;
    }
    let mask = p_align - 1;
    (p_vaddr & mask) == (p_offset & mask)
}

/// Returns `true` if two half-open spans `[start_a, end_a)` and `[start_b, end_b)` are both
/// non-empty and overlap.
#[must_use]
pub const fn spans_overlap(start_a: u64, end_a: u64, start_b: u64, end_b: u64) -> bool {
    start_a < end_a && start_b < end_b && start_a < end_b && start_b < end_a
}

/// Policy flags controlling which `PT_LOAD` invariants are enforced by
/// [`validate_pt_load_segment_with_policy`] and [`validate_pt_load_segments_with_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtLoadValidationPolicy {
    /// Reject `PT_LOAD` segments with both `PF_W` and `PF_X` set (`W^X`).
    pub enforce_wx: bool,
    /// Reject `PT_LOAD` segments with `p_filesz > p_memsz`.
    pub check_filesz_le_memsz: bool,
    /// Reject `PT_LOAD` segments violating `p_vaddr % p_align == p_offset % p_align`.
    pub check_page_congruence: bool,
    /// Reject `PT_LOAD` segments with overlapping virtual address spans (`OVERLAY` scripts
    /// intentionally share VMA while keeping distinct physical LMAs).
    pub check_vma_overlap: bool,
    /// Reject `PT_LOAD` segments with overlapping physical address spans.
    pub check_paddr_overlap: bool,
}

impl PtLoadValidationPolicy {
    /// Strict policy enforcing all `PT_LOAD` security and layout invariants.
    pub const STRICT: Self = Self {
        enforce_wx: true,
        check_filesz_le_memsz: true,
        check_page_congruence: true,
        check_vma_overlap: true,
        check_paddr_overlap: true,
    };
}

/// Validates a single `PT_LOAD` segment's alignment, page congruence, address bounds, and
/// policy-gated `W^X` / `p_filesz <= p_memsz`. Non-`PT_LOAD` segments are ignored and return
/// `Ok(())`.
pub const fn validate_pt_load_segment_with_policy(
    idx: usize,
    seg: &PtLoadSegmentMeta,
    policy: PtLoadValidationPolicy,
) -> Result<(), ElfSegmentError> {
    if seg.p_type != PT_LOAD {
        return Ok(());
    }
    if policy.enforce_wx && has_wx_violation(seg.p_flags) {
        return Err(ElfSegmentError::WxViolation(idx));
    }
    if policy.check_filesz_le_memsz && seg.p_filesz > seg.p_memsz {
        return Err(ElfSegmentError::FileSizeExceedsMemSize(idx));
    }
    if !is_valid_pt_load_alignment(seg.p_align) {
        return Err(ElfSegmentError::InvalidAlignment(idx));
    }
    if policy.check_page_congruence
        && seg.p_memsz > 0
        && !is_page_congruent(seg.p_vaddr, seg.p_offset, seg.p_align)
    {
        return Err(ElfSegmentError::PageAlignmentMismatch(idx));
    }
    if seg.p_offset.checked_add(seg.p_filesz).is_none() {
        return Err(ElfSegmentError::FileRangeOverflow(idx));
    }
    if seg.p_vaddr.checked_add(seg.p_memsz).is_none() {
        return Err(ElfSegmentError::VirtualRangeOverflow(idx));
    }
    if seg.p_paddr.checked_add(seg.p_memsz).is_none() {
        return Err(ElfSegmentError::PhysicalRangeOverflow(idx));
    }
    Ok(())
}

/// Validates a single `PT_LOAD` segment's `W^X`, size, alignment, page congruence, and address
/// bounds. Non-`PT_LOAD` segments are ignored and return `Ok(())`.
pub const fn validate_pt_load_segment(
    idx: usize,
    seg: &PtLoadSegmentMeta,
) -> Result<(), ElfSegmentError> {
    validate_pt_load_segment_with_policy(idx, seg, PtLoadValidationPolicy::STRICT)
}

/// Validates all `PT_LOAD` segments in `segments` under `policy`.
pub fn validate_pt_load_segments_with_policy(
    segments: &[PtLoadSegmentMeta],
    policy: PtLoadValidationPolicy,
) -> Result<(), ElfSegmentError> {
    let mut i = 0;
    while i < segments.len() {
        let seg_i = &segments[i];
        if seg_i.p_type == PT_LOAD {
            validate_pt_load_segment_with_policy(i, seg_i, policy)?;
            let v_end_i = seg_i.p_vaddr + seg_i.p_memsz;
            let p_end_i = seg_i.p_paddr + seg_i.p_memsz;

            let mut j = 0;
            while j < i {
                let seg_j = &segments[j];
                if seg_j.p_type == PT_LOAD {
                    if policy.check_vma_overlap {
                        let v_end_j = seg_j.p_vaddr + seg_j.p_memsz;
                        if spans_overlap(seg_j.p_vaddr, v_end_j, seg_i.p_vaddr, v_end_i) {
                            return Err(ElfSegmentError::VirtualSpanOverlap(j, i));
                        }
                    }
                    if policy.check_paddr_overlap {
                        let p_end_j = seg_j.p_paddr + seg_j.p_memsz;
                        if spans_overlap(seg_j.p_paddr, p_end_j, seg_i.p_paddr, p_end_i) {
                            return Err(ElfSegmentError::PhysicalSpanOverlap(j, i));
                        }
                    }
                }
                j += 1;
            }
        }
        i += 1;
    }
    Ok(())
}

/// Validates all `PT_LOAD` segments in `segments` for strict `W^X`, `p_filesz <= p_memsz`,
/// page congruence, checked bounds, and non-overlapping virtual and physical spans.
pub fn validate_pt_load_segments(segments: &[PtLoadSegmentMeta]) -> Result<(), ElfSegmentError> {
    validate_pt_load_segments_with_policy(segments, PtLoadValidationPolicy::STRICT)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_wx_violation_fails_closed() {
        let p_flags: u32 = kani::any();
        let has_w = (p_flags & elf::PF_W.0) != 0;
        let has_x = (p_flags & elf::PF_X.0) != 0;
        assert_eq!(has_wx_violation(p_flags), has_w && has_x);

        let seg = PtLoadSegmentMeta {
            p_type: PT_LOAD,
            p_flags,
            p_offset: 0x1000,
            p_vaddr: 0x1000,
            p_paddr: 0x1000,
            p_filesz: 0x100,
            p_memsz: 0x100,
            p_align: DEFAULT_PAGE_SIZE,
        };
        let res = validate_pt_load_segment(0, &seg);
        if has_w && has_x {
            assert_eq!(res, Err(ElfSegmentError::WxViolation(0)));
        } else {
            assert!(res.is_ok());
        }
    }

    #[kani::proof]
    fn kani_pt_load_single_segment_soundness() {
        let seg = PtLoadSegmentMeta {
            p_type: PT_LOAD,
            p_flags: kani::any(),
            p_offset: kani::any(),
            p_vaddr: kani::any(),
            p_paddr: kani::any(),
            p_filesz: kani::any(),
            p_memsz: kani::any(),
            p_align: kani::any(),
        };
        if validate_pt_load_segment(0, &seg).is_ok() {
            assert!(!has_wx_violation(seg.p_flags));
            assert!(seg.p_filesz <= seg.p_memsz);
            assert!(is_valid_pt_load_alignment(seg.p_align));
            assert!(seg.p_memsz == 0 || is_page_congruent(seg.p_vaddr, seg.p_offset, seg.p_align));
            assert!(seg.p_offset.checked_add(seg.p_filesz).is_some());
            assert!(seg.p_vaddr.checked_add(seg.p_memsz).is_some());
            assert!(seg.p_paddr.checked_add(seg.p_memsz).is_some());
        }
    }

    #[kani::proof]
    fn kani_pt_load_page_congruence_and_filesz_fail_closed() {
        let p_vaddr: u64 = kani::any();
        let p_offset: u64 = kani::any();
        let p_filesz: u64 = kani::any();
        let p_memsz: u64 = kani::any();
        let seg = PtLoadSegmentMeta {
            p_type: PT_LOAD,
            p_flags: elf::PF_R.0 | elf::PF_X.0,
            p_offset,
            p_vaddr,
            p_paddr: p_vaddr,
            p_filesz,
            p_memsz,
            p_align: DEFAULT_PAGE_SIZE,
        };
        let res = validate_pt_load_segment(0, &seg);
        if p_filesz > p_memsz {
            assert_eq!(res, Err(ElfSegmentError::FileSizeExceedsMemSize(0)));
        } else if p_memsz > 0
            && (p_vaddr & (DEFAULT_PAGE_SIZE - 1)) != (p_offset & (DEFAULT_PAGE_SIZE - 1))
        {
            assert_eq!(res, Err(ElfSegmentError::PageAlignmentMismatch(0)));
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_pt_load_two_segments_disjoint_and_wx_free() {
        let s0 = PtLoadSegmentMeta {
            p_type: PT_LOAD,
            p_flags: kani::any(),
            p_offset: kani::any(),
            p_vaddr: kani::any(),
            p_paddr: kani::any(),
            p_filesz: kani::any(),
            p_memsz: kani::any(),
            p_align: DEFAULT_PAGE_SIZE,
        };
        let s1 = PtLoadSegmentMeta {
            p_type: PT_LOAD,
            p_flags: kani::any(),
            p_offset: kani::any(),
            p_vaddr: kani::any(),
            p_paddr: kani::any(),
            p_filesz: kani::any(),
            p_memsz: kani::any(),
            p_align: DEFAULT_PAGE_SIZE,
        };
        let segs = [s0, s1];
        if validate_pt_load_segments(&segs).is_ok() {
            assert!(!has_wx_violation(s0.p_flags));
            assert!(!has_wx_violation(s1.p_flags));
            assert!(!spans_overlap(
                s0.p_vaddr,
                s0.p_vaddr + s0.p_memsz,
                s1.p_vaddr,
                s1.p_vaddr + s1.p_memsz,
            ));
            assert!(!spans_overlap(
                s0.p_paddr,
                s0.p_paddr + s0.p_memsz,
                s1.p_paddr,
                s1.p_paddr + s1.p_memsz,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elysia_like_segments() -> [PtLoadSegmentMeta; 6] {
        [
            // boot (R E)
            PtLoadSegmentMeta {
                p_type: PT_LOAD,
                p_flags: elf::PF_R.0 | elf::PF_X.0,
                p_offset: 0x1000,
                p_vaddr: 0x0010_0000,
                p_paddr: 0x0010_0000,
                p_filesz: 0x12e,
                p_memsz: 0x12e,
                p_align: DEFAULT_PAGE_SIZE,
            },
            // note (PT_NOTE, ignored by PT_LOAD checks)
            PtLoadSegmentMeta {
                p_type: elf::PT_NOTE.0,
                p_flags: elf::PF_R.0,
                p_offset: 0x10d8,
                p_vaddr: 0x0010_00d8,
                p_paddr: 0x0010_00d8,
                p_filesz: 0x30,
                p_memsz: 0x30,
                p_align: 4,
            },
            // boot_bss (RW)
            PtLoadSegmentMeta {
                p_type: PT_LOAD,
                p_flags: elf::PF_R.0 | elf::PF_W.0,
                p_offset: 0x2000,
                p_vaddr: 0x0010_1000,
                p_paddr: 0x0010_1000,
                p_filesz: 0,
                p_memsz: 0x7000,
                p_align: DEFAULT_PAGE_SIZE,
            },
            // higher-half text (R E)
            PtLoadSegmentMeta {
                p_type: PT_LOAD,
                p_flags: elf::PF_R.0 | elf::PF_X.0,
                p_offset: 0x2000,
                p_vaddr: 0xffff_ffff_8010_8000,
                p_paddr: 0x0010_8000,
                p_filesz: 0x1c_4000,
                p_memsz: 0x1c_4000,
                p_align: DEFAULT_PAGE_SIZE,
            },
            // higher-half rodata (R)
            PtLoadSegmentMeta {
                p_type: PT_LOAD,
                p_flags: elf::PF_R.0,
                p_offset: 0x1c_6000,
                p_vaddr: 0xffff_ffff_802c_c000,
                p_paddr: 0x002c_c000,
                p_filesz: 0x2_f000,
                p_memsz: 0x2_f000,
                p_align: DEFAULT_PAGE_SIZE,
            },
            // higher-half data + bss (RW)
            PtLoadSegmentMeta {
                p_type: PT_LOAD,
                p_flags: elf::PF_R.0 | elf::PF_W.0,
                p_offset: 0x1f_5000,
                p_vaddr: 0xffff_ffff_802f_b000,
                p_paddr: 0x002f_b000,
                p_filesz: 0x7000,
                p_memsz: 0x2a_f000,
                p_align: DEFAULT_PAGE_SIZE,
            },
        ]
    }

    #[test]
    fn valid_elysia_like_pt_load_layout_passes() {
        let segs = elysia_like_segments();
        assert_eq!(validate_pt_load_segments(&segs), Ok(()));
    }

    #[test]
    fn rejects_wx_pt_load_segment() {
        let mut segs = elysia_like_segments();
        segs[3].p_flags |= elf::PF_W.0;
        assert_eq!(
            validate_pt_load_segments(&segs),
            Err(ElfSegmentError::WxViolation(3))
        );
        // When W^X is downgraded to a warning (`enforce_wx = false`), structural invariants still
        // hold and pass.
        let warn_policy = PtLoadValidationPolicy {
            enforce_wx: false,
            ..PtLoadValidationPolicy::STRICT
        };
        assert_eq!(
            validate_pt_load_segments_with_policy(&segs, warn_policy),
            Ok(())
        );
    }

    #[test]
    fn rejects_filesz_gt_memsz() {
        let mut segs = elysia_like_segments();
        segs[4].p_filesz = segs[4].p_memsz + 1;
        assert_eq!(
            validate_pt_load_segments(&segs),
            Err(ElfSegmentError::FileSizeExceedsMemSize(4))
        );
    }

    #[test]
    fn rejects_page_congruence_mismatch_and_bad_align() {
        let mut segs = elysia_like_segments();
        segs[3].p_offset += 4;
        assert_eq!(
            validate_pt_load_segments(&segs),
            Err(ElfSegmentError::PageAlignmentMismatch(3))
        );

        let mut bad_align = elysia_like_segments();
        bad_align[3].p_align = 0x3000;
        assert_eq!(
            validate_pt_load_segments(&bad_align),
            Err(ElfSegmentError::InvalidAlignment(3))
        );
    }

    #[test]
    fn rejects_virtual_and_physical_span_overlaps() {
        let mut v_overlap = elysia_like_segments();
        v_overlap[4].p_vaddr = v_overlap[3].p_vaddr + 0x1000;
        assert_eq!(
            validate_pt_load_segments(&v_overlap),
            Err(ElfSegmentError::VirtualSpanOverlap(3, 4))
        );

        let mut p_overlap = elysia_like_segments();
        p_overlap[4].p_paddr = p_overlap[3].p_paddr + 0x1000;
        assert_eq!(
            validate_pt_load_segments(&p_overlap),
            Err(ElfSegmentError::PhysicalSpanOverlap(3, 4))
        );
    }
}
