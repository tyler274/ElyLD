//! Pure `PT_LOAD` page-congruence and `PT_GNU_RELRO` page-boundary kernels (K13, K14).

/// Power-of-two align-up without division. Requires `align.is_power_of_two()`.
#[inline]
const fn align_up_pow2(value: u64, align: u64) -> u64 {
    let mask = align - 1;
    (value + mask) & !mask
}

/// Returns the minimal non-negative delta `< align` needed to advance
/// `file_offset` so that `(mem_offset - (file_offset + delta)) % align == 0`.
/// Requires `align` to be a power of two.
pub const fn minimal_congruence_delta(align: u64, mem_offset: u64, file_offset: u64) -> u64 {
    let mask = align - 1;
    mem_offset.wrapping_sub(file_offset) & mask
}

/// Advances `offset` so that it is `>= align_up(offset, align)` and congruent
/// to `ref_offset` modulo power-of-two `align`.
pub const fn align_modulo_u64(align: u64, ref_offset: u64, offset: u64) -> u64 {
    let mask = align - 1;
    let aligned = align_up_pow2(offset, align);
    if (aligned & mask) == (ref_offset & mask) {
        return aligned;
    }
    let mut adjustment = (ref_offset & mask) + align - (aligned & mask);
    if adjustment > align {
        adjustment -= align;
    }
    aligned + adjustment
}

/// Computes `.relro_padding` byte size so that `start_mem_offset + padding` is
/// aligned up to `page_size` (matching `glibc/elf/dl-reloc.c` `_dl_protect_relro`).
pub const fn compute_relro_padding_size(start_mem_offset: u64, page_size: u64) -> u64 {
    let aligned = align_up_pow2(start_mem_offset, page_size);
    aligned - start_mem_offset
}

/// Places a new `PT_LOAD` segment at `(file_offset, mem_offset)` after the
/// previous segment ended at `(prev_file_end, prev_mem_end)` under
/// `separate_code` or congruence-only alignment.
pub const fn next_load_segment_start(
    prev_file_end: u64,
    prev_mem_end: u64,
    page_size: u64,
    separate_code: bool,
) -> (u64, u64) {
    if separate_code && prev_file_end > 0 {
        (
            align_up_pow2(prev_file_end, page_size),
            align_up_pow2(prev_mem_end, page_size),
        )
    } else {
        let new_mem = align_modulo_u64(page_size, prev_file_end, prev_mem_end);
        (prev_file_end, new_mem)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_congruence_delta_is_zero_when_already_congruent() {
        assert_eq!(minimal_congruence_delta(0x1000, 0x4321, 0x1321), 0);
        assert_eq!(minimal_congruence_delta(0x1000, 0x4010, 0x2004), 0x0c);
    }

    #[test]
    fn relro_padding_aligns_end_to_page() {
        assert_eq!(compute_relro_padding_size(0x3e00, 0x1000), 0x200);
        assert_eq!(compute_relro_padding_size(0x4000, 0x1000), 0);
    }
}

#[cfg(kani)]
mod verify {
    use super::*;

    fn any_page_size() -> u64 {
        let sel: u8 = kani::any();
        match sel % 3 {
            0 => 4096,
            1 => 16384,
            _ => 65536,
        }
    }

    /// K13: Sequential `PT_LOAD` placement satisfies kernel/glibc page congruence
    /// `(p_vaddr - p_offset) % page_size == 0`, `p_filesz <= p_memsz`, monotonic
    /// file offsets, and zero overlapping virtual pages across distinct loads (C4.1).
    #[kani::proof]
    #[kani::unwind(6)]
    fn load_segment_page_congruence_and_no_overlap() {
        let page_size = any_page_size();
        let page_mask = page_size - 1;
        let separate_code: bool = kani::any();

        let mut file_cursor = 0u64;
        let mut mem_cursor = 0x40_0000u64;
        let mut prev_page_end = 0u64;

        let mut idx = 0usize;
        while idx < 3 {
            let (mut seg_file, mut seg_vma) = if idx == 0 {
                (file_cursor, mem_cursor)
            } else {
                next_load_segment_start(file_cursor, mem_cursor, page_size, separate_code)
            };

            // Optional NOBITS-first alignment bump within the page (Bug #2 pattern).
            let nobits_first: bool = kani::any();
            let filesz: u64;
            let memsz: u64;
            if nobits_first {
                let bss_align_shift: u32 = kani::any();
                if bss_align_shift > 10 {
                    return;
                }
                let bss_align = 1u64 << bss_align_shift;
                seg_vma = align_up_pow2(seg_vma, bss_align);
                let delta = minimal_congruence_delta(page_size, seg_vma, seg_file);
                seg_file += delta;
                filesz = 0;
                memsz = kani::any();
                if !(1..=0x20000).contains(&memsz) {
                    return;
                }
            } else {
                filesz = kani::any();
                let extra_bss: u64 = kani::any();
                if !(1..=0x20000).contains(&filesz) || extra_bss > 0x10000 {
                    return;
                }
                memsz = filesz + extra_bss;
            }

            // Contract 1: Page congruence (`p_vaddr % p_align == p_offset % p_align`).
            assert_eq!(seg_vma & page_mask, seg_file & page_mask);
            // Contract 2: `p_filesz <= p_memsz`.
            assert!(filesz <= memsz);
            // Contract 3: Monotonic file offsets.
            assert!(seg_file >= file_cursor);
            // Contract 4: Non-overlapping virtual page ranges `[align_down(vma),
            // align_up(vma+memsz))`.
            let page_start = seg_vma & !page_mask;
            let page_end = align_up_pow2(seg_vma + memsz, page_size);
            if idx > 0 {
                // Separate loads with distinct permissions must never share a virtual page.
                assert!(seg_vma >= mem_cursor);
                assert!(page_start >= prev_page_end);
            }

            file_cursor = seg_file + filesz;
            mem_cursor = seg_vma + memsz;
            prev_page_end = page_end;
            idx += 1;
        }
    }

    /// K14: `PT_GNU_RELRO` end padded by `compute_relro_padding_size` is exactly
    /// page-aligned so `glibc` `_dl_protect_relro` protects every RELRO byte AND
    /// leaves every following non-RELRO writable section strictly outside the
    /// `mprotect(..., PROT_READ)` page range (C4.2).
    #[kani::proof]
    fn relro_end_page_aligned_and_disjoint_from_rw_data() {
        let page_size = any_page_size();
        let page_mask = page_size - 1;

        let relro_start: u64 = kani::any();
        let relro_content_size: u64 = kani::any();
        if relro_start > 0x0000_ffff_0000_0000 || !(1..=0x10_0000).contains(&relro_content_size) {
            return;
        }

        let content_end = relro_start + relro_content_size;
        let padding = compute_relro_padding_size(content_end, page_size);
        let relro_end = content_end + padding;

        // Model `glibc/elf/dl-reloc.c:412-425` `_dl_protect_relro`:
        //   start = ALIGN_DOWN(p_vaddr, pagesize);
        //   end   = ALIGN_DOWN(p_vaddr + p_memsz, pagesize);
        //   mprotect(start, end - start, PROT_READ);
        let mprotect_start = relro_start & !page_mask;
        let mprotect_end = relro_end & !page_mask;

        // 1. RELRO end is page-aligned and mprotect covers 100% of RELRO content.
        assert_eq!(relro_end & page_mask, 0);
        assert_eq!(mprotect_end, relro_end);
        assert!(mprotect_start <= relro_start);
        assert!(content_end <= mprotect_end);

        // 2. Padding is minimal (< page_size).
        assert!(padding < page_size);

        // 3. Any subsequent non-RELRO writable section (`.data`, `.bss`, `.got.plt`) placed at `>=
        //    relro_end` starts on a page strictly `>= mprotect_end`.
        let data_gap: u64 = kani::any();
        if data_gap > 0x10_0000 {
            return;
        }
        let rw_data_start = relro_end + data_gap;
        let rw_data_page = rw_data_start & !page_mask;
        assert!(rw_data_page >= mprotect_end);
    }
}
