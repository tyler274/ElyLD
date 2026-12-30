//! Pure `PT_TLS` Variant I (AArch64 / RISC-V / LoongArch) and Variant II
//! (x86-64 / i386) thread-pointer offset kernels verified against `glibc/elf/dl-tls.c`
//! (K15, K16).

#[inline]
const fn align_up_pow2(value: u64, align: u64) -> u64 {
    let mask = align - 1;
    (value + mask) & !mask
}

/// Variant II (`x86_64`, `i386`): returns the thread-pointer base address at the
/// end of the static TLS block, rounded up to `align` (power of two).
///
/// Linker static-TLS offsets are `sym_addr.wrapping_sub(tp_start)`.
pub const fn tls_variant2_tp_start(mem_offset: u64, mem_size: u64, align: u64) -> u64 {
    align_up_pow2(mem_offset + mem_size, align)
}

/// Variant I without TCB before static TLS (`riscv`, `loongarch64`): thread pointer
/// points at the aligned start of the TLS segment.
pub const fn tls_variant1_tp_start_aligned(mem_offset: u64, align: u64) -> u64 {
    mem_offset & !(align - 1)
}

/// Variant I with TCB of `tcb_size` bytes preceding static TLS (`aarch64`, where
/// `tcb_size == 16`): thread pointer sits at `align_down(mem_offset - tcb_size, align)`.
pub const fn tls_variant1_tp_start_with_tcb(mem_offset: u64, align: u64, tcb_size: u64) -> u64 {
    (mem_offset - tcb_size) & !(align - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variant2_tbss_higher_alignment_than_tdata() {
        // .tdata: 8 bytes (align 4), .tbss: 16 bytes (align 32) => p_align = 32
        let p_align = 32u64;
        let p_vaddr = 0x4020u64; // aligned to 32
        let tbss_start = (p_vaddr + 8).next_multiple_of(32); // 0x4040
        let p_memsz = (tbss_start + 16) - p_vaddr; // 48
        let tp_start = tls_variant2_tp_start(p_vaddr, p_memsz, p_align); // 0x4060
        let tpoff_tdata = p_vaddr.wrapping_sub(tp_start) as i64; // -64
        let tpoff_tbss = tbss_start.wrapping_sub(tp_start) as i64; // -32
        assert_eq!(tpoff_tdata, -64);
        assert_eq!(tpoff_tbss, -32);
        assert_eq!(tpoff_tbss.rem_euclid(32), 0);
    }

    #[test]
    fn variant1_aarch64_tcb16() {
        let p_align = 32u64;
        let p_vaddr = 0x4020u64;
        let tp = tls_variant1_tp_start_with_tcb(p_vaddr, p_align, 16);
        assert_eq!(p_vaddr - tp, 32);
    }
}

#[cfg(kani)]
mod verify {
    use super::*;

    /// K15: Variant II (x86-64 / i386) static TLS offset matches `glibc/elf/dl-tls.c`
    /// for all valid `.tdata`/`.tbss` sizes and alignments (including
    /// `align(.tbss) > align(.tdata)`) (C4.3).
    #[kani::proof]
    fn tls_variant2_tpoff_matches_glibc_dl_tls() {
        let tdata_align_exp: u32 = kani::any();
        let tbss_align_exp: u32 = kani::any();
        if tdata_align_exp > 12 || tbss_align_exp > 12 {
            return;
        }
        let tdata_align = 1u64 << tdata_align_exp;
        let tbss_align = 1u64 << tbss_align_exp;
        let p_align = if tdata_align >= tbss_align {
            tdata_align
        } else {
            tbss_align
        };

        let tdata_sz: u64 = kani::any();
        let tbss_sz: u64 = kani::any();
        if tdata_sz > 0x10_0000 || tbss_sz > 0x10_0000 || tdata_sz + tbss_sz == 0 {
            return;
        }

        // `place_tls_segment` aligns the TLS segment start to `p_align`.
        let p_vaddr_unit: u64 = kani::any();
        if !(1..=0x1_0000).contains(&p_vaddr_unit) {
            return;
        }
        let p_vaddr = p_vaddr_unit * p_align;

        // Place .tdata at p_vaddr and .tbss aligned to tbss_align after .tdata.
        let tbss_vaddr = align_up_pow2(p_vaddr + tdata_sz, tbss_align);
        let raw_memsz = (tbss_vaddr + tbss_sz) - p_vaddr;

        // Symbol anywhere inside the TLS block [0, raw_memsz).
        let sym_off: u64 = kani::any();
        if sym_off >= raw_memsz {
            return;
        }
        let sym_addr = p_vaddr + sym_off;

        let tp_start = tls_variant2_tp_start(p_vaddr, raw_memsz, p_align);
        let linker_tpoff = sym_addr.wrapping_sub(tp_start) as i64;

        // `glibc/elf/dl-tls.c` Variant II (`TLS_TCB_AT_TP`):
        //   block_size = ALIGN_UP(p_memsz, p_align)
        //   runtime symbol address = TP - block_size + sym_off
        let glibc_block_size = align_up_pow2(raw_memsz, p_align);
        let glibc_tpoff = (sym_off as i64) - (glibc_block_size as i64);

        assert_eq!(linker_tpoff, glibc_tpoff);
        // Every symbol offset is strictly negative (below TP) and fits within `-block_size..0`.
        assert!(linker_tpoff < 0);
        assert!(linker_tpoff >= -(glibc_block_size as i64));

        // Specifically verify `.tbss` symbol alignment relative to an aligned TP:
        let tbss_tpoff = tbss_vaddr.wrapping_sub(tp_start);
        assert_eq!(tbss_tpoff & (tbss_align - 1), 0);

        // Also check unaligned-p_vaddr congruence: (-block_offset) % p_align == p_vaddr % p_align.
        let unaligned_vaddr: u64 = kani::any();
        if !(0x1000..=0x10_0000_0000).contains(&unaligned_vaddr) {
            return;
        }
        let tp_unaligned = tls_variant2_tp_start(unaligned_vaddr, raw_memsz, p_align);
        let neg_off = unaligned_vaddr.wrapping_sub(tp_unaligned);
        assert_eq!(neg_off & (p_align - 1), unaligned_vaddr & (p_align - 1));
    }

    /// K16: Variant I (AArch64 with `tcb_size = 16`, RISC-V / LoongArch with
    /// `tcb_size = 0`) static TLS offset matches `glibc/elf/dl-tls.c` (C4.3).
    #[kani::proof]
    fn tls_variant1_tpoff_matches_glibc_dl_tls() {
        let align_exp: u32 = kani::any();
        if align_exp > 12 {
            return;
        }
        let p_align = 1u64 << align_exp;

        let is_aarch64: bool = kani::any();
        let tcb_size: u64 = if is_aarch64 { 16 } else { 0 };

        let p_vaddr_unit: u64 = kani::any();
        if !(2..=0x1_0000).contains(&p_vaddr_unit) {
            return;
        }
        let p_vaddr = p_vaddr_unit * p_align;
        if p_vaddr < tcb_size {
            return;
        }

        let sym_off: u64 = kani::any();
        if sym_off > 0x10_0000 {
            return;
        }
        let sym_addr = p_vaddr + sym_off;

        let tp_start = if is_aarch64 {
            tls_variant1_tp_start_with_tcb(p_vaddr, p_align, tcb_size)
        } else {
            tls_variant1_tp_start_aligned(p_vaddr, p_align)
        };
        let linker_tpoff = sym_addr.wrapping_sub(tp_start);

        // `glibc/elf/dl-tls.c` Variant I (`TLS_DTV_AT_TP`):
        //   offset = ALIGN_UP(tcb_size, p_align) + (p_vaddr % p_align)
        //   runtime symbol address = TP + offset + sym_off
        let glibc_base_offset = align_up_pow2(tcb_size, p_align) + (p_vaddr & (p_align - 1));
        let glibc_tpoff = glibc_base_offset + sym_off;

        assert_eq!(linker_tpoff, glibc_tpoff);
        assert!(linker_tpoff >= tcb_size);
        assert_eq!(glibc_base_offset & (p_align - 1), p_vaddr & (p_align - 1));
    }
}
