//! Pure `R_*_COPY` copy-relocation slot alignment & size kernel (K12).

/// Computes the byte alignment for a copy-relocated symbol, matching GNU ld:
/// uses the alignment implied by `symbol_value`'s trailing zeros (or
/// `section_alignment` when `symbol_value == 0`), clamped to
/// `[1, section_alignment.max(1)]`.
///
/// Returns `None` if the resulting alignment is not a power of two (i.e., when
/// `section_alignment` is not a power of two and is the binding clamp).
pub const fn copy_relocation_alignment_value(
    symbol_value: u64,
    section_alignment: u64,
) -> Option<u64> {
    let from_symbol = if symbol_value == 0 {
        section_alignment
    } else {
        let shift = symbol_value.trailing_zeros();
        let clamped = if shift > 63 { 63 } else { shift };
        1u64 << clamped
    };
    let cap = if section_alignment == 0 {
        1
    } else {
        section_alignment
    };
    let min_val = if from_symbol < cap { from_symbol } else { cap };
    let value = if min_val == 0 { 1 } else { min_val };
    if value.is_power_of_two() {
        Some(value)
    } else {
        None
    }
}

/// Rounds `symbol_size` up to a multiple of power-of-two `alignment`, returning
/// `None` on overflow or non-power-of-two alignment.
pub const fn copy_relocation_aligned_size(symbol_size: u64, alignment: u64) -> Option<u64> {
    if !alignment.is_power_of_two() {
        return None;
    }
    symbol_size.checked_next_multiple_of(alignment)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vtable_8_byte_aligned_in_32_byte_section() {
        assert_eq!(copy_relocation_alignment_value(0x1008, 32), Some(8));
        assert_eq!(copy_relocation_alignment_value(0x1020, 32), Some(32));
        assert_eq!(copy_relocation_alignment_value(0, 16), Some(16));
        assert_eq!(copy_relocation_alignment_value(0, 0), Some(1));
        assert_eq!(copy_relocation_aligned_size(24, 8), Some(24));
        assert_eq!(copy_relocation_aligned_size(25, 8), Some(32));
    }
}

#[cfg(kani)]
mod verify {
    use super::*;

    /// K12: Copy-relocation alignment is a power of two `1 <= a <= max(sh_align, 1)`,
    /// divides `symbol_value` whenever `symbol_value != 0`, and `aligned_size`
    /// is `>= symbol_size` and divisible by `a` (C5.8).
    #[kani::proof]
    fn copy_reloc_alignment_power_of_two_and_divides_value() {
        let symbol_value: u64 = kani::any();
        let align_exp: u32 = kani::any();
        if align_exp > 20 {
            return;
        }
        let use_zero_sh_align: bool = kani::any();
        let section_alignment = if use_zero_sh_align {
            0
        } else {
            1u64 << align_exp
        };

        let a = copy_relocation_alignment_value(symbol_value, section_alignment)
            .expect("valid power-of-two section alignment must yield a valid copy alignment");

        assert!(a.is_power_of_two());
        assert!(a >= 1);
        assert!(a <= section_alignment.max(1));
        if symbol_value != 0 {
            assert_eq!(symbol_value % a, 0);
        }

        let symbol_size: u64 = kani::any();
        if symbol_size > u64::MAX - (a - 1) {
            return;
        }
        let aligned_size = copy_relocation_aligned_size(symbol_size, a)
            .expect("bounded symbol_size must not overflow");
        assert!(aligned_size >= symbol_size);
        assert_eq!(aligned_size % a, 0);
        assert!(aligned_size - symbol_size < a);
    }
}
