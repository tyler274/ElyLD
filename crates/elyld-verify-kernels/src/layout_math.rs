//! Pure input-order `packed_span` cursor math and ELF64→ELF32 narrowing cast
//! kernels (K21, K22).

#[inline]
const fn align_up_pow2(value: u64, align: u64) -> u64 {
    let mask = align - 1;
    (value + mask) & !mask
}

/// Computes the total byte span occupied by placing `(alignment, size)` inputs
/// sequentially starting from `start`, where each `alignment` is a power of two.
pub fn packed_span_iter(start: u64, inputs: impl IntoIterator<Item = (u64, u64)>) -> u64 {
    let mut offset = start;
    for (alignment, size) in inputs {
        offset = align_up_pow2(offset, alignment) + size;
    }
    offset - start
}

/// Slice convenience wrapper around [`packed_span_iter`].
pub fn packed_span_raw(start: u64, inputs: &[(u64, u64)]) -> u64 {
    packed_span_iter(start, inputs.iter().copied())
}

/// Lossless `u64 -> u32` narrowing for ELF32 header/section/symbol fields.
/// Returns `None` (never silently truncates) whenever `value > u32::MAX`.
pub const fn narrow_u64_to_u32(value: u64) -> Option<u32> {
    if value <= u32::MAX as u64 {
        Some(value as u32)
    } else {
        None
    }
}

/// Address narrowing for ELF32 fields that may carry sign-extended negative
/// 32-bit offsets (e.g. Variant II TLS offsets). Accepts unsigned 32-bit values
/// (`0..=u32::MAX`) and true sign-extended negative `i32` values
/// (`i32::MIN as i64 as u64 ..= u64::MAX`, i.e., `value >> 31 == 0x1_ffff_ffff`),
/// rejecting out-of-range values like `0xffff_ffff_0000_0001` that would
/// otherwise silently wrap to a positive 32-bit address.
pub const fn narrow_address_u64_to_u32(value: u64) -> Option<u32> {
    if value >> 32 == 0 || value >> 31 == 0x1_ffff_ffff {
        Some(value as u32)
    } else {
        None
    }
}

/// Lossless `i64 -> i32` narrowing for ELF32 signed addends.
pub const fn narrow_i64_to_i32(value: i64) -> Option<i32> {
    if value >= i32::MIN as i64 && value <= i32::MAX as i64 {
        Some(value as i32)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_span_and_narrowing() {
        assert_eq!(packed_span_raw(1, &[(4, 3), (8, 5)]), 12);
        assert_eq!(narrow_u64_to_u32(u64::from(u32::MAX)), Some(u32::MAX));
        assert_eq!(narrow_u64_to_u32(u64::from(u32::MAX) + 1), None);
        assert_eq!(narrow_address_u64_to_u32(u64::MAX), Some(u32::MAX));
        assert_eq!(
            narrow_address_u64_to_u32(i64::from(i32::MIN) as u64),
            Some(0x8000_0000)
        );
        // Must reject -2^32 + 1 which would wrap to +1 if bit 31 were unchecked.
        assert_eq!(narrow_address_u64_to_u32(0xffff_ffff_0000_0001), None);
        assert_eq!(narrow_address_u64_to_u32(0x1_0000_0000), None);
        assert_eq!(narrow_i64_to_i32(i64::from(i32::MIN)), Some(i32::MIN));
        assert_eq!(narrow_i64_to_i32(i64::from(i32::MIN) - 1), None);
    }
}

#[cfg(kani)]
mod verify {
    use super::*;

    /// K21: `packed_span_raw(start, inputs)` equals exact sequential cursor
    /// advancement, aligns every input, never overlaps adjacent inputs, and
    /// never under-allocates relative to the sum of input sizes (C4.4).
    #[kani::proof]
    #[kani::unwind(8)]
    fn packed_span_matches_sequential_cursor() {
        let n: usize = kani::any();
        if n > 4 {
            return;
        }

        let start: u64 = kani::any();
        if start > 0x10_0000_0000 {
            return;
        }

        let mut inputs = [(1u64, 0u64); 4];
        let mut size_sum = 0u64;
        let mut i = 0usize;
        while i < n {
            let exp: u32 = kani::any();
            if exp > 12 {
                return;
            }
            let align = 1u64 << exp;
            let sz: u64 = kani::any();
            if sz > 0x10_0000 {
                return;
            }
            inputs[i] = (align, sz);
            size_sum += sz;
            i += 1;
        }

        let span = packed_span_raw(start, &inputs[..n]);

        // Independent sequential placement check:
        let mut cursor = start;
        let mut j = 0usize;
        while j < n {
            let (align, sz) = inputs[j];
            let placed = align_up_pow2(cursor, align);
            assert!(placed >= cursor);
            assert_eq!(placed & (align - 1), 0);
            cursor = placed + sz;
            j += 1;
        }

        assert_eq!(span, cursor - start);
        assert!(span >= size_sum);
    }

    /// K22: ELF64→ELF32 narrowing helpers reject every out-of-range value and
    /// preserve exact lossless round-trip on every accepted value (C5.6).
    #[kani::proof]
    fn narrow_u64_to_u32_rejects_truncation() {
        let u: u64 = kani::any();
        match narrow_u64_to_u32(u) {
            Some(narrow) => {
                assert!(u <= u64::from(u32::MAX));
                assert_eq!(u64::from(narrow), u);
            }
            None => {
                assert!(u > u64::from(u32::MAX));
            }
        }

        match narrow_address_u64_to_u32(u) {
            Some(narrow) => {
                let is_u32 = u <= u64::from(u32::MAX);
                let is_neg_i32 = (u as i64) >= i64::from(i32::MIN) && (u as i64) < 0;
                assert!(is_u32 || is_neg_i32);
                if is_u32 {
                    assert_eq!(u64::from(narrow), u);
                } else {
                    assert_eq!(i64::from(narrow as i32) as u64, u);
                }
            }
            None => {
                assert!(u > u64::from(u32::MAX));
                assert!((u as i64) < i64::from(i32::MIN) || (u as i64) >= 0);
            }
        }

        let s: i64 = kani::any();
        match narrow_i64_to_i32(s) {
            Some(narrow) => {
                assert!(s >= i64::from(i32::MIN) && s <= i64::from(i32::MAX));
                assert_eq!(i64::from(narrow), s);
            }
            None => {
                assert!(s < i64::from(i32::MIN) || s > i64::from(i32::MAX));
            }
        }
    }
}
