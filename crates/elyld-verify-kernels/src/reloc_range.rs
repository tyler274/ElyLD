//! Pure relocation range checking and bitfield extraction/sign-extension kernels (K17).

/// Sign interpretation for a relocation's allowed value range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeSign {
    Signed,
    Unsigned,
}

/// Half-open allowed range `[min, max)` for a relocation value, with an explicit
/// `unbounded` flag so `no_check()` accepts all 64-bit values including `i64::MAX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllowedRangeKernel {
    pub min: i64,
    pub max: i64,
    pub unbounded: bool,
}

impl AllowedRangeKernel {
    pub const fn new(min: i64, max: i64) -> Self {
        Self {
            min,
            max,
            unbounded: false,
        }
    }

    pub const fn no_check() -> Self {
        Self {
            min: i64::MIN,
            max: i64::MAX,
            unbounded: true,
        }
    }

    pub const fn from_bit_size(n_bits: usize, sign: RangeSign) -> Self {
        match n_bits {
            0 | 64 => Self::no_check(),
            63 if matches!(sign, RangeSign::Unsigned) => {
                panic!("2^63 cannot be represented as i64")
            }
            1..64 => {
                let n_bits = n_bits as u32;
                match sign {
                    RangeSign::Unsigned => Self::new(0, 1i64 << n_bits),
                    RangeSign::Signed => Self::new(-(1i64 << (n_bits - 1)), 1i64 << (n_bits - 1)),
                }
            }
            _ => panic!("Only sizes up to 8 bytes are supported"),
        }
    }

    pub const fn contains(self, value: i64) -> bool {
        self.unbounded || (self.min <= value && value < self.max)
    }

    pub const fn overrun(self, value: i64) -> i64 {
        if self.unbounded {
            0
        } else if value < self.min {
            value - self.min
        } else if value >= self.max {
            value - self.max + 1
        } else {
            0
        }
    }
}

/// Extracts bits `[start, end)` from `value` (0 <= start < end <= 64).
pub const fn extract_bit_range_u64(value: u64, start: u32, end: u32) -> u64 {
    if start == 0 && end == u64::BITS {
        return value;
    }
    debug_assert!(start < end);
    debug_assert!(end <= u64::BITS);
    let len = end - start;
    (value >> start) & ((1u64 << len) - 1)
}

/// Sign-extends `value` from bit `sign_bit` (`0 <= sign_bit < 63`).
pub const fn sign_extend_u64(value: u64, sign_bit: u32) -> u64 {
    if value & (1u64 << sign_bit) != 0 {
        value | !((2u64 << sign_bit) - 1)
    } else {
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_check_accepts_i64_max_and_min() {
        let r = AllowedRangeKernel::no_check();
        assert!(r.contains(i64::MIN));
        assert!(r.contains(0));
        assert!(r.contains(i64::MAX));
        assert_eq!(r.overrun(i64::MAX), 0);
    }

    #[test]
    fn signed_and_unsigned_32_boundaries() {
        let s32 = AllowedRangeKernel::from_bit_size(32, RangeSign::Signed);
        assert!(s32.contains(i64::from(i32::MIN)));
        assert!(s32.contains(i64::from(i32::MAX)));
        assert!(!s32.contains(i64::from(i32::MIN) - 1));
        assert!(!s32.contains(i64::from(i32::MAX) + 1));
        assert_eq!(s32.overrun(i64::from(i32::MAX) + 1), 1);

        let u32_r = AllowedRangeKernel::from_bit_size(32, RangeSign::Unsigned);
        assert!(u32_r.contains(0));
        assert!(u32_r.contains(i64::from(u32::MAX)));
        assert!(!u32_r.contains(-1));
        assert!(!u32_r.contains(i64::from(u32::MAX) + 1));
    }
}

#[cfg(kani)]
mod verify {
    use super::*;

    /// K17: Relocation signed/unsigned range checks and bitfield extraction +
    /// sign-extension are exact across x86-64/i386/AArch64 widths
    /// `{8, 16, 21, 24, 26, 32, 64}` with zero wraparound bypasses (C6.2).
    #[kani::proof]
    fn reloc_range_checks_exact_x86_and_aarch64() {
        const WIDTHS: [usize; 7] = [8, 16, 21, 24, 26, 32, 64];
        let idx: usize = kani::any();
        kani::assume(idx < WIDTHS.len());
        let bits = WIDTHS[idx];
        let signed: bool = kani::any();
        let value: i64 = kani::any();

        let sign = if signed {
            RangeSign::Signed
        } else {
            RangeSign::Unsigned
        };
        let range = AllowedRangeKernel::from_bit_size(bits, sign);

        if bits == 64 {
            assert!(range.contains(value));
            assert_eq!(range.overrun(value), 0);
        } else if signed {
            let lo = -(1i64 << (bits - 1));
            let hi = (1i64 << (bits - 1)) - 1;
            let expected = value >= lo && value <= hi;
            assert_eq!(range.contains(value), expected);
            assert_eq!(range.overrun(value) == 0, expected);

            // Round-trip: extracting low `bits` and sign-extending reproduces exact value iff in
            // range.
            if expected {
                let raw = extract_bit_range_u64(value as u64, 0, bits as u32);
                let restored = sign_extend_u64(raw, (bits - 1) as u32) as i64;
                assert_eq!(restored, value);
            }
        } else {
            let hi = (1i64 << bits) - 1;
            let expected = value >= 0 && value <= hi;
            assert_eq!(range.contains(value), expected);
            assert_eq!(range.overrun(value) == 0, expected);

            if expected {
                let raw = extract_bit_range_u64(value as u64, 0, bits as u32);
                assert_eq!(raw as i64, value);
            }
        }
    }
}
