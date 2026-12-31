//! Pure `SHT_GNU_HASH` section header `sh_entsize`, bucket sizing, bloom filter
//! mask, and byte-size conservation kernels (K20).

/// Size in bytes of the fixed `SHT_GNU_HASH` header (`nbuckets`, `symoffset`,
/// `bloom_size`, `bloom_shift` — four `u32` fields).
pub const GNU_HASH_HEADER_BYTES: u64 = 16;

/// Returns the `elfutils/src/elflint.c` / SysV ABI `sh_entsize` for `SHT_GNU_HASH`:
/// `4` on `ELFCLASS32` and `0` on `ELFCLASS64`.
pub const fn gnu_hash_sh_entsize(is_64_bit: bool) -> u64 {
    if is_64_bit { 0 } else { 4 }
}

/// Computes power-of-two bucket count for `num_defs` exported dynamic symbols
/// (targeting ~2 symbols per bucket, always `>= 1`).
pub const fn gnu_hash_bucket_count(num_defs: u32) -> u32 {
    let half = num_defs / 2;
    if half == 0 {
        1
    } else if half > (1u32 << 30) {
        1u32 << 31
    } else {
        half.next_power_of_two()
    }
}

/// Returns `(bloom_word_index, bloom_mask)` for symbol GNU hash `hash`, given
/// `bloom_count` (power of two `>= 1`), `bloom_shift`, and `word_bits` (`32` or `64`).
pub const fn gnu_hash_bloom_entry(
    hash: u32,
    bloom_count: u32,
    bloom_shift: u32,
    word_bits: u32,
) -> (u32, u64) {
    let word_idx = (hash / word_bits) % bloom_count;
    let bit1 = hash % word_bits;
    let bit2 = (hash >> bloom_shift) % word_bits;
    let mask = (1u64 << bit1) | (1u64 << bit2);
    (word_idx, mask)
}

/// Computes exact byte size of a `.gnu.hash` section, returning `None` on overflow.
pub const fn gnu_hash_byte_size(
    bloom_word_bytes: u64,
    bloom_count: u32,
    bucket_count: u32,
    num_defs: u32,
) -> Option<u64> {
    let Some(bloom_bytes) = bloom_word_bytes.checked_mul(bloom_count as u64) else {
        return None;
    };
    let Some(bucket_bytes) = 4u64.checked_mul(bucket_count as u64) else {
        return None;
    };
    let Some(chain_bytes) = 4u64.checked_mul(num_defs as u64) else {
        return None;
    };
    let Some(a) = GNU_HASH_HEADER_BYTES.checked_add(bloom_bytes) else {
        return None;
    };
    let Some(b) = a.checked_add(bucket_bytes) else {
        return None;
    };
    b.checked_add(chain_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf32_and_elf64_entsize_and_sizes() {
        assert_eq!(gnu_hash_sh_entsize(false), 4);
        assert_eq!(gnu_hash_sh_entsize(true), 0);
        assert_eq!(gnu_hash_bucket_count(0), 1);
        assert_eq!(gnu_hash_bucket_count(1), 1);
        assert_eq!(gnu_hash_bucket_count(4), 2);
        assert_eq!(gnu_hash_bucket_count(5), 2);
        assert_eq!(gnu_hash_bucket_count(6), 4);
        assert_eq!(gnu_hash_byte_size(8, 1, 2, 4), Some(16 + 8 + 8 + 16));
    }
}

#[cfg(kani)]
mod verify {
    use super::*;

    /// K20: `SHT_GNU_HASH` satisfies ELF32/ELF64 `sh_entsize` contract (`4` vs `0`),
    /// power-of-two bucket count `>= 1`, in-bounds bucket & bloom indices, valid
    /// 1-or-2-bit bloom masks within word width, and exact byte-size conservation (C5.6).
    #[kani::proof]
    #[kani::unwind(10)]
    fn gnu_hash_entsize_and_bloom_bounds() {
        let is_64: bool = kani::any();
        let word_bytes: u64 = if is_64 { 8 } else { 4 };
        let word_bits: u32 = if is_64 { 64 } else { 32 };

        let entsize = gnu_hash_sh_entsize(is_64);
        if is_64 {
            assert_eq!(entsize, 0);
        } else {
            assert_eq!(entsize, 4);
        }

        let num_defs: u32 = kani::any();
        if num_defs > 8 {
            return;
        }
        let buckets = gnu_hash_bucket_count(num_defs);
        assert!(buckets >= 1);
        assert!(buckets.is_power_of_two());

        let bloom_exp: u32 = kani::any();
        if bloom_exp > 3 {
            return;
        }
        let bloom_count = 1u32 << bloom_exp;
        let bloom_shift: u32 = kani::any();
        if !(1..=26).contains(&bloom_shift) {
            return;
        }

        let total_bytes = gnu_hash_byte_size(word_bytes, bloom_count, buckets, num_defs)
            .expect("small gnu_hash section must not overflow");
        assert_eq!(
            total_bytes,
            GNU_HASH_HEADER_BYTES
                + word_bytes * u64::from(bloom_count)
                + 4 * u64::from(buckets)
                + 4 * u64::from(num_defs)
        );
        // On ELF32 (`sh_entsize == 4`), section size is always divisible by 4.
        if !is_64 {
            assert_eq!(total_bytes % entsize, 0);
        }

        let mut i = 0u32;
        while i < num_defs {
            let h: u32 = kani::any();
            let bucket = h % buckets;
            assert!(bucket < buckets);
            let (word_idx, mask) = gnu_hash_bloom_entry(h, bloom_count, bloom_shift, word_bits);
            assert!(word_idx < bloom_count);
            let pop = mask.count_ones();
            assert!(pop == 1 || pop == 2);
            if !is_64 {
                assert!(mask <= u64::from(u32::MAX));
            }
            i += 1;
        }
    }
}
