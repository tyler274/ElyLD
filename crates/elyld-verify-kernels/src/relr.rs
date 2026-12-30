//! Pure `DT_RELR` relative-relocation bitmap encoder verified against the
//! `glibc/elf/dynamic-link.h` (`elf_dynamic_do_Relr`) decoder contract (K7, K8, K9).

use core::ops::Range;

/// Number of relocation slots encoded per RELR bitmap word (`bits - 1`).
pub const fn relr_bitmap_slots(entry_size: u64) -> u64 {
    entry_size * 8 - 1
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelrBitmap<const ENTRY_SIZE: u64> {
    pub range: Range<u64>,
    pub encoded: u64,
}

impl<const ENTRY_SIZE: u64> RelrBitmap<ENTRY_SIZE> {
    /// Returns a bitmap covering the window immediately after `address`.
    pub fn after(address: u64) -> Self {
        let start = address.wrapping_add(ENTRY_SIZE);
        let span = relr_bitmap_slots(ENTRY_SIZE) * ENTRY_SIZE;
        Self {
            range: start..start.wrapping_add(span),
            encoded: 1,
        }
    }

    /// Returns the bitmap covering the window immediately following `self`.
    pub fn next(&self) -> Self {
        let span = relr_bitmap_slots(ENTRY_SIZE) * ENTRY_SIZE;
        Self {
            range: self.range.start.wrapping_add(span)..self.range.end.wrapping_add(span),
            encoded: 1,
        }
    }

    /// Encodes `address` if it is word-aligned and falls inside this bitmap's window.
    pub fn insert(&mut self, address: u64) -> bool {
        let offset = address.wrapping_sub(self.range.start);
        if !self.range.contains(&address) || !offset.is_multiple_of(ENTRY_SIZE) {
            false
        } else {
            self.encoded |= 1u64 << (offset / ENTRY_SIZE + 1);
            true
        }
    }
}

/// Tracks RELR bitmap packing within one input section. Runs deliberately don't
/// cross section boundaries because layout of separate sections is parallel.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub enum RelrState<const ENTRY_SIZE: u64> {
    #[default]
    NoRun,
    AddressOnly {
        next_bitmap: RelrBitmap<ENTRY_SIZE>,
    },
    WithBitmap {
        bitmap: RelrBitmap<ENTRY_SIZE>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelrEntryEncoding {
    New,
    Update,
}

/// RELR bitmap packing state used for both allocation and writing of `.relr.dyn`.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct RelrEncoder<const ENTRY_SIZE: u64> {
    pub state: RelrState<ENTRY_SIZE>,
}

impl<const ENTRY_SIZE: u64> RelrEncoder<ENTRY_SIZE> {
    pub fn new() -> Self {
        Self {
            state: RelrState::NoRun,
        }
    }

    pub fn encode<E>(
        &mut self,
        address: u64,
        mut encode_fn: impl FnMut(u64, RelrEntryEncoding) -> Result<(), E>,
    ) -> Result<(), E> {
        self.state = match core::mem::take(&mut self.state) {
            RelrState::NoRun => {
                encode_fn(address, RelrEntryEncoding::New)?;
                RelrState::AddressOnly {
                    next_bitmap: RelrBitmap::after(address),
                }
            }
            RelrState::AddressOnly { mut next_bitmap } => {
                if next_bitmap.insert(address) {
                    encode_fn(next_bitmap.encoded, RelrEntryEncoding::New)?;
                    RelrState::WithBitmap {
                        bitmap: next_bitmap,
                    }
                } else {
                    encode_fn(address, RelrEntryEncoding::New)?;
                    RelrState::AddressOnly {
                        next_bitmap: RelrBitmap::after(address),
                    }
                }
            }
            RelrState::WithBitmap { mut bitmap } => {
                if bitmap.insert(address) {
                    encode_fn(bitmap.encoded, RelrEntryEncoding::Update)?;
                    RelrState::WithBitmap { bitmap }
                } else {
                    // Current window has bits — try next window.
                    // lld only advances to a new bitmap if the current one is
                    // non-empty (breaks on empty bitmap). Same rule here.
                    let mut next_bitmap = bitmap.next();
                    if next_bitmap.insert(address) {
                        encode_fn(next_bitmap.encoded, RelrEntryEncoding::New)?;
                        RelrState::WithBitmap {
                            bitmap: next_bitmap,
                        }
                    } else {
                        // Gap too large — start new address entry.
                        encode_fn(address, RelrEntryEncoding::New)?;
                        RelrState::AddressOnly {
                            next_bitmap: RelrBitmap::after(address),
                        }
                    }
                }
            }
        };
        Ok(())
    }
}

/// Textbook `glibc/elf/dynamic-link.h` (`elf_dynamic_do_Relr`) decoder oracle
/// operating into fixed-capacity arrays (allocation-free for CBMC tractability).
#[cfg(any(test, kani))]
fn decode_relr_fixed<const ENTRY_SIZE: u64, const MAX_OUT: usize>(
    entries: &[u64],
    out: &mut [u64; MAX_OUT],
) -> Option<usize> {
    let slots = relr_bitmap_slots(ENTRY_SIZE);
    let mut out_len = 0usize;
    let mut where_addr: Option<u64> = None;

    for &entry in entries {
        if entry & 1 == 0 {
            if out_len >= MAX_OUT {
                return None;
            }
            out[out_len] = entry;
            out_len += 1;
            where_addr = Some(entry.checked_add(ENTRY_SIZE)?);
        } else {
            let base = where_addr?;
            let mut bitmap = entry >> 1;
            while bitmap != 0 {
                let bit = u64::from(bitmap.trailing_zeros());
                if out_len >= MAX_OUT {
                    return None;
                }
                out[out_len] = base.checked_add(bit * ENTRY_SIZE)?;
                out_len += 1;
                bitmap &= bitmap - 1;
            }
            where_addr = Some(base.checked_add(slots * ENTRY_SIZE)?);
        }
    }
    Some(out_len)
}

#[cfg(any(test, kani))]
fn encode_into_fixed<const ENTRY_SIZE: u64, const MAX_ENTRIES: usize>(
    addrs: &[u64],
) -> ([u64; MAX_ENTRIES], usize, usize) {
    let mut encoder = RelrEncoder::<ENTRY_SIZE>::new();
    let mut buf = [0u64; MAX_ENTRIES];
    let mut written = 0usize;
    let mut new_count = 0usize;

    for &addr in addrs {
        let _ = encoder.encode::<()>(addr, |word, kind| {
            match kind {
                RelrEntryEncoding::New => {
                    buf[written] = word;
                    written += 1;
                    new_count += 1;
                }
                RelrEntryEncoding::Update => {
                    buf[written - 1] = word;
                }
            }
            Ok(())
        });
    }
    (buf, written, new_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_64_mixed_dense_and_sparse() {
        let addrs = [0x1000, 0x1008, 0x1018, 0x1200, 0x5000, 0x5008];
        let (encoded, len, new_count) = encode_into_fixed::<8, 8>(&addrs);
        assert_eq!(len, new_count);
        assert!(len < addrs.len());
        let mut decoded = [0u64; 8];
        let dec_len = decode_relr_fixed::<8, 8>(&encoded[..len], &mut decoded).unwrap();
        assert_eq!(&decoded[..dec_len], &addrs);
    }

    #[test]
    fn roundtrip_32_cross_bitmap_window() {
        // 31 slots * 4 bytes = 124 bytes per bitmap window.
        let addrs = [0x1000, 0x1004, 0x1080, 0x1084, 0x2000];
        let (encoded, len, new_count) = encode_into_fixed::<4, 8>(&addrs);
        assert_eq!(len, new_count);
        let mut decoded = [0u64; 8];
        let dec_len = decode_relr_fixed::<4, 8>(&encoded[..len], &mut decoded).unwrap();
        assert_eq!(&decoded[..dec_len], &addrs);
    }
}

#[cfg(kani)]
mod verify {
    use super::*;

    /// K7: 64-bit `RelrEncoder<8>` encode↔decode round-trip against the `glibc`
    /// `elf_dynamic_do_Relr` decoder and word parity contract (C5.2).
    #[kani::proof]
    #[kani::unwind(8)]
    fn relr_encode_decode_roundtrip_64() {
        let n: usize = kani::any();
        if !(1..=4).contains(&n) {
            return;
        }

        let mut addrs = [0u64; 4];
        let base_slot: u64 = kani::any();
        if base_slot > 0x1000 {
            return;
        }
        let mut cur = base_slot * 8;
        addrs[0] = cur;

        let mut i = 1usize;
        while i < n {
            let step: u64 = kani::any();
            if !(1..=140).contains(&step) {
                return;
            }
            cur += step * 8;
            addrs[i] = cur;
            i += 1;
        }

        let (encoded, enc_len, new_count) = encode_into_fixed::<8, 4>(&addrs[..n]);
        assert_eq!(enc_len, new_count);
        assert!(enc_len >= 1 && enc_len <= n);
        // First entry is always an even address entry.
        assert_eq!(encoded[0] & 1, 0);

        let mut decoded = [0u64; 4];
        let dec_len = decode_relr_fixed::<8, 4>(&encoded[..enc_len], &mut decoded)
            .expect("RELR decoder must accept encoder output");
        assert_eq!(dec_len, n);
        let mut j = 0usize;
        while j < n {
            assert_eq!(decoded[j], addrs[j]);
            j += 1;
        }
    }

    /// K8: 32-bit `RelrEncoder<4>` encode↔decode round-trip (31-bit bitmaps, ELFCLASS32)
    /// and 32-bit value range preservation (C5.2).
    #[kani::proof]
    #[kani::unwind(8)]
    fn relr_encode_decode_roundtrip_32() {
        let n: usize = kani::any();
        if !(1..=4).contains(&n) {
            return;
        }

        let mut addrs = [0u64; 4];
        let base_slot: u64 = kani::any();
        if base_slot > 0x1000 {
            return;
        }
        let mut cur = base_slot * 4;
        addrs[0] = cur;

        let mut i = 1usize;
        while i < n {
            let step: u64 = kani::any();
            if !(1..=70).contains(&step) {
                return;
            }
            cur += step * 4;
            addrs[i] = cur;
            i += 1;
        }

        let (encoded, enc_len, new_count) = encode_into_fixed::<4, 4>(&addrs[..n]);
        assert_eq!(enc_len, new_count);
        assert!(enc_len >= 1 && enc_len <= n);
        assert_eq!(encoded[0] & 1, 0);

        // Every encoded ELF32 RELR word must fit in u32 without truncation.
        let mut k = 0usize;
        while k < enc_len {
            assert!(encoded[k] <= u64::from(u32::MAX));
            k += 1;
        }

        let mut decoded = [0u64; 4];
        let dec_len = decode_relr_fixed::<4, 4>(&encoded[..enc_len], &mut decoded)
            .expect("ELF32 RELR decoder must accept encoder output");
        assert_eq!(dec_len, n);
        let mut j = 0usize;
        while j < n {
            assert_eq!(decoded[j], addrs[j]);
            j += 1;
        }
    }

    /// K9: Sizing-pass `RelrEntryEncoding::New` count equals exact written entry count
    /// in the write pass for both ELF64 and ELF32 (C5.2 / C6.1).
    #[kani::proof]
    #[kani::unwind(8)]
    fn relr_alloc_count_equals_write_count() {
        let is_64: bool = kani::any();
        let n: usize = kani::any();
        if n > 5 {
            return;
        }
        let stride: u64 = if is_64 { 8 } else { 4 };

        let mut addrs = [0u64; 5];
        let mut cur = 0x1000u64;
        let mut i = 0usize;
        while i < n {
            let step: u64 = kani::any();
            if !(1..=200).contains(&step) {
                return;
            }
            cur += step * stride;
            addrs[i] = cur;
            i += 1;
        }

        if is_64 {
            let mut size_enc = RelrEncoder::<8>::new();
            let mut allocated_entries = 0usize;
            for &a in &addrs[..n] {
                let _ = size_enc.encode::<()>(a, |_, kind| {
                    if matches!(kind, RelrEntryEncoding::New) {
                        allocated_entries += 1;
                    }
                    Ok(())
                });
            }
            let (_, written_entries, _) = encode_into_fixed::<8, 5>(&addrs[..n]);
            assert_eq!(allocated_entries, written_entries);
        } else {
            let mut size_enc = RelrEncoder::<4>::new();
            let mut allocated_entries = 0usize;
            for &a in &addrs[..n] {
                let _ = size_enc.encode::<()>(a, |_, kind| {
                    if matches!(kind, RelrEntryEncoding::New) {
                        allocated_entries += 1;
                    }
                    Ok(())
                });
            }
            let (_, written_entries, _) = encode_into_fixed::<4, 5>(&addrs[..n]);
            assert_eq!(allocated_entries, written_entries);
        }
    }
}
