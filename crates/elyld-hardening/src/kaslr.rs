// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Deterministic pure-safe **FG-KASLR / KARL** function and section permutation planner.
//!
//! Uses a seeded SipHash-2-4 PRF and Fisher-Yates shuffle to reorder executable sections while
//! preserving:
//! - exact bijection (every input section appears exactly once);
//! - power-of-two alignment on every emitted offset;
//! - optional `.text.hot` / `.text` / `.text.cold` / `.init.text` locality partitioning;
//! - strict monotonicity, zero overlap, and checked `u64` address arithmetic.

/// Locality class governing permutation bucket placement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum SectionClass {
    /// Performance-critical code (`.text.hot`, `.text.hot.*`).
    Hot = 0,
    /// Standard executable code (`.text`, `.text.*`).
    Normal = 1,
    /// Cold or unlikely paths (`.text.unlikely*`, `.text.cold*`).
    Cold = 2,
    /// Boot/teardown code (`.init.text*`, `.exit.text*`).
    Init = 3,
}

/// Classifies an ELF section name into its [`SectionClass`] locality bucket.
#[must_use]
pub fn classify_section_name(name: &str) -> SectionClass {
    if name == ".text.hot" || name.starts_with(".text.hot.") {
        SectionClass::Hot
    } else if name.starts_with(".text.unlikely") || name.starts_with(".text.cold") {
        SectionClass::Cold
    } else if name.starts_with(".init.text") || name.starts_with(".exit.text") {
        SectionClass::Init
    } else {
        SectionClass::Normal
    }
}

/// Input descriptor for a single relocatable code section or function atom.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextSection {
    /// Stable linker-assigned identifier (symbol or section ID).
    pub id: u32,
    /// Section size in bytes (may be `0`).
    pub size: u64,
    /// Required alignment in bytes (must be a non-zero power of two).
    pub align: u64,
    /// Locality bucket for optional `.text.hot` preservation.
    pub class: SectionClass,
}

/// Final planned placement for one section inside the randomized text window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlacedSection {
    /// Original [`TextSection::id`].
    pub id: u32,
    /// Index in the input slice (`0..sections.len()`).
    pub orig_index: usize,
    /// Final aligned virtual/file offset relative to `0` (`base_addr + offset` is absolute VA).
    pub offset: u64,
    /// Section size in bytes.
    pub size: u64,
    /// Section alignment in bytes.
    pub align: u64,
    /// Locality class of the section.
    pub class: SectionClass,
}

/// Aggregate summary returned by [`plan_fg_kaslr_layout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayoutSummary {
    /// Number of placed sections.
    pub count: usize,
    /// Base virtual address passed to the planner.
    pub base_addr: u64,
    /// Exclusive end virtual address (`base_addr + total_span`).
    pub end_addr: u64,
    /// Total byte span covered from `offset = 0` to end of last section.
    pub total_span: u64,
    /// Total inter-section alignment padding bytes inserted.
    pub padding_bytes: u64,
    /// Exclusive end offset of the last [`SectionClass::Hot`] section (or `0` if none).
    pub hot_end_offset: u64,
}

/// Errors returned by [`plan_fg_kaslr_layout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// Caller-supplied output slice is shorter than `sections`.
    BufferTooSmall,
    /// A section has alignment `0` or a non-power-of-two alignment.
    InvalidAlignment,
    /// Address or span calculation overflowed `u64`.
    AddressOverflow,
    /// `base_addr` is not aligned to the first placed section's required alignment.
    UnalignedBase,
}

/// Deterministic **SipHash-2-4** PRF/PRNG (Aumasson & Bernstein, 2012).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SipHash24 {
    k0: u64,
    k1: u64,
    counter: u64,
}

impl SipHash24 {
    /// Constructs a generator from a 32-byte seed (first 16 bytes form `(k0, k1)` LE; remaining
    /// 16 bytes are domain-mixed into the initial counter).
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let k0 = u64::from_le_bytes([
            seed[0], seed[1], seed[2], seed[3], seed[4], seed[5], seed[6], seed[7],
        ]);
        let k1 = u64::from_le_bytes([
            seed[8], seed[9], seed[10], seed[11], seed[12], seed[13], seed[14], seed[15],
        ]);
        let c0 = u64::from_le_bytes([
            seed[16], seed[17], seed[18], seed[19], seed[20], seed[21], seed[22], seed[23],
        ]);
        let c1 = u64::from_le_bytes([
            seed[24], seed[25], seed[26], seed[27], seed[28], seed[29], seed[30], seed[31],
        ]);
        Self {
            k0,
            k1,
            counter: c0 ^ c1.rotate_left(17),
        }
    }

    /// Computes standard SipHash-2-4 over `msg` using 128-bit key `(k0, k1)`.
    #[must_use]
    pub fn hash_bytes(k0: u64, k1: u64, msg: &[u8]) -> u64 {
        let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
        let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
        let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
        let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

        let full_blocks = msg.len() / 8;
        let mut i = 0usize;
        while i < full_blocks {
            let base = i * 8;
            let m = u64::from_le_bytes([
                msg[base],
                msg[base + 1],
                msg[base + 2],
                msg[base + 3],
                msg[base + 4],
                msg[base + 5],
                msg[base + 6],
                msg[base + 7],
            ]);
            v3 ^= m;
            sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
            sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
            v0 ^= m;
            i += 1;
        }

        let rem_start = full_blocks * 8;
        let mut b = ((msg.len() as u64) & 0xff) << 56;
        let mut j = 0usize;
        while rem_start + j < msg.len() {
            b |= u64::from(msg[rem_start + j]) << (j * 8);
            j += 1;
        }

        v3 ^= b;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= b;

        v2 ^= 0xff;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^ v1 ^ v2 ^ v3
    }

    /// Generates the next deterministic 64-bit word.
    pub fn next_u64(&mut self) -> u64 {
        let block = self.counter.to_le_bytes();
        self.counter = self.counter.wrapping_add(1);
        Self::hash_bytes(self.k0, self.k1, &block)
    }

    /// Generates a deterministic index strictly in `0..bound` (returns `0` when `bound <= 1`).
    pub fn next_index(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        // Bounded 64-bit reduction guarantees total termination under formal model checking.
        #[allow(clippy::cast_possible_truncation)]
        let hi = ((u128::from(self.next_u64()) * (bound as u128)) >> 64) as usize;
        hi
    }
}

#[inline]
fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

#[inline]
fn align_up_checked(value: u64, align: u64) -> Result<u64, PlanError> {
    if align == 0 || !align.is_power_of_two() {
        return Err(PlanError::InvalidAlignment);
    }
    let mask = align - 1;
    let bumped = value.checked_add(mask).ok_or(PlanError::AddressOverflow)?;
    Ok(bumped & !mask)
}

fn fisher_yates_range(order: &mut [usize], start: usize, end: usize, rng: &mut SipHash24) {
    if end <= start + 1 {
        return;
    }
    let len = end - start;
    let mut i = len - 1;
    while i > 0 {
        let j = rng.next_index(i + 1);
        order.swap(start + i, start + j);
        i -= 1;
    }
}

/// Plans a deterministic FG-KASLR / KARL layout for `sections`.
///
/// Writes the chosen permutation into `out_order[..n]` and the aligned non-overlapping placements
/// into `out_placed[..n]`. When `preserve_hot_locality` is `true`, sections are grouped into
/// `[Hot, Normal, Cold, Init]` buckets and shuffled strictly within each bucket.
pub fn plan_fg_kaslr_layout(
    sections: &[TextSection],
    base_addr: u64,
    seed: &[u8; 32],
    preserve_hot_locality: bool,
    out_order: &mut [usize],
    out_placed: &mut [PlacedSection],
) -> Result<LayoutSummary, PlanError> {
    let n = sections.len();
    if out_order.len() < n || out_placed.len() < n {
        return Err(PlanError::BufferTooSmall);
    }
    for sec in sections {
        if sec.align == 0 || !sec.align.is_power_of_two() {
            return Err(PlanError::InvalidAlignment);
        }
    }

    let mut rng = SipHash24::from_seed(seed);
    if preserve_hot_locality {
        let mut cursor = 0usize;
        let classes = [
            SectionClass::Hot,
            SectionClass::Normal,
            SectionClass::Cold,
            SectionClass::Init,
        ];
        for class in classes {
            let bucket_start = cursor;
            for (idx, sec) in sections.iter().enumerate() {
                if sec.class == class {
                    out_order[cursor] = idx;
                    cursor += 1;
                }
            }
            fisher_yates_range(out_order, bucket_start, cursor, &mut rng);
        }
    } else {
        for (i, slot) in out_order.iter_mut().take(n).enumerate() {
            *slot = i;
        }
        fisher_yates_range(out_order, 0, n, &mut rng);
    }

    let mut offset_cursor = 0u64;
    let mut padding_bytes = 0u64;
    let mut hot_end_offset = 0u64;

    for (pos, &orig_index) in out_order.iter().take(n).enumerate() {
        let sec = sections[orig_index];
        if pos == 0 && (base_addr & (sec.align - 1)) != 0 {
            return Err(PlanError::UnalignedBase);
        }
        let abs_before = base_addr
            .checked_add(offset_cursor)
            .ok_or(PlanError::AddressOverflow)?;
        let abs_aligned = align_up_checked(abs_before, sec.align)?;
        let pad = abs_aligned - abs_before;
        let aligned_offset = offset_cursor
            .checked_add(pad)
            .ok_or(PlanError::AddressOverflow)?;
        let next_cursor = aligned_offset
            .checked_add(sec.size)
            .ok_or(PlanError::AddressOverflow)?;

        padding_bytes = padding_bytes
            .checked_add(pad)
            .ok_or(PlanError::AddressOverflow)?;
        if sec.class == SectionClass::Hot && next_cursor > hot_end_offset {
            hot_end_offset = next_cursor;
        }

        out_placed[pos] = PlacedSection {
            id: sec.id,
            orig_index,
            offset: aligned_offset,
            size: sec.size,
            align: sec.align,
            class: sec.class,
        };
        offset_cursor = next_cursor;
    }

    let end_addr = base_addr
        .checked_add(offset_cursor)
        .ok_or(PlanError::AddressOverflow)?;

    Ok(LayoutSummary {
        count: n,
        base_addr,
        end_addr,
        total_span: offset_cursor,
        padding_bytes,
        hot_end_offset,
    })
}

/// Independently verifies bijectivity, alignment, non-overlap, bounds, and class locality of a
/// layout produced by [`plan_fg_kaslr_layout`].
#[must_use]
pub fn verify_layout_invariants(
    sections: &[TextSection],
    placed: &[PlacedSection],
    base_addr: u64,
    preserve_hot_locality: bool,
) -> bool {
    let n = sections.len();
    if placed.len() != n {
        return false;
    }
    let mut prev_end = 0u64;
    let mut prev_class = SectionClass::Hot;

    for (pos, p) in placed.iter().enumerate() {
        if p.orig_index >= n {
            return false;
        }
        let sec = sections[p.orig_index];
        if p.id != sec.id || p.size != sec.size || p.align != sec.align || p.class != sec.class {
            return false;
        }
        if p.align == 0 || !p.align.is_power_of_two() {
            return false;
        }
        let Some(abs_addr) = base_addr.checked_add(p.offset) else {
            return false;
        };
        if (abs_addr & (p.align - 1)) != 0 {
            return false;
        }
        let Some(end_off) = p.offset.checked_add(p.size) else {
            return false;
        };
        if base_addr.checked_add(end_off).is_none() {
            return false;
        }
        if pos > 0 && p.offset < prev_end {
            return false;
        }
        if preserve_hot_locality && pos > 0 && p.class < prev_class {
            return false;
        }
        // Zero-alloc uniqueness check across already-visited entries.
        for earlier in &placed[..pos] {
            if earlier.orig_index == p.orig_index {
                return false;
            }
        }
        prev_end = end_off;
        prev_class = p.class;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sections() -> [TextSection; 6] {
        [
            TextSection {
                id: 10,
                size: 19,
                align: 16,
                class: SectionClass::Normal,
            },
            TextSection {
                id: 20,
                size: 48,
                align: 64,
                class: SectionClass::Hot,
            },
            TextSection {
                id: 30,
                size: 7,
                align: 4,
                class: SectionClass::Cold,
            },
            TextSection {
                id: 40,
                size: 33,
                align: 16,
                class: SectionClass::Hot,
            },
            TextSection {
                id: 50,
                size: 128,
                align: 64,
                class: SectionClass::Init,
            },
            TextSection {
                id: 60,
                size: 25,
                align: 8,
                class: SectionClass::Normal,
            },
        ]
    }

    #[test]
    fn siphash24_matches_reference_vector() {
        let k0 = 0x0706_0504_0302_0100u64;
        let k1 = 0x0f0e_0d0c_0b0a_0908u64;
        let msg: [u8; 15] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
        assert_eq!(SipHash24::hash_bytes(k0, k1, &msg), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn classify_section_names_by_locality() {
        assert_eq!(classify_section_name(".text.hot"), SectionClass::Hot);
        assert_eq!(classify_section_name(".text.hot.sched"), SectionClass::Hot);
        assert_eq!(classify_section_name(".text.main"), SectionClass::Normal);
        assert_eq!(
            classify_section_name(".text.unlikely.panic"),
            SectionClass::Cold
        );
        assert_eq!(classify_section_name(".text.cold"), SectionClass::Cold);
        assert_eq!(
            classify_section_name(".init.text.start"),
            SectionClass::Init
        );
        assert_eq!(classify_section_name(".exit.text"), SectionClass::Init);
    }

    #[test]
    fn plan_is_deterministic_bijective_and_preserves_hot_locality() {
        let secs = sample_sections();
        let seed_a = [0x42u8; 32];
        let seed_b = [0x99u8; 32];
        let base = 0xffff_8000_0010_0000u64;

        let mut ord1 = [0usize; 6];
        let mut ord2 = [0usize; 6];
        let mut ord_b = [0usize; 6];
        let empty = PlacedSection {
            id: 0,
            orig_index: 0,
            offset: 0,
            size: 0,
            align: 1,
            class: SectionClass::Normal,
        };
        let mut p1 = [empty; 6];
        let mut p2 = [empty; 6];
        let mut pb = [empty; 6];

        let s1 = plan_fg_kaslr_layout(&secs, base, &seed_a, true, &mut ord1, &mut p1).unwrap();
        let s2 = plan_fg_kaslr_layout(&secs, base, &seed_a, true, &mut ord2, &mut p2).unwrap();
        let _sb = plan_fg_kaslr_layout(&secs, base, &seed_b, true, &mut ord_b, &mut pb).unwrap();

        assert_eq!(ord1, ord2);
        assert_eq!(p1, p2);
        assert_eq!(s1, s2);
        assert!(verify_layout_invariants(&secs, &p1, base, true));
        assert!(verify_layout_invariants(&secs, &pb, base, true));
        // Hot sections placed strictly before Normal/Cold/Init.
        assert_eq!(p1[0].class, SectionClass::Hot);
        assert_eq!(p1[1].class, SectionClass::Hot);
        assert_eq!(p1[2].class, SectionClass::Normal);
        assert_eq!(p1[3].class, SectionClass::Normal);
        assert_eq!(p1[4].class, SectionClass::Cold);
        assert_eq!(p1[5].class, SectionClass::Init);
        assert!(s1.hot_end_offset <= p1[2].offset);
    }

    #[test]
    fn full_shuffle_and_error_guards() {
        let secs = sample_sections();
        let seed = [0x11u8; 32];
        let empty = PlacedSection {
            id: 0,
            orig_index: 0,
            offset: 0,
            size: 0,
            align: 1,
            class: SectionClass::Normal,
        };
        let mut ord = [0usize; 6];
        let mut placed = [empty; 6];
        let summary =
            plan_fg_kaslr_layout(&secs, 0x1000, &seed, false, &mut ord, &mut placed).unwrap();
        assert!(verify_layout_invariants(&secs, &placed, 0x1000, false));
        assert_eq!(summary.count, 6);
        assert_eq!(summary.end_addr, 0x1000 + summary.total_span);

        let mut short_ord = [0usize; 2];
        assert_eq!(
            plan_fg_kaslr_layout(&secs, 0x1000, &seed, true, &mut short_ord, &mut placed),
            Err(PlanError::BufferTooSmall)
        );

        let bad_align = [TextSection {
            id: 1,
            size: 8,
            align: 6,
            class: SectionClass::Normal,
        }];
        assert_eq!(
            plan_fg_kaslr_layout(&bad_align, 0x1000, &seed, true, &mut ord, &mut placed),
            Err(PlanError::InvalidAlignment)
        );

        assert_eq!(
            plan_fg_kaslr_layout(&secs, 0x1003, &seed, true, &mut ord, &mut placed),
            Err(PlanError::UnalignedBase)
        );

        let overflow = [TextSection {
            id: 1,
            size: 32,
            align: 16,
            class: SectionClass::Normal,
        }];
        assert_eq!(
            plan_fg_kaslr_layout(&overflow, u64::MAX - 15, &seed, true, &mut ord, &mut placed),
            Err(PlanError::AddressOverflow)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_fg_kaslr_bijective_aligned_disjoint() {
        let seed_byte: u8 = kani::any();
        let preserve_hot: bool = kani::any();
        let seed = [seed_byte; 32];
        let secs = [
            TextSection {
                id: 1,
                size: 13,
                align: 16,
                class: SectionClass::Normal,
            },
            TextSection {
                id: 2,
                size: 29,
                align: 32,
                class: SectionClass::Hot,
            },
            TextSection {
                id: 3,
                size: 7,
                align: 8,
                class: SectionClass::Cold,
            },
            TextSection {
                id: 4,
                size: 40,
                align: 16,
                class: SectionClass::Hot,
            },
        ];
        let empty = PlacedSection {
            id: 0,
            orig_index: 0,
            offset: 0,
            size: 0,
            align: 1,
            class: SectionClass::Normal,
        };
        let mut order = [0usize; 4];
        let mut placed = [empty; 4];
        let base = 0x0040_0000u64;
        let summary =
            plan_fg_kaslr_layout(&secs, base, &seed, preserve_hot, &mut order, &mut placed)
                .unwrap();
        assert_eq!(summary.count, 4);
        assert_eq!(summary.end_addr, base + summary.total_span);
        assert!(verify_layout_invariants(&secs, &placed, base, preserve_hot));
    }
}
