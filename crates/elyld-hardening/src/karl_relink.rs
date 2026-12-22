// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Multi-generation **KARL** relinking planner built on [`crate::kaslr`].
//!
//! Derives domain-separated per-generation 32-byte seeds from a master seed using
//! [`SipHash24::hash_bytes`], enforces monotonic generation progression (rejecting
//! stale or overflowing generations), verifies every planned layout with
//! [`verify_layout_invariants`], and computes exact signed relocation deltas
//! between consecutive generations without allocation or `unsafe` code.

use crate::kaslr::{
    LayoutSummary, PlacedSection, PlanError, SipHash24, TextSection, plan_fg_kaslr_layout,
    verify_layout_invariants,
};

/// Domain-separation prefix mixed into every derived KARL generation seed.
pub const KARL_SEED_DOMAIN: &[u8; 16] = b"elyld-karl-gen01";

/// Errors returned by [`KarlPlanner`] and [`compute_reloc_deltas`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KarlError {
    /// Underlying FG-KASLR layout planning or validation failed.
    Plan(PlanError),
    /// Generation counter would overflow `u64::MAX`.
    GenerationOverflow,
    /// Requested generation is older than or equal to the planner's active generation.
    StaleGeneration,
    /// Caller-supplied output slice is too short.
    BufferTooSmall,
    /// Previous and next placement slices do not describe the same section set.
    SectionMismatch,
    /// Post-plan layout invariant verification failed.
    InvariantViolation,
}

impl From<PlanError> for KarlError {
    fn from(err: PlanError) -> Self {
        Self::Plan(err)
    }
}

/// Exact signed offset delta for one relocatable section across two KARL generations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelocDelta {
    /// Linker-assigned stable section identifier.
    pub id: u32,
    /// Original input slice index (`0..n`).
    pub orig_index: usize,
    /// Offset in the previous generation layout.
    pub old_offset: u64,
    /// Offset in the new generation layout.
    pub new_offset: u64,
    /// Exact signed delta (`i128::from(new_offset) - i128::from(old_offset)`).
    pub signed_delta: i128,
}

/// Summary metadata produced when planning a KARL generation layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KarlRelinkPlan {
    /// Monotonic generation identifier of this relink plan.
    pub generation: u64,
    /// Derived 32-byte deterministic seed used for this generation.
    pub seed: [u8; 32],
    /// Verified layout summary from [`plan_fg_kaslr_layout`].
    pub summary: LayoutSummary,
    /// Number of sections whose permutation slot changed relative to identity order.
    pub non_identity_slots: usize,
}

/// Derives a deterministic, domain-separated 32-byte seed for `generation`.
///
/// Both halves of `master_seed` contribute to the SipHash-2-4 key `(k0, k1)`.
#[must_use]
pub fn derive_generation_seed(master_seed: &[u8; 32], generation: u64) -> [u8; 32] {
    let k0 = u64::from_le_bytes([
        master_seed[0],
        master_seed[1],
        master_seed[2],
        master_seed[3],
        master_seed[4],
        master_seed[5],
        master_seed[6],
        master_seed[7],
    ]) ^ u64::from_le_bytes([
        master_seed[16],
        master_seed[17],
        master_seed[18],
        master_seed[19],
        master_seed[20],
        master_seed[21],
        master_seed[22],
        master_seed[23],
    ])
    .rotate_left(13);
    let k1 = u64::from_le_bytes([
        master_seed[8],
        master_seed[9],
        master_seed[10],
        master_seed[11],
        master_seed[12],
        master_seed[13],
        master_seed[14],
        master_seed[15],
    ]) ^ u64::from_le_bytes([
        master_seed[24],
        master_seed[25],
        master_seed[26],
        master_seed[27],
        master_seed[28],
        master_seed[29],
        master_seed[30],
        master_seed[31],
    ])
    .rotate_left(29);

    let gen_le = generation.to_le_bytes();
    let mut out = [0u8; 32];
    let mut lane = 0usize;
    while lane < 4 {
        let mut msg = [0u8; 25];
        msg[..16].copy_from_slice(KARL_SEED_DOMAIN);
        msg[16..24].copy_from_slice(&gen_le);
        msg[24] = u8::try_from(lane).unwrap_or(0);
        let word = SipHash24::hash_bytes(k0, k1, &msg).to_le_bytes();
        let start = lane * 8;
        out[start..start + 8].copy_from_slice(&word);
        lane += 1;
    }
    out
}

/// Stateful monotonic KARL generation relinking planner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KarlPlanner {
    master_seed: [u8; 32],
    current_generation: u64,
    initialized: bool,
}

impl KarlPlanner {
    /// Creates a new planner initialized from `master_seed`.
    #[must_use]
    pub const fn new(master_seed: [u8; 32]) -> Self {
        Self {
            master_seed,
            current_generation: 0,
            initialized: false,
        }
    }

    /// Returns the most recently committed generation number, or `None` before the first plan.
    #[must_use]
    pub const fn current_generation(&self) -> Option<u64> {
        if self.initialized {
            Some(self.current_generation)
        } else {
            None
        }
    }

    /// Validates that advancing sequentially from the current generation will not overflow.
    pub const fn check_next_generation(&self) -> Result<u64, KarlError> {
        if self.initialized {
            match self.current_generation.checked_add(1) {
                Some(next) => Ok(next),
                None => Err(KarlError::GenerationOverflow),
            }
        } else {
            Ok(0)
        }
    }

    /// Validates that `target_generation` strictly advances past the active generation.
    pub const fn check_advance_to(&self, target_generation: u64) -> Result<(), KarlError> {
        if self.initialized && target_generation <= self.current_generation {
            Err(KarlError::StaleGeneration)
        } else {
            Ok(())
        }
    }

    /// Plans the next sequential generation (`0` on the first call, then `g + 1`),
    /// advancing internal state only after layout planning and invariant checks pass.
    pub fn plan_next_generation(
        &mut self,
        sections: &[TextSection],
        base_addr: u64,
        preserve_hot_locality: bool,
        out_order: &mut [usize],
        out_placed: &mut [PlacedSection],
    ) -> Result<KarlRelinkPlan, KarlError> {
        let next_gen = self.check_next_generation()?;
        let plan = self.plan_generation_stateless(
            next_gen,
            sections,
            base_addr,
            preserve_hot_locality,
            out_order,
            out_placed,
        )?;
        self.current_generation = next_gen;
        self.initialized = true;
        Ok(plan)
    }

    /// Plans an explicit future `target_generation`, rejecting stale or duplicate generations.
    pub fn plan_advance_to(
        &mut self,
        target_generation: u64,
        sections: &[TextSection],
        base_addr: u64,
        preserve_hot_locality: bool,
        out_order: &mut [usize],
        out_placed: &mut [PlacedSection],
    ) -> Result<KarlRelinkPlan, KarlError> {
        self.check_advance_to(target_generation)?;
        let plan = self.plan_generation_stateless(
            target_generation,
            sections,
            base_addr,
            preserve_hot_locality,
            out_order,
            out_placed,
        )?;
        self.current_generation = target_generation;
        self.initialized = true;
        Ok(plan)
    }

    /// Reproducibly computes the layout for `generation` without advancing planner state.
    pub fn plan_generation_stateless(
        &self,
        generation: u64,
        sections: &[TextSection],
        base_addr: u64,
        preserve_hot_locality: bool,
        out_order: &mut [usize],
        out_placed: &mut [PlacedSection],
    ) -> Result<KarlRelinkPlan, KarlError> {
        let seed = derive_generation_seed(&self.master_seed, generation);
        let summary = plan_fg_kaslr_layout(
            sections,
            base_addr,
            &seed,
            preserve_hot_locality,
            out_order,
            out_placed,
        )?;
        let n = sections.len();
        if !verify_layout_invariants(sections, &out_placed[..n], base_addr, preserve_hot_locality) {
            return Err(KarlError::InvariantViolation);
        }
        let mut non_identity_slots = 0usize;
        for (pos, &orig_idx) in out_order.iter().take(n).enumerate() {
            if orig_idx != pos {
                non_identity_slots += 1;
            }
        }
        Ok(KarlRelinkPlan {
            generation,
            seed,
            summary,
            non_identity_slots,
        })
    }
}

/// Computes exact signed relocation deltas from `prev` to `next` keyed by `orig_index`.
///
/// Verifies both slices contain the same length and matching `(orig_index, id)` pairs.
/// Returns the number of sections whose offset changed between generations.
pub fn compute_reloc_deltas(
    prev: &[PlacedSection],
    next: &[PlacedSection],
    out_deltas: &mut [RelocDelta],
) -> Result<usize, KarlError> {
    let n = prev.len();
    if next.len() != n {
        return Err(KarlError::SectionMismatch);
    }
    if out_deltas.len() < n {
        return Err(KarlError::BufferTooSmall);
    }
    let mut moved = 0usize;
    for (i, p) in prev.iter().enumerate() {
        let Some(q) = next
            .iter()
            .find(|cand| cand.orig_index == p.orig_index && cand.id == p.id)
        else {
            return Err(KarlError::SectionMismatch);
        };
        let signed_delta = i128::from(q.offset) - i128::from(p.offset);
        if signed_delta != 0 {
            moved += 1;
        }
        out_deltas[i] = RelocDelta {
            id: p.id,
            orig_index: p.orig_index,
            old_offset: p.offset,
            new_offset: q.offset,
            signed_delta,
        };
    }
    Ok(moved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kaslr::SectionClass;

    fn sample_sections() -> [TextSection; 6] {
        [
            TextSection {
                id: 10,
                size: 128,
                align: 16,
                class: SectionClass::Hot,
            },
            TextSection {
                id: 11,
                size: 64,
                align: 32,
                class: SectionClass::Hot,
            },
            TextSection {
                id: 12,
                size: 256,
                align: 64,
                class: SectionClass::Normal,
            },
            TextSection {
                id: 13,
                size: 96,
                align: 16,
                class: SectionClass::Normal,
            },
            TextSection {
                id: 14,
                size: 80,
                align: 32,
                class: SectionClass::Cold,
            },
            TextSection {
                id: 15,
                size: 40,
                align: 8,
                class: SectionClass::Init,
            },
        ]
    }

    #[test]
    fn seed_derivation_is_deterministic_and_generation_sensitive() {
        let master = [0x42u8; 32];
        let s0_a = derive_generation_seed(&master, 0);
        let s0_b = derive_generation_seed(&master, 0);
        let s1 = derive_generation_seed(&master, 1);
        assert_eq!(s0_a, s0_b);
        assert_ne!(s0_a, s1);
    }

    #[test]
    fn planner_advances_monotonically_and_rejects_stale_or_overflow() {
        let secs = sample_sections();
        let mut planner = KarlPlanner::new([0x5au8; 32]);
        assert_eq!(planner.current_generation(), None);

        let mut ord0 = [0usize; 6];
        let mut pl0 = [PlacedSection {
            id: 0,
            orig_index: 0,
            offset: 0,
            size: 0,
            align: 1,
            class: SectionClass::Normal,
        }; 6];
        let mut ord1 = ord0;
        let mut pl1 = pl0;

        let p0 = planner
            .plan_next_generation(&secs, 0x1000_0000, true, &mut ord0, &mut pl0)
            .unwrap();
        assert_eq!(p0.generation, 0);
        assert_eq!(planner.current_generation(), Some(0));

        let err = planner.plan_advance_to(0, &secs, 0x1000_0000, true, &mut ord1, &mut pl1);
        assert_eq!(err, Err(KarlError::StaleGeneration));

        let p1 = planner
            .plan_next_generation(&secs, 0x1000_0000, true, &mut ord1, &mut pl1)
            .unwrap();
        assert_eq!(p1.generation, 1);
        assert_ne!(p0.seed, p1.seed);

        let mut deltas = [RelocDelta {
            id: 0,
            orig_index: 0,
            old_offset: 0,
            new_offset: 0,
            signed_delta: 0,
        }; 6];
        let _moved = compute_reloc_deltas(&pl0, &pl1, &mut deltas).unwrap();
        for d in deltas {
            assert_eq!(
                i128::from(d.old_offset) + d.signed_delta,
                i128::from(d.new_offset)
            );
        }

        // Stateless replay reproduces generation 0 identically.
        let mut ord_r = [0usize; 6];
        let mut pl_r = pl0;
        let pr = planner
            .plan_generation_stateless(0, &secs, 0x1000_0000, true, &mut ord_r, &mut pl_r)
            .unwrap();
        assert_eq!(pr, p0);
        assert_eq!(ord_r, ord0);
        assert_eq!(pl_r, pl0);

        // Overflow check at u64::MAX.
        let _ = planner
            .plan_advance_to(u64::MAX, &secs, 0x1000_0000, true, &mut ord1, &mut pl1)
            .unwrap();
        assert_eq!(
            planner.plan_next_generation(&secs, 0x1000_0000, true, &mut ord1, &mut pl1),
            Err(KarlError::GenerationOverflow)
        );
    }

    #[test]
    fn compute_reloc_deltas_rejects_mismatched_sections() {
        let a = [PlacedSection {
            id: 1,
            orig_index: 0,
            offset: 0,
            size: 16,
            align: 16,
            class: SectionClass::Normal,
        }];
        let b = [PlacedSection {
            id: 2,
            orig_index: 0,
            offset: 32,
            size: 16,
            align: 16,
            class: SectionClass::Normal,
        }];
        let mut out = [RelocDelta {
            id: 0,
            orig_index: 0,
            old_offset: 0,
            new_offset: 0,
            signed_delta: 0,
        }; 1];
        assert_eq!(
            compute_reloc_deltas(&a, &b, &mut out),
            Err(KarlError::SectionMismatch)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_karl_reloc_delta_exact_and_no_overflow() {
        let old_offset: u64 = kani::any();
        let new_offset: u64 = kani::any();
        let delta = i128::from(new_offset) - i128::from(old_offset);
        assert_eq!(i128::from(old_offset) + delta, i128::from(new_offset));
        assert!((delta == 0) == (old_offset == new_offset));
    }

    #[kani::proof]
    fn kani_karl_generation_monotonic_and_stale_rejected() {
        let cur: u64 = kani::any();
        let target: u64 = kani::any();
        let initialized: bool = kani::any();
        let mut planner = KarlPlanner::new([0x11u8; 32]);
        planner.current_generation = cur;
        planner.initialized = initialized;

        if initialized && target <= cur {
            assert_eq!(
                planner.check_advance_to(target),
                Err(KarlError::StaleGeneration)
            );
        } else {
            assert_eq!(planner.check_advance_to(target), Ok(()));
        }

        if initialized && cur == u64::MAX {
            assert_eq!(
                planner.check_next_generation(),
                Err(KarlError::GenerationOverflow)
            );
        } else if initialized {
            assert_eq!(planner.check_next_generation(), Ok(cur + 1));
        } else {
            assert_eq!(planner.check_next_generation(), Ok(0));
        }
    }
}
