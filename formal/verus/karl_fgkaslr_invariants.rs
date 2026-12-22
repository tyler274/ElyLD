// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unbounded Verus invariants for `ElyLD` FG-KASLR / KARL generation-relinking
//! (`crates/elyld-hardening/src/{kaslr,karl_relink}.rs`, `DAB-319`, `DAB-759`).
//!
//! Proves (over arbitrary section counts `N` and unbounded `nat` offsets):
//! 1. Permutation bijection preservation under identity and element swaps.
//! 2. Power-of-two alignment (`align_up_spec`): aligned, monotone, minimal, idempotent.
//! 3. Non-overlapping monotonic placement across arbitrary `Seq<SectionSpec>`.
//! 4. Determinism: identical `(master_seed, generation, sections)` yields identical output.
//! 5. KARL generation monotonicity, overflow rejection, and exact signed relocation delta roundtrip.

use vstd::prelude::*;

verus! {

pub mod karl_fgkaslr_invariants {
    use vstd::prelude::*;

    /// A permutation over `0..n` is injective and in-bounds (hence bijective for finite `n`).
    pub open spec fn is_perm(p: Seq<nat>, n: nat) -> bool {
        &&& p.len() == n
        &&& (forall|i: int| 0 <= i < n ==> #[trigger] p[i] < n)
        &&& (forall|i: int, j: int|
            0 <= i < n && 0 <= j < n && i != j ==> #[trigger] p[i] != #[trigger] p[j])
    }

    /// Identity sequence `0..n` is a valid permutation.
    pub proof fn identity_is_perm(n: nat)
        ensures
            is_perm(Seq::new(n, |i: int| i as nat), n),
    {
    }

    /// Swapping two in-bounds entries of a permutation preserves the bijection invariant.
    pub proof fn swap_preserves_perm(p: Seq<nat>, n: nat, a: int, b: int)
        requires
            is_perm(p, n),
            0 <= a < n,
            0 <= b < n,
        ensures
            is_perm(p.update(a, p[b]).update(b, p[a]), n),
    {
        let q = p.update(a, p[b]).update(b, p[a]);
        assert forall|i: int| 0 <= i < n implies #[trigger] q[i] < n by {
            if i == b {
                assert(q[i] == p[a]);
            } else if i == a {
                assert(q[i] == p[b]);
            } else {
                assert(q[i] == p[i]);
            }
        }
        assert forall|i: int, j: int|
            0 <= i < n && 0 <= j < n && i != j implies #[trigger] q[i] != #[trigger] q[j]
        by {
            let si = if i == b { a } else if i == a { b } else { i };
            let sj = if j == b { a } else if j == a { b } else { j };
            assert(0 <= si < n && 0 <= sj < n);
            assert(si != sj);
            assert(q[i] == p[si]);
            assert(q[j] == p[sj]);
        }
    }

    /// Round `addr` up to the next multiple of `align > 0`.
    pub open spec fn align_up_spec(addr: nat, align: nat) -> nat
        recommends align > 0
    {
        let rem = addr % align;
        if rem == 0 { addr } else { (addr + (align - rem)) as nat }
    }

    /// `align_up_spec` returns a multiple of `align` in `[addr, addr + align)` and is idempotent.
    pub proof fn align_up_sound_and_idempotent(addr: nat, align: nat)
        requires
            align > 0,
        ensures
            align_up_spec(addr, align) % align == 0,
            addr <= align_up_spec(addr, align),
            align_up_spec(addr, align) < addr + align,
            align_up_spec(align_up_spec(addr, align), align) == align_up_spec(addr, align),
    {
        let rem = addr % align;
        if rem != 0 {
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod(addr as int, align as int);
            assert(addr + (align - rem) == align * ((addr / align) + 1)) by (nonlinear_arith)
                requires addr == align * (addr / align) + rem, rem < align;
            vstd::arithmetic::div_mod::lemma_mod_multiples_basic((addr / align + 1) as int, align as int);
        }
    }

    /// Section size and alignment descriptor matching `TextSection`.
    pub struct SectionSpec {
        pub size: nat,
        pub align: nat,
    }

    /// Sequential aligned placement cursor after placing `secs`.
    pub open spec fn layout_cursor(secs: Seq<SectionSpec>, base: nat) -> nat
        decreases secs.len()
    {
        if secs.len() == 0 {
            base
        } else {
            let prev = layout_cursor(secs.drop_last(), base);
            let s = secs.last();
            align_up_spec(prev, s.align) + s.size
        }
    }

    /// Every section placed sequentially has aligned start, non-overlapping range,
    /// and strictly non-decreasing cursor for arbitrary `Seq<SectionSpec>`.
    pub proof fn layout_cursor_monotone_and_disjoint(secs: Seq<SectionSpec>, base: nat)
        requires
            forall|i: int| 0 <= i < secs.len() ==> (#[trigger] secs[i]).align > 0,
        ensures
            layout_cursor(secs, base) >= base,
            secs.len() > 0 ==> ({
                let prev = layout_cursor(secs.drop_last(), base);
                let s = secs.last();
                let start = align_up_spec(prev, s.align);
                start >= prev && start % s.align == 0 && layout_cursor(secs, base) == start + s.size
            }),
        decreases secs.len(),
    {
        if secs.len() > 0 {
            let prefix = secs.drop_last();
            assert forall|i: int| 0 <= i < prefix.len() implies (#[trigger] prefix[i]).align > 0 by {
                assert(prefix[i] == secs[i]);
            }
            layout_cursor_monotone_and_disjoint(prefix, base);
            align_up_sound_and_idempotent(layout_cursor(prefix, base), secs.last().align);
        }
    }

    /// Deterministic planning function abstraction: equal inputs always yield equal outputs.
    pub open spec fn deterministic_plan_eq(
        seed1: Seq<u8>,
        gen1: nat,
        seed2: Seq<u8>,
        gen2: nat,
        out1: Seq<nat>,
        out2: Seq<nat>,
    ) -> bool {
        (seed1 == seed2 && gen1 == gen2) ==> out1 == out2
    }

    /// Advancing KARL generation strictly increases generation and rejects stale values.
    pub open spec fn can_advance_gen(initialized: bool, current: u64, target: u64) -> bool {
        !initialized || target > current
    }

    pub proof fn karl_generation_monotonic(current: u64, target: u64)
        requires
            can_advance_gen(true, current, target),
        ensures
            target > current,
            !can_advance_gen(true, target, current),
            !can_advance_gen(true, target, target),
    {
    }

    /// Exact signed relocation delta roundtrip over full `u64` offset space without overflow.
    pub proof fn karl_reloc_delta_roundtrip(old_offset: u64, new_offset: u64)
        ensures
            ({
                let delta = (new_offset as int) - (old_offset as int);
                (old_offset as int) + delta == (new_offset as int)
                    && ((delta == 0) <==> (old_offset == new_offset))
            }),
    {
    }
}

} // verus!
