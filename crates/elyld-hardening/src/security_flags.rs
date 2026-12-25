// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Fail-closed monotonic security-flag policy for RELRO, CET, PAC, BTI, and NX.
//!
//! Enforces that hardening flags can only strengthen (never downgrade or drop an already-enabled
//! mitigation) and rejects unknown bits, invalid `RELRO_FULL` without `RELRO_PARTIAL`, and
//! mutations after the policy latch is locked.

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU32, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU32, Ordering};

/// Non-executable stack (`PT_GNU_STACK` without `PF_X`).
pub const FLAG_NX: u32 = 1 << 0;
/// Partial RELRO (`PT_GNU_RELRO`).
pub const FLAG_RELRO_PARTIAL: u32 = 1 << 1;
/// Full RELRO (`PT_GNU_RELRO` + `DF_BIND_NOW`); always implies [`FLAG_RELRO_PARTIAL`].
pub const FLAG_RELRO_FULL: u32 = 1 << 2;
/// x86_64 Intel CET Indirect Branch Tracking (`GNU_PROPERTY_X86_FEATURE_1_IBT`).
pub const FLAG_CET_IBT: u32 = 1 << 3;
/// x86_64 Intel CET Shadow Stack (`GNU_PROPERTY_X86_FEATURE_1_SHSTK`).
pub const FLAG_CET_SHSTK: u32 = 1 << 4;
/// AArch64 Branch Target Identification (`GNU_PROPERTY_AARCH64_FEATURE_1_BTI`).
pub const FLAG_AARCH64_BTI: u32 = 1 << 5;
/// AArch64 Pointer Authentication (`GNU_PROPERTY_AARCH64_FEATURE_1_PAC`).
pub const FLAG_AARCH64_PAC: u32 = 1 << 6;

/// Mask of all recognized security hardening flags.
pub const KNOWN_HARDENING_MASK: u32 = FLAG_NX
    | FLAG_RELRO_PARTIAL
    | FLAG_RELRO_FULL
    | FLAG_CET_IBT
    | FLAG_CET_SHSTK
    | FLAG_AARCH64_BTI
    | FLAG_AARCH64_PAC;

/// Absorbing lock bit in [`AtomicHardeningPolicy`] preventing further flag updates.
pub const FLAG_POLICY_LOCKED: u32 = 1 << 31;

/// Errors returned by fail-closed hardening-flag transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardeningFlagError {
    /// Input contained bits outside [`KNOWN_HARDENING_MASK`].
    UnknownFlagBits,
    /// `FLAG_RELRO_FULL` was requested without `FLAG_RELRO_PARTIAL`.
    InvalidRelroCombination,
    /// Transition attempted to clear an already-enabled hardening bit.
    DowngradeRejected,
    /// Required hardening flags were missing after intersecting object features.
    RequiredFlagMissing,
    /// Policy latch is permanently locked against further transitions.
    PolicyLocked,
    /// Atomic compare-exchange observed a concurrent state change.
    StaleExpectedState,
}

/// Validates that `raw` contains only known bits and satisfies `RELRO_FULL => RELRO_PARTIAL`.
pub const fn validate_hardening_flags(raw: u32) -> Result<u32, HardeningFlagError> {
    if (raw & !KNOWN_HARDENING_MASK) != 0 {
        return Err(HardeningFlagError::UnknownFlagBits);
    }
    if (raw & FLAG_RELRO_FULL) != 0 && (raw & FLAG_RELRO_PARTIAL) == 0 {
        return Err(HardeningFlagError::InvalidRelroCombination);
    }
    Ok(raw)
}

/// Canonicalizes `raw` by rejecting unknown bits and normalizing `RELRO_FULL` to include
/// `RELRO_PARTIAL`.
pub const fn canonicalize_hardening_flags(raw: u32) -> Result<u32, HardeningFlagError> {
    if (raw & !KNOWN_HARDENING_MASK) != 0 {
        return Err(HardeningFlagError::UnknownFlagBits);
    }
    if (raw & FLAG_RELRO_FULL) != 0 {
        Ok(raw | FLAG_RELRO_PARTIAL)
    } else {
        Ok(raw)
    }
}

/// Computes a monotonic union of `current` and `requested`, failing closed on unknown bits or
/// invalid `RELRO` states.
pub const fn merge_hardening_monotonic(
    current: u32,
    requested: u32,
) -> Result<u32, HardeningFlagError> {
    let cur = match canonicalize_hardening_flags(current) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let req = match canonicalize_hardening_flags(requested) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    Ok(cur | req)
}

/// Validates a full replacement transition `current -> proposed`, rejecting any downgrade.
pub const fn try_transition_flags(current: u32, proposed: u32) -> Result<u32, HardeningFlagError> {
    let cur = match validate_hardening_flags(current) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let next = match validate_hardening_flags(proposed) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if (cur & next) != cur {
        return Err(HardeningFlagError::DowngradeRejected);
    }
    Ok(next)
}

/// Intersects feature flags contributed by two input objects (`a & b`), then fails closed if any
/// flag in `required` is absent.
pub const fn combine_object_features(
    a: u32,
    b: u32,
    required: u32,
) -> Result<u32, HardeningFlagError> {
    let fa = match validate_hardening_flags(a) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let fb = match validate_hardening_flags(b) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let req = match validate_hardening_flags(required) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let combined = fa & fb;
    if (combined & req) != req {
        return Err(HardeningFlagError::RequiredFlagMissing);
    }
    if (combined & FLAG_RELRO_FULL) != 0 {
        Ok(combined | FLAG_RELRO_PARTIAL)
    } else {
        Ok(combined)
    }
}

/// Lock-free monotonic hardening-flag latch with an absorbing lock bit (`FLAG_POLICY_LOCKED`).
pub struct AtomicHardeningPolicy {
    state: AtomicU32,
}

impl AtomicHardeningPolicy {
    /// Creates a new unlocked policy initialized with `initial` flags.
    ///
    /// Returns an error if `initial` has unknown bits or invalid `RELRO` flags.
    pub fn new(initial: u32) -> Result<Self, HardeningFlagError> {
        let init = canonicalize_hardening_flags(initial)?;
        Ok(Self {
            state: AtomicU32::new(init),
        })
    }

    /// Loads the raw policy word with `Acquire` ordering.
    #[must_use]
    pub fn load_raw(&self) -> u32 {
        self.state.load(Ordering::Acquire)
    }

    /// Loads only the active hardening flag bits (masking out [`FLAG_POLICY_LOCKED`]).
    #[must_use]
    pub fn load_flags(&self) -> u32 {
        self.load_raw() & KNOWN_HARDENING_MASK
    }

    /// Returns `true` once [`Self::lock`] has been called.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        (self.load_raw() & FLAG_POLICY_LOCKED) != 0
    }

    /// Atomically enables `requested` flags monotonically.
    ///
    /// Fails closed if `requested` contains unknown bits or if the policy is already locked.
    pub fn try_enable(&self, requested: u32) -> Result<u32, HardeningFlagError> {
        let req = canonicalize_hardening_flags(requested)?;
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & FLAG_POLICY_LOCKED) != 0 {
                return Err(HardeningFlagError::PolicyLocked);
            }
            let next = cur | req;
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next & KNOWN_HARDENING_MASK),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically replaces `expected` with `proposed` if unlocked and strictly monotonic.
    pub fn try_replace(&self, expected: u32, proposed: u32) -> Result<u32, HardeningFlagError> {
        let exp = validate_hardening_flags(expected)?;
        let next = try_transition_flags(exp, proposed)?;
        match self
            .state
            .compare_exchange(exp, next, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(next),
            Err(actual) => {
                if (actual & FLAG_POLICY_LOCKED) != 0 {
                    Err(HardeningFlagError::PolicyLocked)
                } else {
                    Err(HardeningFlagError::StaleExpectedState)
                }
            }
        }
    }

    /// Permanently locks the policy against further modifications and returns the frozen flags.
    pub fn lock(&self) -> u32 {
        let prev = self.state.fetch_or(FLAG_POLICY_LOCKED, Ordering::AcqRel);
        prev & KNOWN_HARDENING_MASK
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_and_validate_relro_invariant() {
        assert_eq!(
            validate_hardening_flags(FLAG_RELRO_FULL),
            Err(HardeningFlagError::InvalidRelroCombination)
        );
        assert_eq!(
            canonicalize_hardening_flags(FLAG_RELRO_FULL),
            Ok(FLAG_RELRO_FULL | FLAG_RELRO_PARTIAL)
        );
        assert_eq!(
            validate_hardening_flags(1 << 20),
            Err(HardeningFlagError::UnknownFlagBits)
        );
    }

    #[test]
    fn transition_rejects_downgrades() {
        let full = FLAG_NX | FLAG_RELRO_PARTIAL | FLAG_RELRO_FULL | FLAG_CET_IBT;
        assert_eq!(
            try_transition_flags(full, FLAG_NX | FLAG_RELRO_PARTIAL),
            Err(HardeningFlagError::DowngradeRejected)
        );
        assert_eq!(
            try_transition_flags(full, full | FLAG_CET_SHSTK | FLAG_AARCH64_BTI),
            Ok(full | FLAG_CET_SHSTK | FLAG_AARCH64_BTI)
        );
    }

    #[test]
    fn combine_object_features_fails_closed_when_required_missing() {
        let a = FLAG_NX | FLAG_AARCH64_BTI | FLAG_AARCH64_PAC;
        let b = FLAG_NX | FLAG_AARCH64_BTI;
        assert_eq!(
            combine_object_features(a, b, FLAG_AARCH64_PAC),
            Err(HardeningFlagError::RequiredFlagMissing)
        );
        assert_eq!(
            combine_object_features(a, b, FLAG_NX | FLAG_AARCH64_BTI),
            Ok(FLAG_NX | FLAG_AARCH64_BTI)
        );
    }

    #[test]
    fn atomic_policy_enforces_monotonic_and_lock() {
        let policy = AtomicHardeningPolicy::new(FLAG_NX).unwrap();
        assert_eq!(
            policy.try_enable(FLAG_RELRO_FULL),
            Ok(FLAG_NX | FLAG_RELRO_PARTIAL | FLAG_RELRO_FULL)
        );
        assert_eq!(
            policy.try_replace(FLAG_NX | FLAG_RELRO_PARTIAL | FLAG_RELRO_FULL, FLAG_NX),
            Err(HardeningFlagError::DowngradeRejected)
        );
        let frozen = policy.lock();
        assert_eq!(frozen, FLAG_NX | FLAG_RELRO_PARTIAL | FLAG_RELRO_FULL);
        assert!(policy.is_locked());
        assert_eq!(
            policy.try_enable(FLAG_CET_IBT),
            Err(HardeningFlagError::PolicyLocked)
        );
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_monotonic_enable_never_loses_flags() {
        loom::model(|| {
            let policy = Arc::new(AtomicHardeningPolicy::new(FLAG_NX).unwrap());
            let p1 = Arc::clone(&policy);
            let t1 = thread::spawn(move || p1.try_enable(FLAG_CET_IBT | FLAG_CET_SHSTK));
            let p2 = Arc::clone(&policy);
            let t2 = thread::spawn(move || p2.try_enable(FLAG_RELRO_FULL | FLAG_AARCH64_PAC));

            assert!(t1.join().unwrap().is_ok());
            assert!(t2.join().unwrap().is_ok());
            let final_flags = policy.load_flags();
            let expected = FLAG_NX
                | FLAG_CET_IBT
                | FLAG_CET_SHSTK
                | FLAG_RELRO_PARTIAL
                | FLAG_RELRO_FULL
                | FLAG_AARCH64_PAC;
            assert_eq!(final_flags, expected);
        });
    }

    #[test]
    fn loom_relro_full_never_downgrades_under_contention() {
        loom::model(|| {
            let policy = Arc::new(AtomicHardeningPolicy::new(FLAG_NX).unwrap());
            let p1 = Arc::clone(&policy);
            let t1 = thread::spawn(move || p1.try_enable(FLAG_RELRO_FULL));
            let p2 = Arc::clone(&policy);
            let t2 = thread::spawn(move || p2.try_enable(FLAG_RELRO_PARTIAL));

            let _ = t1.join().unwrap();
            let _ = t2.join().unwrap();
            let final_flags = policy.load_flags();
            assert_ne!(final_flags & FLAG_RELRO_FULL, 0);
            assert_ne!(final_flags & FLAG_RELRO_PARTIAL, 0);
        });
    }

    #[test]
    fn loom_lock_absorbs_concurrent_updates() {
        loom::model(|| {
            let policy = Arc::new(AtomicHardeningPolicy::new(FLAG_NX).unwrap());
            let p1 = Arc::clone(&policy);
            let locker = thread::spawn(move || p1.lock());
            let p2 = Arc::clone(&policy);
            let updater = thread::spawn(move || p2.try_enable(FLAG_CET_SHSTK));

            let frozen = locker.join().unwrap();
            let upd = updater.join().unwrap();
            let observed = policy.load_flags();
            assert!(policy.is_locked());
            match upd {
                Ok(v) => {
                    assert_eq!(v, FLAG_NX | FLAG_CET_SHSTK);
                    assert_eq!(observed, FLAG_NX | FLAG_CET_SHSTK);
                }
                Err(HardeningFlagError::PolicyLocked) => {
                    assert_eq!(frozen, FLAG_NX);
                    assert_eq!(observed, FLAG_NX);
                }
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        });
    }

    #[test]
    fn loom_replace_single_winner_monotonic() {
        loom::model(|| {
            let policy = Arc::new(AtomicHardeningPolicy::new(FLAG_NX).unwrap());
            let p1 = Arc::clone(&policy);
            let t1 = thread::spawn(move || p1.try_replace(FLAG_NX, FLAG_NX | FLAG_CET_IBT));
            let p2 = Arc::clone(&policy);
            let t2 = thread::spawn(move || p2.try_replace(FLAG_NX, FLAG_NX | FLAG_AARCH64_BTI));

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert_ne!(r1.is_ok(), r2.is_ok());
            let final_flags = policy.load_flags();
            assert_ne!(final_flags & FLAG_NX, 0);
            assert!(
                final_flags == (FLAG_NX | FLAG_CET_IBT)
                    || final_flags == (FLAG_NX | FLAG_AARCH64_BTI)
            );
        });
    }

    #[test]
    fn loom_reader_observes_relro_invariant() {
        loom::model(|| {
            let policy = Arc::new(AtomicHardeningPolicy::new(FLAG_NX).unwrap());
            let p1 = Arc::clone(&policy);
            let writer = thread::spawn(move || p1.try_enable(FLAG_RELRO_FULL));
            let p2 = Arc::clone(&policy);
            let reader = thread::spawn(move || p2.load_flags());

            assert!(writer.join().unwrap().is_ok());
            let snap = reader.join().unwrap();
            if (snap & FLAG_RELRO_FULL) != 0 {
                assert_ne!(snap & FLAG_RELRO_PARTIAL, 0);
            }
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_merge_hardening_monotonic_preserves_current() {
        let cur: u32 = kani::any();
        let req: u32 = kani::any();
        if let Ok(merged) = merge_hardening_monotonic(cur, req) {
            assert_eq!(merged & cur, cur);
            assert_eq!(merged & !KNOWN_HARDENING_MASK, 0);
            if (merged & FLAG_RELRO_FULL) != 0 {
                assert_ne!(merged & FLAG_RELRO_PARTIAL, 0);
            }
        }
    }

    #[kani::proof]
    fn kani_transition_flags_rejects_downgrade_and_unknown() {
        let cur: u32 = kani::any();
        let next: u32 = kani::any();
        match try_transition_flags(cur, next) {
            Ok(out) => {
                assert_eq!(out, next);
                assert_eq!(out & cur, cur);
                assert_eq!(out & !KNOWN_HARDENING_MASK, 0);
                if (out & FLAG_RELRO_FULL) != 0 {
                    assert_ne!(out & FLAG_RELRO_PARTIAL, 0);
                }
            }
            Err(_) => {}
        }
    }

    #[kani::proof]
    fn kani_combine_object_features_satisfies_required() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        let req: u32 = kani::any();
        if let Ok(out) = combine_object_features(a, b, req) {
            assert_eq!(out & req, req);
            assert_eq!(out & !KNOWN_HARDENING_MASK, 0);
            if (out & FLAG_RELRO_FULL) != 0 {
                assert_ne!(out & FLAG_RELRO_PARTIAL, 0);
            }
        }
    }
}
