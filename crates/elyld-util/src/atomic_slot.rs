//! Lock-free concurrent symbol-slot publication and atomic bitflag claiming
//! primitives verified with Loom DPOR (`DAB-1131`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

// Low 2 bits store the slot lifecycle state; upper 62 bits carry a monotonically
// increasing non-zero generation tag to prevent ABA across resets.
const STATE_MASK: u64 = 0b11;
const STATE_EMPTY: u64 = 0;
const STATE_WRITING: u64 = 1;
const STATE_PUBLISHED: u64 = 2;
const STATE_TOMBSTONE: u64 = 3;
const GEN_SHIFT: u32 = 2;
const GEN_MAX: u64 = u64::MAX >> GEN_SHIFT;

#[inline]
const fn pack_slot(generation: u64, state: u64) -> u64 {
    (generation << GEN_SHIFT) | state
}

/// Concurrent single-writer symbol-table slot with 3-state publication so readers
/// never observe an uninitialized payload value.
pub struct AtomicSymbolSlot {
    state_gen: AtomicU64,
    value: AtomicU64,
}

impl AtomicSymbolSlot {
    /// Creates an empty slot at generation `1` (`const` outside Loom test builds).
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state_gen: AtomicU64::new(pack_slot(1, STATE_EMPTY)),
            value: AtomicU64::new(0),
        }
    }

    /// Creates an empty slot at generation `1` under Loom model checking.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state_gen: AtomicU64::new(pack_slot(1, STATE_EMPTY)),
            value: AtomicU64::new(0),
        }
    }

    /// Attempts to transition `EMPTY -> WRITING`, returning the generation token on success.
    pub fn try_claim(&self) -> Option<u64> {
        let observed = self.state_gen.load(Ordering::Acquire);
        if (observed & STATE_MASK) != STATE_EMPTY {
            return None;
        }
        let generation = observed >> GEN_SHIFT;
        self.state_gen
            .compare_exchange(
                observed,
                pack_slot(generation, STATE_WRITING),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()
            .map(|_| generation)
    }

    /// Stores `payload` with `Release` ordering and then transitions `WRITING -> PUBLISHED`.
    pub fn publish(&self, generation: u64, payload: u64) -> bool {
        if generation == 0 || generation > GEN_MAX {
            return false;
        }
        // Only the claim holder may write before publishing `STATE_PUBLISHED`.
        if self.state_gen.load(Ordering::Acquire) != pack_slot(generation, STATE_WRITING) {
            return false;
        }
        self.value.store(payload, Ordering::Release);
        self.state_gen
            .compare_exchange(
                pack_slot(generation, STATE_WRITING),
                pack_slot(generation, STATE_PUBLISHED),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Permanently marks a claimed or published slot as `TOMBSTONE`.
    pub fn try_tombstone(&self, generation: u64) -> bool {
        for expected_state in [STATE_WRITING, STATE_PUBLISHED] {
            if self
                .state_gen
                .compare_exchange(
                    pack_slot(generation, expected_state),
                    pack_slot(generation, STATE_TOMBSTONE),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                return true;
            }
        }
        false
    }

    /// Returns the published payload only once `STATE_PUBLISHED` is observed with `Acquire`.
    #[must_use]
    pub fn published_value(&self) -> Option<u64> {
        let observed = self.state_gen.load(Ordering::Acquire);
        if (observed & STATE_MASK) == STATE_PUBLISHED {
            Some(self.value.load(Ordering::Acquire))
        } else {
            None
        }
    }

    /// Returns `true` if the slot has transitioned to the absorbing `TOMBSTONE` state.
    #[must_use]
    pub fn is_tombstoned(&self) -> bool {
        (self.state_gen.load(Ordering::Acquire) & STATE_MASK) == STATE_TOMBSTONE
    }
}

impl Default for AtomicSymbolSlot {
    fn default() -> Self {
        Self::new()
    }
}

/// Lock-free 64-bit atomic bitflag set with single-winner bit claiming.
pub struct AtomicBitflagSet {
    bits: AtomicU64,
}

impl AtomicBitflagSet {
    /// Creates an empty bitflag set (`const` outside Loom test builds).
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bits: AtomicU64::new(0),
        }
    }

    /// Creates an empty bitflag set under Loom model checking.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            bits: AtomicU64::new(0),
        }
    }

    /// Atomically sets bit `index` (`0..64`), returning `true` only for the thread that
    /// flipped the bit from `0` to `1`.
    pub fn claim_bit(&self, index: u32) -> bool {
        if index >= 64 {
            return false;
        }
        let mask = 1u64 << index;
        (self.bits.fetch_or(mask, Ordering::AcqRel) & mask) == 0
    }

    /// Returns the current bitmask snapshot with `Acquire` ordering.
    #[must_use]
    pub fn load(&self) -> u64 {
        self.bits.load(Ordering::Acquire)
    }
}

impl Default for AtomicBitflagSet {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn slot_publish_and_tombstone_lifecycle() {
        let slot = AtomicSymbolSlot::new();
        assert_eq!(slot.published_value(), None);
        assert!(!slot.publish(1, 0xCAFE));

        let g = slot.try_claim().expect("claim succeeds");
        assert_eq!(slot.try_claim(), None);
        assert_eq!(slot.published_value(), None);
        assert!(slot.publish(g, 0xDEAD_BEEF));
        assert_eq!(slot.published_value(), Some(0xDEAD_BEEF));
        assert!(!slot.publish(g, 0x1234));
        assert!(slot.try_tombstone(g));
        assert!(slot.is_tombstoned());
        assert_eq!(slot.published_value(), None);
        assert!(!slot.try_tombstone(g));
    }

    #[test]
    fn bitflag_single_winner_and_bounds() {
        let flags = AtomicBitflagSet::new();
        assert!(!flags.claim_bit(64));
        assert!(flags.claim_bit(7));
        assert!(!flags.claim_bit(7));
        assert_eq!(flags.load(), 1u64 << 7);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_slot_single_claim_winner() {
        loom::model(|| {
            let slot = Arc::new(AtomicSymbolSlot::new());
            let s1 = Arc::clone(&slot);
            let t1 = thread::spawn(move || s1.try_claim());
            let s2 = Arc::clone(&slot);
            let t2 = thread::spawn(move || s2.try_claim());

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert_ne!(r1.is_some(), r2.is_some());
        });
    }

    #[test]
    fn loom_slot_reader_never_sees_uninitialized_value() {
        loom::model(|| {
            let slot = Arc::new(AtomicSymbolSlot::new());
            let g = slot.try_claim().unwrap();

            let s_pub = Arc::clone(&slot);
            let writer = thread::spawn(move || s_pub.publish(g, 0xABCD_1234));

            let s_rd = Arc::clone(&slot);
            let reader = thread::spawn(move || s_rd.published_value());

            let published = writer.join().unwrap();
            assert!(published);
            if let Some(val) = reader.join().unwrap() {
                assert_eq!(val, 0xABCD_1234);
            }
            assert_eq!(slot.published_value(), Some(0xABCD_1234));
        });
    }

    #[test]
    fn loom_bitflag_single_bit_winner() {
        loom::model(|| {
            let flags = Arc::new(AtomicBitflagSet::new());
            let f1 = Arc::clone(&flags);
            let t1 = thread::spawn(move || f1.claim_bit(12));
            let f2 = Arc::clone(&flags);
            let t2 = thread::spawn(move || f2.claim_bit(12));

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert_ne!(r1, r2);
            assert_eq!(flags.load(), 1u64 << 12);
        });
    }
}
