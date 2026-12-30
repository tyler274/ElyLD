//! Verus formal invariants for fail-closed incremental `--gc-sections` fallback (DAB-1186).
//!
//! Mirrors `gc_incremental_fallback_reason` in `crates/elyld-util/src/incremental.rs` and
//! the `IncrementalMode::Initial` guard in `crates/elyld-layout/src/incremental/mod.rs`.

use vstd::prelude::*;

verus! {

/// Symbolic representation of `IncrementalMode`.
#[derive(PartialEq, Eq)]
pub enum Mode {
    Off,
    Initial,
    Update,
}

/// Symbolic representation of the fallback reason returned by `gc_incremental_fallback_reason`.
#[derive(PartialEq, Eq)]
pub enum FallbackReason {
    Plugin,
    ModeChanged,
    StateMissingOrCorrupt,
}

/// Mirrors `elyld_util::incremental::gc_incremental_fallback_reason`.
pub open spec fn gc_incremental_fallback_reason(
    gcc_lto_plugin: bool,
    gc_and_incremental: bool,
    previous_had_gc: Option<bool>,
) -> Option<FallbackReason> {
    if gcc_lto_plugin {
        Some(FallbackReason::Plugin)
    } else if gc_and_incremental {
        match previous_had_gc {
            Some(true) => None,
            Some(false) => Some(FallbackReason::ModeChanged),
            None => Some(FallbackReason::StateMissingOrCorrupt),
        }
    } else {
        None
    }
}

/// Mirrors `IncrementalSession::fallback_for_plugin_or_gc_mode`.
pub open spec fn session_fallback_reason(
    mode: Mode,
    gcc_lto_plugin: bool,
    gc_and_incremental: bool,
    previous_had_gc: Option<bool>,
) -> Option<FallbackReason> {
    let effective_gc_and_incremental = match mode {
        Mode::Initial => false,
        Mode::Update | Mode::Off => gc_and_incremental,
    };
    gc_incremental_fallback_reason(gcc_lto_plugin, effective_gc_and_incremental, previous_had_gc)
}

/// Plugin fallback always dominates every GC / mode combination.
proof fn lemma_plugin_always_falls_back(
    mode: Mode,
    gc_and_incremental: bool,
    previous_had_gc: Option<bool>,
)
    ensures
        session_fallback_reason(mode, true, gc_and_incremental, previous_had_gc)
            == Some(FallbackReason::Plugin),
{
}

/// Core fail-closed invariant: an incremental update with `--gc-sections` may skip a
/// full fallback only when the previous link explicitly recorded `Some(true)`.
proof fn lemma_update_fails_closed_unless_explicit_true(
    gcc_lto_plugin: bool,
    gc_and_incremental: bool,
    previous_had_gc: Option<bool>,
)
    ensures
        session_fallback_reason(Mode::Update, gcc_lto_plugin, gc_and_incremental, previous_had_gc).is_none()
            ==> (!gcc_lto_plugin && (!gc_and_incremental || previous_had_gc == Some(true))),
{
}

/// Missing or corrupt `.incr/gc_sections` state (`None`) forces fallback during updates.
proof fn lemma_missing_or_corrupt_state_forces_update_fallback()
    ensures
        session_fallback_reason(Mode::Update, false, true, None)
            == Some(FallbackReason::StateMissingOrCorrupt),
{
}

/// Explicit mode switch (`Some(false) -> gc_and_incremental`) forces fallback during updates.
proof fn lemma_mode_change_forces_update_fallback()
    ensures
        session_fallback_reason(Mode::Update, false, true, Some(false))
            == Some(FallbackReason::ModeChanged),
{
}

/// Initial incremental links without plugins are never rejected for missing prior state.
proof fn lemma_initial_link_allowed_without_plugin(previous_had_gc: Option<bool>)
    ensures
        session_fallback_reason(Mode::Initial, false, true, previous_had_gc).is_none(),
{
}

/// Non-vacuity witness demonstrating both allow and fail-closed deny states are reachable.
proof fn lemma_non_vacuity()
    ensures
        gc_incremental_fallback_reason(false, true, Some(true)).is_none(),
        gc_incremental_fallback_reason(false, true, Some(false)).is_some(),
        gc_incremental_fallback_reason(false, true, None).is_some(),
        gc_incremental_fallback_reason(true, false, Some(true)).is_some(),
{
}

} // verus!

fn main() {}
