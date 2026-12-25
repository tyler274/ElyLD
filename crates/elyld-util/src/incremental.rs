//! Incremental-link predicates that Kani can prove without `hashbrown` or `elyld-layout`.

/// Generation 0 is never issued. Wrapping from `u32::MAX` resumes at 1.
pub fn next_generation(generation: u32) -> u32 {
    match generation.wrapping_add(1) {
        0 => 1,
        next => next,
    }
}

/// Skip an object's section payloads when it is skippable, its atom was reused,
/// and the input path did not change.
pub fn should_skip_payload(skippable: bool, reused: bool, path_changed: bool) -> bool {
    skippable && reused && !path_changed
}

/// Incremental + GCC LTO (WPA) or GC is a full padded link, not an in-place update.
/// LLVM ThinLTO plugin objects are restaged under `{output}.incr/plugin/` and do not
/// take this path.
pub fn fallback_reason_for_plugin_or_gc(
    gcc_lto_plugin: bool,
    gc_and_incremental: bool,
) -> Option<&'static str> {
    if gcc_lto_plugin {
        return Some("GCC LTO/plugin inputs");
    }
    if gc_and_incremental {
        return Some("--gc-sections is ignored for incremental links");
    }
    None
}

/// Determine whether an incremental link with `--gc-sections` can attempt an in-place
/// update instead of immediately forcing a full padded fallback.
///
/// Fails closed whenever the previous run's `--gc-sections` state is not explicitly
/// `Some(true)`: `Some(false)` signals a mode change, and `None` signals missing or
/// corrupt `.incr/gc_sections` state. Callers performing an initial incremental link
/// (where no prior state file exists yet) must handle that mode explicitly before
/// invoking an update decision.
///
/// Callers must still validate `sections.txt` and per-object `object_sizes.txt` so any
/// GC-liveness or section-layout shift falls back safely to a full padded link.
pub fn gc_incremental_fallback_reason(
    gcc_lto_plugin: bool,
    gc_and_incremental: bool,
    previous_had_gc: Option<bool>,
) -> Option<&'static str> {
    if gcc_lto_plugin {
        return Some("GCC LTO/plugin inputs");
    }
    if gc_and_incremental {
        match previous_had_gc {
            Some(true) => {}
            Some(false) => return Some("--gc-sections mode changed"),
            None => return Some("--gc-sections state missing or corrupt"),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_generation_skips_zero() {
        assert_eq!(next_generation(0), 1);
        assert_eq!(next_generation(1), 2);
        assert_eq!(next_generation(u32::MAX), 1);
    }

    #[test]
    fn skip_payload_requires_all_three() {
        assert!(should_skip_payload(true, true, false));
        assert!(!should_skip_payload(true, true, true));
        assert!(!should_skip_payload(false, true, false));
        assert!(!should_skip_payload(true, false, false));
    }

    #[test]
    fn plugin_or_gc_forces_fallback() {
        assert_eq!(
            fallback_reason_for_plugin_or_gc(true, false),
            Some("GCC LTO/plugin inputs")
        );
        assert_eq!(
            fallback_reason_for_plugin_or_gc(true, true),
            Some("GCC LTO/plugin inputs")
        );
        assert_eq!(
            fallback_reason_for_plugin_or_gc(false, true),
            Some("--gc-sections is ignored for incremental links")
        );
        assert_eq!(fallback_reason_for_plugin_or_gc(false, false), None);
    }

    #[test]
    fn gc_incremental_preserves_when_previous_link_used_gc() {
        assert_eq!(
            gc_incremental_fallback_reason(true, true, Some(true)),
            Some("GCC LTO/plugin inputs")
        );
        assert_eq!(
            gc_incremental_fallback_reason(true, false, None),
            Some("GCC LTO/plugin inputs")
        );
        assert_eq!(
            gc_incremental_fallback_reason(false, true, Some(false)),
            Some("--gc-sections mode changed")
        );
        assert_eq!(
            gc_incremental_fallback_reason(false, true, None),
            Some("--gc-sections state missing or corrupt")
        );
        assert_eq!(
            gc_incremental_fallback_reason(false, true, Some(true)),
            None
        );
        assert_eq!(
            gc_incremental_fallback_reason(false, false, Some(true)),
            None
        );
        assert_eq!(gc_incremental_fallback_reason(false, false, None), None);
        assert_eq!(
            gc_incremental_fallback_reason(false, false, Some(false)),
            None
        );
    }
}

#[cfg(kani)]
mod verify {
    use super::*;

    #[kani::proof]
    fn generation_never_zero() {
        let generation: u32 = kani::any();
        let next = next_generation(generation);
        assert!(next != 0);
        if generation == u32::MAX {
            assert_eq!(next, 1);
        } else {
            assert_eq!(next, generation + 1);
        }
    }

    #[kani::proof]
    fn skip_payload_iff_skippable_reused_unchanged() {
        let skippable: bool = kani::any();
        let reused: bool = kani::any();
        let path_changed: bool = kani::any();
        let skip = should_skip_payload(skippable, reused, path_changed);
        assert_eq!(skip, skippable && reused && !path_changed);
    }

    #[kani::proof]
    #[kani::unwind(64)]
    fn plugin_fallback_beats_gc() {
        let gcc_lto_plugin: bool = kani::any();
        let gc_and_incremental: bool = kani::any();
        let reason = fallback_reason_for_plugin_or_gc(gcc_lto_plugin, gc_and_incremental);
        if gcc_lto_plugin {
            assert_eq!(reason, Some("GCC LTO/plugin inputs"));
        } else if gc_and_incremental {
            assert_eq!(
                reason,
                Some("--gc-sections is ignored for incremental links")
            );
        } else {
            assert_eq!(reason, None);
        }
    }

    #[kani::proof]
    #[kani::unwind(64)]
    fn gc_incremental_mode_change_forces_fallback() {
        let gcc_lto_plugin: bool = kani::any();
        let gc_and_incremental: bool = kani::any();
        let previous_had_gc = if kani::any() {
            None
        } else if kani::any() {
            Some(false)
        } else {
            Some(true)
        };
        let reason =
            gc_incremental_fallback_reason(gcc_lto_plugin, gc_and_incremental, previous_had_gc);
        if gcc_lto_plugin {
            assert_eq!(reason, Some("GCC LTO/plugin inputs"));
        } else if gc_and_incremental && previous_had_gc == Some(false) {
            assert_eq!(reason, Some("--gc-sections mode changed"));
        } else if gc_and_incremental && previous_had_gc.is_none() {
            assert_eq!(reason, Some("--gc-sections state missing or corrupt"));
        } else {
            assert_eq!(reason, None);
        }
    }

    #[kani::proof]
    #[kani::unwind(64)]
    fn gc_incremental_update_fails_closed_without_explicit_true() {
        let gcc_lto_plugin: bool = kani::any();
        let gc_and_incremental: bool = kani::any();
        let previous_had_gc = if kani::any() {
            None
        } else if kani::any() {
            Some(false)
        } else {
            Some(true)
        };
        let reason =
            gc_incremental_fallback_reason(gcc_lto_plugin, gc_and_incremental, previous_had_gc);
        if reason.is_none() {
            assert!(!gcc_lto_plugin);
            assert!(!gc_and_incremental || previous_had_gc == Some(true));
        }
    }
}
