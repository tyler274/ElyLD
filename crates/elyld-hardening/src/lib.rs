// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pure-safe `#![no_std]` hardening planners for `ElyLD`.
//!
//! Provides two zero-dependency, allocation-free building blocks used when emitting hardened
//! kernel and userspace ELF binaries:
//!
//! - [`kaslr`]: deterministic **FG-KASLR / KARL** function and section permutation planner driven
//!   by SipHash-2-4, preserving power-of-two alignment, `.text.hot` locality buckets, and strict
//!   zero-overlap layout invariants.
//! - [`karl_relink`]: multi-generation **KARL** relinking planner deriving domain-separated
//!   per-generation seeds, enforcing monotonic generation progression, and computing exact signed
//!   relocation deltas between generations.
//! - [`xom`]: **`pinsyscalls` / XOM** ELF64 segment and note metadata builder producing
//!   execute-only (`PF_X` without `PF_R` or `PF_W`) `PT_LOAD` segment descriptors and a sorted,
//!   deduplicated, bounds-checked `.elysia.pinsyscalls` syscall-site table.
//! - [`aag_bounds`]: arithmetic algebraic geometry (AAG) relocation, symbol, and section-graph
//!   complexity-bound analyzer certifying linear resolution envelopes, symmetric submodular
//!   cut-rank partitioning, and exact Kahn topological depth / cycle detection.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod aag_bounds;
pub mod karl_relink;
pub mod kaslr;
pub mod security_flags;
pub mod xom;

pub use aag_bounds::{
    AagAnalysis, AagError, DegreeBoundSummary, MAX_AAG_RELOCS, MAX_AAG_SECTIONS, RelocEdge,
    SectionRelocGraph, compute_degree_bounds,
};
pub use karl_relink::{
    KARL_SEED_DOMAIN, KarlError, KarlPlanner, KarlRelinkPlan, RelocDelta, compute_reloc_deltas,
    derive_generation_seed,
};
pub use kaslr::{
    LayoutSummary, PlacedSection, PlanError, SectionClass, SipHash24, TextSection,
    classify_section_name, plan_fg_kaslr_layout, verify_layout_invariants,
};
pub use security_flags::{
    AtomicHardeningPolicy, FLAG_AARCH64_BTI, FLAG_AARCH64_PAC, FLAG_CET_IBT, FLAG_CET_SHSTK,
    FLAG_NX, FLAG_POLICY_LOCKED, FLAG_RELRO_FULL, FLAG_RELRO_PARTIAL, HardeningFlagError,
    KNOWN_HARDENING_MASK, canonicalize_hardening_flags, combine_object_features,
    merge_hardening_monotonic, try_transition_flags, validate_hardening_flags,
};
pub use xom::{
    NT_ELYSIA_PINSYSCALLS, PF_R, PF_W, PF_X, PF_XOM, PIN_NOTE_OWNER, PIN_SECTION_HEADER_LEN,
    PIN_SECTION_MAGIC, PIN_SECTION_NAME, PIN_SECTION_VERSION, PT_LOAD, PT_NOTE, SyscallSite,
    XomError, XomSegmentSpec, build_pinsyscalls_table, build_xom_text_segment,
    encode_pinsyscalls_elf_note, encode_pinsyscalls_section, validate_segment_xom_wx,
    verify_pinsyscalls_sorted_unique,
};
