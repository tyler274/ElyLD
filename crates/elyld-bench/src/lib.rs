// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Deterministic differential linker benchmark and profiling harness for ElyLD.
//!
//! Exercises [`elyld_atg_bounds`] across synthetic `Kernel` (`elysia-kernel`),
//! `Uefi` (`philia093`), and `Userspace` (`elysian-realm`) link graphs,
//! verifying bounded symbol-table probes, GC-sections reachability/idempotence,
//! and incremental `O(|Delta|)` dirty-closure isolation with zero `unsafe` code
//! and zero external dependencies.

#![forbid(unsafe_code)]

use core::fmt::Write as _;

use elyld_atg_bounds::{
    LinkProfileKind, LinkProfileReport, MAX_SYMBOLS, SectionGraph, SymbolTableModel,
    run_differential_link_profiles,
};

/// Schema identifier emitted in deterministic JSON reports.
pub const SCHEMA_VERSION: &str = "elyld-diff-bench/v1";

/// Result of a single named invariant benchmark scenario.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScenarioCheck {
    /// Stable snake_case identifier for the scenario.
    pub name: &'static str,
    /// Whether all assertions for the scenario passed.
    pub ok: bool,
    /// Observed primary metric (scenario-specific).
    pub observed: usize,
    /// Upper-bound threshold (scenario-specific).
    pub bound: usize,
}

/// Aggregated deterministic benchmark report across all profiles and checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteReport {
    /// Schema identifier (`elyld-diff-bench/v1`).
    pub schema: &'static str,
    /// Whether the harness ran in smoke mode.
    pub smoke: bool,
    /// Differential target profiles (`Kernel`, `Uefi`, `Userspace`).
    pub profiles: [LinkProfileReport; 3],
    /// Whether every target profile met its ATG bounds.
    pub profile_checks_ok: [bool; 3],
    /// Additional deterministic graph/table invariant checks.
    pub scenarios: [ScenarioCheck; 3],
    /// Overall pass/fail across every profile and scenario.
    pub all_ok: bool,
}

const fn profile_name(kind: LinkProfileKind) -> &'static str {
    match kind {
        LinkProfileKind::Kernel => "kernel",
        LinkProfileKind::Uefi => "uefi",
        LinkProfileKind::Userspace => "userspace",
    }
}

/// Verifies every ATG complexity bound for a single [`LinkProfileReport`].
#[must_use]
pub const fn check_profile_bounds(report: &LinkProfileReport) -> bool {
    report.gc_dropped > 0
        && report.gc_kept + report.gc_dropped == report.nodes
        && report.dirty_nodes > 0
        && report.dirty_nodes < report.nodes
        && report.incremental_ops < report.full_link_ops
        && report.incremental_cost_bps < 5_000
        && report.max_symbol_probes <= MAX_SYMBOLS
}

/// Checks component isolation and linear `O(|Delta|)` dirty closure bounds.
#[must_use]
pub fn run_incremental_isolation_check() -> ScenarioCheck {
    let mut graph = SectionGraph::new(12);
    for (u, v) in [
        (0, 1),
        (1, 2),
        (2, 3),
        (3, 4),
        (4, 5),
        (6, 7),
        (7, 8),
        (8, 9),
        (9, 10),
        (10, 11),
    ] {
        graph.add_edge(u, v);
    }
    let delta = (1u16 << 2) | (1u16 << 3);
    let patch = graph.incremental_patch(delta);
    let max_deg = graph.max_out_degree();
    let component_b_mask = 0b1111_1100_0000u16;
    let bound = max_deg * patch.dirty_nodes;
    let ok = (patch.dirty_mask & delta) == delta
        && (patch.dirty_mask & component_b_mask) == 0
        && patch.inspected_edges <= bound
        && patch.incremental_ops < patch.full_link_ops;

    ScenarioCheck {
        name: "incremental_isolation",
        ok,
        observed: patch.inspected_edges,
        bound,
    }
}

/// Checks GC-sections root retention, dead-node pruning, and idempotence.
#[must_use]
pub fn run_gc_idempotence_check() -> ScenarioCheck {
    let mut graph = SectionGraph::new(10);
    for (u, v) in [(0, 1), (1, 2), (2, 3), (4, 5), (6, 7)] {
        graph.add_edge(u, v);
    }
    let roots = (1u16 << 0) | (1u16 << 4);
    let gc1 = graph.gc_sections(roots);
    let gc2 = graph.gc_sections(gc1.live_mask);
    let edges = graph.edge_count();
    let ok = (gc1.live_mask & roots) == roots
        && gc1.kept_nodes + gc1.dropped_nodes == 10
        && gc1.dropped_nodes == 4
        && gc1.inspected_edges <= edges
        && gc1.live_mask == gc2.live_mask;

    ScenarioCheck {
        name: "gc_idempotence",
        ok,
        observed: gc1.inspected_edges,
        bound: edges,
    }
}

/// Checks open-addressed symbol table saturation and overflow refusal.
#[must_use]
pub fn run_symbol_saturation_check() -> ScenarioCheck {
    let mut table = SymbolTableModel::new();
    let mut all_inserted = true;
    let mut all_found = true;
    for i in 0..MAX_SYMBOLS as u64 {
        let key = i * 32 + 5;
        let ins = table.insert(key);
        if !ins.resolved || ins.probes > MAX_SYMBOLS {
            all_inserted = false;
        }
    }
    for i in 0..MAX_SYMBOLS as u64 {
        let key = i * 32 + 5;
        let look = table.lookup(key);
        if !look.resolved || look.probes > MAX_SYMBOLS {
            all_found = false;
        }
    }
    let overflow = table.insert(0xDEAD_BEEF_CAFE);
    let max_probes = table.max_probes_seen();
    let ok = all_inserted
        && all_found
        && table.len() == MAX_SYMBOLS
        && !overflow.resolved
        && overflow.probes == MAX_SYMBOLS
        && max_probes <= MAX_SYMBOLS;

    ScenarioCheck {
        name: "symbol_saturation",
        ok,
        observed: max_probes,
        bound: MAX_SYMBOLS,
    }
}

/// Runs the full deterministic differential benchmark suite.
#[must_use]
pub fn run_suite(smoke: bool) -> SuiteReport {
    let profiles = run_differential_link_profiles();
    let profile_checks_ok = [
        check_profile_bounds(&profiles[0]),
        check_profile_bounds(&profiles[1]),
        check_profile_bounds(&profiles[2]),
    ];
    let scenarios = [
        run_incremental_isolation_check(),
        run_gc_idempotence_check(),
        run_symbol_saturation_check(),
    ];
    let all_ok = profile_checks_ok.iter().all(|&ok| ok) && scenarios.iter().all(|s| s.ok);

    SuiteReport {
        schema: SCHEMA_VERSION,
        smoke,
        profiles,
        profile_checks_ok,
        scenarios,
        all_ok,
    }
}

impl SuiteReport {
    /// Serializes the report into deterministic, pretty-free canonical JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(1024);
        let _ = write!(
            out,
            "{{\"schema\":\"{}\",\"smoke\":{},\"all_ok\":{},\"profiles\":[",
            self.schema, self.smoke, self.all_ok
        );
        for (idx, (p, ok)) in self
            .profiles
            .iter()
            .zip(self.profile_checks_ok.iter())
            .enumerate()
        {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"profile\":\"{}\",\"ok\":{},\"nodes\":{},\"edges\":{},\"max_symbol_probes\":{},\"gc_kept\":{},\"gc_dropped\":{},\"delta_size\":{},\"dirty_nodes\":{},\"inspected_edges\":{},\"full_link_ops\":{},\"incremental_ops\":{},\"incremental_cost_bps\":{}}}",
                profile_name(p.kind),
                ok,
                p.nodes,
                p.edges,
                p.max_symbol_probes,
                p.gc_kept,
                p.gc_dropped,
                p.delta_size,
                p.dirty_nodes,
                p.inspected_edges,
                p.full_link_ops,
                p.incremental_ops,
                p.incremental_cost_bps
            );
        }
        out.push_str("],\"scenarios\":[");
        for (idx, s) in self.scenarios.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"name\":\"{}\",\"ok\":{},\"observed\":{},\"bound\":{}}}",
                s.name, s.ok, s.observed, s.bound
            );
        }
        out.push_str("]}");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_passes_all_profile_and_scenario_bounds() {
        let report = run_suite(true);
        assert!(report.all_ok);
        assert_eq!(report.schema, SCHEMA_VERSION);
        assert!(report.profile_checks_ok.iter().all(|&ok| ok));
        assert!(report.scenarios.iter().all(|s| s.ok));
    }

    #[test]
    fn json_output_is_byte_for_byte_deterministic() {
        let a = run_suite(true).to_json();
        let b = run_suite(true).to_json();
        assert_eq!(a, b);
        assert!(a.contains("\"schema\":\"elyld-diff-bench/v1\""));
        assert!(a.contains("\"all_ok\":true"));
        assert!(a.contains("\"profile\":\"kernel\""));
        assert!(a.contains("\"profile\":\"uefi\""));
        assert!(a.contains("\"profile\":\"userspace\""));
    }

    #[test]
    fn incremental_isolation_never_touches_other_component() {
        let check = run_incremental_isolation_check();
        assert!(check.ok);
        assert!(check.observed <= check.bound);
    }

    #[test]
    fn symbol_saturation_rejects_overflow_within_probe_bound() {
        let check = run_symbol_saturation_check();
        assert!(check.ok);
        assert_eq!(check.bound, MAX_SYMBOLS);
        assert!(check.observed <= MAX_SYMBOLS);
    }
}
