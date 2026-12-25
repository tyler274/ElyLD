//! Safe model of ElyLD's Allocation/Artifact Acyclic Task Graph (AAG/ATG)
//! complexity bounds and differential Kernel/UEFI/Userspace link profiler.
//!
//! This crate lives outside production linker crates with `#![forbid(unsafe_code)]`
//! and zero external dependencies. It models and verifies:
//!
//! - Bounded-probe symbol table insertion and resolution.
//! - Deterministic GC-sections reachability and root retention bounds.
//! - Incremental `--incremental` patch-graph dirty-closure soundness and `O(|Delta|)` complexity
//!   against full-link `O(|V| + |E|)` traversal.
//! - Differential profiles for synthetic Kernel, UEFI, and Userspace links.

#![forbid(unsafe_code)]

/// Maximum number of nodes supported by the bounded DAG models.
pub const MAX_NODES: usize = 16;

/// Maximum symbol-table capacity in the bounded open-addressed probe model.
pub const MAX_SYMBOLS: usize = 32;

/// Result of inserting or resolving a symbol key in [`SymbolTableModel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeOutcome {
    /// Whether the symbol key was found or inserted.
    pub resolved: bool,
    /// Slot index in `0..MAX_SYMBOLS`.
    pub slot: usize,
    /// Number of table probes executed (`1..=MAX_SYMBOLS`).
    pub probes: usize,
}

/// Fixed-capacity open-addressed symbol table tracking exact probe counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SymbolTableModel {
    keys: [u64; MAX_SYMBOLS],
    occupied: [bool; MAX_SYMBOLS],
    len: usize,
    max_probes_seen: usize,
}

impl Default for SymbolTableModel {
    fn default() -> Self {
        Self::new()
    }
}

impl SymbolTableModel {
    /// Creates an empty symbol table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            keys: [0; MAX_SYMBOLS],
            occupied: [false; MAX_SYMBOLS],
            len: 0,
            max_probes_seen: 0,
        }
    }

    /// Returns the number of stored symbols.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no symbols are stored.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the worst-case probe count observed so far.
    #[must_use]
    pub const fn max_probes_seen(&self) -> usize {
        self.max_probes_seen
    }

    const fn hash_slot(key: u64) -> usize {
        let folded = key ^ (key >> 32) ^ (key >> 17) ^ (key >> 7);
        (folded as usize) & (MAX_SYMBOLS - 1)
    }

    /// Inserts `key` if absent, returning its slot and exact probe count.
    pub fn insert(&mut self, key: u64) -> ProbeOutcome {
        let start = Self::hash_slot(key);
        let mut step = 0usize;
        while step < MAX_SYMBOLS {
            let slot = (start + step) & (MAX_SYMBOLS - 1);
            let probes = step + 1;
            if !self.occupied[slot] {
                self.occupied[slot] = true;
                self.keys[slot] = key;
                self.len += 1;
                if probes > self.max_probes_seen {
                    self.max_probes_seen = probes;
                }
                return ProbeOutcome {
                    resolved: true,
                    slot,
                    probes,
                };
            }
            if self.keys[slot] == key {
                if probes > self.max_probes_seen {
                    self.max_probes_seen = probes;
                }
                return ProbeOutcome {
                    resolved: true,
                    slot,
                    probes,
                };
            }
            step += 1;
        }
        if MAX_SYMBOLS > self.max_probes_seen {
            self.max_probes_seen = MAX_SYMBOLS;
        }
        ProbeOutcome {
            resolved: false,
            slot: start,
            probes: MAX_SYMBOLS,
        }
    }

    /// Resolves `key` without modifying the table, returning its probe count.
    #[must_use]
    pub const fn lookup(&self, key: u64) -> ProbeOutcome {
        let start = Self::hash_slot(key);
        let mut step = 0usize;
        while step < MAX_SYMBOLS {
            let slot = (start + step) & (MAX_SYMBOLS - 1);
            let probes = step + 1;
            if !self.occupied[slot] {
                return ProbeOutcome {
                    resolved: false,
                    slot,
                    probes,
                };
            }
            if self.keys[slot] == key {
                return ProbeOutcome {
                    resolved: true,
                    slot,
                    probes,
                };
            }
            step += 1;
        }
        ProbeOutcome {
            resolved: false,
            slot: start,
            probes: MAX_SYMBOLS,
        }
    }
}

/// Exact metrics returned by GC-sections reachability analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GcResult {
    /// Bitmask of retained live section nodes.
    pub live_mask: u16,
    /// Number of retained sections.
    pub kept_nodes: usize,
    /// Number of garbage-collected sections.
    pub dropped_nodes: usize,
    /// Number of graph edges inspected during reachability traversal.
    pub inspected_edges: usize,
}

/// Exact metrics returned by incremental patch-graph dirty-closure propagation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PatchResult {
    /// Bitmask of nodes requiring relinking after `delta_mask`.
    pub dirty_mask: u16,
    /// Number of changed input roots (`|Delta|`).
    pub delta_size: usize,
    /// Number of nodes marked dirty.
    pub dirty_nodes: usize,
    /// Number of edges inspected while computing the dirty closure.
    pub inspected_edges: usize,
    /// Baseline full-link work (`|V| + |E|`).
    pub full_link_ops: usize,
    /// Incremental work (`dirty_nodes + inspected_edges`).
    pub incremental_ops: usize,
}

/// Bounded directed graph (`0..node_count`, `node_count <= MAX_NODES`) modeling
/// section GC references and incremental compilation-unit dependencies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionGraph {
    node_count: usize,
    /// Adjacency bitmask: bit `j` set in `adj[i]` means edge `i -> j`.
    adj: [u16; MAX_NODES],
}

impl SectionGraph {
    /// Creates an empty graph with `node_count` nodes (clamped to [`MAX_NODES`]).
    #[must_use]
    pub const fn new(node_count: usize) -> Self {
        let clamped = if node_count > MAX_NODES {
            MAX_NODES
        } else {
            node_count
        };
        Self {
            node_count: clamped,
            adj: [0; MAX_NODES],
        }
    }

    /// Returns the number of nodes in the graph.
    #[must_use]
    pub const fn node_count(&self) -> usize {
        self.node_count
    }

    /// Returns the total number of directed edges in the graph.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        let mut total = 0usize;
        let mut i = 0usize;
        while i < self.node_count {
            total += self.adj[i].count_ones() as usize;
            i += 1;
        }
        total
    }

    /// Returns the maximum out-degree across all nodes.
    #[must_use]
    pub fn max_out_degree(&self) -> usize {
        let mut max_deg = 0usize;
        let mut i = 0usize;
        while i < self.node_count {
            let deg = self.adj[i].count_ones() as usize;
            if deg > max_deg {
                max_deg = deg;
            }
            i += 1;
        }
        max_deg
    }

    /// Returns the node bitmask covering `0..node_count`.
    #[must_use]
    pub const fn valid_mask(&self) -> u16 {
        if self.node_count == MAX_NODES {
            u16::MAX
        } else {
            (1u16 << self.node_count) - 1
        }
    }

    /// Adds directed edge `from -> to` if both endpoints are in bounds.
    pub fn add_edge(&mut self, from: usize, to: usize) {
        if from < self.node_count && to < self.node_count {
            self.adj[from] |= 1u16 << to;
        }
    }

    fn closure(&self, seed_mask: u16) -> (u16, usize) {
        let valid = self.valid_mask();
        let mut visited = seed_mask & valid;
        let mut frontier = visited;
        let mut inspected_edges = 0usize;

        while frontier != 0 {
            let node = frontier.trailing_zeros() as usize;
            frontier &= frontier - 1;
            let mut edges = self.adj[node] & valid;
            while edges != 0 {
                let target = edges.trailing_zeros() as usize;
                edges &= edges - 1;
                inspected_edges += 1;
                let bit = 1u16 << target;
                if visited & bit == 0 {
                    visited |= bit;
                    frontier |= bit;
                }
            }
        }
        (visited, inspected_edges)
    }

    /// Runs mark-and-sweep GC reachability from `roots_mask`.
    #[must_use]
    pub fn gc_sections(&self, roots_mask: u16) -> GcResult {
        let (live_mask, inspected_edges) = self.closure(roots_mask);
        let kept_nodes = live_mask.count_ones() as usize;
        let dropped_nodes = self.node_count - kept_nodes;
        GcResult {
            live_mask,
            kept_nodes,
            dropped_nodes,
            inspected_edges,
        }
    }

    /// Computes the `--incremental` dirty closure starting from `delta_mask`.
    #[must_use]
    pub fn incremental_patch(&self, delta_mask: u16) -> PatchResult {
        let valid = self.valid_mask();
        let clamped_delta = delta_mask & valid;
        let (dirty_mask, inspected_edges) = self.closure(clamped_delta);
        let dirty_nodes = dirty_mask.count_ones() as usize;
        let full_link_ops = self.node_count + self.edge_count();
        let incremental_ops = dirty_nodes + inspected_edges;
        PatchResult {
            dirty_mask,
            delta_size: clamped_delta.count_ones() as usize,
            dirty_nodes,
            inspected_edges,
            full_link_ops,
            incremental_ops,
        }
    }
}

/// Target profile modeled by the differential linker profiler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkProfileKind {
    /// Freestanding kernel ELF (`elysia-kernel`).
    Kernel,
    /// UEFI PE/COFF image (`philia093`).
    Uefi,
    /// Userspace dynamically linked ELF (`elysian-realm`).
    Userspace,
}

/// Deterministic summary comparing full-link vs. incremental work per target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkProfileReport {
    /// Target profile.
    pub kind: LinkProfileKind,
    /// Nodes in the synthetic link graph.
    pub nodes: usize,
    /// Edges in the synthetic link graph.
    pub edges: usize,
    /// Worst-case symbol-table probe count during insertion.
    pub max_symbol_probes: usize,
    /// Sections retained by GC-sections.
    pub gc_kept: usize,
    /// Dead sections dropped by GC-sections.
    pub gc_dropped: usize,
    /// Changed roots in the incremental delta (`|Delta|`).
    pub delta_size: usize,
    /// Nodes dirtied by the incremental patch.
    pub dirty_nodes: usize,
    /// Edges inspected by the incremental patch.
    pub inspected_edges: usize,
    /// Baseline full-link op count (`|V| + |E|`).
    pub full_link_ops: usize,
    /// Incremental op count (`dirty_nodes + inspected_edges`).
    pub incremental_ops: usize,
    /// Incremental cost as basis points of full link (`inc * 10_000 / full`).
    pub incremental_cost_bps: u32,
}

fn build_profile_graph(kind: LinkProfileKind) -> (SectionGraph, u16, u16) {
    match kind {
        LinkProfileKind::Kernel => {
            // Two independent subsystems (boot/sched + driver) plus dead debug nodes.
            let mut g = SectionGraph::new(14);
            for (u, v) in [
                (0, 1),
                (1, 2),
                (2, 3),
                (0, 4),
                (4, 5),
                (6, 7),
                (7, 8),
                (9, 10),
                (10, 11),
            ] {
                g.add_edge(u, v);
            }
            // Roots: boot entry (0) + driver init (6) + syscall entry (9); 12,13 dead.
            (g, (1 << 0) | (1 << 6) | (1 << 9), 1 << 7)
        }
        LinkProfileKind::Uefi => {
            // Tight UEFI binary with small firmware table cone and unused fallback path.
            let mut g = SectionGraph::new(10);
            for (u, v) in [(0, 1), (1, 2), (2, 3), (4, 5), (5, 6), (7, 8)] {
                g.add_edge(u, v);
            }
            // Roots: efi_main (0) + runtime services (4); 7,8,9 dead.
            (g, (1 << 0) | (1 << 4), 1 << 5)
        }
        LinkProfileKind::Userspace => {
            // Modular userspace binary with isolated component chains.
            let mut g = SectionGraph::new(16);
            for (u, v) in [
                (0, 1),
                (1, 2),
                (3, 4),
                (4, 5),
                (6, 7),
                (7, 8),
                (9, 10),
                (10, 11),
                (12, 13),
            ] {
                g.add_edge(u, v);
            }
            // Roots across independent modules; 14,15 dead.
            (
                g,
                (1 << 0) | (1 << 3) | (1 << 6) | (1 << 9) | (1 << 12),
                1 << 6,
            )
        }
    }
}

/// Runs a deterministic link-complexity profile for `kind`.
#[must_use]
pub fn run_link_profile(kind: LinkProfileKind) -> LinkProfileReport {
    let (graph, roots, delta) = build_profile_graph(kind);
    let mut syms = SymbolTableModel::new();
    let base_key = match kind {
        LinkProfileKind::Kernel => 0x1000u64,
        LinkProfileKind::Uefi => 0x2000u64,
        LinkProfileKind::Userspace => 0x3000u64,
    };
    let mut i = 0u64;
    while i < graph.node_count() as u64 {
        let _ = syms.insert(base_key + i);
        i += 1;
    }

    let gc = graph.gc_sections(roots);
    let patch = graph.incremental_patch(delta);
    #[allow(clippy::cast_possible_truncation)]
    let incremental_cost_bps = (patch.incremental_ops * 10_000)
        .checked_div(patch.full_link_ops)
        .unwrap_or(0) as u32;

    LinkProfileReport {
        kind,
        nodes: graph.node_count(),
        edges: graph.edge_count(),
        max_symbol_probes: syms.max_probes_seen(),
        gc_kept: gc.kept_nodes,
        gc_dropped: gc.dropped_nodes,
        delta_size: patch.delta_size,
        dirty_nodes: patch.dirty_nodes,
        inspected_edges: patch.inspected_edges,
        full_link_ops: patch.full_link_ops,
        incremental_ops: patch.incremental_ops,
        incremental_cost_bps,
    }
}

/// Runs all three target profiles (`Kernel`, `Uefi`, `Userspace`).
#[must_use]
pub fn run_differential_link_profiles() -> [LinkProfileReport; 3] {
    [
        run_link_profile(LinkProfileKind::Kernel),
        run_link_profile(LinkProfileKind::Uefi),
        run_link_profile(LinkProfileKind::Userspace),
    ]
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_symbol_resolution_bounded_probes() {
        let k1: u64 = kani::any();
        let k2: u64 = kani::any();
        let mut tbl = SymbolTableModel::new();
        let o1 = tbl.insert(k1);
        let o2 = tbl.insert(k2);
        assert!(o1.resolved && o2.resolved);
        assert!(o1.probes >= 1 && o1.probes <= 2);
        assert!(o2.probes >= 1 && o2.probes <= 2);
        assert!(tbl.max_probes_seen() <= 2);
        let l1 = tbl.lookup(k1);
        let l2 = tbl.lookup(k2);
        assert!(l1.resolved && l2.resolved);
        assert_eq!(l1.slot, o1.slot);
        assert_eq!(l2.slot, o2.slot);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_gc_reachability_bounds_and_root_retention() {
        let mut g = SectionGraph::new(4);
        let e01: bool = kani::any();
        let e12: bool = kani::any();
        let e23: bool = kani::any();
        let roots: u16 = kani::any::<u16>() & 0b1111;
        if e01 {
            g.add_edge(0, 1);
        }
        if e12 {
            g.add_edge(1, 2);
        }
        if e23 {
            g.add_edge(2, 3);
        }
        let gc = g.gc_sections(roots);
        // Every root must stay live, and traversal inspects each edge at most once.
        assert_eq!(gc.live_mask & roots, roots);
        assert_eq!(gc.kept_nodes + gc.dropped_nodes, 4);
        assert!(gc.inspected_edges <= g.edge_count());
        // Idempotence: running GC on live_mask retains the exact same set.
        assert_eq!(g.gc_sections(gc.live_mask).live_mask, gc.live_mask);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_incremental_patch_sound_and_bounded() {
        let mut g = SectionGraph::new(4);
        let e01: bool = kani::any();
        let e12: bool = kani::any();
        let e03: bool = kani::any();
        let delta: u16 = kani::any::<u16>() & 0b1111;
        if e01 {
            g.add_edge(0, 1);
        }
        if e12 {
            g.add_edge(1, 2);
        }
        if e03 {
            g.add_edge(0, 3);
        }
        let patch = g.incremental_patch(delta);
        let max_deg = g.max_out_degree();
        assert_eq!(patch.dirty_mask & delta, delta);
        assert!(patch.inspected_edges <= max_deg * patch.dirty_nodes);
        assert!(patch.dirty_nodes <= 4);
        assert!(patch.incremental_ops <= patch.full_link_ops);
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_incremental_unaffected_component_untouched() {
        // Two disjoint chains: {0 -> 1 -> 2} and {3 -> 4 -> 5}.
        let mut g = SectionGraph::new(6);
        g.add_edge(0, 1);
        g.add_edge(1, 2);
        g.add_edge(3, 4);
        g.add_edge(4, 5);
        let delta: u16 = kani::any::<u16>() & 0b00_0111;
        let patch = g.incremental_patch(delta);
        // Any change in component A leaves component B completely untouched.
        assert_eq!(patch.dirty_mask & 0b11_1000, 0);
        // Bounded cone size: every node in delta pulls in at most 3 nodes total.
        assert!(patch.dirty_nodes <= 3 * patch.delta_size);
    }

    #[kani::proof]
    fn kani_symbol_table_hash_slot_in_bounds() {
        let key: u64 = kani::any();
        let slot = SymbolTableModel::hash_slot(key);
        assert!(slot < MAX_SYMBOLS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_table_handles_collision_and_full_table() {
        let mut tbl = SymbolTableModel::new();
        for k in 0..MAX_SYMBOLS as u64 {
            let out = tbl.insert(k * 17 + 1);
            assert!(out.resolved);
            assert!(out.probes <= MAX_SYMBOLS);
        }
        assert_eq!(tbl.len(), MAX_SYMBOLS);
        let overflow = tbl.insert(999_999);
        assert!(!overflow.resolved);
        assert_eq!(overflow.probes, MAX_SYMBOLS);
        assert!(tbl.lookup(17 * 5 + 1).resolved);
    }

    #[test]
    fn gc_sections_drops_dead_nodes_and_preserves_roots() {
        let mut g = SectionGraph::new(6);
        g.add_edge(0, 1);
        g.add_edge(1, 2);
        g.add_edge(3, 4);
        let gc = g.gc_sections(1 << 0);
        assert_eq!(gc.live_mask, 0b00_0111);
        assert_eq!(gc.kept_nodes, 3);
        assert_eq!(gc.dropped_nodes, 3);
        assert_eq!(gc.inspected_edges, 2);
    }

    #[test]
    fn incremental_patch_scales_with_delta_and_isolates_components() {
        let mut g = SectionGraph::new(8);
        g.add_edge(0, 1);
        g.add_edge(1, 2);
        g.add_edge(2, 3);
        g.add_edge(4, 5);
        g.add_edge(5, 6);
        g.add_edge(6, 7);

        let patch = g.incremental_patch(1 << 5);
        assert_eq!(patch.dirty_mask, (1 << 5) | (1 << 6) | (1 << 7));
        assert_eq!(patch.delta_size, 1);
        assert_eq!(patch.dirty_nodes, 3);
        assert_eq!(patch.inspected_edges, 2);
        assert!(patch.incremental_ops < patch.full_link_ops);
    }

    #[test]
    fn differential_link_profiles_all_faster_than_full_link() {
        let reports = run_differential_link_profiles();
        for report in reports {
            assert!(report.gc_dropped > 0);
            assert!(report.dirty_nodes < report.nodes);
            assert!(report.incremental_ops < report.full_link_ops);
            assert!(report.incremental_cost_bps < 5_000);
            assert!(report.max_symbol_probes <= MAX_SYMBOLS);
        }
    }
}
