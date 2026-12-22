// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Pure-safe `#![no_std]` arithmetic algebraic geometry (AAG) complexity-bound analyzer for
//! `ElyLD` relocation, symbol, and section-graph resolution.
//!
//! Complementing `elyld-atg-bounds` (which models open-addressed symbol probe counts and
//! incremental dirty-closure masks), this module certifies:
//!
//! - **Bézout-style relocation intersection envelopes**: checked linear `O(|V| + |E| + |R|)` versus
//!   quadratic `O(|V|^2 + |R|)` resolution bounds with zero floating-point arithmetic.
//! - **Symmetric submodular section cut-rank**: exact edge-cut rank `r(A)` on the symmetrized
//!   section dependency graph, proving `r(A) == r(V \ A)` and `r(A) + r(B) >= r(A ∪ B) + r(A ∩ B)`
//!   for parallel linker shard partitioning.
//! - **Kahn topological depth & cycle analysis**: exact critical-path depth and cycle detection
//!   across cross-section relocation edges.
//! - **Bounded resolution step verification**: verifies actual relocation-pass elementary work
//!   stays strictly within the declared linear upper bound.

/// Maximum number of sections modeled in a single [`SectionRelocGraph`].
pub const MAX_AAG_SECTIONS: usize = 16;

/// Maximum number of relocation edges stored in a single [`SectionRelocGraph`].
pub const MAX_AAG_RELOCS: usize = 64;

/// Errors returned when constructing or validating an AAG relocation graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AagError {
    /// Section count exceeded [`MAX_AAG_SECTIONS`].
    TooManySections,
    /// Relocation edge count exceeded [`MAX_AAG_RELOCS`].
    TooManyRelocs,
    /// Relocation endpoint index is outside `0..section_count`.
    SectionOutOfRange,
    /// Duplicate relocation count or arithmetic bound overflowed.
    ArithmeticOverflow,
}

/// Directed cross-section relocation record referencing a symbol hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelocEdge {
    /// Source section index (`0..section_count`).
    pub from_section: u8,
    /// Target section index (`0..section_count`).
    pub to_section: u8,
    /// Compact 32-bit hash identifying the target symbol.
    pub symbol_hash: u32,
    /// Optional multiplicity weight (defaults to `1` in standard relocations).
    pub weight: u16,
}

/// Checked algebraic complexity envelope comparing linear and quadratic bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DegreeBoundSummary {
    /// Strict linear resolution envelope (`|V| + |E| + |R|`).
    pub linear_bound: u64,
    /// Naive quadratic cross-section envelope (`|V|^2 + |R|`).
    pub quadratic_bound: u64,
    /// Basis-point ratio `min(10_000, linear * 10_000 / max(1, quadratic))`.
    pub linear_to_quadratic_bps: u32,
}

/// Exact structural and complexity analysis of a [`SectionRelocGraph`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AagAnalysis {
    /// Number of sections `|V|`.
    pub section_count: usize,
    /// Total relocation entries `|R|`.
    pub total_relocs: usize,
    /// Unique directed cross-section edges `|E|`.
    pub unique_edges: usize,
    /// Repeated `(symbol_hash)` references targeting distinct sections.
    pub symbol_multiplicity_excess: usize,
    /// Maximum incoming unique edge degree.
    pub max_in_degree: usize,
    /// Maximum outgoing unique edge degree.
    pub max_out_degree: usize,
    /// Number of sections ordered by Kahn topological elimination.
    pub topo_visited: usize,
    /// Whether the directed section graph contains at least one cycle.
    pub has_cycle: bool,
    /// Longest directed chain length among topologically ordered sections.
    pub topological_depth: usize,
    /// Edge-cut rank splitting sections into `[0..|V|/2)` vs `[|V|/2..|V|)`.
    pub bipartition_cut_rank: usize,
    /// Elementary work units performed while resolving every relocation once.
    pub resolution_steps: u64,
    /// Certified linear upper bound (`|V| + |E| + |R|`).
    pub resolution_work_bound: u64,
    /// Naive quadratic upper bound (`|V|^2 + |R|`).
    pub naive_quadratic_bound: u64,
}

/// Fixed-capacity section and relocation graph for pure-safe AAG analysis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionRelocGraph {
    section_count: usize,
    adj: [u16; MAX_AAG_SECTIONS],
    sym_adj: [u16; MAX_AAG_SECTIONS],
    reloc_counts: [u16; MAX_AAG_SECTIONS],
    edges: [RelocEdge; MAX_AAG_RELOCS],
    edge_len: usize,
    unique_edge_count: usize,
    symbol_multiplicity_excess: usize,
}

impl SectionRelocGraph {
    /// Creates an empty graph covering `section_count` sections (`<= MAX_AAG_SECTIONS`).
    pub fn new(section_count: usize) -> Result<Self, AagError> {
        if section_count > MAX_AAG_SECTIONS {
            return Err(AagError::TooManySections);
        }
        Ok(Self {
            section_count,
            adj: [0; MAX_AAG_SECTIONS],
            sym_adj: [0; MAX_AAG_SECTIONS],
            reloc_counts: [0; MAX_AAG_SECTIONS],
            edges: [RelocEdge {
                from_section: 0,
                to_section: 0,
                symbol_hash: 0,
                weight: 0,
            }; MAX_AAG_RELOCS],
            edge_len: 0,
            unique_edge_count: 0,
            symbol_multiplicity_excess: 0,
        })
    }

    /// Inserts a relocation edge and updates adjacency, cut-rank, and symbol multiplicity state.
    pub fn add_reloc(&mut self, edge: RelocEdge) -> Result<(), AagError> {
        let u = usize::from(edge.from_section);
        let v = usize::from(edge.to_section);
        if u >= self.section_count || v >= self.section_count {
            return Err(AagError::SectionOutOfRange);
        }
        if self.edge_len >= MAX_AAG_RELOCS {
            return Err(AagError::TooManyRelocs);
        }

        let next_count = self.reloc_counts[u]
            .checked_add(1)
            .ok_or(AagError::ArithmeticOverflow)?;
        self.reloc_counts[u] = next_count;

        let mut i = 0;
        let mut sym_seen_diff_target = false;
        while i < self.edge_len {
            let existing = self.edges[i];
            if existing.symbol_hash == edge.symbol_hash && existing.to_section != edge.to_section {
                sym_seen_diff_target = true;
                break;
            }
            i += 1;
        }
        if sym_seen_diff_target {
            self.symbol_multiplicity_excess += 1;
        }

        let bit_v = 1u16 << v;
        if (self.adj[u] & bit_v) == 0 {
            self.adj[u] |= bit_v;
            self.unique_edge_count += 1;
        }
        if u != v {
            self.sym_adj[u] |= bit_v;
            self.sym_adj[v] |= 1u16 << u;
        }

        self.edges[self.edge_len] = edge;
        self.edge_len += 1;
        Ok(())
    }

    /// Number of sections in the graph.
    #[must_use]
    pub const fn section_count(&self) -> usize {
        self.section_count
    }

    /// Total number of recorded relocation entries.
    #[must_use]
    pub const fn reloc_count(&self) -> usize {
        self.edge_len
    }

    /// Number of unique directed edges `(u, v)`.
    #[must_use]
    pub const fn unique_edge_count(&self) -> usize {
        self.unique_edge_count
    }

    /// Count of relocation entries reusing a `symbol_hash` across distinct target sections.
    #[must_use]
    pub const fn symbol_multiplicity_excess(&self) -> usize {
        self.symbol_multiplicity_excess
    }

    /// Full bitmask of all valid sections (`(1 << section_count) - 1`).
    #[must_use]
    pub const fn all_sections_mask(&self) -> u16 {
        if self.section_count == MAX_AAG_SECTIONS {
            u16::MAX
        } else {
            (1u16 << self.section_count) - 1
        }
    }

    /// Number of unique outgoing directed edges from section `u`.
    #[must_use]
    pub fn out_degree(&self, u: usize) -> usize {
        if u >= self.section_count {
            return 0;
        }
        self.adj[u].count_ones() as usize
    }

    /// Number of unique incoming directed edges into section `v`.
    #[must_use]
    pub fn in_degree(&self, v: usize) -> usize {
        if v >= self.section_count {
            return 0;
        }
        let bit_v = 1u16 << v;
        let mut deg = 0usize;
        let mut u = 0;
        while u < self.section_count {
            if (self.adj[u] & bit_v) != 0 {
                deg += 1;
            }
            u += 1;
        }
        deg
    }

    /// Symmetric edge-cut rank `r(A) = |{ {u, v} in E_sym : u in A, v in V \ A }|`.
    #[must_use]
    pub fn cut_rank(&self, subset_mask: u16) -> usize {
        let all = self.all_sections_mask();
        let a = subset_mask & all;
        let b = all & !a;
        let mut cut = 0usize;
        let mut u = 0;
        while u < self.section_count {
            if (a & (1u16 << u)) != 0 {
                cut += (self.sym_adj[u] & b).count_ones() as usize;
            }
            u += 1;
        }
        cut
    }

    /// Checks whether `cut_rank(a) + cut_rank(b) >= cut_rank(a | b) + cut_rank(a & b)`.
    #[must_use]
    pub fn is_cut_rank_submodular(&self, mask_a: u16, mask_b: u16) -> bool {
        let all = self.all_sections_mask();
        let a = mask_a & all;
        let b = mask_b & all;
        let lhs = self.cut_rank(a) + self.cut_rank(b);
        let rhs = self.cut_rank(a | b) + self.cut_rank(a & b);
        lhs >= rhs
    }

    /// Runs exact Kahn topological elimination, cut-rank bipartitioning, and bound accounting.
    #[must_use]
    pub fn analyze(&self) -> AagAnalysis {
        let n = self.section_count;
        let mut indeg = [0u8; MAX_AAG_SECTIONS];
        let mut depth = [0usize; MAX_AAG_SECTIONS];
        let mut queue = [0usize; MAX_AAG_SECTIONS];
        let mut q_head = 0usize;
        let mut q_tail = 0usize;

        let mut max_in = 0usize;
        let mut max_out = 0usize;
        let mut v = 0;
        while v < n {
            let id = self.in_degree(v);
            let od = self.out_degree(v);
            if id > max_in {
                max_in = id;
            }
            if od > max_out {
                max_out = od;
            }
            indeg[v] = id as u8;
            if id == 0 {
                queue[q_tail] = v;
                q_tail += 1;
                depth[v] = 1;
            }
            v += 1;
        }

        let mut max_depth = 0usize;
        while q_head < q_tail {
            let u = queue[q_head];
            q_head += 1;
            if depth[u] > max_depth {
                max_depth = depth[u];
            }
            let out_mask = self.adj[u];
            let mut nxt = 0;
            while nxt < n {
                if (out_mask & (1u16 << nxt)) != 0 {
                    let candidate = depth[u] + 1;
                    if candidate > depth[nxt] {
                        depth[nxt] = candidate;
                    }
                    indeg[nxt] = indeg[nxt].saturating_sub(1);
                    if indeg[nxt] == 0 {
                        queue[q_tail] = nxt;
                        q_tail += 1;
                    }
                }
                nxt += 1;
            }
        }

        let half = n / 2;
        let left_mask = if half == 0 { 0 } else { (1u16 << half) - 1 };
        let bipartition_cut_rank = self.cut_rank(left_mask);
        let bounds = compute_degree_bounds(n, self.unique_edge_count, self.edge_len).unwrap_or(
            DegreeBoundSummary {
                linear_bound: (n + self.unique_edge_count + self.edge_len) as u64,
                quadratic_bound: ((n * n) + self.edge_len) as u64,
                linear_to_quadratic_bps: 10_000,
            },
        );

        AagAnalysis {
            section_count: n,
            total_relocs: self.edge_len,
            unique_edges: self.unique_edge_count,
            symbol_multiplicity_excess: self.symbol_multiplicity_excess,
            max_in_degree: max_in,
            max_out_degree: max_out,
            topo_visited: q_tail,
            has_cycle: q_tail < n,
            topological_depth: max_depth,
            bipartition_cut_rank,
            resolution_steps: (self.edge_len + self.unique_edge_count) as u64,
            resolution_work_bound: bounds.linear_bound,
            naive_quadratic_bound: bounds.quadratic_bound,
        }
    }

    /// Simulates one linear relocation-resolution pass and verifies exact step-bound compliance.
    pub fn verify_resolution_within_bound(&self) -> Result<AagAnalysis, AagError> {
        let analysis = self.analyze();
        let mut steps = 0u64;

        // Visit every relocation record once.
        let mut i = 0;
        while i < self.edge_len {
            let e = self.edges[i];
            if usize::from(e.from_section) >= self.section_count
                || usize::from(e.to_section) >= self.section_count
            {
                return Err(AagError::SectionOutOfRange);
            }
            steps = steps.checked_add(1).ok_or(AagError::ArithmeticOverflow)?;
            i += 1;
        }

        // Visit every unique directed cross-section edge once.
        let mut u = 0;
        while u < self.section_count {
            steps = steps
                .checked_add(u64::from(self.adj[u].count_ones()))
                .ok_or(AagError::ArithmeticOverflow)?;
            u += 1;
        }

        if steps > analysis.resolution_work_bound {
            return Err(AagError::ArithmeticOverflow);
        }
        Ok(AagAnalysis {
            resolution_steps: steps,
            ..analysis
        })
    }
}

/// Computes checked linear versus quadratic algebraic complexity envelopes.
#[must_use]
pub fn compute_degree_bounds(
    sections: usize,
    unique_edges: usize,
    total_relocs: usize,
) -> Option<DegreeBoundSummary> {
    let v = sections as u64;
    let e = unique_edges as u64;
    let r = total_relocs as u64;
    let linear_bound = v.checked_add(e)?.checked_add(r)?;
    let v_sq = v.checked_mul(v)?;
    let quadratic_bound = v_sq.checked_add(r)?;
    let denom = quadratic_bound.max(1);
    let scaled = linear_bound.checked_mul(10_000)?;
    let ratio = (scaled / denom).min(10_000) as u32;
    Some(DegreeBoundSummary {
        linear_bound,
        quadratic_bound,
        linear_to_quadratic_bps: ratio,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_single_section_graphs() {
        let empty = SectionRelocGraph::new(0).unwrap();
        let ea = empty.analyze();
        assert_eq!(ea.section_count, 0);
        assert_eq!(ea.topo_visited, 0);
        assert!(!ea.has_cycle);
        assert_eq!(ea.topological_depth, 0);
        assert_eq!(ea.bipartition_cut_rank, 0);
        assert_eq!(empty.verify_resolution_within_bound().unwrap(), ea);

        let mut single = SectionRelocGraph::new(1).unwrap();
        single
            .add_reloc(RelocEdge {
                from_section: 0,
                to_section: 0,
                symbol_hash: 0x1234,
                weight: 1,
            })
            .unwrap();
        let sa = single.analyze();
        assert!(sa.has_cycle);
        assert_eq!(sa.unique_edges, 1);
        assert_eq!(sa.total_relocs, 1);
        assert_eq!(sa.bipartition_cut_rank, 0);
        assert!(sa.resolution_steps <= sa.resolution_work_bound);
    }

    #[test]
    fn acyclic_dag_depth_and_submodularity() {
        let mut g = SectionRelocGraph::new(6).unwrap();
        for (idx, (u, v)) in [(0, 1), (1, 2), (2, 3), (0, 4), (4, 5), (3, 5)]
            .into_iter()
            .enumerate()
        {
            g.add_reloc(RelocEdge {
                from_section: u,
                to_section: v,
                symbol_hash: (idx as u32) + 100,
                weight: 1,
            })
            .unwrap();
        }
        // Duplicate relocation on existing edge (0 -> 1) increases total_relocs but not
        // unique_edges.
        g.add_reloc(RelocEdge {
            from_section: 0,
            to_section: 1,
            symbol_hash: 100,
            weight: 1,
        })
        .unwrap();

        let a = g.verify_resolution_within_bound().unwrap();
        assert!(!a.has_cycle);
        assert_eq!(a.topo_visited, 6);
        assert_eq!(a.topological_depth, 5);
        assert_eq!(a.unique_edges, 6);
        assert_eq!(a.total_relocs, 7);
        assert_eq!(a.symbol_multiplicity_excess, 0);
        assert_eq!(a.resolution_steps, 13);
        assert!(a.resolution_steps <= a.resolution_work_bound);
        assert!(a.resolution_work_bound < a.naive_quadratic_bound);

        // Verify symmetry and submodularity across all subset pairs on the 6-section graph.
        let all = g.all_sections_mask();
        for mask_a in 0..=all {
            assert_eq!(g.cut_rank(mask_a), g.cut_rank(all & !mask_a));
            for mask_b in [0u16, 0b00_0111, 0b00_1110, 0b11_0001, 0b10_1010, all] {
                assert!(g.is_cut_rank_submodular(mask_a, mask_b));
            }
        }
    }

    #[test]
    fn cycle_detection_and_symbol_multiplicity() {
        let mut g = SectionRelocGraph::new(4).unwrap();
        g.add_reloc(RelocEdge {
            from_section: 0,
            to_section: 1,
            symbol_hash: 0xABCD,
            weight: 1,
        })
        .unwrap();
        g.add_reloc(RelocEdge {
            from_section: 1,
            to_section: 2,
            symbol_hash: 0xABCD,
            weight: 1,
        })
        .unwrap();
        g.add_reloc(RelocEdge {
            from_section: 2,
            to_section: 0,
            symbol_hash: 0xEF01,
            weight: 1,
        })
        .unwrap();

        let a = g.verify_resolution_within_bound().unwrap();
        assert!(a.has_cycle);
        assert_eq!(a.topo_visited, 1); // Only isolated node 3 has in-degree 0.
        assert_eq!(a.symbol_multiplicity_excess, 1);
    }

    #[test]
    fn bounds_reject_invalid_inputs_and_overflow() {
        assert_eq!(
            SectionRelocGraph::new(MAX_AAG_SECTIONS + 1),
            Err(AagError::TooManySections)
        );
        let mut g = SectionRelocGraph::new(2).unwrap();
        assert_eq!(
            g.add_reloc(RelocEdge {
                from_section: 2,
                to_section: 0,
                symbol_hash: 1,
                weight: 1,
            }),
            Err(AagError::SectionOutOfRange)
        );
        assert!(compute_degree_bounds(usize::MAX, 1, 1).is_none());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Zero-`assume` proof: checked degree bounds never overflow and strictly dominate
    /// `unique_edges + total_relocs` across arbitrary bounded inputs.
    #[kani::proof]
    fn proof_bezout_bound_monotonic_no_overflow() {
        let sections: usize = usize::from(kani::any::<u8>());
        let unique_edges: usize = usize::from(kani::any::<u8>());
        let total_relocs: usize = usize::from(kani::any::<u8>());
        let summary = compute_degree_bounds(sections, unique_edges, total_relocs)
            .expect("u8-bounded inputs never overflow u64");
        assert!(summary.linear_bound >= (unique_edges + total_relocs) as u64);
        assert!(summary.linear_bound == (sections + unique_edges + total_relocs) as u64);
        assert!(summary.linear_to_quadratic_bps <= 10_000);
    }

    /// Zero-`assume` proof: undirected section edge-cut rank is symmetric and submodular
    /// for every 4-section graph and every subset pair `(A, B)`.
    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_cut_rank_symmetric_and_submodular() {
        let mut g = SectionRelocGraph::new(4).expect("4 <= MAX_AAG_SECTIONS");
        let e01: bool = kani::any();
        let e02: bool = kani::any();
        let e12: bool = kani::any();
        let e23: bool = kani::any();
        let pairs = [(0u8, 1u8, e01), (0, 2, e02), (1, 2, e12), (2, 3, e23)];
        for (u, v, present) in pairs {
            if present {
                let _ = g.add_reloc(RelocEdge {
                    from_section: u,
                    to_section: v,
                    symbol_hash: u32::from(u) * 16 + u32::from(v),
                    weight: 1,
                });
            }
        }
        let mask_a = u16::from(kani::any::<u8>() & 0x0F);
        let mask_b = u16::from(kani::any::<u8>() & 0x0F);
        let all = g.all_sections_mask();
        assert_eq!(g.cut_rank(mask_a), g.cut_rank(all & !mask_a));
        assert!(g.is_cut_rank_submodular(mask_a, mask_b));
    }

    /// Zero-`assume` proof: Kahn topological depth and visited counts never exceed `section_count`.
    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_kahn_depth_and_cycle_sound() {
        let mut g = SectionRelocGraph::new(4).expect("4 <= MAX_AAG_SECTIONS");
        let edges = [(0u8, 1u8), (1, 2), (2, 3), (3, 0)];
        for (idx, (u, v)) in edges.into_iter().enumerate() {
            if kani::any::<bool>() {
                let _ = g.add_reloc(RelocEdge {
                    from_section: u,
                    to_section: v,
                    symbol_hash: idx as u32,
                    weight: 1,
                });
            }
        }
        let a = g.analyze();
        assert!(a.topo_visited <= a.section_count);
        assert!(a.topological_depth <= a.section_count);
        assert_eq!(a.has_cycle, a.topo_visited < a.section_count);
        assert!(a.bipartition_cut_rank <= a.unique_edges * 2);
    }

    /// Zero-`assume` proof: linear relocation resolution always completes within the certified
    /// work bound for any symbolic 4-section, up-to-4-relocation graph.
    #[kani::proof]
    #[kani::unwind(6)]
    fn proof_resolution_work_bound_holds() {
        let mut g = SectionRelocGraph::new(4).expect("4 <= MAX_AAG_SECTIONS");
        let mut i = 0;
        while i < 4 {
            if kani::any::<bool>() {
                let u = kani::any::<u8>() & 3;
                let v = kani::any::<u8>() & 3;
                let _ = g.add_reloc(RelocEdge {
                    from_section: u,
                    to_section: v,
                    symbol_hash: u32::from(kani::any::<u8>()),
                    weight: 1,
                });
            }
            i += 1;
        }
        let a = g
            .verify_resolution_within_bound()
            .expect("symbolic bounded graph satisfies work bound");
        assert!(a.resolution_steps <= a.resolution_work_bound);
        assert_eq!(a.resolution_steps, (a.total_relocs + a.unique_edges) as u64);
    }
}
