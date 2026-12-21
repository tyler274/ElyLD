use elyld_atg_bounds::run_differential_link_profiles;

fn main() {
    println!(
        "profile,nodes,edges,max_sym_probes,gc_kept,gc_dropped,delta,dirty,edges_inspected,full_ops,inc_ops,inc_cost_bps"
    );
    for r in run_differential_link_profiles() {
        println!(
            "{:?},{},{},{},{},{},{},{},{},{},{},{}",
            r.kind,
            r.nodes,
            r.edges,
            r.max_symbol_probes,
            r.gc_kept,
            r.gc_dropped,
            r.delta_size,
            r.dirty_nodes,
            r.inspected_edges,
            r.full_link_ops,
            r.incremental_ops,
            r.incremental_cost_bps
        );
    }
}
