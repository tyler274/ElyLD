// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Deterministic differential linker benchmark CLI for ElyLD.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use elyld_bench::run_suite;

fn main() -> ExitCode {
    let mut smoke = false;
    let mut check = false;
    let mut json = false;

    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--smoke" => smoke = true,
            "--check" => check = true,
            "--json" => json = true,
            other => {
                eprintln!(
                    "error: unknown argument '{other}' (supported: --smoke, --check, --json)"
                );
                return ExitCode::from(2);
            }
        }
    }

    let report = run_suite(smoke);
    if json {
        println!("{}", report.to_json());
    } else {
        println!(
            "elyld-diff-bench: schema={} smoke={} all_ok={}",
            report.schema, report.smoke, report.all_ok
        );
        for (p, ok) in report.profiles.iter().zip(report.profile_checks_ok.iter()) {
            println!(
                "  {:?}: ok={} nodes={} edges={} gc={}/{} inc={}/{} ({} bps) sym_probes={}",
                p.kind,
                ok,
                p.nodes,
                p.edges,
                p.gc_kept,
                p.gc_dropped,
                p.incremental_ops,
                p.full_link_ops,
                p.incremental_cost_bps,
                p.max_symbol_probes
            );
        }
        for s in &report.scenarios {
            println!(
                "  scenario {}: ok={} observed={} bound={}",
                s.name, s.ok, s.observed, s.bound
            );
        }
    }

    if check && !report.all_ok {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
