#![forbid(unsafe_code)]

use std::env;
use std::path::Path;
use std::process::{Command, ExitCode};

use xtask::{
    check_all_manifests, check_proof_ratchet, discover_proof_files, find_repo_root,
    install_pre_commit_hook, normalize_rel, run_command,
};

fn usage() {
    eprintln!(
        "usage: cargo run -p xtask -- <command>\n\
         commands:\n\
           proofs verify [--verus] [--lean] [--kani] [--loom] [--miri]\n\
           check\n\
           hooks install [--dry-run] [--force]"
    );
}

fn cmd_proofs_verify(repo_root: &Path, flags: &[String]) -> Result<(), String> {
    let mut run_verus = false;
    let mut run_lean = false;
    let mut run_kani = false;
    let mut run_loom = false;
    let mut run_miri = false;
    for f in flags {
        match f.as_str() {
            "--verus" => run_verus = true,
            "--lean" => run_lean = true,
            "--kani" => run_kani = true,
            "--loom" => run_loom = true,
            "--miri" => run_miri = true,
            other => return Err(format!("unknown proofs verify flag: {other}")),
        }
    }

    let stats = check_all_manifests(repo_root).map_err(|errs| errs.join("\n"))?;
    println!(
        "proof-drift: OK (proofs={}, manifests={}, entries={}, symbols={}, constants={}, unbound={}, orphans={})",
        stats.proofs_on_disk,
        stats.manifests_loaded,
        stats.manifest_entries,
        stats.symbols_checked,
        stats.constants_checked,
        stats.unbound_proofs,
        stats.orphan_crates
    );

    let rep = check_proof_ratchet(repo_root).map_err(|errs| errs.join("\n"))?;
    println!(
        "proof-ratchet: OK (verus_proof_fns={}, kani_harnesses={}, loom_tests={}, verus_escapes={}, kani_assumes={})",
        rep.verus_proof_fns,
        rep.kani_harnesses,
        rep.loom_tests,
        rep.verus_escapes,
        rep.kani_assumes
    );

    if run_verus {
        let verus_files: Vec<_> = discover_proof_files(repo_root)
            .into_iter()
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("rs"))
            .collect();
        if verus_files.is_empty() {
            return Err("no Verus files discovered".to_string());
        }
        for vf in verus_files {
            let label = format!("verus {}", normalize_rel(repo_root, &vf));
            let mut cmd = Command::new("verus");
            cmd.arg(&vf);
            run_command(cmd, &label)?;
        }
    }

    if run_lean {
        let lean_files: Vec<_> = discover_proof_files(repo_root)
            .into_iter()
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("lean"))
            .collect();
        if lean_files.is_empty() {
            println!("lean: SKIP (no .lean files discovered)");
        } else {
            for lf in lean_files {
                let label = format!("lean {}", normalize_rel(repo_root, &lf));
                let mut cmd = Command::new("lean");
                cmd.arg(&lf);
                run_command(cmd, &label)?;
            }
        }
    }

    if run_kani {
        let mut cmd = Command::new(repo_root.join("scripts/kani.sh"));
        cmd.current_dir(repo_root);
        run_command(cmd, "kani")?;
    }

    if run_loom {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(repo_root)
            .env("RUSTFLAGS", "--cfg loom")
            .env("LOOM_MAX_PREEMPTIONS", "2")
            .args([
                "test",
                "--workspace",
                "--exclude",
                "xtask",
                "--release",
                "--lib",
                "loom",
                "--",
                "--test-threads=1",
            ]);
        run_command(cmd, "loom")?;
    }

    if run_miri {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(repo_root)
            .env("MIRIFLAGS", "-Zmiri-tree-borrows")
            .args([
                "+nightly",
                "miri",
                "test",
                "-p",
                "elyld-util",
                "-p",
                "elyld-elf",
                "--lib",
            ]);
        run_command(cmd, "miri")?;
    }

    Ok(())
}

fn cmd_check(repo_root: &Path) -> Result<(), String> {
    cmd_proofs_verify(repo_root, &[])?;
    let mut tcb = Command::new(repo_root.join("scripts/tcb-unsafe-audit.sh"));
    tcb.current_dir(repo_root);
    run_command(tcb, "tcb-unsafe-audit.sh")?;
    Ok(())
}

fn cmd_hooks(repo_root: &Path, args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) != Some("install") {
        return Err("expected 'hooks install [--dry-run] [--force]'".to_string());
    }
    let dry_run = args[1..].iter().any(|a| a == "--dry-run");
    let force = args[1..].iter().any(|a| a == "--force");
    for a in &args[1..] {
        if a != "--dry-run" && a != "--force" {
            return Err(format!("unknown hooks install flag: {a}"));
        }
    }
    let path = install_pre_commit_hook(repo_root, dry_run, force)?;
    if dry_run {
        println!("hooks install (dry-run): would write {}", path.display());
    } else {
        println!("hooks install: installed {}", path.display());
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return ExitCode::from(2);
    }
    let cwd = match env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: current_dir failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let Some(repo_root) = find_repo_root(&cwd) else {
        eprintln!(
            "error: could not locate ElyLD repo root from {}",
            cwd.display()
        );
        return ExitCode::FAILURE;
    };

    let res = match args.as_slice() {
        [a, b, rest @ ..] if a == "proofs" && b == "verify" => cmd_proofs_verify(&repo_root, rest),
        [a] if a == "check" => cmd_check(&repo_root),
        [a, rest @ ..] if a == "hooks" => cmd_hooks(&repo_root, rest),
        _ => {
            usage();
            return ExitCode::from(2);
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
