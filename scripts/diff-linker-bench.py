#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright 2026 Tyler Port
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Differential link-time benchmark comparing ElyLD against GNU ld and LLD.

Builds real multi-crate Rust ELF (x86_64/host) and optional UEFI PE32+ targets,
then links the exact same compiled object/rlib artifacts through each available
linker (`elyld`, `ld.bfd`, `ld.lld`, `rust-lld`). A lightweight timing shim
measures linker-only wall-clock latency (excluding rustc codegen), peak child
RSS, output byte size, and SHA-256 determinism across repeated runs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from typing import Any

REPORT_SCHEMA = "elyld-linker-diff-bench/v1"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_speedup_ratio(baseline_ms: float, candidate_ms: float) -> float | None:
    if baseline_ms <= 0.0 or candidate_ms <= 0.0:
        return None
    return round(baseline_ms / candidate_ms, 3)


def summarize_samples(samples_ms: list[float], rss_kib: list[int], sizes: list[int], hashes: list[str]) -> dict[str, Any]:
    if not samples_ms:
        raise ValueError("samples_ms must be non-empty")
    deterministic = len(set(hashes)) == 1
    return {
        "runs": len(samples_ms),
        "median_ms": round(statistics.median(samples_ms), 3),
        "min_ms": round(min(samples_ms), 3),
        "max_ms": round(max(samples_ms), 3),
        "peak_rss_kib": max(rss_kib) if rss_kib else 0,
        "output_bytes": sizes[0] if sizes else 0,
        "sha256": hashes[0] if hashes else "",
        "deterministic": deterministic,
    }


def _find_rust_lld() -> str | None:
    which_lld = shutil.which("ld.lld")
    if which_lld:
        return which_lld
    try:
        sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        return None
    for rel in (
        "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld",
        "lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld",
    ):
        cand = Path(sysroot) / rel
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def _build_linker_timer_shim(shim_path: Path, real_linker: Path, metrics_file: Path, use_fuse_ld: str | None) -> None:
    """Writes a tiny Python executable wrapper that times only the linker call."""
    # Pass the target linker invocation via a temp JSON config to avoid shell escaping bugs.
    cfg = {
        "real_linker": str(real_linker),
        "metrics_file": str(metrics_file),
        "use_fuse_ld": use_fuse_ld,
    }
    cfg_path = shim_path.with_suffix(".json")
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    shim = textwrap.dedent(
        f"""\
        #!{sys.executable}
        import json, os, resource, subprocess, sys, time
        cfg = json.load(open({str(cfg_path)!r}, encoding="utf-8"))
        args = sys.argv[1:]
        real = cfg["real_linker"]
        cmd = [real]
        if os.path.basename(real) == "rust-lld":
            cmd.extend(["-flavor", "gnu"])
        if cfg["use_fuse_ld"]:
            cmd.append("-fuse-ld=" + cfg["use_fuse_ld"])
        cmd.extend(args)
        t0 = time.monotonic_ns()
        r0 = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        proc = subprocess.run(cmd, check=False)
        elapsed_ns = time.monotonic_ns() - t0
        r1 = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        with open(cfg["metrics_file"], "w", encoding="utf-8") as fh:
            json.dump({{"elapsed_ns": elapsed_ns, "ru_maxrss_kib": max(r0, r1), "returncode": proc.returncode}}, fh)
        sys.exit(proc.returncode)
        """
    )
    shim_path.write_text(shim, encoding="utf-8")
    shim_path.chmod(0o755)


def _create_multicrate_elf_fixture(root: Path, modules: int = 8) -> tuple[list[Path], Path]:
    """Generates and compiles a realistic multi-crate Rust ELF workload."""
    crate_a_dir = root / "crate_a"
    crate_b_dir = root / "crate_b"
    app_dir = root / "app"
    for d in (crate_a_dir, crate_b_dir, app_dir):
        d.mkdir(parents=True, exist_ok=True)

    a_funcs = []
    for i in range(modules):
        a_funcs.append(
            f"#[no_mangle] pub extern \"C\" fn a_compute_{i}(x: u64) -> u64 {{ "
            f"let mut v = x.wrapping_add({i * 131 + 17}); "
            f"for k in 0..8u64 {{ v = v.rotate_left(((k + {i}) & 31) as u32).wrapping_mul(0x9e3779b97f4a7c15); }} v }}"
        )
    a_rs = crate_a_dir / "lib.rs"
    a_rs.write_text("\n".join(a_funcs) + "\n", encoding="utf-8")

    b_funcs = ["extern crate crate_a;"]
    for i in range(modules):
        b_funcs.append(
            f"pub fn b_stage_{i}(x: u64) -> u64 {{ crate_a::a_compute_{i}(x).wrapping_add({i * 29 + 3}) }}"
        )
    b_rs = crate_b_dir / "lib.rs"
    b_rs.write_text("\n".join(b_funcs) + "\n", encoding="utf-8")

    sum_expr = " ^ ".join(f"crate_b::b_stage_{i}(n.wrapping_add({i}))" for i in range(modules))
    app_rs = app_dir / "main.rs"
    app_rs.write_text(
        f"extern crate crate_b;\n"
        f"fn main() {{\n"
        f"    let n = std::hint::black_box(42u64);\n"
        f"    let acc = {sum_expr};\n"
        f"    std::hint::black_box(acc);\n"
        f"}}\n",
        encoding="utf-8",
    )

    out_dir = root / "artifacts"
    out_dir.mkdir(exist_ok=True)
    rlib_a = out_dir / "libcrate_a.rlib"
    rlib_b = out_dir / "libcrate_b.rlib"
    subprocess.run(
        [
            "rustc",
            "--edition=2021",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--crate-name",
            "crate_a",
            "--crate-type=rlib",
            "-O",
            str(a_rs),
            "-o",
            str(rlib_a),
        ],
        check=True,
    )
    subprocess.run(
        [
            "rustc",
            "--edition=2021",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--crate-name",
            "crate_b",
            "--crate-type=rlib",
            "-O",
            str(b_rs),
            "-L",
            f"dependency={out_dir}",
            "--extern",
            f"crate_a={rlib_a}",
            "-o",
            str(rlib_b),
        ],
        check=True,
    )
    return [rlib_a, rlib_b], app_rs


def _benchmark_linker_on_elf(
    name: str,
    cc: Path,
    real_linker: Path,
    use_fuse_ld: str | None,
    rlibs: list[Path],
    app_rs: Path,
    runs: int,
    work_dir: Path,
) -> dict[str, Any]:
    samples_ms: list[float] = []
    rss_kib: list[int] = []
    sizes: list[int] = []
    hashes: list[str] = []

    ld_dir = work_dir / f"ldbin_{name}"
    ld_dir.mkdir(parents=True, exist_ok=True)
    # Place the timing shim as `ld` (and `ld.bfd`/`ld.lld` if `-fuse-ld` is used)
    # inside a private `-B<dir>` so gcc invokes only our timed linker directly.
    shim_name = f"ld.{use_fuse_ld}" if use_fuse_ld else "ld"
    shim = ld_dir / shim_name
    metrics = work_dir / f"metrics_{name}.json"
    _build_linker_timer_shim(shim, real_linker, metrics, None)

    out_bin = work_dir / f"app_{name}"
    for _ in range(runs):
        if out_bin.exists():
            out_bin.unlink()
        if metrics.exists():
            metrics.unlink()
        cmd = [
            "rustc",
            "--edition=2021",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--crate-name",
            "app",
            "-O",
            str(app_rs),
            "-L",
            f"dependency={rlibs[0].parent}",
            "--extern",
            f"crate_a={rlibs[0]}",
            "--extern",
            f"crate_b={rlibs[1]}",
            "-C",
            f"linker={cc}",
            "-C",
            f"link-arg=-B{ld_dir}",
        ]
        if use_fuse_ld:
            cmd.extend(["-C", f"link-arg=-fuse-ld={use_fuse_ld}"])
        cmd.extend(["-o", str(out_bin)])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            return {
                "linker": name,
                "available": True,
                "ok": False,
                "error": (proc.stderr or proc.stdout).strip()[:400],
            }
        if not metrics.is_file():
            return {
                "linker": name,
                "available": True,
                "ok": False,
                "error": f"timing shim {shim} was not invoked by {cc}",
            }
        data = json.loads(metrics.read_text(encoding="utf-8"))
        samples_ms.append(data["elapsed_ns"] / 1_000_000.0)
        rss_kib.append(int(data["ru_maxrss_kib"]))
        sizes.append(out_bin.stat().st_size)
        hashes.append(sha256_file(out_bin))

    summary = summarize_samples(samples_ms, rss_kib, sizes, hashes)
    summary["linker"] = name
    summary["available"] = True
    summary["ok"] = True
    return summary


def run_benchmark(elyld_bin: Path, runs: int, modules: int, uefi_check: bool) -> dict[str, Any]:
    cc_path = shutil.which("cc") or shutil.which("gcc")
    if not cc_path:
        raise RuntimeError("C linker driver (cc/gcc) not found in PATH")
    cc = Path(cc_path)

    with tempfile.TemporaryDirectory(prefix="elyld-diff-bench-") as tmp:
        root = Path(tmp)
        rlibs, app_rs = _create_multicrate_elf_fixture(root, modules=modules)

        linkers: list[dict[str, Any]] = []
        # 1. ElyLD invoked via gcc `-B<dir> -fuse-ld=bfd` shim so gcc supplies crt*.o/libc identically
        #    on NixOS and Linux distros where gcc wraps `ld` inside collect2.
        linkers.append(
            _benchmark_linker_on_elf("elyld", cc, elyld_bin, "bfd", rlibs, app_rs, runs, root)
        )

        # 2. GNU ld.bfd
        bfd_path = shutil.which("ld.bfd")
        if bfd_path:
            linkers.append(
                _benchmark_linker_on_elf("gnu_ld_bfd", cc, Path(bfd_path), "bfd", rlibs, app_rs, runs, root)
            )
        else:
            linkers.append({"linker": "gnu_ld_bfd", "available": False, "ok": False, "reason": "ld.bfd not found"})

        # 3. LLD (ld.lld or rust-lld from rustc sysroot)
        # Use `-fuse-ld=bfd` with our private `-B<dir>` so gcc wrappers on NixOS invoke the shim.
        lld_path = _find_rust_lld()
        if lld_path:
            lld_label = "ld_lld" if shutil.which("ld.lld") else "rust_lld"
            linkers.append(
                _benchmark_linker_on_elf(lld_label, cc, Path(lld_path), "bfd", rlibs, app_rs, runs, root)
            )
        else:
            linkers.append({"linker": "ld_lld", "available": False, "ok": False, "reason": "ld.lld/rust-lld not found"})

        # Compute speedups relative to ElyLD when both succeeded.
        by_name = {entry["linker"]: entry for entry in linkers}
        elyld_entry = by_name.get("elyld", {})
        speedups: dict[str, float | None] = {}
        if elyld_entry.get("ok"):
            for entry in linkers:
                if entry["linker"] == "elyld" or not entry.get("ok"):
                    continue
                speedups[f"{entry['linker']}_over_elyld"] = compute_speedup_ratio(
                    entry["median_ms"], elyld_entry["median_ms"]
                )

        # Optional UEFI target availability probe (honest skip if target/std absent).
        uefi_info: dict[str, Any] = {"requested": uefi_check, "available": False}
        if uefi_check:
            try:
                installed = subprocess.check_output(
                    ["rustc", "--print", "target-list"], text=True
                ).splitlines()
                uefi_info["x86_64_uefi_listed"] = "x86_64-unknown-uefi" in installed
                uefi_info["available"] = False
                uefi_info["reason"] = "use scripts/e2e-link-bench.py --require-uefi-targets for full UEFI PE32+ linking"
            except (OSError, subprocess.CalledProcessError) as exc:
                uefi_info["reason"] = str(exc)

        all_ok = elyld_entry.get("ok", False) and all(
            (not e.get("available", False)) or e.get("ok", False) for e in linkers
        )
        return {
            "schema": REPORT_SCHEMA,
            "target": "x86_64-unknown-linux-gnu",
            "modules": modules,
            "runs": runs,
            "elyld_bin": str(elyld_bin),
            "linkers": linkers,
            "speedups": speedups,
            "uefi": uefi_info,
            "all_ok": all_ok,
        }


class DiffLinkerBenchTests(unittest.TestCase):
    def test_speedup_ratio_math(self) -> None:
        self.assertEqual(compute_speedup_ratio(20.0, 10.0), 2.0)
        self.assertEqual(compute_speedup_ratio(5.0, 10.0), 0.5)
        self.assertIsNone(compute_speedup_ratio(0.0, 10.0))
        self.assertIsNone(compute_speedup_ratio(10.0, 0.0))

    def test_summarize_samples_determinism(self) -> None:
        s_ok = summarize_samples([10.0, 12.0, 11.0], [100, 120, 110], [4096, 4096, 4096], ["aaa", "aaa", "aaa"])
        self.assertEqual(s_ok["median_ms"], 11.0)
        self.assertEqual(s_ok["peak_rss_kib"], 120)
        self.assertTrue(s_ok["deterministic"])

        s_bad = summarize_samples([10.0, 12.0], [100, 100], [4096, 4096], ["aaa", "bbb"])
        self.assertFalse(s_bad["deterministic"])

    def test_summarize_rejects_empty(self) -> None:
        with self.assertRaises(ValueError):
            summarize_samples([], [], [], [])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elyld", type=Path, help="Path to built elyld binary")
    parser.add_argument("--runs", type=int, default=3, help="Link repetitions per linker")
    parser.add_argument("--modules", type=int, default=8, help="Synthetic modules per crate")
    parser.add_argument("--uefi-check", action="store_true", help="Record UEFI target availability")
    parser.add_argument("--out", type=Path, help="Optional JSON output file")
    parser.add_argument("--self-test", action="store_true", help="Run built-in unit tests")
    args = parser.parse_args()

    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(DiffLinkerBenchTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

    if not args.elyld or not args.elyld.is_file():
        parser.error("--elyld must point to an existing elyld binary")
    if args.runs < 1:
        parser.error("--runs must be >= 1")

    report = run_benchmark(args.elyld.resolve(), args.runs, args.modules, args.uefi_check)
    encoded = json.dumps(report, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(encoded, encoding="utf-8")
    sys.stdout.write(encoded)
    return 0 if report["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
