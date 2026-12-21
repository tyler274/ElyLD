#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright 2026 Tyler Port
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""End-to-end linker CI verification and benchmark harness for ElyLD.

Links real multi-crate Rust ELF (x86_64) and UEFI PE32+ (x86_64 + aarch64)
artifacts through `elyld`, verifies strict PE32+ security invariants and
byte-for-byte reproducibility, and checks `elyld-diff-bench` AAG/ATG complexity
bounds against the committed baseline JSON with zero regressions.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

REPORT_SCHEMA = "elyld-e2e-ci/v1"
DIFF_BENCH_SCHEMA = "elyld-diff-bench/v1"

IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM64 = 0xAA64
IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x020B
IMAGE_SUBSYSTEM_EFI_APPLICATION = 10

IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020
IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000

SECTION_ALIGNMENT = 0x1000
FILE_ALIGNMENT = 0x0200
READONLY_METADATA_SECTIONS = frozenset({".sbat", ".osrel", ".cmdline", ".uname"})


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_pe_checksum(data: bytes, checksum_offset: int) -> int:
    """Computes the standard PE32+ image checksum skipping the 4-byte field."""
    total = 0
    length = len(data)
    limit = length & ~1
    for off in range(0, limit, 2):
        if checksum_offset <= off < checksum_offset + 4:
            continue
        word = data[off] | (data[off + 1] << 8)
        total += word
        total = (total & 0xFFFF) + (total >> 16)
    if length & 1:
        total += data[limit]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + length) & 0xFFFFFFFF


def validate_pe32_plus(data: bytes, expected_machine: int) -> dict[str, Any]:
    """Validates PE32+ headers, strict W^X, metadata RO, reloc dir, and checksum."""
    if len(data) < 0x100 or data[0:2] != b"MZ":
        raise ValueError("missing DOS MZ header")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 + 112 > len(data):
        raise ValueError("truncated PE headers")
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("missing PE signature")

    coff_off = e_lfanew + 4
    machine, num_sections, timestamp, _, _, opt_size, _ = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    if machine != expected_machine:
        raise ValueError(
            f"machine mismatch: got 0x{machine:04x}, expected 0x{expected_machine:04x}"
        )
    if timestamp != 0:
        raise ValueError(f"non-zero TimeDateStamp: {timestamp}")

    opt_off = coff_off + 20
    if opt_size < 112 or opt_off + opt_size > len(data):
        raise ValueError("invalid optional header size")

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC:
        raise ValueError(f"optional header magic mismatch: 0x{magic:04x}")

    entry_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
    sec_align, file_align = struct.unpack_from("<II", data, opt_off + 32)
    size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
    checksum_offset = opt_off + 64
    checksum = struct.unpack_from("<I", data, checksum_offset)[0]
    subsystem, dll_chars = struct.unpack_from("<HH", data, opt_off + 68)
    num_rva_and_sizes = struct.unpack_from("<I", data, opt_off + 108)[0]

    if subsystem != IMAGE_SUBSYSTEM_EFI_APPLICATION:
        raise ValueError(f"unexpected subsystem: {subsystem}")
    if sec_align != SECTION_ALIGNMENT or file_align != FILE_ALIGNMENT:
        raise ValueError(f"unexpected alignment: sec=0x{sec_align:x} file=0x{file_align:x}")
    if size_of_headers % FILE_ALIGNMENT != 0 or size_of_headers > SECTION_ALIGNMENT:
        raise ValueError(f"invalid SizeOfHeaders: 0x{size_of_headers:x}")
    if len(data) % FILE_ALIGNMENT != 0:
        raise ValueError(f"image length {len(data)} is not FileAlignment-aligned")

    expected_checksum = compute_pe_checksum(data, checksum_offset)
    if checksum != expected_checksum:
        raise ValueError(
            f"checksum mismatch: got 0x{checksum:08x}, expected 0x{expected_checksum:08x}"
        )

    for bit, name in (
        (IMAGE_DLLCHARACTERISTICS_NX_COMPAT, "NX_COMPAT"),
        (IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, "DYNAMIC_BASE"),
        (IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA, "HIGH_ENTROPY_VA"),
    ):
        if (dll_chars & bit) == 0:
            raise ValueError(f"missing DllCharacteristics flag {name}")

    reloc_dir_size = 0
    if num_rva_and_sizes > 5 and opt_off + 112 + 6 * 8 <= opt_off + opt_size:
        _, reloc_dir_size = struct.unpack_from("<II", data, opt_off + 112 + 5 * 8)
    if reloc_dir_size == 0:
        raise ValueError("missing or empty .reloc base relocation directory")

    sec_table_off = opt_off + opt_size
    if sec_table_off + num_sections * 40 > len(data):
        raise ValueError("truncated section table")

    entry_in_exec = False
    section_names: list[str] = []
    for i in range(num_sections):
        off = sec_table_off + i * 40
        raw_name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", "replace")
        vsize, rva, raw_size, raw_off = struct.unpack_from("<IIII", data, off + 8)
        chars = struct.unpack_from("<I", data, off + 36)[0]
        section_names.append(raw_name)

        if (chars & IMAGE_SCN_MEM_WRITE) and (chars & IMAGE_SCN_MEM_EXECUTE):
            raise ValueError(f"W^X violation in section {raw_name}: 0x{chars:08x}")
        if raw_name in READONLY_METADATA_SECTIONS and (
            chars & (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
        ):
            raise ValueError(f"metadata section {raw_name} is not read-only: 0x{chars:08x}")
        span = max(vsize, raw_size)
        if raw_size > 0 and raw_off + raw_size > len(data):
            raise ValueError(f"section {raw_name} exceeds file bounds")
        if rva <= entry_rva < rva + span and (chars & IMAGE_SCN_MEM_EXECUTE):
            entry_in_exec = True

    if not entry_in_exec:
        raise ValueError(f"entry RVA 0x{entry_rva:x} not inside an executable section")

    return {
        "machine": f"0x{machine:04x}",
        "sections": section_names,
        "section_count": num_sections,
        "size_bytes": len(data),
        "entry_rva": f"0x{entry_rva:x}",
        "reloc_dir_size": reloc_dir_size,
        "checksum": f"0x{checksum:08x}",
        "sha256": sha256_bytes(data),
    }


def check_diff_bench_regression(
    current: dict[str, Any], baseline: dict[str, Any]
) -> list[str]:
    """Returns a list of regression/bound failure messages (empty on pass)."""
    errors: list[str] = []
    if current.get("schema") != DIFF_BENCH_SCHEMA:
        errors.append(f"unexpected current schema: {current.get('schema')}")
    if baseline.get("schema") != DIFF_BENCH_SCHEMA:
        errors.append(f"unexpected baseline schema: {baseline.get('schema')}")
    if not current.get("all_ok"):
        errors.append("current elyld-diff-bench reported all_ok=false")

    base_profiles = {p["profile"]: p for p in baseline.get("profiles", [])}
    cur_profiles = {p["profile"]: p for p in current.get("profiles", [])}
    for name, bp in base_profiles.items():
        cp = cur_profiles.get(name)
        if cp is None:
            errors.append(f"missing profile in current report: {name}")
            continue
        if not cp.get("ok"):
            errors.append(f"profile {name} failed bounds check")
        for key in ("max_symbol_probes", "incremental_ops", "incremental_cost_bps"):
            if cp[key] > bp[key]:
                errors.append(f"profile {name} regressed {key}: {cp[key]} > {bp[key]}")
        if cp["gc_dropped"] < bp["gc_dropped"]:
            errors.append(
                f"profile {name} regressed gc_dropped: {cp['gc_dropped']} < {bp['gc_dropped']}"
            )
        if cp["incremental_cost_bps"] >= 5000:
            errors.append(
                f"profile {name} exceeded incremental_cost_bps bound: {cp['incremental_cost_bps']}"
            )

    base_scenarios = {s["name"]: s for s in baseline.get("scenarios", [])}
    cur_scenarios = {s["name"]: s for s in current.get("scenarios", [])}
    for name, bs in base_scenarios.items():
        cs = cur_scenarios.get(name)
        if cs is None:
            errors.append(f"missing scenario in current report: {name}")
            continue
        if not cs.get("ok"):
            errors.append(f"scenario {name} failed bounds check")
        if cs["observed"] > cs["bound"]:
            errors.append(
                f"scenario {name} exceeded bound: {cs['observed']} > {cs['bound']}"
            )
        if cs["observed"] > bs["observed"]:
            errors.append(
                f"scenario {name} regressed observed: {cs['observed']} > {bs['observed']}"
            )

    return errors


def rustc_sysroot() -> Path:
    out = subprocess.check_output(["rustc", "--print", "sysroot"], text=True)
    return Path(out.strip())


def run_cmd(cmd: list[str], cwd: Path | None = None) -> tuple[float, subprocess.CompletedProcess[str]]:
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, check=False)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return elapsed_ms, proc


def run_multicrate_elf(elyld: Path, runs: int, workdir: Path) -> dict[str, Any]:
    """Builds and links a 3-crate Rust ELF binary through ElyLD and executes it."""
    math_rs = workdir / "elyld_e2e_math.rs"
    fmt_rs = workdir / "elyld_e2e_fmt.rs"
    app_rs = workdir / "elyld_e2e_app.rs"
    math_rlib = workdir / "libelyld_e2e_math.rlib"
    fmt_rlib = workdir / "libelyld_e2e_fmt.rlib"

    math_rs.write_text(
        """pub fn checksum(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub fn unused_dead_helper(x: u64) -> u64 {
    x.rotate_left(13).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}
""",
        encoding="utf-8",
    )
    fmt_rs.write_text(
        """extern crate elyld_e2e_math;

pub fn status_line(label: &str, payload: &[u8]) -> String {
    let sum = elyld_e2e_math::checksum(payload);
    format!("{label}:{sum:016x}")
}
""",
        encoding="utf-8",
    )
    app_rs.write_text(
        """extern crate elyld_e2e_fmt;
extern crate elyld_e2e_math;

fn main() {
    let msg = b"elyld-multicrate-e2e";
    let line = elyld_e2e_fmt::status_line("ok", msg);
    let direct = elyld_e2e_math::checksum(msg);
    assert!(line.ends_with(&format!("{direct:016x}")));
    println!("{line}");
}
""",
        encoding="utf-8",
    )

    run_cmd(
        [
            "rustc",
            "--edition",
            "2024",
            "--crate-name=elyld_e2e_math",
            "--crate-type=rlib",
            str(math_rs),
            "-o",
            str(math_rlib),
        ]
    )
    run_cmd(
        [
            "rustc",
            "--edition",
            "2024",
            "--crate-name=elyld_e2e_fmt",
            "--crate-type=rlib",
            str(fmt_rs),
            "--extern",
            f"elyld_e2e_math={math_rlib}",
            "-L",
            f"dependency={workdir}",
            "-o",
            str(fmt_rlib),
        ]
    )

    # Create a driver dir with `ld.lld` pointing through a recording shim to `elyld`,
    # so we prove ElyLD actually executed every ELF link with zero silent fallback.
    ld_dir = workdir / "ld-bin"
    ld_dir.mkdir(exist_ok=True)
    trace_log = workdir / "elyld-elf-invocations.log"
    if trace_log.exists():
        trace_log.unlink()
    shim_path = ld_dir / "ld.lld"
    shim_path.write_text(
        f'#!/bin/sh\n'
        f'echo "invoked" >> "{trace_log}"\n'
        f'exec "{elyld.resolve()}" "$@"\n',
        encoding="utf-8",
    )
    shim_path.chmod(0o755)
    ld_symlink = ld_dir / "ld"
    if ld_symlink.exists() or ld_symlink.is_symlink():
        ld_symlink.unlink()
    ld_symlink.symlink_to(shim_path)

    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if cc is None:
        raise RuntimeError("no C compiler driver (cc/gcc/clang) found for ELF link test")

    # Strip rustc's `-B<sysroot>/bin/gcc-ld` so gcc always resolves our `ld.lld` shim first.
    cc_wrapper = workdir / "cc-elyld-wrapper.sh"
    cc_wrapper.write_text(
        "#!/bin/sh\n"
        f'exec "{cc}" -B"{ld_dir}" "$@"\n',
        encoding="utf-8",
    )
    cc_wrapper.chmod(0o755)

    timings_ms: list[float] = []
    hashes: list[str] = []
    out_size = 0
    stdout_val = ""
    for i in range(runs):
        out_bin = workdir / f"elyld_e2e_app_{i}"
        ms, _ = run_cmd(
            [
                "rustc",
                "--edition",
                "2024",
                str(app_rs),
                "--extern",
                f"elyld_e2e_math={math_rlib}",
                "--extern",
                f"elyld_e2e_fmt={fmt_rlib}",
                "-L",
                f"dependency={workdir}",
                "-C",
                f"linker={cc_wrapper}",
                "-C",
                "link-arg=-Wl,--gc-sections",
                "-o",
                str(out_bin),
            ]
        )
        timings_ms.append(ms)
        data = out_bin.read_bytes()
        out_size = len(data)
        hashes.append(sha256_bytes(data))
        _, proc = run_cmd([str(out_bin)])
        stdout_val = proc.stdout.strip()
        if not stdout_val.startswith("ok:"):
            raise RuntimeError(f"unexpected ELF runtime stdout: {stdout_val!r}")

    invocations = (
        len(trace_log.read_text(encoding="utf-8").splitlines())
        if trace_log.exists()
        else 0
    )
    if invocations != runs:
        raise RuntimeError(
            f"expected exactly {runs} ElyLD ELF invocations, observed {invocations}"
        )

    reproducible = len(set(hashes)) == 1
    if not reproducible:
        raise RuntimeError(f"ELF link outputs diverged across runs: {hashes}")

    return {
        "target": "x86_64-unknown-linux-gnu",
        "crates": 3,
        "runs": runs,
        "elyld_invocations": invocations,
        "median_ms": round(statistics.median(timings_ms), 2),
        "min_ms": round(min(timings_ms), 2),
        "size_bytes": out_size,
        "reproducible": reproducible,
        "sha256": hashes[0],
        "runtime_stdout": stdout_val,
    }


def run_multicrate_uefi(
    elyld: Path, target: str, expected_machine: int, runs: int, workdir: Path
) -> dict[str, Any]:
    """Builds and links a 2-crate no_std UEFI PE32+ app directly through ElyLD."""
    core_rs = workdir / f"uefi_core_{target}.rs"
    app_rs = workdir / f"uefi_app_{target}.rs"
    core_rlib = workdir / f"libelyld_uefi_core_{target}.rlib"

    core_rs.write_text(
        """#![no_std]

pub fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    let mut i = 0;
    while i < bytes.len() {
        h ^= bytes[i] as u32;
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    h
}

pub fn unused_uefi_stub(x: u32) -> u32 {
    x.wrapping_add(0x1357_9bdf)
}
""",
        encoding="utf-8",
    )
    app_rs.write_text(
        """#![no_std]
#![no_main]

extern crate elyld_uefi_core;

use core::panic::PanicInfo;

#[used]
#[unsafe(link_section = ".sbat")]
static SBAT: [u8; 96] = {
    let mut buf = [0u8; 96];
    let msg = b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\\n";
    let mut i = 0;
    while i < msg.len() {
        buf[i] = msg[i];
        i += 1;
    }
    buf
};

#[used]
#[unsafe(link_section = ".osrel")]
static OSREL: [u8; 16] = *b"ID=elysian-os\\n\\0\\0";

#[used]
#[unsafe(link_section = ".cmdline")]
static CMDLINE: [u8; 16] = *b"console=ttyS0\\0\\0\\0";

#[used]
#[unsafe(link_section = ".uname")]
static UNAME: [u8; 8] = *b"6.18.0\\0\\0";

static LABEL: [u8; 10] = *b"elyld-uefi";

#[repr(transparent)]
struct SyncPtr(*const u8);
unsafe impl Sync for SyncPtr {}
static PTR: SyncPtr = SyncPtr(LABEL.as_ptr());

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(
    _image_handle: *mut core::ffi::c_void,
    _system_table: *mut core::ffi::c_void,
) -> usize {
    let p = unsafe { core::ptr::read_volatile(&raw const PTR.0) };
    let slice = unsafe { core::slice::from_raw_parts(p, LABEL.len()) };
    elyld_uefi_core::fnv1a_32(slice) as usize
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}
""",
        encoding="utf-8",
    )

    run_cmd(
        [
            "rustc",
            "--edition",
            "2024",
            "--target",
            target,
            "--crate-name=elyld_uefi_core",
            "--crate-type=rlib",
            str(core_rs),
            "-o",
            str(core_rlib),
        ]
    )

    timings_ms: list[float] = []
    hashes: list[str] = []
    pe_info: dict[str, Any] = {}
    for i in range(runs):
        out_efi = workdir / f"app-{target}-{i}.efi"
        ms, _ = run_cmd(
            [
                "rustc",
                "--edition",
                "2024",
                "--target",
                target,
                "--extern",
                f"elyld_uefi_core={core_rlib}",
                "-L",
                f"dependency={workdir}",
                "-C",
                f"linker={elyld.resolve()}",
                "-o",
                str(out_efi),
                str(app_rs),
            ]
        )
        timings_ms.append(ms)
        data = out_efi.read_bytes()
        info = validate_pe32_plus(data, expected_machine)
        hashes.append(info["sha256"])
        pe_info = info

    reproducible = len(set(hashes)) == 1
    if not reproducible:
        raise RuntimeError(f"UEFI {target} link outputs diverged across runs: {hashes}")

    return {
        "target": target,
        "crates": 2,
        "runs": runs,
        "median_ms": round(statistics.median(timings_ms), 2),
        "min_ms": round(min(timings_ms), 2),
        "reproducible": reproducible,
        **pe_info,
    }


def run_diff_bench(repo_root: Path, baseline_path: Path) -> dict[str, Any]:
    _, proc = run_cmd(
        [
            "cargo",
            "run",
            "--quiet",
            "--manifest-path",
            str(repo_root / "crates" / "elyld-bench" / "Cargo.toml"),
            "--bin",
            "elyld-diff-bench",
            "--",
            "--smoke",
            "--check",
            "--json",
        ],
        cwd=repo_root,
    )
    current = json.loads(proc.stdout)
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    errors = check_diff_bench_regression(current, baseline)
    if errors:
        raise RuntimeError("elyld-diff-bench regression(s): " + "; ".join(errors))
    return current


def _make_synthetic_pe(
    machine: int = IMAGE_FILE_MACHINE_AMD64,
    sec_chars: int = 0x60000020,
    corrupt_checksum: bool = False,
) -> bytes:
    buf = bytearray(0x600)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    coff = 0x84
    struct.pack_into("<HHIIIHH", buf, coff, machine, 1, 0, 0, 0, 240, 0)
    opt = coff + 20
    struct.pack_into("<H", buf, opt, IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    struct.pack_into("<I", buf, opt + 16, 0x1000)  # EntryPoint RVA
    struct.pack_into("<II", buf, opt + 32, SECTION_ALIGNMENT, FILE_ALIGNMENT)
    struct.pack_into("<I", buf, opt + 60, 0x200)  # SizeOfHeaders
    dll_chars = (
        IMAGE_DLLCHARACTERISTICS_NX_COMPAT
        | IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
        | IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA
    )
    struct.pack_into("<HH", buf, opt + 68, IMAGE_SUBSYSTEM_EFI_APPLICATION, dll_chars)
    struct.pack_into("<I", buf, opt + 108, 16)
    struct.pack_into("<II", buf, opt + 112 + 5 * 8, 0x2000, 16)  # .reloc dir
    sec = opt + 240
    buf[sec : sec + 5] = b".text"
    struct.pack_into("<IIII", buf, sec + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", buf, sec + 36, sec_chars)
    cs = compute_pe_checksum(bytes(buf), opt + 64)
    if corrupt_checksum:
        cs ^= 0x1234
    struct.pack_into("<I", buf, opt + 64, cs)
    return bytes(buf)


class SelfTests(unittest.TestCase):
    def test_valid_synthetic_pe32_plus(self) -> None:
        info = validate_pe32_plus(_make_synthetic_pe(), IMAGE_FILE_MACHINE_AMD64)
        self.assertEqual(info["machine"], "0x8664")
        self.assertEqual(info["section_count"], 1)

    def test_rejects_wx_section(self) -> None:
        bad = _make_synthetic_pe(sec_chars=IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
        with self.assertRaisesRegex(ValueError, "W\\^X"):
            validate_pe32_plus(bad, IMAGE_FILE_MACHINE_AMD64)

    def test_rejects_bad_checksum(self) -> None:
        bad = _make_synthetic_pe(corrupt_checksum=True)
        with self.assertRaisesRegex(ValueError, "checksum"):
            validate_pe32_plus(bad, IMAGE_FILE_MACHINE_AMD64)

    def test_rejects_machine_mismatch(self) -> None:
        pe = _make_synthetic_pe(machine=IMAGE_FILE_MACHINE_AMD64)
        with self.assertRaisesRegex(ValueError, "machine mismatch"):
            validate_pe32_plus(pe, IMAGE_FILE_MACHINE_ARM64)

    def test_regression_detector_passes_baseline_and_catches_regressions(self) -> None:
        baseline = {
            "schema": DIFF_BENCH_SCHEMA,
            "all_ok": True,
            "profiles": [
                {
                    "profile": "uefi",
                    "ok": True,
                    "max_symbol_probes": 1,
                    "gc_dropped": 3,
                    "incremental_ops": 3,
                    "incremental_cost_bps": 1875,
                }
            ],
            "scenarios": [
                {"name": "gc_idempotence", "ok": True, "observed": 4, "bound": 5}
            ],
        }
        self.assertEqual(check_diff_bench_regression(baseline, baseline), [])

        worse = json.loads(json.dumps(baseline))
        worse["profiles"][0]["incremental_cost_bps"] = 2500
        worse["scenarios"][0]["observed"] = 5
        errs = check_diff_bench_regression(worse, baseline)
        self.assertTrue(any("incremental_cost_bps" in e for e in errs))
        self.assertTrue(any("gc_idempotence" in e for e in errs))


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elyld", type=Path, help="Path to built elyld binary")
    parser.add_argument(
        "--baseline",
        type=Path,
        default=Path("crates/elyld-bench/baseline/elyld-diff-bench-v1.json"),
        help="Committed elyld-diff-bench baseline JSON",
    )
    parser.add_argument("--runs", type=int, default=3, help="Link runs per target")
    parser.add_argument("--out", type=Path, help="Optional path to write JSON report")
    parser.add_argument(
        "--require-uefi-targets",
        action="store_true",
        help="Fail instead of skipping if x86_64/aarch64-unknown-uefi sysroots are missing",
    )
    parser.add_argument("--self-test", action="store_true", help="Run offline unit tests")
    args = parser.parse_args(argv)

    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1

    if args.elyld is None or not args.elyld.is_file():
        print("error: --elyld must point to an existing executable", file=sys.stderr)
        return 2
    if args.runs < 1:
        print("error: --runs must be >= 1", file=sys.stderr)
        return 2

    repo_root = Path(__file__).resolve().parent.parent
    baseline_path = args.baseline if args.baseline.is_absolute() else repo_root / args.baseline

    diff_bench = run_diff_bench(repo_root, baseline_path)
    sysroot = rustc_sysroot()

    with tempfile.TemporaryDirectory(prefix="elyld-e2e-") as tmp_str:
        workdir = Path(tmp_str)
        elf_result = run_multicrate_elf(args.elyld, args.runs, workdir)
        uefi_results: list[dict[str, Any]] = []
        skipped_targets: list[str] = []
        for target, machine in (
            ("x86_64-unknown-uefi", IMAGE_FILE_MACHINE_AMD64),
            ("aarch64-unknown-uefi", IMAGE_FILE_MACHINE_ARM64),
        ):
            lib_dir = sysroot / "lib" / "rustlib" / target / "lib"
            if not lib_dir.is_dir():
                if args.require_uefi_targets:
                    raise RuntimeError(f"missing required UEFI target sysroot: {lib_dir}")
                skipped_targets.append(target)
                continue
            uefi_results.append(run_multicrate_uefi(args.elyld, target, machine, args.runs, workdir))

    report = {
        "schema": REPORT_SCHEMA,
        "all_ok": True,
        "elf": elf_result,
        "uefi": uefi_results,
        "skipped_targets": skipped_targets,
        "diff_bench": diff_bench,
    }
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.out is not None:
        args.out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
