#!/usr/bin/env python3
"""Monotonic formal-proof ratchet for ElyLD (formal/proof-ratchet.json, DAB-1276)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

RE_VERUS = re.compile(r"\bproof\s+fn\b")
RE_KANI = re.compile(r"#\[\s*kani::proof\b")
RE_LOOM = re.compile(r"loom::model\s*\(")
RE_KANI_ASSUME = re.compile(r"\bkani::assume\s*\(")
RE_VERUS_ESC = re.compile(
    r"\b(?:assume|admit)\s*\(|#\[\s*verifier::(?:external_body|external|axiom)\b|\bunsafe\b"
)


def strip_comments(src: str) -> str:
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            nl = src.find("\n", i + 2)
            i = n if nl == -1 else nl
            out.append("\n")
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if i + 1 < n and src[i : i + 2] == "/*":
                    depth += 1
                    i += 2
                elif i + 1 < n and src[i : i + 2] == "*/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def scan_repo(root: Path) -> dict[str, int]:
    counts = {
        "verus_proof_fns": 0,
        "kani_harnesses": 0,
        "loom_tests": 0,
        "verus_escapes": 0,
        "kani_assumes": 0,
    }
    for path in sorted(root.rglob("*.rs")):
        if ".git" in path.parts or "target" in path.parts:
            continue
        rel = path.relative_to(root).as_posix()
        if rel.startswith("crates/xtask/"):
            continue
        clean = strip_comments(path.read_text(encoding="utf-8", errors="ignore"))
        counts["verus_proof_fns"] += len(RE_VERUS.findall(clean))
        counts["kani_harnesses"] += len(RE_KANI.findall(clean))
        counts["loom_tests"] += len(RE_LOOM.findall(clean))
        counts["kani_assumes"] += len(RE_KANI_ASSUME.findall(clean))
        if "verus" in path.parts:
            counts["verus_escapes"] += len(RE_VERUS_ESC.findall(clean))
    return counts


def check_ratchet(counts: dict[str, int], ratchet: dict[str, int]) -> list[str]:
    errs: list[str] = []
    for key in ("verus_proof_fns", "kani_harnesses", "loom_tests"):
        if counts[key] < ratchet[key]:
            errs.append(f"{key} regressed: {counts[key]} < floor {ratchet[key]}")
    if counts["verus_escapes"] > ratchet["max_verus_escapes"]:
        errs.append(
            f"verus_escapes exceeded: {counts['verus_escapes']} > max {ratchet['max_verus_escapes']}"
        )
    if counts["kani_assumes"] > ratchet["max_kani_assumes"]:
        errs.append(
            f"kani_assumes exceeded: {counts['kani_assumes']} > max {ratchet['max_kani_assumes']}"
        )
    return errs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check ElyLD formal-proof ratchet")
    default_root = Path(__file__).resolve().parent.parent
    ap.add_argument("--root", default=str(default_root))
    ap.add_argument("--ratchet", default="formal/proof-ratchet.json")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    root = Path(args.root).resolve()
    ratchet_path = Path(args.ratchet)
    if not ratchet_path.is_absolute():
        ratchet_path = root / ratchet_path
    ratchet = json.loads(ratchet_path.read_text(encoding="utf-8"))
    counts = scan_repo(root)
    errs = check_ratchet(counts, ratchet)

    if args.json:
        print(json.dumps({"counts": counts, "errors": errs}, indent=2, sort_keys=True))
    else:
        print(
            f"elyld-proof-ratchet: verus={counts['verus_proof_fns']} "
            f"kani={counts['kani_harnesses']} loom={counts['loom_tests']} "
            f"verus_escapes={counts['verus_escapes']} kani_assumes={counts['kani_assumes']}"
        )
    if errs:
        for e in errs:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    if not args.json:
        print("elyld-proof-ratchet: PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
