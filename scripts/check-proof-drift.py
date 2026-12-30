#!/usr/bin/env python3
"""Verify proof-to-code co-location, real symbol bindings, and constant parity.

Reads ``formal/proof-manifest.toml`` (stdlib ``tomllib`` only) and checks:
1. Every ``formal/verus/*.rs`` and ``formal/lean/**/*.lean`` file (plus any
   ``crates/*/verus/*.rs`` when present) is registered in the manifest with no
   duplicate or stale entries.
2. Every entry declares a valid ``binding`` (``direct``, ``extracted``, or
   ``model-bound``) and every declared target file exists.
3. Every declared symbol matches an actual Rust item definition (``fn``,
   ``struct``, ``enum``, ``trait``, ``type``, ``const``, ``static``, ``mod``,
   or ``macro_rules!``) in at least one declared target file, ignoring comments.
4. Every declared mirrored integer constant matches the exact integer value in
   both the proof file (Rust ``const`` or Lean ``def``) and at least one target
   file (Rust ``const``).
5. Unbound proofs (entries with empty ``targets``) and orphan non-workspace
   crates under ``crates/`` do not exceed their shrink-only ``[ratchet]`` caps.
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import re
import sys
import tomllib
from pathlib import Path

VALID_BINDINGS = frozenset({"direct", "extracted", "model-bound"})

# Match Rust item definitions at the start of a line (comments already stripped).
RUST_SYMBOL_PATTERNS = (
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?fn\s+{sym}\b",
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?(?:struct|enum|trait|type|const|static|mod)\s+{sym}\b",
    r"\bmacro_rules!\s+{sym}\b",
)

# Match Rust integer const definitions: const NAME: ty = EXPR;
RUST_CONST_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?(?:spec\s+)?const\s+([A-Z_][A-Z0-9_]*)\s*:\s*[A-Za-z0-9_]+\s*=\s*([^;]+);"
)

# Match Lean integer/Nat definitions: def NAME : Ty := EXPR
LEAN_CONST_RE = re.compile(
    r"^\s*(?:private\s+|protected\s+)?(?:noncomputable\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[A-Za-z0-9_]+\s*)?:=\s*(.+?)\s*$",
    re.MULTILINE,
)

# Simple safe integer expression evaluator (literals, shifts, +, -, *, parentheses).
INT_TOKEN_RE = re.compile(
    r"\s*(0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|[0-9][0-9_]*|<<|>>|[()+*\-])"
)
RUST_INT_SUFFIX_RE = re.compile(r"(?:u|i)(?:8|16|32|64|128|size)$")


def strip_rust_comments(text: str) -> str:
    """Remove Rust // and nested /* */ comments while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    block_depth = 0
    in_str = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                i += 1
            continue
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        if ch == '"':
            # Avoid treating char literals '\'' as strings (already skipped).
            in_str = True
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_lean_comments(text: str) -> str:
    """Remove Lean -- line comments and nested /- -/ block comments."""
    out: list[str] = []
    i = 0
    n = len(text)
    block_depth = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "-":
                block_depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                block_depth -= 1
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                i += 1
            continue
        if ch == "-" and nxt == "-":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "-":
            block_depth = 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def parse_simple_int(expr: str) -> int | None:
    """Evaluate a simple constant integer expression without eval()."""
    raw = expr.strip()
    # Trim trailing Lean inline comments or Rust 'as ...' suffixes.
    raw = raw.split("--", 1)[0].strip()
    if " as " in raw:
        raw = raw.split(" as ", 1)[0].strip()
    raw = RUST_INT_SUFFIX_RE.sub("", raw).strip()
    # Also strip trailing type suffix glued to literal tokens (e.g. 4096usize).
    tokens: list[str] = []
    pos = 0
    while pos < len(raw):
        m = INT_TOKEN_RE.match(raw, pos)
        if not m:
            # Skip optional Rust integer type suffix right after a literal.
            tail = raw[pos:]
            sm = re.match(r"(?:u|i)(?:8|16|32|64|128|size)\b", tail)
            if sm and tokens and tokens[-1][0].isdigit():
                pos += sm.end()
                continue
            return None
        tokens.append(m.group(1))
        pos = m.end()
    if not tokens:
        return None

    idx = 0

    def parse_expr() -> int | None:
        return parse_shift()

    def parse_shift() -> int | None:
        nonlocal idx
        val = parse_add()
        if val is None:
            return None
        while idx < len(tokens) and tokens[idx] in ("<<", ">>"):
            op = tokens[idx]
            idx += 1
            rhs = parse_add()
            if rhs is None or rhs < 0 or rhs > 128:
                return None
            val = (val << rhs) if op == "<<" else (val >> rhs)
        return val

    def parse_add() -> int | None:
        nonlocal idx
        val = parse_mul()
        if val is None:
            return None
        while idx < len(tokens) and tokens[idx] in ("+", "-"):
            op = tokens[idx]
            idx += 1
            rhs = parse_mul()
            if rhs is None:
                return None
            val = (val + rhs) if op == "+" else (val - rhs)
        return val

    def parse_mul() -> int | None:
        nonlocal idx
        val = parse_atom()
        if val is None:
            return None
        while idx < len(tokens) and tokens[idx] == "*":
            idx += 1
            rhs = parse_atom()
            if rhs is None:
                return None
            val = val * rhs
        return val

    def parse_atom() -> int | None:
        nonlocal idx
        if idx >= len(tokens):
            return None
        tok = tokens[idx]
        if tok == "(":
            idx += 1
            val = parse_expr()
            if val is None or idx >= len(tokens) or tokens[idx] != ")":
                return None
            idx += 1
            return val
        if tok == "-":
            idx += 1
            val = parse_atom()
            return None if val is None else -val
        if tok[0].isdigit():
            idx += 1
            cleaned = tok.replace("_", "")
            try:
                return int(cleaned, 0)
            except ValueError:
                return None
        return None

    result = parse_expr()
    if result is None or idx != len(tokens):
        return None
    return result


def extract_consts(path: Path) -> dict[str, list[int]]:
    """Return mapping of const/def name -> list of parsed integer values."""
    text = path.read_text(encoding="utf-8", errors="replace")
    consts: dict[str, list[int]] = {}
    if path.suffix == ".lean":
        cleaned = strip_lean_comments(text)
        matches = LEAN_CONST_RE.findall(cleaned)
    else:
        cleaned = strip_rust_comments(text)
        matches = RUST_CONST_RE.findall(cleaned)
    for name, expr in matches:
        val = parse_simple_int(expr)
        if val is not None:
            consts.setdefault(name, []).append(val)
    return consts


def has_rust_symbol(cleaned_text: str, symbol: str) -> bool:
    """Return True if ``symbol`` is defined as a Rust item in ``cleaned_text``."""
    esc = re.escape(symbol)
    for pat in RUST_SYMBOL_PATTERNS:
        if re.search(pat.format(sym=esc), cleaned_text):
            return True
    return False


def discover_proof_files(repo_root: Path) -> list[str]:
    """Discover all Verus and Lean proof files relative to ``repo_root``."""
    found: set[str] = set()
    verus_dir = repo_root / "formal" / "verus"
    if verus_dir.is_dir():
        for p in verus_dir.glob("*.rs"):
            if p.is_file():
                found.add(p.relative_to(repo_root).as_posix())
    lean_dir = repo_root / "formal" / "lean"
    if lean_dir.is_dir():
        for p in lean_dir.rglob("*.lean"):
            if p.is_file():
                found.add(p.relative_to(repo_root).as_posix())
    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        for p in crates_dir.glob("*/verus/*.rs"):
            if p.is_file():
                found.add(p.relative_to(repo_root).as_posix())
        for p in crates_dir.rglob("proofs/verus/*.rs"):
            if p.is_file():
                found.add(p.relative_to(repo_root).as_posix())
        for p in crates_dir.rglob("proofs/lean/*.lean"):
            if p.is_file():
                found.add(p.relative_to(repo_root).as_posix())
    return sorted(found)


def discover_colocated_manifests(repo_root: Path) -> list[Path]:
    """Discover all crate-local ``crates/**/proofs/manifest.toml`` files."""
    crates_dir = repo_root / "crates"
    if not crates_dir.is_dir():
        return []
    return sorted(p for p in crates_dir.rglob("proofs/manifest.toml") if p.is_file())


def discover_orphan_crates(repo_root: Path) -> list[str]:
    """Return crate dirs under ``crates/`` missing from root ``Cargo.toml``."""
    root_cargo = repo_root / "Cargo.toml"
    crates_dir = repo_root / "crates"
    if not root_cargo.is_file() or not crates_dir.is_dir():
        return []
    data = tomllib.loads(root_cargo.read_text(encoding="utf-8"))
    ws = data.get("workspace", {})
    members = ws.get("members", [])
    excludes = ws.get("exclude", [])
    orphans: list[str] = []
    for dirpath, dirnames, filenames in os.walk(crates_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in ("target", ".git"))
        if "Cargo.toml" not in filenames:
            continue
        rel = Path(dirpath).relative_to(repo_root).as_posix()
        if any(rel == pat or fnmatch.fnmatch(rel, pat) for pat in members):
            continue
        if any(rel == pat or fnmatch.fnmatch(rel, pat) for pat in excludes):
            continue
        orphans.append(rel)
    return sorted(orphans)


def check_manifest(repo_root: Path, manifest_path: Path) -> tuple[list[str], dict[str, int]]:
    """Validate ``manifest_path`` against ``repo_root``. Returns (errors, stats)."""
    errors: list[str] = []
    stats = {
        "proofs_on_disk": 0,
        "manifest_entries": 0,
        "unbound_proofs": 0,
        "orphan_crates": 0,
        "symbols_checked": 0,
        "constants_checked": 0,
    }

    if not manifest_path.is_file():
        return ([f"manifest missing: {manifest_path}"], stats)

    try:
        manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        return ([f"invalid TOML in {manifest_path}: {exc}"], stats)

    ratchet = manifest.get("ratchet", {})
    max_unbound = ratchet.get("max_unbound_proofs")
    max_orphans = ratchet.get("max_orphan_crates")
    if not isinstance(max_unbound, int) or isinstance(max_unbound, bool) or max_unbound < 0:
        errors.append("ratchet.max_unbound_proofs must be a non-negative integer")
    if not isinstance(max_orphans, int) or isinstance(max_orphans, bool) or max_orphans < 0:
        errors.append("ratchet.max_orphan_crates must be a non-negative integer")

    entries = manifest.get("entry", [])
    if not isinstance(entries, list):
        return (["[[entry]] must be a list of tables"], stats)
    entries = list(entries)

    if manifest_path.resolve() == (repo_root / "formal" / "proof-manifest.toml").resolve():
        for extra_path in discover_colocated_manifests(repo_root):
            try:
                extra = tomllib.loads(extra_path.read_text(encoding="utf-8"))
            except tomllib.TOMLDecodeError as exc:
                errors.append(f"invalid TOML in {extra_path}: {exc}")
                continue
            extra_entries = extra.get("entry", [])
            if not isinstance(extra_entries, list):
                errors.append(f"{extra_path}: [[entry]] must be a list of tables")
                continue
            entries.extend(extra_entries)

    on_disk = discover_proof_files(repo_root)
    on_disk_set = set(on_disk)
    stats["proofs_on_disk"] = len(on_disk)
    stats["manifest_entries"] = len(entries)

    seen_proofs: set[str] = set()
    target_text_cache: dict[Path, str] = {}
    const_cache: dict[Path, dict[str, list[int]]] = {}

    def get_target_clean(p: Path) -> str:
        if p not in target_text_cache:
            raw = p.read_text(encoding="utf-8", errors="replace")
            target_text_cache[p] = strip_rust_comments(raw)
        return target_text_cache[p]

    def get_consts(p: Path) -> dict[str, list[int]]:
        if p not in const_cache:
            const_cache[p] = extract_consts(p)
        return const_cache[p]

    unbound_count = 0
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"entry[{idx}] must be a table")
            continue
        proof_rel = entry.get("proof")
        if not isinstance(proof_rel, str) or not proof_rel:
            errors.append(f"entry[{idx}].proof must be a non-empty string")
            continue
        if proof_rel in seen_proofs:
            errors.append(f"duplicate manifest entry for proof: {proof_rel}")
            continue
        seen_proofs.add(proof_rel)

        proof_path = repo_root / proof_rel
        if not proof_path.is_file():
            errors.append(f"stale manifest entry (proof file missing): {proof_rel}")
            continue

        binding = entry.get("binding")
        if binding not in VALID_BINDINGS:
            errors.append(
                f"{proof_rel}: invalid binding {binding!r} (expected one of {sorted(VALID_BINDINGS)})"
            )

        targets = entry.get("targets", [])
        if not isinstance(targets, list) or not all(isinstance(t, str) for t in targets):
            errors.append(f"{proof_rel}: targets must be a list of file path strings")
            continue

        symbols = entry.get("symbols", [])
        if not isinstance(symbols, list) or not all(isinstance(s, str) for s in symbols):
            errors.append(f"{proof_rel}: symbols must be a list of identifier strings")
            continue

        constants = entry.get("constants", {})
        if not isinstance(constants, dict):
            errors.append(f"{proof_rel}: constants must be a table of NAME = integer")
            continue

        target_paths: list[Path] = []
        for t in targets:
            tp = repo_root / t
            if not tp.is_file():
                errors.append(f"{proof_rel}: target file missing: {t}")
            else:
                target_paths.append(tp)

        if len(targets) == 0:
            unbound_count += 1
            if binding != "model-bound":
                errors.append(f"{proof_rel}: unbound entry with empty targets must be model-bound")
            continue

        # Check Rust symbol definitions in declared targets.
        cleaned_targets = [get_target_clean(tp) for tp in target_paths]
        for sym in symbols:
            stats["symbols_checked"] += 1
            if not any(has_rust_symbol(ct, sym) for ct in cleaned_targets):
                errors.append(
                    f"{proof_rel}: symbol '{sym}' not defined as a Rust item in targets {targets}"
                )

        # Check mirrored integer constants in BOTH proof file and target file(s).
        proof_consts = get_consts(proof_path)
        target_consts_list = [get_consts(tp) for tp in target_paths]
        for cname, expected in constants.items():
            stats["constants_checked"] += 1
            if not isinstance(expected, int) or isinstance(expected, bool):
                errors.append(
                    f"{proof_rel}: constant '{cname}' expected value must be an integer, got {expected!r}"
                )
                continue
            pvals = proof_consts.get(cname)
            if pvals is None:
                errors.append(
                    f"{proof_rel}: mirrored constant '{cname}' not found in proof file"
                )
            elif expected not in pvals:
                errors.append(
                    f"{proof_rel}: constant '{cname}' drift in proof file: expected {expected}, found {pvals}"
                )

            found_matching_target = False
            mismatched_target_vals: list[int] = []
            for tc in target_consts_list:
                tvals = tc.get(cname)
                if tvals is None:
                    continue
                if expected in tvals:
                    found_matching_target = True
                    break
                mismatched_target_vals.extend(tvals)
            if not found_matching_target:
                if mismatched_target_vals:
                    errors.append(
                        f"{proof_rel}: constant '{cname}' drift in targets {targets}: "
                        f"expected {expected}, found {mismatched_target_vals}"
                    )
                else:
                    errors.append(
                        f"{proof_rel}: mirrored constant '{cname}' not found in targets {targets}"
                    )

    uncovered = sorted(on_disk_set - seen_proofs)
    for rel in uncovered:
        errors.append(f"uncovered proof file (missing from manifest): {rel}")

    stats["unbound_proofs"] = unbound_count
    if isinstance(max_unbound, int) and not isinstance(max_unbound, bool) and unbound_count > max_unbound:
        errors.append(
            f"unbound proof count {unbound_count} exceeds ratchet.max_unbound_proofs ({max_unbound})"
        )

    orphans = discover_orphan_crates(repo_root)
    stats["orphan_crates"] = len(orphans)
    if isinstance(max_orphans, int) and not isinstance(max_orphans, bool) and len(orphans) > max_orphans:
        errors.append(
            f"orphan crate count {len(orphans)} exceeds ratchet.max_orphan_crates ({max_orphans}): {orphans}"
        )

    return errors, stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check proof-to-code manifest and drift.")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory.",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Path to proof-manifest.toml (default: <repo-root>/formal/proof-manifest.toml).",
    )
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()
    manifest_path = (args.manifest or (repo_root / "formal" / "proof-manifest.toml")).resolve()

    errors, stats = check_manifest(repo_root, manifest_path)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(
            f"proof-drift: FAILED ({len(errors)} error(s), "
            f"proofs={stats['proofs_on_disk']}, entries={stats['manifest_entries']}, "
            f"unbound={stats['unbound_proofs']}, orphans={stats['orphan_crates']})",
            file=sys.stderr,
        )
        return 1

    print(
        f"proof-drift: OK (proofs={stats['proofs_on_disk']}, "
        f"entries={stats['manifest_entries']}, symbols={stats['symbols_checked']}, "
        f"constants={stats['constants_checked']}, unbound={stats['unbound_proofs']}, "
        f"orphans={stats['orphan_crates']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
