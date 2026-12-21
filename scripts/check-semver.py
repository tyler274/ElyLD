#!/usr/bin/env python3
"""Validate SemVer 2.0.0 format, release tag parity, and monotonic progression.

Uses only the Python standard library so CI and offline environments need no
extra packages. Supports both explicit `version = "X.Y.Z"` and workspace
inherited `version = { workspace = true }` Cargo manifests.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tomllib
from pathlib import Path

SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)


def parse_semver(raw: str) -> tuple[int, int, int, tuple[str, ...]]:
    """Parse a SemVer 2.0.0 string into a comparable key tuple."""
    match = SEMVER_RE.fullmatch(raw.strip())
    if not match:
        raise ValueError(f"invalid SemVer 2.0.0 string: {raw!r}")
    major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))
    pre_raw = match.group(4)
    pre = tuple(pre_raw.split(".")) if pre_raw else ()
    return major, minor, patch, pre


def compare_semver(a: str, b: str) -> int:
    """Compare two SemVer 2.0.0 strings per SemVer §11 (-1, 0, +1)."""
    ma, na, pa, prea = parse_semver(a)
    mb, nb, pb, preb = parse_semver(b)
    if (ma, na, pa) != (mb, nb, pb):
        return -1 if (ma, na, pa) < (mb, nb, pb) else 1
    if not prea and not preb:
        return 0
    if not prea:
        return 1
    if not preb:
        return -1
    for ia, ib in zip(prea, preb):
        if ia == ib:
            continue
        na_dig, nb_dig = ia.isdigit(), ib.isdigit()
        if na_dig and nb_dig:
            return -1 if int(ia) < int(ib) else 1
        if na_dig != nb_dig:
            return -1 if na_dig else 1
        return -1 if ia < ib else 1
    if len(prea) == len(preb):
        return 0
    return -1 if len(prea) < len(preb) else 1


def read_manifest_version(manifest_path: Path, workspace_root: Path | None = None) -> str:
    """Read package version from `manifest_path`, resolving workspace inheritance."""
    data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    pkg = data.get("package", {})
    ver = pkg.get("version")
    if isinstance(ver, str):
        return ver
    if isinstance(ver, dict) and ver.get("workspace") is True:
        ws_path = (workspace_root / "Cargo.toml") if workspace_root else None
        if ws_path is None:
            for parent in manifest_path.resolve().parents:
                cand = parent / "Cargo.toml"
                if cand.is_file():
                    ws_data = tomllib.loads(cand.read_text(encoding="utf-8"))
                    ws_ver = ws_data.get("workspace", {}).get("package", {}).get("version")
                    if isinstance(ws_ver, str):
                        return ws_ver
        elif ws_path.is_file():
            ws_data = tomllib.loads(ws_path.read_text(encoding="utf-8"))
            ws_ver = ws_data.get("workspace", {}).get("package", {}).get("version")
            if isinstance(ws_ver, str):
                return ws_ver
    raise ValueError(f"could not resolve package.version from {manifest_path}")


def latest_git_semver_tag(repo_dir: Path, tag_prefix: str) -> str | None:
    """Return the highest SemVer version found in git tags starting with `tag_prefix`."""
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo_dir), "tag", "--list", f"{tag_prefix}*"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    best: str | None = None
    for line in out.splitlines():
        tag = line.strip()
        if not tag.startswith(tag_prefix):
            continue
        ver = tag[len(tag_prefix) :]
        try:
            parse_semver(ver)
        except ValueError:
            continue
        if best is None or compare_semver(ver, best) > 0:
            best = ver
    return best


def run_self_test() -> int:
    """Offline self-test covering SemVer 2.0.0 parsing and ordering rules."""
    assert parse_semver("1.0.0") == (1, 0, 0, ())
    assert parse_semver("3.7.2-alpha.1+build.42") == (3, 7, 2, ("alpha", "1"))
    for bad in ("01.2.3", "1.02.3", "1.2", "v1.2.3", "1.2.3-", "1.2.3+"):
        try:
            parse_semver(bad)
        except ValueError:
            continue
        raise AssertionError(f"expected rejection for invalid SemVer {bad!r}")
    assert compare_semver("1.0.0-alpha.1", "1.0.0-alpha.beta") == -1
    assert compare_semver("1.0.0-alpha.1", "1.0.0") == -1
    assert compare_semver("1.0.0", "1.0.0") == 0
    assert compare_semver("2.0.0", "1.99.99") == 1
    assert compare_semver("1.0.0+a", "1.0.0+b") == 0
    print("check-semver self-test: ok")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, help="Path to Cargo.toml")
    parser.add_argument("--workspace-root", type=Path, default=None)
    parser.add_argument("--tag", type=str, default=None, help="Release tag to match (e.g. v1.0.0)")
    parser.add_argument("--tag-prefix", type=str, default="v")
    parser.add_argument("--base-tag", type=str, default=None, help="Explicit prior SemVer tag")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()
    if not args.manifest:
        parser.error("--manifest is required unless --self-test is given")

    version = read_manifest_version(args.manifest, args.workspace_root)
    parse_semver(version)

    if args.tag:
        expected_tag = f"{args.tag_prefix}{version}"
        if args.tag != expected_tag:
            print(
                f"error: release tag {args.tag!r} does not match manifest version {expected_tag!r}",
                file=sys.stderr,
            )
            return 1

    prior = None
    if args.base_tag:
        prior = args.base_tag.removeprefix(args.tag_prefix)
        parse_semver(prior)
    else:
        prior = latest_git_semver_tag(args.manifest.resolve().parent, args.tag_prefix)

    if prior is not None:
        cmp = compare_semver(version, prior)
        if cmp < 0:
            print(
                f"error: manifest version {version} regresses below prior tag {args.tag_prefix}{prior}",
                file=sys.stderr,
            )
            return 1
        print(f"check-semver: ok ({version} >= prior {args.tag_prefix}{prior})")
    else:
        print(f"check-semver: ok ({version}; no prior SemVer tag found)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
