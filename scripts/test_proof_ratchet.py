#!/usr/bin/env python3
"""Unit tests for ElyLD scripts/proof-ratchet.py (DAB-1276)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("elyld_proof_ratchet", ROOT / "scripts" / "proof-ratchet.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class ElyldProofRatchetTests(unittest.TestCase):
    def test_repo_ratchet_passes(self) -> None:
        self.assertEqual(MOD.main(["--root", str(ROOT)]), 0)

    def test_detects_regression_and_escape(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vdir = root / "formal" / "verus"
            vdir.mkdir(parents=True)
            (vdir / "sample.rs").write_text("proof fn p() { assume(true); }\n", encoding="utf-8")
            counts = MOD.scan_repo(root)
            ratchet = {
                "verus_proof_fns": 2,
                "kani_harnesses": 1,
                "loom_tests": 0,
                "max_verus_escapes": 0,
                "max_kani_assumes": 0,
            }
            errs = MOD.check_ratchet(counts, ratchet)
            self.assertTrue(any("verus_proof_fns regressed" in e for e in errs))
            self.assertTrue(any("kani_harnesses regressed" in e for e in errs))
            self.assertTrue(any("verus_escapes exceeded" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
