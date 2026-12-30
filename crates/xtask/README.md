# `xtask`

Pure-Rust, zero-dependency, `#![forbid(unsafe_code)]` workspace task runner for `ElyLD` (`publish = false`).

## Subcommands

- `cargo run -p xtask -- proofs verify [--verus] [--lean] [--kani] [--loom] [--miri]`
  Runs dual-mode proof-manifest validation (`formal/proof-manifest.toml` plus every `crates/**/proofs/manifest.toml`), checks mirrored symbol definitions and integer constants, enforces `formal/proof-ratchet.json`, and optionally invokes the requested verification tools.
- `cargo run -p xtask -- check`
  Runs `proofs verify` plus `scripts/tcb-unsafe-audit.sh`.
- `cargo run -p xtask -- hooks install [--dry-run] [--force]`
  Installs a minimal `.git/hooks/pre-commit` invoking `cargo run -p xtask -- check` (refuses to overwrite an existing non-xtask hook without `--force`).

## Notes

- Excludes `crates/xtask/` from proof-ratchet pattern scanning so unit-test fixtures inside `xtask` cannot skew repository counts.
- Supports both legacy `formal/{verus,lean}/` and colocated `crates/**/proofs/{verus,lean}/` layouts during migration.
