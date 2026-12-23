---
name: elysia-formal-concurrency
description: Mandatory 4-tool formal verification and concurrency decision matrix for Elysia and Elysian Realm (Loom, Verus, Kani, Lean 4). Use whenever writing, reviewing, or auditing code that uses Atomic*, Ordering::*, lock-free queues/rings, IRQ-to-waker bridges, concurrent refcounts, pin-vs-reclaim, GC races, unbounded inductive invariants, or mechanized math certificates.
---

# Elysia Formal Verification & Concurrency Guide (`DAB-759`)

Every non-trivial invariant and concurrent protocol across the Elysian Realm OS
stack uses the right formal tool for its property class. Do not substitute a
bounded sequential checker for a concurrency or unbounded-induction proof.

## 1. Mandatory 4-Tool Decision Matrix

| Tool | Property Class | Required When | Forbidden Substitution |
| --- | --- | --- | --- |
| **Loom** (`loom = "0.7"`) | Weak-memory concurrency & interleaving races | New or modified `Atomic*`, `Ordering::*`, lock-free rings/queues, IRQ-to-waker bridges, concurrent refcounts, pin-vs-reclaim, GC vs insert races | Do **not** rely on Kani alone (Kani models atomics sequentially) or normal `cargo test` |
| **Verus** (`formal/verus/`) | Unbounded `forall N` inductive & tokenized concurrent invariants | State-machine invariants over arbitrary capacities, buffer sizes, CPU masks, page-pool conservation, DMA-BUF refcounts, or protocol safety across all `N` | Do **not** replace an unbounded invariant with a single fixed-`N` unit test |
| **Kani** (`0.68.0`, zero `kani::assume`) | Bounded bit-exact Rust implementation safety | Arithmetic overflow, alignment, bounds checking, parser/codec safety, fail-closed error paths, and non-vacuous witness/falsification checks on concrete Rust code | Do **not** add `kani::assume` to silence failing paths; fix the precondition or model |
| **Lean 4** (`4.35.0` + `leanexport` NDJSON `3.1.0`) | Deep math, ATG geometry, and zero-trust proof refereeing | Mathematical theorems (CAT(0), MDS cut-rank, submodularity, deadlock DAGs) and independent challenge-vs-solution NDJSON `3.1.0` refereeing (`crates/elysian-proof-referee`) | Do **not** allow `sorry`, `admit`, custom `axiom`, `unsafe`, `implemented_by`, or `extern` |

Note: **Miri** (`-Zmiri-tree-borrows -Zmiri-strict-provenance`, **with leak
detection ON** - never pass `-Zmiri-ignore-leaks`) complements all four tools by
catching UB, aliasing violations, strict-provenance bugs, and memory leaks on
every unit test suite.

## 2. Exact Local Verification Commands

### Loom (exhaustive weak-memory preemption exploration)

```sh
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 \
  cargo test --target x86_64-unknown-linux-gnu --release -p <crate> --lib loom_tests
```

Rules for Loom integration:
- Declare `[target.'cfg(loom)'.dev-dependencies]` with `loom = "0.7"` (and
  `unexpected_cfgs = { level = "warn", check-cfg = ['cfg(loom)', 'cfg(kani)'] }`).
- Swap `core::sync::atomic` for `loom::sync::atomic` inside production modules
  via a tiny `#[cfg(loom)]` / `#[cfg(not(loom))]` import shim so Loom checks the
  **actual production code**, not a disconnected copy.
- Keep thread counts (2-3) and loop bounds small (2-4 ops) so state-space
  exploration stays fast and deterministic under `LOOM_MAX_PREEMPTIONS=2`.

### Verus (unbounded SMT proofs)

```sh
# Uses cached ~/.cache/elysia-verus/0.2026.12.13.c2ee748/verus-x86-linux/verus
./scripts/run-verus.sh
```

### Kani (bounded bit-exact proofs, zero `kani::assume`)

```sh
cargo-kani kani -p <crate> -j --solver cadical --output-format terse
```

### Lean 4 & NDJSON `3.1.0` export

```sh
./scripts/check-lean.sh --require-lean --check-links --json
# With lean4 >= 4.35.0:
./scripts/check-lean.sh --require-lean --check-links --export-ndjson /tmp/lean-ndjson --json
```

Warning: never pass `--version` to `leanexport`; it ignores the flag and
attempts to export the empty environment / stdin.

## 3. Verifier Blocking Rule

During independent PR audit, missing **Loom** tests on any PR that adds or
modifies `Atomic*`, `Ordering::*`, lock-free queues/rings, IRQ-to-waker bridges,
or concurrent multi-actor state (refcounts, pin-vs-reclaim, GC vs insert) is a
**BLOCKING** audit finding unless explicitly waived in `## Unverified` with
`[followup-required: DAB-NNN]`.

Ratchet rule: `verus_proof_fns` and `loom_tests` counts in
`formal/proof-ratchet.json` must grow monotonically alongside `kani` and `miri`.

- **Co-Location & Drift Gate (`DAB-772`)**: All kernel, bootloader, linker, and allocator specs and proofs MUST live in the owning repository alongside the code and be registered in `formal/proof-manifest.toml` (`python3 scripts/check-proof-drift.py`); never add kernel-domain proof crates to `elysian-realm`.
