---
name: elysia-formal-concurrency
description: Mandatory 5-tool formal verification and concurrency decision matrix for Elysia and Elysian Realm (Verus, Loom, Kani, Miri, Lean 4). Use whenever writing, reviewing, or auditing code that uses Atomic*, Ordering::*, lock-free queues/rings, drivers, IRQ-to-waker bridges, network/storage protocols, syscalls, parsers, concurrent refcounts, pin-vs-reclaim, GC races, security invariants, unbounded inductive invariants, or mechanized math certificates.
---

# Elysia Formal Verification & Concurrency Guide (`DAB-759`)

Every non-trivial invariant and concurrent protocol across the Elysian Realm OS
stack uses the right formal tool for its property class. Do not substitute a
bounded sequential checker for a concurrency or unbounded-induction proof.

## 1. Mandatory 5-Tool Decision Matrix

| Tool | Property Class | Required When | Forbidden Substitution |
| --- | --- | --- | --- |
| **Verus** (`formal/verus/`) | Unbounded `forall N` inductive & tokenized concurrent invariants | State-machine invariants over arbitrary capacities, buffer sizes, CPU masks, page-pool conservation, DMA-BUF refcounts, firewall/privilege rules, or protocol safety across all `N` | Do **not** replace an unbounded invariant with a single fixed-`N` unit test |
| **Loom** (`loom = "0.7"`) | Weak-memory concurrency & interleaving races | New or modified `Atomic*`, `Ordering::*`, lock-free rings/queues, IRQ-to-waker bridges, concurrent refcounts, pin-vs-reclaim, GC vs insert races | Do **not** rely on Kani alone (Kani models atomics sequentially) or normal `cargo test` |
| **Kani** (`0.68.0`, zero `kani::assume`) | Bounded bit-exact Rust implementation safety | Arithmetic overflow, alignment, bounds checking, parser/codec/syscall validation, fail-closed error paths, and non-vacuous witness/falsification checks on concrete Rust code | Do **not** add `kani::assume` to silence failing paths; fix the precondition or model |
| **Miri** (`-Zmiri-tree-borrows -Zmiri-strict-provenance`) | Runtime UB, aliasing, strict provenance & leak detection | Every host-testable library crate covering concurrency, drivers/IRQ-waker logic, network/storage protocols, syscalls, parsers, or security invariants (**leak detection ON**) | Do **not** pass `-Zmiri-ignore-leaks` or skip Miri on pure-safe extracted contracts |
| **Lean 4** (`4.35.0` + `leanexport` NDJSON `3.1.0`) | Deep math, state-transition theorems, ATG geometry & zero-trust proof refereeing | Mathematical theorems (CAT(0), MDS cut-rank, submodularity, deadlock DAGs), monotonic liveness/reap/ABA-freedom transitions, and independent challenge-vs-solution NDJSON `3.1.0` refereeing (`crates/elysian-proof-referee`) | Do **not** allow `sorry`, `admit`, custom `axiom`, `unsafe`, `implemented_by`, or `extern` |

Never leave new `Atomic*` or state-machine code solely inside non-host-testable
`crates/kernel/` modules to evade Loom, Kani, or Miri. Extract the pure-safe
contract into a `#![no_std]`/`#![forbid(unsafe_code)]` library crate (e.g.
`crates/net/net-sockopt`, `crates/core/*`) and call it directly from
`crates/kernel/` so all five tools verify the actual production code.

### Colocated Subsystem + Proofs Convention

Prefer colocating each self-contained subsystem crate with its formal proofs and
manifest alongside existing top-level `formal/` artifacts:

```text
crates/<domain>/<crate>/
  src/
    lib.rs
    kani_proofs.rs
    loom_tests.rs
  formal/
    verus/*.rs
    lean/*.lean
    proof-manifest.toml
```

Existing top-level `formal/{verus/*.rs,lean/*.lean,proof-manifest.d/*.toml}`
remains supported during incremental migration; proof runners discover both
layouts and preserve `unbound=0`.

## 2. Exact Local Verification Commands

### Loom (exhaustive weak-memory preemption exploration)

```sh
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 \
  cargo test --target x86_64-unknown-linux-gnu --release -p <crate> --lib loom_tests
```

Rules for Loom integration:
- Declare `[target."cfg(loom)".dev-dependencies]` with `loom = "0.7"` (and
  `unexpected_cfgs = { level = "warn", check-cfg = ["cfg(loom)", "cfg(kani)"] }`).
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

### Miri (Tree Borrows + strict provenance, leak detection ON)

```sh
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
  cargo +nightly miri test -p <crate>
```

Never pass `-Zmiri-ignore-leaks`.

### Lean 4 & NDJSON `3.1.0` export

```sh
./scripts/check-lean.sh --require-lean --check-links --json
# With lean4 >= 4.35.0:
./scripts/check-lean.sh --require-lean --check-links --export-ndjson /agents/elysian/host/tmp/lean-ndjson --json
```

Warning: never pass `--version` to `leanexport`; it ignores the flag and
attempts to export the empty environment / stdin.

### Rust-First Tooling & Zero Missing-Tool Skips

- **Rust-First Tooling & Scripts:** All new CI guards, ratchets,
  build/verification helpers, and repository tooling **MUST** be written in
  pure-safe Rust (`#![forbid(unsafe_code)]`, e.g. `elysia-xtask` / workspace
  tooling crates) rather than new Bash, Python, or `awk` scripts. Port legacy
  scripts incrementally into Rust `xtask` subcommands, keeping thin
  compatibility shims only until CI callers migrate.
- **Zero Missing-Tool Skips:** Never skip `lean`, `verus`, `jq`, or
  `proof-ratchet` because of a bare subshell `PATH`. Use the installed
  `elysian-dev-env` formal toolchain (`lean4`, `jq`, `jaq`, `z3`) or invoke
  `nix develop` / `nix shell` so every applicable check executes locally.

## 3. Verifier Blocking Rule (5-Tool Gate)

All **five verification tools (Verus, Loom, Kani, Miri, Lean 4)** are a
**BLOCKING** PR and independent verifier gate whenever a PR touches atomics,
concurrency, drivers/IRQ-to-waker bridges, network/storage protocols, syscalls,
parsers, or security invariants (including privilege/capability checks and
firewall rules).

- Missing any applicable tool among **Verus, Loom, Kani, Miri, Lean 4** is a
  **BLOCKING** audit finding unless explicitly waived in `## Unverified` with
  `[followup-required: DAB-NNN]` referencing a distinct open Linear ticket.
- Leaving new `Atomic*` or state-machine code solely inside non-host-testable
  `crates/kernel/` modules to evade Loom, Kani, or Miri is a **BLOCKING**
  finding; extract the pure-safe contract into a `#![no_std]` /
  `#![forbid(unsafe_code)]` library crate so all five tools verify production
  code.
- Both PR `## Verification` and independent verifier sign-offs must record
  executed pass counts for every applicable tool (Verus strictly as
  `N verified (0 errors)`).

Ratchet rule: `verus_proof_fns` and `loom_tests` counts in
`formal/proof-ratchet.json` must grow monotonically alongside `kani`, `miri`,
and `lean`.

## 4. Performance Fast-Path Cross-Reference

Whenever an atomic load/store, lock-free latch, cache, or persistent pool is
added or relaxed to speed up a hot path, also satisfy the mandatory
**Security-Invariant Preservation Gate for Performance Work** in
`elysia-perf-profiling/SKILL.md` (Section 3): guard equivalence, happens-before
plus Loom DPOR proof, bounded cache/pool eviction and ABA safety, full
overwrite/zeroization on buffer reuse, and targeted purple-team testing.

## 5. Faulty & Malicious Hardware Threat Model & Safety-Critical Safeguards

Whenever verifying drivers, DMA rings, IRQ-to-waker bridges, IOMMU domains, or
firmware/bus parsers (PCIe, USB, Thunderbolt, NVMe, GPU), satisfy the mandatory
DO-178C/ISO-26262-grade checklist in `linux-driver-porting-elysia/SKILL.md`
(Section 3):

- **(a)** Copy-once DMA bounce/descriptor snapshots (no double-fetch TOCTOU
  `CWE-367`; model concurrent device mutation in Loom where applicable).
- **(b)** Bounded MMIO polling rejecting `0xFFFF_FFFF` /
  `0xFFFF_FFFF_FFFF_FFFF` bus-fault/hot-unplug reads (prove termination in
  Verus/Kani).
- **(c)** Strict default-deny IOMMU/DMA-window and BAR/ECAM/ACPI/FDT
  overlap/overflow validation (Verus `forall N` disjointness + zero-`kani::assume`
  overflow proofs).
- **(d)** IRQ storm rate-limiting and MCE/ECC poison-page quarantine invariants
  (monotonic quarantine state, never re-allocated).
- **(e)** Full 5-tool formal verification (Verus, Loom DPOR, Kani zero
  `kani::assume`, Miri Tree Borrows with leak detection ON, and Lean 4 for
  transition/math theorems).
