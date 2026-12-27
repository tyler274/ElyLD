---
name: elysia-upstream-watch
description: Clean-room multi-upstream advisory and metadata ingestion, deterministic 4-way classification, and formal regression-proof generation across linux, bcachefs, openzfs, freebsd, openbsd, and ecosystem.
---

# Elysia Multi-Upstream Advisory Watchdog

Workflow for tracking upstream OS, filesystem, and ecosystem advisories using
**public metadata and advisories only** (`crates/elysian-upstream-watch` in
`elysian-realm`), turning relevant findings into clean-room fixes, regression
tests, and formal proofs.

## 1. Strict License & Clean-Room Boundary

- Ingest **public advisory metadata only** (CVE/GHSA/SA/announce identifiers,
  affected subsystem tags, severity, CWE class, published/fixed version ranges,
  and summary text).
- **Never copy GPL-2.0 (`linux`, `bcachefs`, `bcachefs-tools`), CDDL (`openzfs`),
  or non-permissive source code or patches** into `MIT OR Apache-2.0` crates.
- Implement every mitigation and regression proof strictly from first-principles
  behavioral specifications and Elysia's own types.

## 2. Watched Upstream Families

Track all six upstream families declaratively via `upstream-sources.toml` and
map subsystem tags to owned crates via `upstream-subsystem-map.toml`:

1. **`linux`**: kernel CVEs, subsystem advisories, memory/uaccess/VFS/scheduler/net fixes.
2. **`bcachefs`**: on-disk metadata, journal replay, allocator, and fsck advisories.
3. **`openzfs`**: pool/vdev/DMU/ZAP/RAIDZ/dnode/ARC corruption and import-safety advisories.
4. **`freebsd`**: security advisories (`FreeBSD-SA-*`), capsicum/jail/VM/network notes.
5. **`openbsd`**: errata, `pledge`/`unveil`/`pinsyscalls`, allocator, and crypto advisories.
6. **`ecosystem`**: `RUSTSEC-*`, `crates.io` dependency advisories, toolchain/linker/bootloader notes.

## 3. Deterministic 4-Way Classification

Every ingested advisory maps deterministically to exactly one class:

| Classification | Meaning | Required Follow-Up |
| --- | --- | --- |
| `MEMORY_SAFETY_PREVENTED` | Class ruled out structurally by safe Rust, bounds checks, and `#![forbid(unsafe_code)]` (for example, raw UAF or unbounded stack/buffer copy) | Record in `upstream-cve-ratchet.json` with crate/proof evidence; verify no `unsafe` escape exists on the mapped path |
| `LOGIC_OR_CONCURRENCY_RELEVANT` | Can still affect safe Rust (integer overflow, state-machine bypass, parser confusion, TOCTOU/double-fetch, lock/ordering race, DoS, infoleak) | Open idempotent Linear/Irontomb ticket; add clean-room fix + adversarial test + 4-tool proof |
| `PERF_OPTIMIZATION_CANDIDATE` | Non-security algorithmic, lock-contention, batching, or allocation improvement | Route to an independent perf agent under `elysia-perf-profiling` Section 3 |
| `NOT_APPLICABLE` | Subsystem, architecture, or feature absent from the ElyOS stack | Record rationale in `upstream-cve-ratchet.json` so re-ingestion stays idempotent |

When applicability is uncertain, fail closed toward `LOGIC_OR_CONCURRENCY_RELEVANT`
until an owner verifies the mapped crate.

## 4. Formal Regression-Proof Generation

For every `LOGIC_OR_CONCURRENCY_RELEVANT` item:

1. Generate an idempotent tracking ticket (`DAB-NNN` or Irontomb item) and
   a proof skeleton under:
   - `formal/verus/<slug>_invariants.rs` (standalone **`fn main() {}`**, zero
     `assume`/`admit`/`external_body`; verify **without** `--crate-type=lib`)
   - `formal/proof-manifest.d/<slug>.toml` (drop-in manifest, `binding = "model-bound"`, `unbound=0`)
2. Report Verus results strictly as **`N verified (0 errors)`** plus the
   cumulative repo total (never legacy slash-zero notation).
3. Add a bounded **Kani** harness (`--solver cadical`, zero `kani::assume`).
4. Add a **Loom DPOR** test (`LOOM_MAX_PREEMPTIONS=2 --release`) if any atomic,
   lock, queue, or concurrent latch is touched.
5. Run **Miri** Tree Borrows strict-provenance with leak checking **enabled**.
6. For kernel unit tests in `Elysia`, use dual-target attributes so both
   `aarch64-unknown-none-softfloat` and host `usertest` compile cleanly:
   ```rust
   #[cfg_attr(target_os = "none", elysia_macros::ktest)]
   #[cfg_attr(not(target_os = "none"), test)]
   ```
7. Update the fail-closed `upstream-cve-ratchet.json` only after independent
   auditor sign-off (author != auditor).

## 5. Hygiene & Traceability

- ED25519 SSH-signed commits + DCO 1.1 `Signed-off-by:`.
- Bare `Refs DAB-NNN` lines, 6 canonical PR headings + unchecked `## Author readiness`.
- Zero Unicode em dashes (`U+2014`), zero stale legacy names, zero AI attribution,
  zero secrets, and zero copied GPL/CDDL source code.
