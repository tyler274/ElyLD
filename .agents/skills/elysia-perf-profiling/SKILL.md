---
name: elysia-perf-profiling
description: Differential Linux-vs-Elysia performance benchmarking (elysian-perf-bench), RT latency and fault-policy profiling (elysian-rt-bench), and AMD Zen 5 PMU/IBS workflows.
---

# Elysia Performance Profiling & Regression Ratchet

## 1. Differential Microbenchmark Suite

Compare reference Linux vs **Elysia** on boot time, syscall latency, pipe context switches, `fork`/`exec`, `mmap`/pagefaults, `tmpfs` throughput, `fsync`, `cyclictest` percentiles (`p50`/`p99`/`p999`), and `segv_checkpoint`:

```sh
nix run .#elysian-perf-bench -- --diff --kernel /path/to/elysia --archive-always
nix run .#elysian-perf-bench -- --diff-reports /agents/elysian/host/tmp/base/perf-report.json /agents/elysian/host/tmp/cand/perf-report.json
```

Fail closed on guest syscall errors, missing metrics, or regressions beyond the configured ratchet tolerance.

## 2. RT Jitter & Fault-Policy Probes

```sh
nix run .#elysian-rt-bench -- --kernel /path/to/elysia --require-pi --require-deadline
nix run .#elysian-rt-bench -- --kernel /path/to/elysia --segv-recovery --cpu-features --fault-policy
```

Distinguish virtualized Firecracker/QEMU measurements from bare-metal Zen 5 (`Cyrene`), ThinkPad P16 Gen 2 (`21FA002TUS`), and Surface Pro 11 (`X1E80100`) runs explicitly in PR reports.

## 3. Security-Invariant Preservation Gate for Performance Work

Every performance PR across the Elysian Realm OS stack must include an explicit **Security-Invariant Preservation Audit** section in both the PR body and the verifier's report. Missing or unverified items are a **BLOCKING** audit finding.

Checklist (verify every applicable item on exact PR `HEAD`):

- [ ] **(a) Check, bounds, canary, and zeroization equivalence:** Zero skipped, reordered, or weakened bounds checks, integer-overflow guards, authorization checks, stack/heap canaries, quarantine rules, or zeroization paths.
- [ ] **(b) Atomic memory-ordering and Loom DPOR proof:** Every added or modified atomic load/store/CAS on a concurrent fast path has an explicit happens-before proof and passes Loom DPOR (`LOOM_MAX_PREEMPTIONS=2`, see `elysia-formal-concurrency`) so concurrent readers never observe partially initialized or stale state.
- [ ] **(c) Bounded caches and persistent handle pools:** Every new cache or persistent handle pool documents and enforces bounded memory, eviction or growth caps, invalidation on free/destroy, and ABA/generation safety (zero `CWE-400` pool starvation or stale-handle reuse).
- [ ] **(d) Complete overwrite or zeroization for in-place buffer reuse:** Every reused buffer, pooled slot, or page frame is either completely overwritten before exposure or explicitly zeroized on release/drop (zero cross-tenant `CWE-200` data leak).
- [ ] **(e) Purple-team targeted audit of new fast paths:** Newly introduced fast paths, tile/offset calculations, and pool-allocation fallbacks are exercised by adversarial negative-input tests inside authorized local sandboxes (see `elysia-kernel-redteam`).

## 4. Wave Cadence (Quad-Pillar Rule)

Under the mandatory **Quad-Pillar Wave Composition Rule** (`elysian-swarm-driver/SKILL.md`, Section 5), every wave schedules an **independent performance profiling and optimization track** alongside its feature/backlog, dedicated purple-team audit, and docs/benchmarks/READMEs/book sync (`DAB-586`) tracks:

- Produce real measured **before/after** benchmarks on representative workloads (record exact commands, metrics, and hardware vs virtualized execution context).
- **Author-vs-auditor separation of duties:** Independent perf agents perform baseline profiling and pre-merge PR perf sweeps; optimization authors must not self-certify their own benchmark gains or security-invariant preservation audit.
- Gate every optimization on the Section 3 **Security-Invariant Preservation Gate for Performance Work** and the 4-tool formal proof suite (Verus with standalone **`fn main() {}`** verified without `--crate-type=lib`, drop-in **`formal/proof-manifest.d/*.toml`**, `unbound=0`, reported strictly as **`N verified (0 errors)`**; Loom DPOR; Kani with zero `kani::assume`; and Miri Tree Borrows with leak detection enabled).
- Coordinate with the wave's independent purple-team audit track (`elysia-kernel-redteam`) so newly introduced fast paths receive targeted negative-input and concurrency verification while keeping file scopes disjoint.
