---
name: elysia-perf-profiling
description: Differential Linux-vs-Elysia performance benchmarking (elysian-perf-bench), RT latency and fault-policy profiling (elysian-rt-bench), and AMD Zen 5 PMU/IBS workflows.
---

# Elysia Performance Profiling & Regression Ratchet

## 1. Differential Microbenchmark Suite

Compare reference Linux vs **Elysia** on boot time, syscall latency, pipe context switches, `fork`/`exec`, `mmap`/pagefaults, `tmpfs` throughput, `fsync`, `cyclictest` percentiles (`p50`/`p99`/`p999`), and `segv_checkpoint`:

```sh
nix run .#elysian-perf-bench -- --diff --kernel /path/to/elysia --archive-always
nix run .#elysian-perf-bench -- --diff-reports /tmp/base/perf-report.json /tmp/cand/perf-report.json
```

Fail closed on guest syscall errors, missing metrics, or regressions beyond the configured ratchet tolerance.

## 2. RT Jitter & Fault-Policy Probes

```sh
nix run .#elysian-rt-bench -- --kernel /path/to/elysia --require-pi --require-deadline
nix run .#elysian-rt-bench -- --kernel /path/to/elysia --segv-recovery --cpu-features --fault-policy
```

Distinguish virtualized Firecracker/QEMU measurements from bare-metal Zen 5 (`Cyrene`), ThinkPad P16 Gen 2 (`21FA002TUS`), and Surface Pro 11 (`X1E80100`) runs explicitly in PR reports.
