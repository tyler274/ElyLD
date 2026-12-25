# Benchmarks — AMD Ryzen 9 9950X3D (ELF x86_64)

This page compares **ElyLD** against all commonly used Linux ELF linkers across real-world C,
C++20, Rust, and Linux kernel workloads. Every benchmark times only the link step (captured via
`ELYLD_SAVE_DIR` / `ELYLD_SAVE_BASE`) with output written to a `tmpfs` (`/dev/shm`) so disk I/O
does not skew measurements.

## Test System & Linkers

| Component | Version / Spec |
| --- | --- |
| CPU | AMD Ryzen 9 9950X3D (16 cores / 32 threads, Zen 5) |
| RAM | 60 GiB |
| Output filesystem | `tmpfs` (`/dev/shm`, 30 GiB) |
| Compilers | `rustc 1.99.1`, `gcc 16.2.0` |
| **ElyLD** | `1.0.0` (built with `cargo build --release -p elyld`, commit `a75a29a1`) |
| **Upstream Wild** | `28f53deb` (`origin/main`, built with `cargo build --release -p wild-linker`, same `rustc 1.99.1`) |
| **Mold** | `3.0.0` |
| **LLVM LLD** | `23.1.5` |
| **GNU gold** | `1.16` (GNU Binutils `2.46`) |
| **GNU ld (BFD)** | `2.46` |

## Methodology

* Executed with `benchmark-runner bench --config benchmarks/ryzen-9950x3d.toml --tmp /dev/shm/linker-benchmark-out --no-check-system --batch-size 3 --num-batches 4` (12 measured runs per linker per benchmark across interleaved batches after verification and warmup; batch 0 uses `--no-fork` for accurate peak RSS).
* All linkers are invoked with equivalent flags (`--gc-sections` and `-z now` for user-space binaries; zero warnings enforced by `benchmark-runner`).
* White error ticks on bar charts and shaded bands on scaling charts show **99% confidence intervals** around the mean.
* On the four largest debug workloads (`mold-debug`, `mold-debug.strip-debug`, `integration-tests`, `elyld-debug`), `GNU gold` and `GNU ld` take 5–24 seconds per link and are omitted from the bar charts so the fast parallel linkers remain readable; their warmed timings are included in the summary table below (marked with `†`).
* On `linux-vmlinux` (x86_64 kernel `vmlinux` with `arch/x86/kernel/vmlinux.lds`), `Wild`, `Mold`, and `GNU gold` do not support the kernel linker script; only **ElyLD**, **LLVM LLD**, and **GNU ld (BFD)** are compared.

## Summary Table (Wall Time)

Lower is better. Ratios show `<linker> / ElyLD` (> 1.0x means ElyLD is faster).

| Benchmark | Output Size | GNU ld (s) | GNU gold (s) | LLD (s) | Mold (s) | Wild (s) | **ElyLD (s)** | GNU ld / ElyLD | GNU gold / ElyLD | LLD / ElyLD | Mold / ElyLD | Wild / ElyLD |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `mold-debug` (C++20, 816 objs) | 1,227 MiB | 24.269† | 17.944† | 1.165 | 1.798 | 0.512 | **0.561** | 43.2x | 32.0x | 2.1x | 3.2x | 0.9x |
| `mold-debug.strip-debug` | 127 MiB | 13.724† | 5.515† | 0.776 | 0.625 | 0.206 | **0.230** | 59.8x | 24.0x | 3.4x | 2.7x | 0.9x |
| `integration-tests` (Rust debug) | 498 MiB | 6.797† | 6.934† | 0.501 | 0.797 | 0.207 | **0.225** | 30.2x | 30.8x | 2.2x | 3.5x | 0.9x |
| `elyld-debug` (Rust debug) | 416 MiB | 5.172† | 5.445† | 0.417 | 0.628 | 0.166 | **0.191** | 27.1x | 28.6x | 2.2x | 3.3x | 0.9x |
| `linux-vmlinux` (x86_64 kernel) | 103 MiB | 0.751 | — | 0.177 | — | — | **1.140** | 0.7x | — | 0.2x | — | — |
| `elyld-release` (Rust release) | 18.4 MiB | 0.388 | 0.290 | 0.064 | 0.117 | 0.058 | **0.060** | 6.5x | 4.9x | 1.1x | 2.0x | 1.0x |
| `rust-hello-world` (Rust) | 4.3 MiB | 0.100 | 0.097 | 0.039 | 0.071 | 0.042 | **0.044** | 2.3x | 2.2x | 0.9x | 1.6x | 1.0x |
| `c-hello-world` (C) | 17 KiB | 0.050 | 0.046 | 0.028 | 0.054 | 0.030 | **0.030** | 1.7x | 1.6x | 1.0x | 1.8x | 1.0x |

*† Warmed runs measured separately outside the 12-run fast-linker bar charts.*

## Summary Table (Peak Memory / Max RSS)

Measured with `--no-fork` where supported (`ElyLD`, `Wild`, `Mold`). Lower is better.

| Benchmark | GNU ld (MiB) | GNU gold (MiB) | LLD (MiB) | Mold (MiB) | Wild (MiB) | **ElyLD (MiB)** |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `mold-debug` | — | — | 4,382 | 4,339 | 4,522 | **4,642** |
| `mold-debug.strip-debug` | — | — | 2,473 | 1,183 | 1,313 | **1,363** |
| `integration-tests` | — | — | 2,006 | 2,059 | 1,927 | **1,978** |
| `elyld-debug` | — | — | 1,641 | 1,739 | 1,609 | **1,650** |
| `linux-vmlinux` | 195 | — | 364 | — | — | **308** |
| `elyld-release` | 87 | 104 | 138 | 199 | 123 | **122** |
| `rust-hello-world` | 31 | 41 | 69 | 104 | 81 | **84** |
| `c-hello-world` | 11 | 8 | 34 | 45 | 41 | **40** |

## Execution Time Charts

### `mold-debug` — time

Linking Mold 3.0.0 compiled in C++20 Debug mode (816 object files, 1.23 GiB output with full
DWARF debug info, TBB, mimalloc, zstd, blake3).

![Time to link mold-debug](images/ryzen-9950x3d/mold-debug-time.svg)

### `mold-debug.strip-debug` — time

Same 816-object C++20 workload with `--strip-debug`, showing how efficiently each linker skips
discarded DWARF sections.

![Time to link mold-debug.strip-debug](images/ryzen-9950x3d/mold-debug.strip-debug-time.svg)

### `integration-tests` — time

Linking ElyLD's `integration_tests` debug binary (~500 MiB Rust executable with full DWARF debug
info).

![Time to link integration-tests](images/ryzen-9950x3d/integration-tests-time.svg)

### `elyld-debug` — time

ElyLD linking itself in debug mode (~416 MiB Rust executable).

![Time to link elyld-debug](images/ryzen-9950x3d/elyld-debug-time.svg)

### `elyld-debug.threads` — thread scaling (1–32 threads)

Thread scaling across 1, 2, 4, 8, 16, and 32 threads on `elyld-debug`.

![Time to link elyld-debug.threads](images/ryzen-9950x3d/elyld-debug.threads-time.svg)

### `linux-vmlinux` — time

Linking an x86_64 Linux kernel `vmlinux` (89 MiB `vmlinux.o` + `.vmlinux.export.o` +
`.tmp_vmlinux2.kallsyms.o` + `init/version-timestamp.o` with `arch/x86/kernel/vmlinux.lds`,
`--no-gc-sections`, `--emit-relocs`, `--orphan-handling=error`). `Wild`, `Mold`, and `GNU gold` do
not support the kernel linker script. Note that in ElyLD's current implementation, ~937 ms of the
1,140 ms total is spent scanning relocations within the single monolithic `vmlinux.o` object on one
worker thread (all other phases combined take ~160 ms), leaving significant room for intra-object
parallelism.

![Time to link linux-vmlinux](images/ryzen-9950x3d/linux-vmlinux-time.svg)

### `elyld-release` — time

ElyLD linking itself in release mode (18.4 MiB optimized Rust binary), comparing all 6 linkers.

![Time to link elyld-release](images/ryzen-9950x3d/elyld-release-time.svg)

### `rust-hello-world` — time

Minimal Rust binary (4.3 MiB), comparing all 6 linkers.

![Time to link rust-hello-world](images/ryzen-9950x3d/rust-hello-world-time.svg)

### `c-hello-world` — time

Minimal C binary (17 KiB), showing baseline linker startup overhead across all 6 linkers.

![Time to link c-hello-world](images/ryzen-9950x3d/c-hello-world-time.svg)

## Peak Memory Consumption Charts

### `mold-debug` — memory

![Memory consumption while linking mold-debug](images/ryzen-9950x3d/mold-debug-memory.svg)

### `mold-debug.strip-debug` — memory

![Memory consumption while linking mold-debug.strip-debug](images/ryzen-9950x3d/mold-debug.strip-debug-memory.svg)

### `integration-tests` — memory

![Memory consumption while linking integration-tests](images/ryzen-9950x3d/integration-tests-memory.svg)

### `elyld-debug` — memory

![Memory consumption while linking elyld-debug](images/ryzen-9950x3d/elyld-debug-memory.svg)

### `elyld-debug.threads` — memory

![Memory consumption while linking elyld-debug.threads](images/ryzen-9950x3d/elyld-debug.threads-memory.svg)

### `linux-vmlinux` — memory

![Memory consumption while linking linux-vmlinux](images/ryzen-9950x3d/linux-vmlinux-memory.svg)

### `elyld-release` — memory

![Memory consumption while linking elyld-release](images/ryzen-9950x3d/elyld-release-memory.svg)

### `rust-hello-world` — memory

![Memory consumption while linking rust-hello-world](images/ryzen-9950x3d/rust-hello-world-memory.svg)

### `c-hello-world` — memory

![Memory consumption while linking c-hello-world](images/ryzen-9950x3d/c-hello-world-memory.svg)

## `v1.1.1` Zen 5 Paired Microbenchmarks (`#29`, `DAB-1149`)

The full `benchmark-runner` charts above remain pinned to the **ElyLD `1.0.0`** baseline (`a75a29a1`). Separate paired `--release --time=instructions --no-fork` runs on the same Ryzen 9 9950X3D comparing baseline `98f6b8fe` against **`v1.1.1`** (`64e044b2` / PR `#29` `cd24a93c`):

| Workload | Phase | Baseline (`98f6b8fe`) | `v1.1.1` (`cd24a93c`) | Delta |
| --- | --- | ---: | ---: | ---: |
| `mono_kernel` (12k secs, 192k relocs, `--emit-relocs --no-gc-sections`) | `Traverse reference graph` | `380.85 ms` (`7.277B` insns) | **`10.45 ms` (`66.8M` insns)** | **`36.4x`** / **`-99.1%` insns** |
| | `Resolve sections` | `19.61 ms` (`34.9M` insns) | **`4.50 ms` (`22.1M` insns)** | **`4.36x`** / `-36.6%` insns |
| | Total `Link` | `458.53 ms` (`7.513B` insns) | **`50.48 ms` (`286.2M` insns)** | **`9.08x`** / **`-96.2%` insns** (`ld.bfd`: `0.28 s`) |
| `mono_kernel_big` (30k secs, 480k relocs, `--emit-relocs --no-gc-sections`) | Total `Link` | n/a | **`160.38 ms` (`656.9M` insns)** | **`10.5x` faster than `ld.bfd` (`1.68 s`)** |
| `comdat_debug` (3k `SHT_GROUP`s, `--gc-sections`) | Total `Link` | `239.72 ms` (`470.4M` insns) | **`20.27 ms` (`58.3M` insns)** | **`11.8x`** / **`-87.6%` insns** |
| `cpp_sim` (49 C++20 debug objs, `--gc-sections -z now`) | Total `Link` | `274.48 ms` (`975.8M` insns) | `320.87 ms` (`852.4M` insns) | `-12.6%` insns (shared-host wall jitter) |
