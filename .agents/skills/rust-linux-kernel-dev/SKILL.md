---
name: rust-linux-kernel-dev
description: Modern Rust 2024+ idioms, safety invariants, and bare-metal workflows for Linux-compatible Rust kernels (Elysia), custom x86_64/aarch64 linkers (ElyLD), and hardened no_std allocators (ElyMalloc).
---

# Rust 2024+ Linux-Compatible Kernel Development (Elysia)

Guidelines for bare-metal `#![no_std]` development across **Elysia**, **ElyLD**, and **ElyMalloc** targeting `x86_64`, `aarch64`, and `riscv64`.

## 1. Framekernel & TCB Discipline

- **`crates/kernel/` is strictly the public-facing composition and re-export API used to assemble the kernel binaries (`x86_64`, `aarch64`, `riscv64`).**
- **Never** treat `crates/kernel/src/` or `formal/kernel-facade-ratchet.json` as "headroom" or a line budget to fill back up, and **never** line-golf helpers inside `crates/kernel/src/` to stay under a ceiling.
- Every subsystem, driver, architecture implementation, parser, queue, codec, and state machine MUST live in its own standalone, reusable, independently host-testable and formally verified workspace crate under `crates/<domain>/<subsystem>/` alongside its tests and 5-tool formal proofs. `crates/kernel/` ONLY imports, composes, and re-exports those crates, shrinking monotonically toward a pure binary-composition facade over time.
- Keep parsing, flag validation, permission checks, arithmetic, and state machines inside **`#![no_std]` `#![forbid(unsafe_code)]`** crates.
- Confine raw pointers, MMIO, MSRs, port I/O, DMA descriptors, and exception-fixup loads to the audited hardware TCB (`elysia-ostd`, `arch`, `memory`, `sync`).
- Enable `#![deny(unsafe_op_in_unsafe_fn)]`, `#![deny(clippy::undocumented_unsafe_blocks)]`, and `#![warn(missing_docs)]`. Every `unsafe` block must carry a concrete `// SAFETY:` invariant.

## 2. Rust 2024+ Bare-Metal Idioms

- Use `#[unsafe(no_mangle)]` and `#[unsafe(link_section = "...")]`.
- Avoid creating `&` or `&mut` references to MMIO or DMA rings; use `&raw const` / `&raw mut` and volatile reads/writes.
- Guard ABI structs with `#[repr(C)]` plus compile-time `const { assert!(size_of::<T>() == ...); }` and `core::mem::offset_of!`.
- Avoid floating point inside kernel scheduling, admission, and geometric-pricing crates; use checked/widened fixed-point integers.
- Never allow `unwrap()`/`expect()` on untrusted user, disk, or network inputs; fail closed with explicit Linux `errno` values.

## 3. Verification Loop

```sh
cargo fmt --all -- --check
cargo check -p <crate> --no-default-features --target x86_64-unknown-none
cargo check -p <crate> --no-default-features --target aarch64-unknown-none-softfloat
cargo clippy -p <crate> --target x86_64-unknown-linux-gnu --all-targets -- -D warnings
cargo test -p <crate> --target x86_64-unknown-linux-gnu
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
  cargo +nightly miri test -p <crate> --target x86_64-unknown-linux-gnu
cargo kani --manifest-path crates/<crate>/Cargo.toml --solver cadical
```

- Prefer zero-`kani::assume` harnesses via bounded const generics and fail-closed constructors.
- Keep **Verus**, **Kani**, **Loom**, **Miri**, and TCB ratchet counts strictly monotonic.
