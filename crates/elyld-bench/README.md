# elyld-bench

Deterministic differential linker benchmark and ATG-bounds profiling harness for [ElyLD](https://github.com/tyler274/ElyLD).

## Overview

Runs the `elyld-diff-bench` binary over synthetic Kernel (`elysia-kernel`), UEFI (`philia093`), and Userspace (`elysian-realm`) link graphs, emitting versioned JSON (`elyld-diff-bench/v1`).

For embedding the linker in Rust applications, use [`libelyld`](https://docs.rs/libelyld).
For the standalone command-line linker, install [`elyld`](https://crates.io/crates/elyld).

## Usage

```sh
cargo add elyld-bench
```

## Safety and Verification

Enforces `#![forbid(unsafe_code)]` with zero external dependencies outside `elyld-atg-bounds`.

## Links

- Repository: <https://github.com/tyler274/ElyLD>
- Documentation: <https://docs.rs/elyld-bench>
- Book: <https://github.com/tyler274/elysian-realm/tree/main/docs/book>

## License and Attribution

Dual-licensed under Apache-2.0 OR MIT, preserving upstream attribution to
[Wild](https://github.com/wild-linker/wild) (David Lattimore and contributors).
