# elyld-hardening

Pure-safe `#![no_std]` hardening planners and AAG complexity analyzers for [ElyLD](https://github.com/tyler274/ElyLD).

## Overview

Includes deterministic FG-KASLR/KARL layout planning (`kaslr`), `pinsyscalls`/XOM ELF64 segment and note metadata generation (`xom`), and arithmetic algebraic geometry relocation/cut-rank/topological bounds (`aag_bounds`).

For embedding the linker in Rust applications, use [`libelyld`](https://docs.rs/libelyld).
For the standalone command-line linker, install [`elyld`](https://crates.io/crates/elyld).

## Usage

```sh
cargo add elyld-hardening
```

## Safety and Verification

Enforces `#![no_std]` and `#![forbid(unsafe_code)]` with zero external dependencies, verified with Miri and Kani bounded model checking.

## Links

- Repository: <https://github.com/tyler274/ElyLD>
- Documentation: <https://docs.rs/elyld-hardening>
- Book: <https://github.com/tyler274/elysian-realm/tree/main/docs/book>

## License and Attribution

Dual-licensed under Apache-2.0 OR MIT, preserving upstream attribution to
[Wild](https://github.com/wild-linker/wild) (David Lattimore and contributors).
