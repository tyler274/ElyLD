# elyld-atg-bounds

Pure-safe formal model and differential linker profiler for [ElyLD](https://github.com/tyler274/ElyLD) AAG/ATG symbol resolution, GC reachability, and incremental patch bounds.

## Overview

Provides bounded open-addressed symbol-table probe models, deterministic GC-sections reachability, and incremental `O(|Delta|)` dirty-closure verification.

For embedding the linker in Rust applications, use [`libelyld`](https://docs.rs/libelyld).
For the standalone command-line linker, install [`elyld`](https://crates.io/crates/elyld).

## Usage

```sh
cargo add elyld-atg-bounds
```

## Safety and Verification

Enforces `#![forbid(unsafe_code)]` with zero external dependencies.

## Links

- Repository: <https://github.com/tyler274/ElyLD>
- Documentation: <https://docs.rs/elyld-atg-bounds>
- Book: <https://github.com/tyler274/elysian-realm/tree/main/docs/book>

## License and Attribution

Dual-licensed under Apache-2.0 OR MIT, preserving upstream attribution to
[Wild](https://github.com/wild-linker/wild) (David Lattimore and contributors).
