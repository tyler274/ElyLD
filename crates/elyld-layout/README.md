# elyld-layout

Layout, symbol-resolution, and symbol-database engine for [ElyLD](https://github.com/tyler274/ElyLD).

## Overview

Coordinates parallel symbol resolution, garbage collection of unreachable sections, segment placement, and resolution caching for incremental links.

For embedding the linker in Rust applications, use [`libelyld`](https://docs.rs/libelyld).
For the standalone command-line linker, install [`elyld`](https://crates.io/crates/elyld).

## Usage

```sh
cargo add elyld-layout
```

## Safety and Verification

Part of the ElyLD workspace; public callers should use [`libelyld`](https://docs.rs/libelyld) or the [`elyld`](https://crates.io/crates/elyld) CLI.

## Links

- Repository: <https://github.com/tyler274/ElyLD>
- Documentation: <https://docs.rs/elyld-layout>
- Book: <https://github.com/tyler274/elysian-realm/tree/main/docs/book>

## License and Attribution

Dual-licensed under Apache-2.0 OR MIT, preserving upstream attribution to
[Wild](https://github.com/wild-linker/wild) (David Lattimore and contributors).
