# elyld-fs

Filesystem, memory-mapped input, and archive I/O for [ElyLD](https://github.com/tyler274/ElyLD).

## Overview

Provides parallel file loading and archive member indexing shared across ElyLD object backends.

For embedding the linker in Rust applications, use [`libelyld`](https://docs.rs/libelyld).
For the standalone command-line linker, install [`elyld`](https://crates.io/crates/elyld).

## Usage

```sh
cargo add elyld-fs
```

## Safety and Verification

Part of the ElyLD workspace; public callers should use [`libelyld`](https://docs.rs/libelyld) or the [`elyld`](https://crates.io/crates/elyld) CLI.

## Links

- Repository: <https://github.com/tyler274/ElyLD>
- Documentation: <https://docs.rs/elyld-fs>
- Book: <https://github.com/tyler274/elysian-realm/tree/main/docs/book>

## License and Attribution

Dual-licensed under Apache-2.0 OR MIT, preserving upstream attribution to
[Wild](https://github.com/wild-linker/wild) (David Lattimore and contributors).
