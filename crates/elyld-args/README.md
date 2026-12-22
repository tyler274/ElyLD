# elyld-args

Command-line argument parsing for [ElyLD](https://github.com/tyler274/ElyLD).

## Overview

Internal argument parser crate supporting GNU ELF, Mach-O, PE32+/UEFI, and WebAssembly linker flavors.

For embedding the linker in Rust applications, use [`libelyld`](https://docs.rs/libelyld).
For the standalone command-line linker, install [`elyld`](https://crates.io/crates/elyld).

## Usage

```sh
cargo add elyld-args
```

## Safety and Verification

Supports the parallel linker driver; public callers should use [`libelyld`](https://docs.rs/libelyld) or the [`elyld`](https://crates.io/crates/elyld) CLI.

## Links

- Repository: <https://github.com/tyler274/ElyLD>
- Documentation: <https://docs.rs/elyld-args>
- Book: <https://github.com/tyler274/elysian-realm/tree/main/docs/book>

## License and Attribution

Dual-licensed under Apache-2.0 OR MIT, preserving upstream attribution to
[Wild](https://github.com/wild-linker/wild) (David Lattimore and contributors).
