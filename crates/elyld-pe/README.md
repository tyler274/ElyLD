# elyld-pe

PE32+ / COFF and UEFI linking backend for [ElyLD](https://github.com/tyler274/ElyLD).

## Overview

Implements strict W^X PE32+ image emission, read-only metadata sections (`.sbat`, `.osrel`, `.cmdline`, `.uname`), base relocations, and deterministic checksums for `x86_64-unknown-uefi` and `aarch64-unknown-uefi` targets.

For embedding the linker in Rust applications, use [`libelyld`](https://docs.rs/libelyld).
For the standalone command-line linker, install [`elyld`](https://crates.io/crates/elyld).

## Usage

```sh
cargo add elyld-pe
```

## Safety and Verification

Enforces `#![forbid(unsafe_code)]`.

## Links

- Repository: <https://github.com/tyler274/ElyLD>
- Documentation: <https://docs.rs/elyld-pe>
- Book: <https://github.com/tyler274/elysian-realm/tree/main/docs/book>

## License and Attribution

Dual-licensed under Apache-2.0 OR MIT, preserving upstream attribution to
[Wild](https://github.com/wild-linker/wild) (David Lattimore and contributors).
