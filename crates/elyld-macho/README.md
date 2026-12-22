# elyld-macho

Mach-O linking backend for [ElyLD](https://github.com/tyler274/ElyLD).

## Overview

Implements Mach-O object ingestion, layout helpers, and output emission for Apple target experiments.

For embedding the linker in Rust applications, use [`libelyld`](https://docs.rs/libelyld).
For the standalone command-line linker, install [`elyld`](https://crates.io/crates/elyld).

## Usage

```sh
cargo add elyld-macho
```

## Safety and Verification

Enforces `#![forbid(unsafe_code)]`.

## Links

- Repository: <https://github.com/tyler274/ElyLD>
- Documentation: <https://docs.rs/elyld-macho>
- Book: <https://github.com/tyler274/elysian-realm/tree/main/docs/book>

## License and Attribution

Dual-licensed under Apache-2.0 OR MIT, preserving upstream attribution to
[Wild](https://github.com/wild-linker/wild) (David Lattimore and contributors).
