# elyld-scripts

Linker-script, version-script, and export-list parser for [ElyLD](https://github.com/tyler274/ElyLD).

## Overview

Parses GNU linker scripts (`SECTIONS`, `PHDRS`, `KEEP`, boundary symbols), symbol version scripts, and dynamic export lists.

For embedding the linker in Rust applications, use [`libelyld`](https://docs.rs/libelyld).
For the standalone command-line linker, install [`elyld`](https://crates.io/crates/elyld).

## Usage

```sh
cargo add elyld-scripts
```

## Safety and Verification

Enforces `#![forbid(unsafe_code)]`.

## Links

- Repository: <https://github.com/tyler274/ElyLD>
- Documentation: <https://docs.rs/elyld-scripts>
- Book: <https://github.com/tyler274/elysian-realm/tree/main/docs/book>

## License and Attribution

Dual-licensed under Apache-2.0 OR MIT, preserving upstream attribution to
[Wild](https://github.com/wild-linker/wild) (David Lattimore and contributors).
