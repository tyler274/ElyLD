# elyld-verify-kernels

Pure algorithmic linker kernels verified with Kani bounded model checking for [ElyLD](https://github.com/tyler274/ElyLD).

## Overview

Extracts core arithmetic, alignment, bounds, and state-transition kernels so they can be checked exhaustively with Kani and Miri.

For embedding the linker in Rust applications, use [`libelyld`](https://docs.rs/libelyld).
For the standalone command-line linker, install [`elyld`](https://crates.io/crates/elyld).

## Usage

```sh
cargo add elyld-verify-kernels
```

## Safety and Verification

Enforces `#![forbid(unsafe_code)]` and is verified with Kani bounded model checking and Miri.

## Links

- Repository: <https://github.com/tyler274/ElyLD>
- Documentation: <https://docs.rs/elyld-verify-kernels>
- Book: <https://github.com/tyler274/elysian-realm/tree/main/docs/book>

## License and Attribution

Dual-licensed under Apache-2.0 OR MIT, preserving upstream attribution to
[Wild](https://github.com/wild-linker/wild) (David Lattimore and contributors).
