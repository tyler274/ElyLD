# ElyLD

ElyLD is a parallel GNU-style linker derived from [Wild](https://github.com/wild-linker/wild).
This package installs the `elyld` command. For the Rust API, use
[libelyld](https://docs.rs/libelyld).

## Install and try it

With Rust 1.99 or later and a C toolchain on Linux:

```sh
cargo install --locked elyld
elyld --version
printf 'int answer(void) { return 42; }\n' | cc -x c -c -o answer.o -
elyld -r answer.o -o combined.o
nm combined.o
```

`-r` creates another relocatable object, not an executable. For a hosted program, use your compiler
driver to supply startup objects and libraries. See [usage](https://github.com/tyler274/ElyLD/blob/main/USAGE.md)
for driver configuration and [linker script support](https://github.com/tyler274/ElyLD/blob/main/LINKER_SCRIPT_SUPPORT.md)
for compatibility limits.

The default features are `fork`, `plugins` and `zstd`. Add `--features wasm` when installing for
WebAssembly. Mach-O (`macho`) and PE/COFF (`coff`) support is experimental.

[Repository and benchmarks](https://github.com/tyler274/ElyLD) · Licensed under MIT OR Apache-2.0.
