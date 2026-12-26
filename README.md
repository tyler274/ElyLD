<div align="center">

<img src="images/elyld.png" alt="ElyLD: Miss Pink Elf♪ archer emblem" width="240" />

# ElyLD

**Miss Pink Elf♪: Fast Incremental ELF & UEFI Linker**

[![Upstream](https://img.shields.io/badge/based%20on-Wild-c98cff?style=for-the-badge&labelColor=2e1e48)](https://github.com/wild-linker/wild)
[![Language](https://img.shields.io/badge/Rust-edition%202024-f4a6c6?style=for-the-badge&labelColor=2e1e48)](https://github.com/tyler274/ElyLD)
[![Mode](https://img.shields.io/badge/mode---incremental-f5d69b?style=for-the-badge&labelColor=2e1e48)](USAGE.md)

<sub>**Elysian Systems Stack:** [Elysian-Realm](https://github.com/tyler274/elysian-realm) (Hi♪ Love Elf♥) · [PhiLia093](https://github.com/tyler274/PhiLia093) (Hi♪ Love Elf♥) · [Elysia](https://github.com/tyler274/Elysia) (Miss Pink Elf♪) · **ElyLD** (Miss Pink Elf♪) · [ElyMalloc](https://github.com/tyler274/ElyMalloc) (Hi♪ Love Elf♥)</sub>

</div>

ElyLD is a standalone GNU-ld-compatible linker aimed at fast iterative development. Originally
derived from [Wild](https://github.com/wild-linker/wild) (Apache-2.0 / MIT upstream license preserved),
it tracks upstream changes via a weekly read-only check in
[`.github/workflows/upstream-sync.yml`](.github/workflows/upstream-sync.yml). Named after Elysia from
*Honkai Impact 3rd*, the emblem faithfully depicts her **Miss Pink Elf♪** archer motif (original
fan-inspired artwork, not official HoYoverse assets; `images/wild.png` stays unchanged).
*(Active sibling repositories: `tyler274/PhiLia093` and `tyler274/Elysia`.)*


`--incremental` can patch an existing output when inputs change (GC and GCC LTO still fall back to a
full padded link; LLVM ThinLTO restages plugin objects and can update in place). It is also used as
a drop-in ELF linker for Linux kernels (`vmlinux`), glibc DSOs, and as a NixOS stdenv linker.

### Documentation quick links

* [Usage](USAGE.md)
* [Frequently asked questions](FAQ.md)
* [Linker script support](LINKER_SCRIPT_SUPPORT.md)

## Benchmarks

ElyLD targets fast full links as well as fast iterative `--incremental` relinks. All benchmarks
write outputs to `tmpfs`. See [BENCHMARKING.md](BENCHMARKING.md) for how to reproduce them.

### ElyLD `v1.1.1` Zen 5 `--emit-relocs`, COMDAT & `PT-3` Hardening Highlights

Latest published GitHub Release: **`v1.1.1`** (`64e044b2`, following `v1.1.0` `dd4bb387` GC-aware incremental reuse; `PT-3` parser hardening merged on `main` in `#30` `8b498f3d`).

- **`v1.1.1` (`#29`, `DAB-1149`) Cyrene Zen 5 measurements (`AMD Ryzen 9 9950X3D`, `--release --time=instructions --no-fork`, vs `98f6b8fe`):**
  - `mono_kernel` (12k secs, 192k relocs, `--emit-relocs --no-gc-sections`): `458.53 ms` (`7.513B` insns) -> **`50.48 ms` (`286.2M` insns)** (**`9.08x` wall / `26.3x` fewer insns, `-96.2%`**; `ld.bfd`: `0.28 s`; graph traversal **`36.4x`**).
  - `mono_kernel_big` (30k secs, 480k relocs, `--emit-relocs --no-gc-sections`): **`160.38 ms` (`656.9M` insns)** (**`10.5x` faster than `ld.bfd` `1.68 s`**).
  - `comdat_debug` (3k `SHT_GROUP`s, `--gc-sections`): `239.72 ms` (`470.4M` insns) -> **`20.27 ms` (`58.3M` insns)** (**`11.8x` wall / `-87.6%` insns**).
  - `cpp_sim` (49 C++20 debug objs, `--gc-sections -z now`): `975.8M -> 852.4M` insns (**`-12.6%`**).
- **`PT-3` parser hardening (`#30`, `8b498f3d`, `DAB-1162`, merged on `main`):**
  - Bounded `SHF_COMPRESSED` decompression (`MAX_DECOMPRESSED_SECTION_BYTES = 1 GiB`) and `SHT_GNU_VERDEF` (`MAX_VERDEF_ENTRIES = 65_536`), checked `K`/`M` linker-script suffixes, thread-local recursion limits (`MAX_EXPR_DEPTH = 128`, `MAX_GROUP_DEPTH = 64`, `MAX_INCLUDE_DEPTH = 64`), checked PE/COFF archive slices, and WASM range bounds.

### ElyLD vs. common Linux ELF linkers (AMD Ryzen 9 9950X3D, 16-core / 32-thread)

Full results, memory charts, thread scaling, and methodology are in
[benchmarks/ryzen-9950x3d.md](benchmarks/ryzen-9950x3d.md) (comparing **ElyLD 1.0.0**, upstream
**Wild `28f53deb`**, **Mold 3.0.0**, **LLVM LLD 23.1.5**, **GNU gold 1.16**, and **GNU ld 2.46**):

| Benchmark | Output | GNU ld (s) | GNU gold (s) | LLD (s) | Mold (s) | Wild (s) | **ElyLD (s)** | LLD / ElyLD | Mold / ElyLD |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `mold-debug` (C++20, 816 objs) | 1,227 MiB | 24.269 | 17.944 | 1.165 | 1.798 | 0.512 | **0.561** | 2.1x | 3.2x |
| `mold-debug.strip-debug` | 127 MiB | 13.724 | 5.515 | 0.776 | 0.625 | 0.206 | **0.230** | 3.4x | 2.7x |
| `integration-tests` (Rust debug) | 498 MiB | 6.797 | 6.934 | 0.501 | 0.797 | 0.207 | **0.225** | 2.2x | 3.5x |
| `elyld-debug` (Rust debug) | 416 MiB | 5.172 | 5.445 | 0.417 | 0.628 | 0.166 | **0.191** | 2.2x | 3.3x |
| `linux-vmlinux` (x86_64 kernel) | 103 MiB | 0.751 | - | 0.177 | - | - | **1.140** | 0.2x | - |
| `elyld-release` (Rust release) | 18.4 MiB | 0.388 | 0.290 | 0.064 | 0.117 | 0.058 | **0.060** | 1.1x | 2.0x |
| `rust-hello-world` | 4.3 MiB | 0.100 | 0.097 | 0.039 | 0.071 | 0.042 | **0.044** | 0.9x | 1.6x |
| `c-hello-world` | 17 KiB | 0.050 | 0.046 | 0.028 | 0.054 | 0.030 | **0.030** | 1.0x | 1.8x |

Linking a 1.23 GiB C++20 debug build of Mold (816 objects) on the Ryzen 9 9950X3D:

![Time to link mold-debug](benchmarks/images/ryzen-9950x3d/mold-debug-time.svg)

Linking ElyLD itself in release mode across all 6 linkers:

![Time to link elyld-release](benchmarks/images/ryzen-9950x3d/elyld-release-time.svg)

Thread scaling (1–32 threads) linking `elyld-debug`:

![Time to link elyld-debug.threads](benchmarks/images/ryzen-9950x3d/elyld-debug.threads-time.svg)

Additional benchmark systems (including historical upstream Wild baselines):

* [Ryzen 9 9950X3D (16 core, 32 thread) - ElyLD vs all ELF linkers](benchmarks/ryzen-9950x3d.md)
* [Ryzen 9 9955HX (16 core, 32 thread) - ELF](benchmarks/ryzen-9955hx.md)
* [Ryzen 9 9955HX (16 core, 32 thread) - Wasm](benchmarks/ryzen-wasm.md)
* [Raspberry Pi 5 - ELF](benchmarks/raspberrypi.md)
* [Mac Mini - Mach-O](benchmarks/mac-mini-m4.md)

## Feature support

The following platforms / architectures are currently supported:

* x86-64 on Linux
* AArch64 (ARM64) on Linux
* RISC-V (riscv64gc and riscv32gc) on Linux
* LoongArch64 on Linux
* PPC64LE on Linux (initial support)
* WebAssembly (wasm32, `--features wasm`)

Mach-O (`macho`) and PE/COFF (`coff`) are experimental. Incremental linking may fall back to a
full link; see the limitations above.

## Installation

### From crates.io

With Rust 1.99 or later and a C toolchain on Linux:

```sh
cargo install --locked elyld
elyld --version
```

The `elyld` package installs the command. To embed the linker in Rust, use `cargo add libelyld@1`
and follow the [library example](crates/libelyld/README.md) or [API documentation](https://docs.rs/libelyld).
The library defaults to `zstd`; the CLI also enables `fork` and `plugins`.

### Build from git

```sh
cargo install --locked --bin elyld --git https://github.com/tyler274/ElyLD.git elyld
```

`release`, `opt`, and `dist` profiles use ThinLTO. CI (`profile.ci`) and `dev` do not.

To bootstrap (stage1 with the system linker, then relink ElyLD with itself):

```sh
./scripts/bootstrap.sh --profile release
./scripts/bootstrap.sh --profile opt
```

GNU dist releases run a PGO build trained on the full `integration_tests` suite (still self-hosted):

```sh
./scripts/pgo-build.sh
```

Needs clang (rustc linker driver) and the rustup `llvm-tools-preview` component.

### Nix

To use a stable ElyLD from Nixpkgs:

```nix
let
  elyldStdenv = pkgs.useElyldLinker pkgs.stdenv;
in
  pkgs.callPackage ./package { stdenv = elyldStdenv; }
```

To use this tree (or the latest git revision), see [the nix documentation](./nix/nix.md).

## Using as your default linker

Being a drop-in replacement, ElyLD can be used similarly to other linkers by being invoked by GCC or
Clang. Meaning you have several options:

* Clang's exclusive option `--ld-path=elyld`
* GCC 16.1+ and Clang's option `-fuse-ld=elyld` (note that Clang requires `ld.elyld` binary/symlink)
* Generally supported `-B <path>`, where `<path>` is the directory containing `ld` that points to
  `elyld`

Below are examples of integrating ElyLD with various build systems.

### Rust (Cargo)

You can use one of the options mentioned above in `~/.cargo/config.toml`:

```toml
[target.x86_64-unknown-linux-gnu]
linker = "clang"
rustflags = ["-Clink-arg=--ld-path=elyld"]
```

Or:

```toml
[target.x86_64-unknown-linux-gnu]
# linker = "clang" # Uncomment this line if your GCC is older than version 16.
rustflags = ["-Clink-arg=-fuse-ld=elyld"]
```

### CMake

CMake 4.4 or later has `CMAKE_LINKER_TYPE=WILD` for upstream Wild (`ld.wild`). For ElyLD, pass
`--ld-path=elyld` / `-fuse-ld=elyld`, or use the generic `-B` instructions below.

### C/C++ (autotools, meson, old CMake etc.)

Usually setting `LDFLAGS` is enough, but there are projects that implement their own solutions:

```sh
export LDFLAGS="${LDFLAGS} -fuse-ld=elyld"
```

Or (especially useful for older GCC versions), create a symlink `ld` pointing to `elyld` and pass the
directory to GCC:

```sh
ln -s /usr/bin/elyld /tmp/ld

export CFLAGS="${CFLAGS} -B/tmp"
export CXXFLAGS="${CXXFLAGS} -B/tmp"
export LDFLAGS="${LDFLAGS} -B/tmp"
```

Then configure the project (you might need to remove the configuration cache first) and run your
usual build steps.

Due to the complexity of these build systems, you might want to verify that ElyLD was used to link a
binary with [readelf](#how-can-i-verify-that-elyld-was-used-to-link-a-binary).

### Illumos specific Cargo configuration:

```toml
[target.x86_64-unknown-illumos]
# Absolute path to clang - on OmniOS this is likely something like /opt/ooce/bin/clang.
linker = "/usr/bin/clang"

rustflags = [
    # Will silently delegate to GNU ld or Sun ld unless the absolute path to ElyLD is provided.
    "-Clink-arg=-fuse-ld=/absolute/path/to/elyld"
]
```

## Using ElyLD in CI

If you'd like to use ElyLD as your linker for Rust code in CI, see
[wild-action](https://github.com/wild-linker/action).

## Q&A

### Why another linker?

Mold is already very fast, however it doesn't do incremental linking and the author has stated that
they don't intend to. ElyLD implements `--incremental` so repeated links can patch an existing
output instead of rewriting it from scratch.

### What's working?

The following platforms / architectures are currently supported:

* x86-64 on Linux
* ARM64 on Linux
* RISC-V (riscv64gc) on Linux
* LoongArch64 on Linux (initial support)
* PPC64LE on Linux (initial support)

Experimental Mach-O (AArch64) and Wasm32 are available behind cargo features (`macho`, `wasm`).

The following is working with the caveat that there may be bugs:

* Output to statically linked, non-relocatable binaries
* Output to statically linked, position-independent binaries (static-PIE)
* Output to dynamically linked binaries
* Output to shared objects (.so files)
* Rust proc-macros, when linked with ElyLD work
* Most of the top downloaded crates on crates.io have been tested with ElyLD and pass their tests
* Debug info (`--gdb-index`)
* GNU jobserver support
* `--incremental` / `ELYLD_INCREMENTAL=1`: see [Incremental linking](#incremental-linking)
* Linux kernel `vmlinux` (x86_64 vs GNU ld; Clang ThinLTO vs LLD): see [Linux kernel](#linux-kernel)
* glibc `ld.so` / `libc.so` / `lib%.so` relink: see [Glibc](#glibc)
* GNU ld compatible `--version` (`GNU ld (ElyLD) 2.44`) so glibc `configure` and the kernel's
  `scripts/ld-version.sh` accept ElyLD
* Linker-plugin LTO (GNU Gold API: `liblto_plugin.so`, `LLVMgold.so`, rustc `-Clinker-plugin-lto`)
* GNU `--wrap`, including wrap after LTO
* Linker scripts used by the kernel and glibc. See the [linker script support matrix](LINKER_SCRIPT_SUPPORT.md)
* Nix stdenv linker via `-B` / `ld.elyld` (see [nix/nix.md](nix/nix.md))

### What isn't yet supported?

Here are some of the larger remaining gaps:

* Incremental links with GC or GCC LTO (WPA) still fall back to a full padded link
* Mach-O and Wasm are experimental (not on by default)
* Windows / COFF
* Remaining linker-script gaps listed in [LINKER_SCRIPT_SUPPORT.md](LINKER_SCRIPT_SUPPORT.md)

### Incremental linking

Pass `--incremental` or set `ELYLD_INCREMENTAL=1`. The first link writes a `{output}.incr` state
directory and pads output sections so a later link can patch in place. Unchanged objects skip
payloads. Custom linker scripts skip section padding so kernel `ASSERT`s keep their sizes; unchanged
inputs can still skip payloads.

GC (`--gc-sections`) and GCC LTO (WPA) fall back to a full padded link. LLVM ThinLTO plugin objects
are copied to `{output}.incr/plugin/{NNNN}.o` so a later link can skip unchanged payloads. You can
also pass `--plugin-opt=cache-dir=PATH` for LLVM's own cache; ElyLD does not inject that option
because GCC rejects unknown plugin opts. Integration tests cover GCC, Clang (including `-flto=thin`),
and rustc at several `-O` levels, plus unchanged relinks of x86_64 `vmlinux` and glibc DSOs. See
[DESIGN.md](DESIGN.md) for the atom table and skip-update model.

### Linux kernel

ElyLD links x86_64 `vmlinux` with the kernel's `vmlinux.lds` (`--no-gc-sections`, `--orphan-handling=error`).
Key symbols (`_stext`, `_etext`, `__init_begin`, `_end`, …) are checked against GNU ld. Clang ThinLTO
`vmlinux` is checked against LLD. `--incremental` on the same objects is a padded link (not compared
to GNU addresses); a dirty `init/version-timestamp.o` is expected to drop skip_payloads. ThinLTO
incremental restages LLVM plugin objects and expects an in-place update.

Point `ELYLD_LINUX_TREE` at a tree that already has `vmlinux.o` and GNU `vmlinux.unstripped` (pack
with `scripts/pack-vmlinux-objects.sh`), then:

```sh
cargo test -p elyld --test integration_tests -- vmlinux
```

ThinLTO objects: `ELYLD_LINUX_LTO_TREE` and `scripts/pack-vmlinux-lto-objects.sh`. Arch-specific
kernel-like scripts (x86_64, aarch64, riscv64, loongarch64, ppc64le) are covered by the integration
suite. Feature status is in [LINKER_SCRIPT_SUPPORT.md](LINKER_SCRIPT_SUPPORT.md#linux-kernel-requirements).

### Glibc

ElyLD relinks GNU-built glibc objects: `ld.so`, `libc.so`, and `lib%.so` PIC archives (`libm`,
`libresolv`, stubs, …). `--incremental` on those DSOs skips unchanged object payloads and still
rewrites dynamic reloc tables.

`nix develop` sets `ELYLD_GLIBC_TREE` / `ELYLD_GLIBC_BUILD` and provides `wild-build-glibc`. Then:

```sh
cargo test -p elyld --test integration_tests -- glibc
```

`wild-glibc-check` runs a glibc `make test` subset against the ElyLD-linked DSOs. Details:
[LINKER_SCRIPT_SUPPORT.md](LINKER_SCRIPT_SUPPORT.md#glibc-libcso--ldso--libso) and
[nix/nix.md](nix/nix.md).

### How can I verify that ElyLD was used to link a binary?

Install `readelf` (available from binutils package), then run:

```sh
readelf --string-dump .comment my-executable
```

Look for a line like:

```
Linker: ElyLD 1.1.1 (compatible with GNU linkers)
```

You can probably also get away with `strings` (also available from binutils package):

```sh
strings my-executable | grep 'Linker:'
```

### Where did the name come from?

The name is after Elysia from Honkai Impact 3rd. The mark is Elysia in the Miss Pink Elf outfit.
Linkers traditionally end in "ld" (GNU ld, gold, lld, mold); ElyLD keeps that suffix. It is a fork
of [Wild](https://github.com/wild-linker/wild).

## Linking Rust code

The following is a `cargo test` command-line that can be used to build and test a crate using ElyLD.
This has been run successfully on a few popular crates (e.g. ripgrep, serde, tokio, rand, bitflags).
It assumes that the `elyld` binary is on your path. It also depends on the Clang compiler being
installed, since GCC doesn't allow using an arbitrary linker.

```sh
RUSTFLAGS="-Clinker=clang -Clink-args=--ld-path=elyld" cargo test
```

Alternatively, with `ld.elyld` symlink pointing at `elyld`:

```sh
RUSTFLAGS="-Clinker=clang -Clink-args=-fuse-ld=elyld" cargo test
```

## LLVM LTO support (experimental)

In addition to supporting the GNU linker plugin API, which can be used for LTO, ElyLD also supports
LTO via direct use of LLVM similar to how LLD does. This support is however disabled by default. To
enable it, build with `--features llvm-lto`. ElyLD will then be linked against whatever version of
LLVM llvm-config uses. This can be overridden by setting LLVM_CONFIG. e.g.

```sh
LLVM_CONFIG=llvm-config-21 cargo build --release -p elyld --features llvm-lto
```

Dynamically linking against LLVM means that ElyLD will start up a bit slower - generally about
10ms.

The same feature enables LTO for WebAssembly, where LLVM bitcode inputs are compiled without a plugin.

## Contributing

For more information on contributing to ElyLD see [CONTRIBUTING.md](CONTRIBUTING.md).

For a high-level overview of ElyLD's design, see [DESIGN.md](DESIGN.md).

## Chat server

We have a Zulip server for ElyLD-related chat. You can join
[here](https://wild.zulipchat.com/join/bbopdeg6howwjpaiyowngyde/).

## Further reading

Many of the posts on [David's blog](https://davidlattimore.github.io/) are about various aspects of
ElyLD.

## Sponsorship

If you'd like to [sponsor this work](https://github.com/sponsors/davidlattimore), that would be very
much appreciated. The more sponsorship I get the longer I can continue to work on this project full
time.

Also, the Wild project is supported by the Rust Foundation's Rust Innovation Lab: https://rustfoundation.org/media/welcoming-wild-to-the-rust-innovation-lab/

## Code of Conduct

This project adheres to the [Rust code of
conduct](https://rust-lang.org/policies/code-of-conduct/). If you have any moderation concerns or
queries, please email wild-mod@googlegroups.com.

## Stack Status, Unsafe-Code Ratchet & Roadmap (`M23`-`M27`)

Live snapshot synced across all 8 ElyOS stack repositories (`DAB-1453`, baseline `elysian-realm/formal/unsafe-ratchet.json` at `a31c3fe2`):

| Repository | Release / Pin | Subcrate READMEs | `#![forbid(unsafe_code)]` | Unsafe Lines | Missing `SAFETY:` |
| --- | --- | ---: | ---: | ---: | ---: |
| [`Elysia`](https://github.com/tyler274/Elysia) | `master` | `134/134` | `120/134` | `11,242` | `844` |
| [`elysian-realm`](https://github.com/tyler274/elysian-realm) | `main` | `77/77` | `71/77` | `4,371` | `230` |
| [`PhiLia093`](https://github.com/tyler274/PhiLia093) | `v0.1.0-alpha.4` | `17/17` | `13/17` | `466` | `8` |
| [`ElyLD`](https://github.com/tyler274/ElyLD) | `v1.1.3` | `22/22` | `13/22` | `283` | `80` |
| [`ElyMalloc`](https://github.com/tyler274/ElyMalloc) | `v3.8.3` | `13/13` | `1/12` | `16,676` | `1,307` |

*(Companion repos: [`nixos`](https://github.com/tyler274/nixos), [`agent-skills`](https://github.com/tyler274/agent-skills), and [`irontomb`](https://github.com/tyler274/irontomb). Note `ElyMalloc`'s `unsafe-ratchet.json` baseline covers `12` audited crates; all `13` workspace subcrate `Cargo.toml` manifests carry a `README.md`.)*

### 4-Filesystem Matrix (`Elysia`)

| Filesystem | License | Status |
| --- | --- | --- |
| `elysia-zfs` | `MIT OR Apache-2.0` | Primary RW root/data filesystem |
| `fs-xfs` | `MIT OR Apache-2.0` | Active (RW v5 promotion tracked in Wave 76A) |
| `fs-f2fs` | `MIT OR Apache-2.0` | Staged in Wave 77A (`Elysia#175`) |
| `fs-bcachefs` | `MIT OR Apache-2.0` (clean-room; `bcachefs-tools` standalone `GPL-2.0-only`) | Planned in Wave 78A (`DAB-1393`) |

### Milestones (`M23`-`M27`)

- Tracked on the [Elysian Realm Public Roadmap (Project #1)](https://github.com/users/tyler274/projects/1):
  - **`M23`**: Self-hosting fixpoint & multi-host zero-touch redeploy
  - **`M24`**: Cross-vendor CUDA-over-Vulkan AI & GPU conformance
  - **`M25`**: 4-filesystem parity, `xfstests`, and cross-pollination (`elysia-zfs`, `fs-xfs`, `fs-f2fs`, `fs-bcachefs`)
  - **`M26`**: Stack-wide unsafe-code burn-down (`elysia-ostd` hoisting) & continuous ratchets
  - **`M27`**: Pure-Rust forge (`irontomb`/`elygit`), desktop agents (`Skydive`/`Zed`/`ungate`), and Living Book / Whispersync narration

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT)
at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
ElyLD by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any
additional terms or conditions.
