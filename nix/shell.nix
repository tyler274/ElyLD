{
  pkgs ? import <nixpkgs> { },
  lean4 ? pkgs.lean4,
}:
let
  inherit (pkgs) lib;
  # rustup nightly (1.98+) ships LLVM 22. Use the matching clang / LLVMgold /
  # lld / lldb so rustc `-Clinker-plugin-lto` and Clang ThinLTO share a major.
  llvmPkgs = pkgs.llvmPackages_22;
  binutilsZstd = pkgs.callPackage ./binutils-zstd.nix { };
  inherit
    (pkgs.callPackage ./wrappers.nix {
      llvmPackages = llvmPkgs;
      binutilsNative = binutilsZstd;
    })
    gccWrapper
    gppWrapper
    clangWrapper
    ;
  inherit (llvmPkgs)
    clang-tools
    lld
    lldb
    compiler-rt
    llvm
    libllvm
    ;
  glibcTests = pkgs.callPackage ./glibc-tests.nix { };
  libbacktraceTests = pkgs.callPackage ./libbacktrace-tests.nix { };
  duckdbTests = pkgs.callPackage ./duckdb-tests.nix { };
in
pkgs.mkShell {
  packages = [
    binutilsZstd
    pkgs.binutils-unwrapped-all-targets
    pkgs.cargo-chef
    clangWrapper
    clang-tools
    compiler-rt
    # llvm-ar / llvm-as / llvm-nm for Clang ThinLTO objects.
    llvm
    libllvm
    pkgs.taplo
    lld
    lldb
    # llvm-config so ElyLD can auto-discover LLVMgold.so without --plugin.
    llvmPkgs.llvm.dev
    pkgs.glibc.out
    pkgs.glibc.static
    pkgs.rustup
    gccWrapper
    gppWrapper

    # Four-way diffs, dynamic mimalloc, and pkg-config for `-lmimalloc`.
    pkgs.mold
    pkgs.mimalloc
    pkgs.pkg-config

    # Debug / inspect ELF output and allocator behaviour.
    pkgs.gdb
    pkgs.elfutils
    pkgs.valgrind
    pkgs.strace
    pkgs.file

    # BENCHMARKING.md (`hyperfine`) and sampling profiles of ElyLD itself.
    pkgs.hyperfine
    pkgs.samply

    # Pack `vmlinux` object tarballs; kernel rebuilds for LTO slices.
    pkgs.zstd
    pkgs.bc
    pkgs.rsync
    pkgs.openssl
    pkgs.ncurses
    pkgs.zlib
    pkgs.pahole
    pkgs.linuxHeaders

    # Userspace package trees (python / gcc / llvm) when those env vars are set.
    pkgs.cmake
    pkgs.ninja
    pkgs.git
    pkgs.jq
    pkgs.python3

    # Lean 4 theorem prover and proof-export tools (lean, lake, leanchecker, leanexport).
    lean4
  ]
  ++ glibcTests.packages
  ++ libbacktraceTests.packages
  ++ duckdbTests.packages;

  env.LD_LIBRARY_PATH = lib.makeLibraryPath [
    pkgs.stdenv.cc.cc.lib
    pkgs.mimalloc
    compiler-rt
    # Clang's plugin lookup can return only "LLVMgold.so".
    llvm.lib
  ];

  # Collect mold's suite without `--features mold_tests`. `ld.bfd` on PATH is
  # the zstd-enabled native binutils so compressed-debug zstd configs run.
  env.ELYLD_MOLD_TESTS = "1";

  # Unpack nixpkgs glibc, point ELYLD_GLIBC_* at it, and provide wild-build-glibc.
  # Override ELYLD_GLIBC_TREE / ELYLD_GLIBC_BUILD before `nix develop` to use another tree.
  # Unpack nixpkgs libbacktrace.src into ELYLD_LIBBACKTRACE_TREE so
  # `cargo test -p elyld --test integration_tests -- libbacktrace` runs
  # ctestzstd / ctestzstd_alloc linked by ElyLD.
  shellHook =
    glibcTests.shellHook
    + libbacktraceTests.shellHook
    + duckdbTests.shellHook
    + ''
      if ! command -v cargo-kani >/dev/null 2>&1; then
        echo "Kani is not in this shell (not packaged in nixpkgs)."
        echo "  cargo install --locked kani-verifier && cargo kani setup"
        echo "  ./scripts/kani.sh   # no-ops locally if cargo-kani is missing"
      fi
    '';
}
