{
  lib,
  craneLib,
  versionCheckHook,
  rustc,
  callPackage,
  path,
  lld,
  llvm,
  clang,
  clang-tools,
  taplo,
  binutils-unwrapped-all-targets,
  glibc,
  stdenv,
  writeShellScript,
}:
assert lib.assertMsg (lib.versionAtLeast rustc.version "1.97.1")
  "ElyLD requires at least Rust 1.97.1, this instance of nixpkgs has Rust ${rustc.version}";

let
  cargoToml = builtins.fromTOML (builtins.readFile ../Cargo.toml);

  fs = lib.fileset;

  # Only track files checked into git when `.git` is present outside the Nix
  # store (local checkouts). Flake inputs from GitHub have no `.git`, and
  # `path:` overrides copy `.git` into `/nix/store`, where `gitTracked` fails.
  files = fs.difference (
    if builtins.pathExists ../.git && !(lib.hasPrefix builtins.storeDir (toString ../.)) then
      fs.gitTracked ../.
    else
      fs.fromSource (lib.cleanSource ../.)
  ) (
    fs.unions [
      ../.gitignore
      ../flake.lock
      ../docker
      # None of these reach the build. Leaving them out of the source keeps a workflow or image
      # edit from rebuilding the package.
      ../.github
      ../images
      ../.vscode
      ../.helix
      ../.zed
      ../test-config.toml.sample
      ../test-config-ci.toml
      ../.dockerignore
      ../cackle.toml
      ../rustfmt.toml
      # libelyld embeds its README as crate documentation. Keep the root
      # licenses too, as the package license symlinks point to them.
      (fs.difference (fs.fileFilter (file: file.hasExt "md") ../.) ../crates/libelyld/README.md)
      (fs.fileFilter (file: file.hasExt "nix") ../.)
    ]
  );

  sourceArgs = {
    pname = "elyld";
    inherit (cargoToml.workspace.package) version;

    strictDeps = true;
    src = fs.toSource {
      root = ../.;
      fileset = files;
    };
  };

  inherit (callPackage ./wrappers.nix { }) gccWrapper gppWrapper clangWrapper;

  # The released binary is linked by ElyLD itself. Building it twice costs a second round of LTO, and
  # changing the linker or `RUSTFLAGS` between the builds recompiles every crate, as Cargo hashes
  # both into its fingerprints. So there is one build, and every link goes through this driver.
  # When `ELYLD_SELF_LINK` is set and the output is the `elyld` binary, the driver links it with the
  # system linker, then repeats the same link with that binary as the linker. The object files
  # are still there, as rustc removes them only once the driver returns.
  selfLinkDriver = writeShellScript "elyld-self-link-cc" ''
    cc "$@" || exit
    [[ -n "''${ELYLD_SELF_LINK-}" ]] || exit 0
    out=
    prev=
    for arg in "$@"; do
      [[ "$prev" == -o ]] && out=$arg
      prev=$arg
    done
    [[ "$out" =~ /deps/elyld-[0-9a-f]{16}$ ]] || exit 0
    stage1=$(mktemp "''${TMPDIR:-/tmp}/elyld-stage1.XXXXXX")
    trap 'rm -f "$stage1"' EXIT
    cp "$out" "$stage1"
    chmod +x "$stage1"
    ${lib.getExe clangWrapper} --ld-path="$stage1" "$@"
  '';

  commonArgs = sourceArgs // {
    env."CARGO_TARGET_${stdenv.hostPlatform.rust.cargoEnvVarTarget}_LINKER" = selfLinkDriver;
  };
in
craneLib.buildPackage (
  commonArgs
  // {
    cargoArtifacts = craneLib.buildDepsOnly commonArgs;
    preBuild = ''
      export ELYLD_SELF_LINK=1
    '';
    cargoBuildCommand = "cargo build --profile release -p elyld --offline";
    cargoTestExtraArgs = "-- --skip 'wasm/'";
    nativeBuildInputs = [ clangWrapper ];

    # Do the check in the separate derivation so it can be done
    # in parallel in the ci profile
    doCheck = false;
    nativeCheckInputs = [
      lld
      llvm.dev
      clangWrapper
      clang-tools
      taplo
      binutils-unwrapped-all-targets
      gccWrapper
      gppWrapper
    ];
    checkInputs = [
      glibc.out
      glibc.static
    ];

    env = commonArgs.env // {
      LD_LIBRARY_PATH = lib.makeLibraryPath [
        stdenv.cc.cc.lib
        # Clang's plugin lookup can return only "LLVMgold.so".
        llvm.lib
      ];
    };

    # Do the install check instead just as a smoke-test that ElyLD
    # built correctly.
    doInstallCheck = true;
    # A link that silently fell back to the system linker must fail the build.
    postInstallCheck = ''
      grep -aF 'Linker: ElyLD' "$out/bin/elyld" >/dev/null || {
        echo "$out/bin/elyld was not linked by ElyLD" >&2
        exit 1
      }
    '';
    nativeInstallCheckInputs = [ versionCheckHook ];
    versionCheckProgramArg = "--version";

    meta = {
      changelog = "https://github.com/tyler274/ElyLD/blob/${commonArgs.version}/CHANGELOG.md";
      description = "A very fast linker for Linux and WebAssembly";
      homepage = "https://github.com/tyler274/ElyLD";
      license = [
        lib.licenses.asl20 # or
        lib.licenses.mit
      ];
      mainProgram = "elyld";
      platforms = lib.platforms.linux;
    };
  }
)
