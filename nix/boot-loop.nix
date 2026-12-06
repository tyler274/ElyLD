# Tools for the ElyLD world boot loop: build a Linux kernel and an initramfs
# whose every link step is ElyLD, then boot them under qemu-system.
#
#   nix develop .#boot-loop
#   ./scripts/boot-loop.sh
#
# The scripts themselves live in scripts/ so they also run outside Nix when
# the same tools are on PATH (CI installs them with apt).
{
  lib,
  mkShell,
  linuxPackages_latest,
  gcc,
  gnumake,
  flex,
  bison,
  bc,
  perl,
  python3,
  elfutils,
  openssl,
  zstd,
  xz,
  cpio,
  musl,
  qemu_kvm,
  binutils-unwrapped,
  coreutils,
  findutils,
  gnused,
  gnugrep,
  gawk,
  gnutar,
  gzip,
  kmod,
  file,
}:
let
  kernel = linuxPackages_latest.kernel;
in
{
  inherit kernel;

  shell = mkShell {
    packages = [
      gcc
      gnumake
      flex
      bison
      bc
      perl
      python3
      elfutils
      openssl
      zstd
      xz
      cpio
      qemu_kvm
      # objcopy / nm / readelf for Kbuild and for checking `.comment`.
      binutils-unwrapped
      coreutils
      findutils
      gnused
      gnugrep
      gawk
      gnutar
      gzip
      kmod
      file
    ];

    # Same kernel nixpkgs ships, so CI and local runs agree on the source.
    ELYLD_LINUX_SRC_TARBALL = "${kernel.src}";
    ELYLD_LINUX_VERSION = kernel.version;
    # musl-gcc specs for the static initramfs userspace.
    ELYLD_MUSL_GCC = "${musl.dev}/bin/musl-gcc";
    # Kbuild's HOSTCC needs libelf / openssl headers from the shell.
    NIX_HARDENING_ENABLE = "";
    # Host tools (objtool, sign-file, ...) are linked by bare ElyLD through
    # `-B`, which skips Nix's ld-wrapper and so gets no RUNPATH for these.
    LD_LIBRARY_PATH = lib.makeLibraryPath [
      elfutils.out
      openssl.out
      binutils-unwrapped.lib
      zstd.out
      xz.out
    ];
  };
}
