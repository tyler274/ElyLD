#!/usr/bin/env bash
# The whole ElyLD world loop: build ElyLD, build the kernel with LD=elyld,
# build an ElyLD-linked initramfs, and boot it under qemu.
#
#   nix develop .#boot-loop -c ./scripts/boot-loop.sh
#
# Extra arguments go to build-initramfs.sh (e.g. --glibc-sysroot DIR).
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo"

if [ -z "${ELYLD:-}" ]; then
    cargo build --release --bin elyld
    export ELYLD=$repo/target/release/elyld
fi

./scripts/build-linux.sh
./scripts/build-initramfs.sh "$@"
./scripts/boot-test.sh
