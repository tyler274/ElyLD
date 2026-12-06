#!/usr/bin/env bash
# Build an x86_64 Linux bzImage where every link step is ElyLD.
#
# Unlike `cargo test -- vmlinux` (which relinks prebuilt objects), this drives
# the real Kbuild with `LD=elyld`, so vmlinux, the vDSO, the real-mode
# trampoline, the compressed boot stub, and host tools are all ElyLD-linked.
#
# Usage: build-linux.sh [--elyld PATH] [--src DIR|--tarball FILE] [--out DIR] [--config FILE]
#
#   --elyld    ElyLD binary (default: $ELYLD or target/release/elyld)
#   --src      existing kernel source tree (built out-of-tree, never modified)
#   --tarball  kernel source tarball (default: $ELYLD_LINUX_SRC_TARBALL)
#   --out      build directory (default: target/boot-loop/linux)
#   --config   extra Kconfig fragment merged on top of the minimal boot config
#
# Writes <out>/arch/x86/boot/bzImage and <out>/ld.log (every linker command).
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
elyld=${ELYLD:-$repo/target/release/elyld}
src=${ELYLD_LINUX_SRC:-}
tarball=${ELYLD_LINUX_SRC_TARBALL:-}
out=$repo/target/boot-loop/linux
extra_config=

while [ "$#" -gt 0 ]; do
    case "$1" in
        --elyld) elyld=$2; shift ;;
        --src) src=$2; shift ;;
        --tarball) tarball=$2; shift ;;
        --out) out=$2; shift ;;
        --config) extra_config=$2; shift ;;
        -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 1 ;;
    esac
    shift
done

if [ ! -x "$elyld" ]; then
    echo "ElyLD binary not found at $elyld (build it or pass --elyld)" >&2
    exit 1
fi

mkdir -p "$out"
out=$(realpath "$out")

if [ -z "$src" ]; then
    if [ -z "$tarball" ]; then
        echo "pass --src or --tarball (or run inside 'nix develop .#boot-loop')" >&2
        exit 1
    fi
    src=$out/src
    stamp=$src/.elyld-tarball
    if [ ! -f "$stamp" ] || [ "$(cat "$stamp")" != "$tarball" ]; then
        echo "unpacking $tarball"
        rm -rf "$src"
        mkdir -p "$src"
        tar -C "$src" --strip-components=1 -xf "$tarball"
        printf '%s\n' "$tarball" >"$stamp"
    fi
fi
src=$(realpath "$src")
obj=$out/build
mkdir -p "$obj"

ldlog=$out/ld.log

# Kbuild does not track the linker binary. When ElyLD changes, delete every
# output the previous ElyLD produced so make relinks them instead of keeping
# stale (possibly broken) images around.
elyld_stamp=$out/.elyld-hash
elyld_hash=$(sha256sum "$elyld" | cut -d' ' -f1)
if [ -f "$ldlog" ] && [ "$(cat "$elyld_stamp" 2>/dev/null)" != "$elyld_hash" ]; then
    echo "ElyLD changed; removing previous link outputs"
    while IFS= read -r line; do
        dir=${line%%: *}
        # shellcheck disable=SC2086
        set -- ${line#*: }
        while [ "$#" -gt 0 ]; do
            target=
            case "$1" in
                -o) target=${2:-}; shift ;;
                -o*) target=${1#-o} ;;
            esac
            shift
            [ -n "$target" ] || continue
            target=$(cd "$dir" 2>/dev/null && realpath -m -- "$target") || continue
            # Only ever delete build products, never e.g. /dev/null probes.
            case "$target" in
                "$out"/*|"$src"/tools/*) rm -f -- "$target" ;;
            esac
        done
    done <"$ldlog"
    : >"$ldlog"
fi
printf '%s\n' "$elyld_hash" >"$elyld_stamp"
# Appended across incremental runs with the same ElyLD so it always lists
# every output that binary produced.
touch "$ldlog"
ldprefix=$("$repo/scripts/elyld-ld-prefix.sh" "$elyld" "$out/ld-prefix" "$ldlog")

# Host tools (fixdep, modpost, objtool, ...) link through ElyLD too.
hostcc="gcc -B$ldprefix"

kmake() {
    make -C "$src" O="$obj" ARCH=x86_64 \
        LD="$ldprefix/ld" \
        HOSTCC="$hostcc" \
        HOSTLD="$ldprefix/ld" \
        -j"${ELYLD_BUILD_JOBS:-$(nproc)}" "$@"
}

# Smallest config that boots an initramfs to a serial console.
fragment=$out/elyld-boot.config
cat >"$fragment" <<'EOF'
CONFIG_64BIT=y
CONFIG_PRINTK=y
CONFIG_PRINTK_TIME=y
CONFIG_EARLY_PRINTK=y
CONFIG_TTY=y
CONFIG_SERIAL_8250=y
CONFIG_SERIAL_8250_CONSOLE=y
CONFIG_BLK_DEV_INITRD=y
CONFIG_RD_GZIP=y
CONFIG_INITRAMFS_SOURCE=""
CONFIG_BINFMT_ELF=y
CONFIG_BINFMT_SCRIPT=y
CONFIG_DEVTMPFS=y
CONFIG_DEVTMPFS_MOUNT=y
CONFIG_PROC_FS=y
CONFIG_SYSFS=y
CONFIG_FUTEX=y
CONFIG_MULTIUSER=y
CONFIG_SHMEM=y
CONFIG_TMPFS=y
CONFIG_ACPI=y
CONFIG_PCI=y
CONFIG_PVH=y
CONFIG_HYPERVISOR_GUEST=y
CONFIG_PARAVIRT=y
CONFIG_KVM_GUEST=y
CONFIG_MODULES=n
CONFIG_WERROR=n
CONFIG_DEBUG_INFO_NONE=y
CONFIG_RANDOMIZE_BASE=n
EOF

if [ -n "$extra_config" ]; then
    cat "$extra_config" >>"$fragment"
fi

echo "configuring $src -> $obj"
kmake tinyconfig >/dev/null
KCONFIG_CONFIG=$obj/.config "$src/scripts/kconfig/merge_config.sh" -m -O "$obj" "$obj/.config" "$fragment" >/dev/null
kmake olddefconfig >/dev/null

echo "building bzImage with LD=$ldprefix/ld"
kmake bzImage

bz=$obj/arch/x86/boot/bzImage
if [ ! -f "$bz" ]; then
    echo "kernel build finished without $bz" >&2
    exit 1
fi

links=$(wc -l <"$ldlog")
if [ "$links" -eq 0 ]; then
    echo "no ElyLD invocations recorded in $ldlog; Kbuild bypassed LD" >&2
    exit 1
fi

# The main kernel image and the decompressor stub must both have gone through
# ElyLD; anything else means Kbuild found another linker.
for want in 'vmlinux.lds' 'compressed/vmlinux'; do
    if ! grep -q -- "$want" "$ldlog"; then
        echo "no ElyLD link mentioning '$want' in $ldlog" >&2
        exit 1
    fi
done

cp "$bz" "$out/bzImage"
echo "bzImage: $out/bzImage ($links ElyLD link steps, log: $ldlog)"
