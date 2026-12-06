#!/usr/bin/env bash
# Build a gzip initramfs whose every binary is linked by ElyLD.
#
# Usage: build-initramfs.sh [--elyld PATH] [--out DIR] [--glibc-sysroot DIR]
#
#   --elyld          ElyLD binary (default: $ELYLD or target/release/elyld)
#   --out            work directory (default: target/boot-loop/initramfs)
#   --glibc-sysroot  glibc install prefix (lib/, include/) to also link static
#                    glibc programs against, e.g. the ElyLD-linked glibc from
#                    `nix build .#glibc-elyld` (default: $ELYLD_GLIBC_SYSROOT)
#
# Contents:
#   /init                 musl, static        (PID 1, prints the serial marker)
#   /bin/hello-static     musl, static
#   /bin/hello-static-pie musl, static-PIE    (self-relocating)
#   /bin/hello-glibc      glibc, static       (only with --glibc-sysroot)
#
# Writes <out>/initramfs.cpio.gz.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
elyld=${ELYLD:-$repo/target/release/elyld}
out=$repo/target/boot-loop/initramfs
glibc_sysroot=${ELYLD_GLIBC_SYSROOT:-}
musl_gcc=${ELYLD_MUSL_GCC:-musl-gcc}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --elyld) elyld=$2; shift ;;
        --out) out=$2; shift ;;
        --glibc-sysroot) glibc_sysroot=$2; shift ;;
        -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 1 ;;
    esac
    shift
done

if [ ! -x "$elyld" ]; then
    echo "ElyLD binary not found at $elyld (build it or pass --elyld)" >&2
    exit 1
fi
if ! command -v "$musl_gcc" >/dev/null; then
    echo "musl-gcc not found (set ELYLD_MUSL_GCC or run inside 'nix develop .#boot-loop')" >&2
    exit 1
fi

src=$repo/scripts/initramfs
mkdir -p "$out"
out=$(realpath "$out")
root=$out/root
rm -rf "$root"
mkdir -p "$root/bin" "$root/etc" "$root/dev" "$root/proc"

ldlog=$out/ld.log
: >"$ldlog"
ldprefix=$("$repo/scripts/elyld-ld-prefix.sh" "$elyld" "$out/ld-prefix" "$ldlog")

cflags=(-O2 -Wall -B"$ldprefix")
# GCC 16 adds -latomic_asneeded even for -static links, where no .a exists.
if "$musl_gcc" -fno-link-libatomic -x c -c /dev/null -o /dev/null 2>/dev/null; then
    cflags+=(-fno-link-libatomic)
fi

# musl's start files live next to libc.a; musl-gcc's specs file names them.
musl_lib=$("$musl_gcc" -print-file-name=libc.a)
musl_lib=$(dirname "$(realpath "$musl_lib")")
if [ ! -f "$musl_lib/rcrt1.o" ]; then
    musl_lib=$(sed -n 's/.*-L\([^ ]*musl[^ ]*\/lib\).*/\1/p' \
        "$(dirname "$(command -v "$musl_gcc")")/../lib/musl-gcc.specs" | head -1)
fi

"$musl_gcc" "${cflags[@]}" -static "$src/init.c" -o "$root/init"
"$musl_gcc" "${cflags[@]}" -static -DELYLD_VARIANT='"musl-static"' \
    "$src/hello.c" -o "$root/bin/hello-static"

# musl-gcc's specs ignore -static-pie, so spell out the static-PIE link.
"$musl_gcc" "${cflags[@]}" -fPIE -nostartfiles -DELYLD_VARIANT='"musl-static-pie"' \
    "$musl_lib/rcrt1.o" "$musl_lib/crti.o" "$(gcc -print-file-name=crtbeginS.o)" \
    "$src/hello.c" \
    "$(gcc -print-file-name=crtendS.o)" "$musl_lib/crtn.o" \
    -Wl,-static,-pie,--no-dynamic-linker \
    -o "$root/bin/hello-static-pie"

cat >"$root/etc/elyld-tests" <<'EOF'
/bin/hello-static hello from musl-static: 42
/bin/hello-static-pie hello from musl-static-pie: 42
EOF

if [ -n "$glibc_sysroot" ]; then
    glibc_lib=$glibc_sysroot/lib
    gcc "${cflags[@]}" -static -DELYLD_VARIANT='"glibc-static"' \
        -nostdinc -isystem "$glibc_sysroot/include" \
        -isystem "$(gcc -print-file-name=include)" \
        -L"$glibc_lib" -B"$glibc_lib" \
        "$src/hello.c" -o "$root/bin/hello-glibc"
    echo "/bin/hello-glibc hello from glibc-static: 42" >>"$root/etc/elyld-tests"
fi

# Every ELF in the image must say ElyLD linked it.
for bin in "$root/init" "$root"/bin/*; do
    if ! readelf -p .comment "$bin" 2>/dev/null | grep -q 'Linker: ElyLD'; then
        echo "$bin was not linked by ElyLD" >&2
        exit 1
    fi
done

# Host sanity check: these are static, so they also run here.
for bin in "$root"/bin/*; do
    "$bin" >/dev/null
done

(cd "$root" && find . -print0 | sort -z | cpio --null -o -H newc --owner=0:0 --quiet) \
    | gzip -9n >"$out/initramfs.cpio.gz"
echo "initramfs: $out/initramfs.cpio.gz ($(wc -l <"$ldlog") ElyLD link steps)"
