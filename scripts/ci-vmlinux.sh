#!/usr/bin/env bash
# Build the reference image and inputs together. Never reuse an ElyLD output.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tree=$work/linux-7.1
features=fork,zstd,mimalloc
make_args=()
case ${1:?expected GNU or ThinLTO} in
    GNU)
        export ELYLD_LINUX_TREE=$tree
        # Kbuild uses vmlinux.o rather than vmlinux.a for IBT and LTO.
        image=vmlinux/vmlinux.wild
        config=(-e X86_KERNEL_IBT)
        tests=(vmlinux vmlinux-incremental vmlinux-incremental-dirty)
        ;;
    ThinLTO)
        export ELYLD_LINUX_LTO_TREE=$tree LLVM=1
        # LLD only suffix-merges strings at -O2. ElyLD and GNU ld do so by default.
        make_args=('LD=ld.lld -O2')
        features+=,plugins
        image=vmlinux-lto/vmlinux.lto.wild
        config=(-d LTO_NONE -e LTO_CLANG_THIN)
        tests=(vmlinux-lto vmlinux-lto-incremental)
        ;;
    *) exit 2 ;;
esac
(
    cd "$work"
    curl -fSL --retry 3 https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-7.1.tar.xz -o linux-7.1.tar.xz
    sha256sum -c <<< '691f44797fbe790dc8a321604c927087526ad27b6d649925d60f8eed0a2564a0  linux-7.1.tar.xz'
    tar xf linux-7.1.tar.xz
    cd "$tree"
    export ARCH=x86_64
    make -s tinyconfig
    scripts/config -e 64BIT -e PRINTK -e KALLSYMS -e KALLSYMS_ALL -e SMP \
        -e STACKPROTECTOR -e RELOCATABLE -e MODULES -e EXPERT \
        -e BLK_DEV_INITRD -e BINFMT_ELF -e TTY -e SERIAL_8250 -e SERIAL_8250_CONSOLE \
        -e PROC_FS -e POSIX_TIMERS -e FUTEX -e MULTIUSER \
        -d UNWINDER_GUESS -d UNWINDER_FRAME_POINTER -e UNWINDER_ORC "${config[@]}"
    make -s olddefconfig
    # The ORC lookup table defines text_size, one of the compared symbols.
    grep -Fx CONFIG_UNWINDER_ORC=y .config
    grep -Fx "CONFIG_${config[-1]}=y" .config
    make -s -j"$(nproc)" "${make_args[@]}" vmlinux
)
export ELYLD_TEST_BUILD_DIR=$work/results CARGO_TERM_COLOR=never
# Collect independent runtime evidence even if a symbol comparison fails.
# Every trial remains mandatory, including a nonempty, nonignored result.
failed=0
for test in "${tests[@]}"; do
    if ! cargo test --locked --profile ci -p elyld --no-default-features --features "$features" \
        --test integration_tests -- --exact "elf/x86_64/$test" --color never | tee "$work/result" ||
        ! grep -qF 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$work/result"; then
        echo "::error::Required kernel trial failed: $test" >&2
        failed=1
    fi
done
bash scripts/boot-vmlinux.sh "$tree" "$ELYLD_TEST_BUILD_DIR/elf/x86_64/$image" "${make_args[@]}"
exit "$failed"
