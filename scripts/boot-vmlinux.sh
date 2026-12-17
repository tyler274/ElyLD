#!/usr/bin/env bash
# Boot the validated ElyLD ELF, not the reference image made by Kbuild.
set -euo pipefail
tree=$1
elf=$2
shift 2
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
selftests=$tree/tools/testing/selftests
programs=(exec/null-argv signal/mangle_uc_sigmask signal/sas ptrace/get_syscall_info)
"${GUEST_CC:-gcc}" -static -O2 scripts/kernel-test-init.c -o "$work/init"
args=()
{
    echo 'dir /dev 755 0 0'
    echo 'dir /proc 755 0 0'
    echo 'nod /dev/console 600 0 0 c 5 1'
    echo 'nod /dev/null 666 0 0 c 1 3'
    echo "file /init $work/init 755 0 0"
    for test in "${programs[@]}"; do
        name=${test##*/}
        "${GUEST_CC:-gcc}" -static -O2 -I"$selftests" "$selftests/$test.c" -o "$work/$name"
        echo "file /$name $work/$name 755 0 0"
        args+=("/$name")
    done
} > "$work/files"
"$tree/usr/gen_init_cpio" "$work/files" > "$work/initrd"
(
    cd "$tree"
    # Reproduce Kbuild's post-link exception/ORC table sort on a private copy.
    cp "$elf" "$work/sorted"
    nm -S "$work/sorted" > "$work/symbols"
    scripts/sorttable -s "$work/symbols" "$work/sorted"
    # Preserve both Kbuild reference files even if packaging fails.
    mv vmlinux.unstripped "$work/oracle.unstripped"
    trap 'mv -f "$work/oracle.unstripped" vmlinux.unstripped; mv -f "$work/oracle" vmlinux' EXIT
    mv vmlinux "$work/oracle"
    cp "$work/sorted" vmlinux.unstripped
    objcopy=objcopy
    if [[ ${LLVM:-} == 1 ]]; then objcopy=llvm-objcopy; fi
    "$objcopy" -R .modinfo -R '.rel*' vmlinux.unstripped vmlinux
    cp vmlinux "$work/stripped"
    # Do not let the top-level make invoke the reference linker again.
    make --no-print-directory -s -j"$(nproc)" -o vmlinux ARCH=x86_64 "$@" bzImage
    cmp "$work/sorted" vmlinux.unstripped
    cmp "$work/stripped" vmlinux
    "$objcopy" -R .comment -S "$work/stripped" "$work/payload"
    cmp "$work/payload" arch/x86/boot/compressed/vmlinux.bin
)
timeout 120 qemu-system-x86_64 -accel tcg -cpu max -m 512M -smp 2 -no-reboot \
    -display none -nodefaults -serial stdio -nic none -kernel "$tree/arch/x86/boot/bzImage" \
    -initrd "$work/initrd" -append "console=ttyS0 nokaslr panic=1 oops=panic rdinit=/init -- ${args[*]}" \
    | tr -d '\r' | tee "$work/serial"
for name in "${args[@]}"; do
    grep -Fxq "PASS $name" "$work/serial"
done
# A zero exit alone is not proof that any subtests ran or that none skipped.
passed=$(grep -Ec '^# Totals: pass:[1-9][0-9]* fail:0 xfail:0 xpass:0 skip:0 error:0$' "$work/serial")
[[ $passed == "${#programs[@]}" ]]
grep -Fxq 'ELYLD KSELFTEST COMPLETE' "$work/serial"
if grep -Ei 'Kernel panic|Oops:|BUG:|^not ok |# SKIP' "$work/serial"; then
    exit 1
fi
