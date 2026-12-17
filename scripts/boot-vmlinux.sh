#!/usr/bin/env bash
# Boot the validated ElyLD ELF, not the reference image made by Kbuild.
set -euo pipefail
tree=$1
elf=$2
if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
    echo 'Firecracker requires read/write access to /dev/kvm' >&2
    exit 1
fi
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
# Firecracker loads the uncompressed ELF directly. Apply only Kbuild's
# post-link exception/ORC table sort, leaving both original ELFs untouched.
cp "$elf" "$work/vmlinux"
nm -S "$work/vmlinux" > "$work/symbols"
"$tree/scripts/sorttable" -s "$work/symbols" "$work/vmlinux"
boot_args="console=ttyS0 reboot=k pci=off nokaslr panic=1 oops=panic rdinit=/init -- ${args[*]}"
python3 - "$work" "$boot_args" > "$work/config.json" <<'PY'
import json, sys
_, work, args = sys.argv
json.dump({
    "boot-source": {"kernel_image_path": work + "/vmlinux",
                    "initrd_path": work + "/initrd", "boot_args": args},
    "machine-config": {"vcpu_count": 2, "mem_size_mib": 512},
    "drives": [],
}, sys.stdout)
PY
timeout -k 5 120 "${FIRECRACKER:-firecracker}" --no-api --config-file "$work/config.json" \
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
