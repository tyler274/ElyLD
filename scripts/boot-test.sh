#!/usr/bin/env bash
# Boot a kernel + initramfs under qemu-system-x86_64 and pass only if the
# init prints ELYLD-BOOT-OK on the serial console before the timeout.
#
# Usage: boot-test.sh [--kernel bzImage] [--initrd FILE] [--timeout SECS] [--log FILE]
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
kernel=$repo/target/boot-loop/linux/bzImage
initrd=$repo/target/boot-loop/initramfs/initramfs.cpio.gz
timeout_secs=${ELYLD_BOOT_TIMEOUT:-120}
log=$repo/target/boot-loop/console.log

while [ "$#" -gt 0 ]; do
    case "$1" in
        --kernel) kernel=$2; shift ;;
        --initrd) initrd=$2; shift ;;
        --timeout) timeout_secs=$2; shift ;;
        --log) log=$2; shift ;;
        -h|--help) sed -n '2,5p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 1 ;;
    esac
    shift
done

for f in "$kernel" "$initrd"; do
    [ -f "$f" ] || { echo "missing $f" >&2; exit 1; }
done

accel=(-accel tcg)
if [ -w /dev/kvm ]; then
    accel=(-accel kvm -cpu host)
fi

mkdir -p "$(dirname "$log")"
echo "booting $kernel with $initrd (timeout ${timeout_secs}s, log $log)"
set +e
timeout --foreground "$timeout_secs" qemu-system-x86_64 \
    "${accel[@]}" -m 512 -smp 2 \
    -nographic -no-reboot \
    -serial mon:stdio \
    -kernel "$kernel" -initrd "$initrd" \
    -append "console=ttyS0 earlyprintk=serial,ttyS0 panic=-1 rdinit=/init" \
    </dev/null 2>&1 | tee "$log"
statuses=("${PIPESTATUS[@]}")
set -e

if [ "${statuses[1]}" -ne 0 ]; then
    echo "boot test failed: console logging exited ${statuses[1]}" >&2
    exit "${statuses[1]}"
fi
if [ "${statuses[0]}" -ne 0 ]; then
    echo "boot test failed: QEMU/timeout exited ${statuses[0]} (timeout ${timeout_secs}s)" >&2
    exit "${statuses[0]}"
fi
if grep -q 'ELYLD-BOOT-FAIL' "$log"; then
    echo "boot test failed: init reported failures" >&2
elif grep -q 'Kernel panic' "$log"; then
    echo "boot test failed: kernel panic" >&2
elif grep -Eq $'^ELYLD-BOOT-OK\r?$' "$log"; then
    echo "boot test passed"
    exit 0
else
    echo "boot test failed: QEMU exited without a success marker" >&2
fi
exit 1
