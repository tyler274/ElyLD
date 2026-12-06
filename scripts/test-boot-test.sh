#!/usr/bin/env bash
# Regression tests for boot-test.sh's serial markers and process exit statuses.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"
touch "$work/kernel" "$work/initrd"
cat >"$work/bin/timeout" <<'EOF'
#!/usr/bin/env bash
printf '%b' "$TEST_CONSOLE"
exit "$TEST_QEMU_STATUS"
EOF
chmod +x "$work/bin/timeout"

check() {
    local name=$1 expected=$2 console=$3 qemu_status=$4 status
    set +e
    PATH="$work/bin:$PATH" TEST_CONSOLE="$console" TEST_QEMU_STATUS="$qemu_status" \
        bash "$repo/scripts/boot-test.sh" --kernel "$work/kernel" --initrd "$work/initrd" \
        --log "$work/console.log" >"$work/output" 2>&1
    status=$?
    set -e
    if [ "$status" -ne "$expected" ]; then
        printf '%s: expected status %s, got %s\n' "$name" "$expected" "$status" >&2
        cat "$work/output" >&2
        exit 1
    fi
    printf 'PASS: %s\n' "$name"
}

check success 0 'ELYLD-BOOT-OK\n' 0
check serial-crlf 0 'ELYLD-BOOT-OK\r\n' 0
check timeout-after-marker 124 'ELYLD-BOOT-OK\n' 124
check qemu-error-after-marker 42 'ELYLD-BOOT-OK\n' 42
check no-marker 1 'no marker\n' 0
check failure-overrides-success 1 'ELYLD-BOOT-OK\nELYLD-BOOT-FAIL\n' 0
check panic-overrides-success 1 'ELYLD-BOOT-OK\nKernel panic\n' 0
check embedded-marker 1 'not a marker: ELYLD-BOOT-OK\n' 0

cat >"$work/bin/tee" <<'EOF'
#!/usr/bin/env bash
cat >/dev/null
exit 23
EOF
chmod +x "$work/bin/tee"
check logging-error 23 'ELYLD-BOOT-OK\n' 0
