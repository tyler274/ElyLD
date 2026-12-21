#!/usr/bin/env bash
# Audit `#![forbid(unsafe_code)]` and `unsafe` TCB surface across ElyLD workspace crates.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

PURE_SAFE_CRATES=(
  elyld-pe
  elyld-error
  elyld-scripts
  elyld-platform
  elyld-wasm
  elyld-macho
  elyld-hardening
  linker-utils
  linker-layout
  linker-trace
)

fail=0
pure_safe_loc=0

for crate in "${PURE_SAFE_CRATES[@]}"; do
  lib_rs="$ROOT/crates/$crate/src/lib.rs"
  if [[ ! -f "$lib_rs" ]]; then
    echo "FAIL: missing $lib_rs" >&2
    fail=1
    continue
  fi
  if ! grep -q '^#!\[forbid(unsafe_code)\]' "$lib_rs"; then
    echo "FAIL: $crate missing #![forbid(unsafe_code)] in src/lib.rs" >&2
    fail=1
  fi

  unsafe_hits="$(
    find "$ROOT/crates/$crate/src" -name '*.rs' -print0 | xargs -0 awk '
      {
        line = $0
        sub(/\/\/.*/, "", line)
        gsub(/"([^"\\]|\\.)*"/, "\"\"", line)
        if (line ~ /(^|[^[:alnum:]_])unsafe([^[:alnum:]_]|$)/) {
          printf "%s:%d: %s\n", FILENAME, FNR, $0
        }
      }
    '
  )"
  if [[ -n "$unsafe_hits" ]]; then
    echo "FAIL: unexpected unsafe in pure-safe crate $crate:" >&2
    echo "$unsafe_hits" >&2
    fail=1
  fi

  crate_loc="$(find "$ROOT/crates/$crate/src" -name '*.rs' -print0 | xargs -0 cat | wc -l)"
  pure_safe_loc=$((pure_safe_loc + crate_loc))
done

total_loc="$(find "$ROOT/crates" -path '*/src/*.rs' -print0 | xargs -0 cat | wc -l)"
echo "TCB unsafe audit: ${#PURE_SAFE_CRATES[@]} pure-safe crates (#![forbid(unsafe_code)]), pure_safe_loc=${pure_safe_loc}/${total_loc}"

exit "$fail"
