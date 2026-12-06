#!/usr/bin/env bash
# Create a directory whose `ld`, `ld.bfd`, and `ld.elyld` all run ElyLD.
#
# Usage: elyld-ld-prefix.sh <elyld-binary> <out-dir> [log-file]
#
# Pass `-B<out-dir>` to GCC (or `LD=<out-dir>/ld` to Kbuild) so every link goes
# through ElyLD. Each invocation appends its argv to <log-file> when given, so
# a build can prove afterwards that it never fell back to GNU ld.
set -euo pipefail

elyld=${1:?usage: elyld-ld-prefix.sh <elyld> <out-dir> [log]}
out=${2:?usage: elyld-ld-prefix.sh <elyld> <out-dir> [log]}
log=${3:-}

elyld=$(realpath "$elyld")
mkdir -p "$out"
out=$(realpath "$out")
if [ -n "$log" ]; then
    mkdir -p "$(dirname "$log")"
    log=$(realpath -m "$log")
fi

cat >"$out/ld" <<EOF
#!/usr/bin/env bash
if [ -n "$log" ]; then
    printf '%s\n' "\$PWD: \$*" >>"$log"
fi
# GNU ld keeps every input section unless --gc-sections is passed; ElyLD
# defaults the other way. A later --gc-sections on the command line still wins.
exec "$elyld" --no-gc-sections "\$@"
EOF
chmod +x "$out/ld"
ln -sfn ld "$out/ld.bfd"
ln -sfn ld "$out/ld.elyld"
echo "$out"
