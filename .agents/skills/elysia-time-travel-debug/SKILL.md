---
name: elysia-time-travel-debug
description: Reproducible failure bundle export (--repro-bundle), differential syscall fuzzing (elysian-diff-fuzz), storage/RT chaos (elysian-chaos-monkey), and deterministic replay workflows for Elysia.
---

# Elysia Time-Travel & Reproducible Failure Debugging

## 1. Reproducible Failure Bundles

Export self-contained `manifest.json`, `report.json`, and executable `replay.sh`:

```sh
nix run .#elysian-diff-fuzz -- --diff --shrink --seed 1 --ops 32 \
  --kernel /path/to/elysia --repro-bundle /agents/elysian/host/tmp/repro-df

nix run .#elysian-chaos-monkey -- --mode zfs-raidz --seed 1 \
  --repro-bundle /agents/elysian/host/tmp/repro-cm
```

Pass `--archive-always` to keep bundles even on passing runs, and `--only-indices` to replay shrunk syscall subsets.

## 2. Differential `Elysia-ZFS` RW VFS Fuzzing

```sh
nix run .#elysian-diff-fuzz -- --zfs --diff --seed 1 --ops 24 \
  --kernel /path/to/elysia
```

Runs identical seeded VFS/`fsync`/directory sequences against unmodified OpenZFS `2.4.5` (`zfs.ko`) and `Elysia-ZFS`, diffs `(ret, errno)`, `read_hash`, and `workspace_hash`, and verifies mutated pool images via `elysian-zfs-oracle verify-image`.
