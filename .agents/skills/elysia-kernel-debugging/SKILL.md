---
name: elysia-kernel-debugging
description: End-to-end debugging playbook for Elysia covering Firecracker auto-symbolized panic/fault triage, QEMU q35 PCIe/NVMe/virtio-gpu GDB sessions, GSBASE/CR3/ElyMalloc inspection, and Kani/Miri verification loops.
---

# Elysia Kernel Debugging Playbook

Playbook for diagnosing panics, `#PF`, `#GP`, `#DF`, SMP deadlocks, syscall bugs, and driver failures in **Elysia**.

## Edit-Build-Debug Hierarchy

1. **Host logic & UB first (< 10 s):** Run `cargo test -p <crate>` and strict-provenance Miri (`MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance -Zmiri-ignore-leaks" cargo +nightly miri test -p <crate>`) before booting a VM.
2. **Firecracker auto-symbolization (< 1 s):**
   ```sh
   nix run .#elysian-firecracker -- --kernel /path/to/elysia.elf --symbolize
   nix run .#elysian-symbolize -- --kernel /path/to/elysia.elf /agents/elysian/host/tmp/serial.log
   ```
3. **QEMU `q35` + GDB interactive triage:**
   ```sh
   nix run .#elysian-qemu-debug -- \
     --kernel /path/to/elysia.elf \
     --rw-rootfs /path/to/rootfs.ext4 \
     --ro-drive /path/to/store.squashfs \
     --nvme-size 64M --virtio-gpu --xhci
   ```
   Inspect `CR3`, `GSBASE`, page tables (`info mem`), and `ElyMalloc` freelist/canary trailers at fault time before modifying code.
