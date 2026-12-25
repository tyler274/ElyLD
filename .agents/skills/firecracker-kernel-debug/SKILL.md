---
name: firecracker-kernel-debug
description: Sub-second Firecracker x86_64 kernel microVM edit-build-boot-assert loops, space-conserving ZFS CoW and read-only SquashFS workflows, QEMU --gdb fallback debugging, and OVMF + swtpm UEFI serial/GDB triage for Elysia.
---

# Firecracker and OVMF Kernel Debug Loops

Choose the fastest tier that answers your verification question:

| Tier | Runner | Typical Latency | Best For |
| --- | --- | --- | --- |
| **Tier 0** | Host `cargo test` / Python `unittest` / `nix-instantiate --parse` | 0.5–10 s | Pure logic, page-table math, parsers, ZFS plan safety, config generation |
| **Tier 1a** | Firecracker (`elysian-firecracker`) | < 1–3 s | Direct PVH `vmlinux` boot, serial assertions, allocator/VM tests |
| **Tier 1b** | QEMU `--gdb` (`elysian-qemu-debug`) | 2–5 s | Interactive GDB/LLDB stepping, `info mem`/`info tlb`, early triple-faults |
| **Tier 1c** | QEMU + OVMF + `swtpm` | 3–10 s | `PhiLia093` UEFI, Secure Boot `PK`/`KEK`/`db`, UKI tamper rejection, TPM2 PCRs |
| **Tier 2** | Full NixOS QEMU VM | 60–300 s | Systemd multi-user boot, ZFS mount, desktop/Wayland login |

## Firecracker Loop Contract

- Always boot with `console=ttyS0 reboot=k panic=1 pci=off` and tee serial output to a persistent log file (`--log <file>`).
- Emit a deterministic exit sentinel (`ELYSIAN_FC_EXIT=<code>`) and trigger reboot so exit codes map cleanly (`0..123`).
- Use ephemeral ZFS clones or read-only SquashFS `/nix/store` images to avoid duplicating multi-gigabyte root disks.
