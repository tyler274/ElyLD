---
name: elysia-kernel-redteam
description: Authorized purple-team exploit-mitigation verification and regression workflow for Elysia inside local Firecracker, QEMU, and OVMF sandboxes.
---

# Elysia Kernel Red-Team & Purple-Team Playbook

Scope: **authorized local `elysian-realm` sandboxes only** (`elysian-redteam`, `elysian-firecracker`, `elysian-qemu-debug`, `elysian-isolation-audit`). Never run probes against external hosts or bare-metal NVRAM.

## Key Mitigation Suites

- **Memory & usercopy:** canonical/kernel-pointer `EFAULT`, `iovec` overflow `EINVAL`, `NX` and guard-page isolation, `memfd_seal`, `memfd_secret(2)` direct-map teardown, zero-fill hygiene.
- **Process & IPC isolation:** `pr_set_dumpable` / `ptrace` / `process_vm_readv` isolation, Capsicum `FdRights`, Landlock inheritance, `seccomp` / `io_uring` cBPF filtering, `futex` alignment checks.
- **Information-leak scrubbing:** `kptr_restrict` on `/proc/kallsyms`, `dmesg`/syslog, and `/proc/<pid>/maps`, plus speculation-control status checks.
- **Container escape & archive safety:** `am-i-isolated` escape self-checks and `cve-tarmageddon` traversal/link/PAX-desync regression vectors.
