---
name: elysia-nested-vmm-debug
description: KVM and nested SVM/VMX virtualization bring-up and debugging with elysian-qemu-debug, elysian-nested-virt-oracle, and Elysia's vmm/nested-svm/vbs crates.
---

# Elysia KVM & Nested Virtualization Debugging

## 1. L1 KVM Guest & L0→L1→L2 Nested Oracles

```sh
nix run .#elysian-qemu-debug -- --kvm-vmm-test
nix run .#elysian-qemu-debug -- --nested-vmm-test
nix run .#elysian-nested-virt-oracle -- probe-host
nix run .#elysian-nested-virt-oracle -- run
```

- L1 probe checks `KVM_GET_API_VERSION == 12`, VM/vCPU creation, `OUT 0x3f8` + `HLT`, emitting `KVM_VMM_PASS` (or honest `KVM_VMM_SKIP` when `/dev/kvm` is absent).
- Nested probe boots L0 with `+svm` and `kvm_amd.nested=1 kvm_intel.nested=1`, reporting `skipped:l1-nested-unavailable` honestly when nested KVM is unavailable.

## 2. Core Invariants (`vmm`, `nested-svm`, `vbs`)

- AMD APM Vol. 2 `Vmcb` layout (`4096 B`, save area at `0x400`, required `VMRUN`/`IOIO`/`MSR`/`SHUTDOWN` intercepts).
- 4-level NPT/EPT containment with strict GPA/HPA disjointness and `W^X`.
- Dual-VTL (`VTL0` / `VTL1`) separation forbidding `L0Private` and `Vtl1Private` mappings in `VTL0` and requiring explicit scrub-before-reclaim (`Wiping -> Free`).
