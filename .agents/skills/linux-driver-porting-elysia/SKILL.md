---
name: linux-driver-porting-elysia
description: Clean-room Linux-to-Elysia Rust 2024+ driver porting guide covering PCIe ECAM, BAR/PAT WC/UC mapping, MSI/MSI-X async IRQ-to-waker bridges, DMA sg_table, dma-buf P2P, NVMe, xHCI/HID/uinput, and open DRM multi-vendor stacks across the 3-device hardware matrix.
---

# Clean-Room Linux-to-Elysia Driver Porting

Use this skill when porting hardware drivers to **Elysia** (`x86_64` / `aarch64` / `riscv64`, Rust 2024+ `#![no_std]`) targeting the three-device reference hardware matrix:

1. **Cyrene** (AMD Zen 5 workstation + Radeon 610M iGPU + NVIDIA RTX 5090).
2. **ThinkPad P16 Gen 2** (`21FA002TUS`).
3. **Surface Pro 11** (`X1E80100`, `denali-oled`).

## 1. Clean-Room Porting Principles

- Express Linux driver state machines using Rust 2024 typestates, `Pin` for DMA descriptors, drop-guard rollback on partial probe failure, and `#![forbid(unsafe_code)]` protocol crates decoupled from MMIO registers via `elysia-ostd`.
- **Strict provenance & volatile MMIO**: Never form `&mut` references to MMIO BARs or DMA rings. Use `elysia-ostd`'s typed `MmioRegion`, `DmaBuffer`, and `TypedIo` wrappers with `const` layout assertions.
- **License hygiene**: Keep drivers clean-room Rust aligned with repository licensing, referencing hardware specs and public UAPI contracts.

## 2. Staged Bring-Up Order

1. **Bus & Storage:** PCIe ECAM (ACPI `MCFG`), BAR sizing, `IA32_PAT` (`UC`/`UC-` for control registers, `WC` for prefetchable VRAM), MSI/MSI-X, NVMe PRP/SGL async SQ/CQ rings (`elysian-qemu-debug --nvme-size 64M`).
2. **Display & DRM:** Shared `drm` core (`gem`, `gpuvm`, `drm_exec`, `drm_syncobj`, `dma_buf`) plus vendor crates (`drm-amd`, `drm-intel`, `drm-msm`), tested first on `virtio-gpu-pci`.
3. **USB & Input:** xHCI TRB/Event rings, HID parsers, `/dev/input/event*`, `/dev/uinput` (`elysian-qemu-debug --xhci`).
4. **Networking & Audio:** RX/TX DMA pools, NAPI-style async poll, `request_firmware`, ALSA/V4L2 binary ioctls.
5. **P2P & Quarantine:** Registered `dma-buf` lifecycles guarded by PCIe ACS checks and per-device IOMMU domains (`iommu::amd_vi`).

## 3. Faulty & Malicious Hardware Threat Model & Safety-Critical Safeguards

Treat every external PCIe, USB, Thunderbolt, NVMe, GPU, NIC, and platform-firmware device as **potentially faulty or untrusted**, enforcing DO-178C/ISO-26262-grade bounded execution and fail-closed isolation. Every driver, bus, firmware-parser, and IOMMU PR must verify all applicable safeguards below:

- [ ] **(a) Copy-once DMA bounce/descriptor guards (no double-fetch TOCTOU `CWE-367`):** Snapshot every device-writable descriptor, completion entry, and DMA payload header exactly once into kernel-owned memory before validation or indexing; never re-read validated fields from DMA-accessible memory.
- [ ] **(b) Bounded MMIO polling and hot-unplug fault rejection:** Every MMIO wait loop uses an explicit finite iteration or deadline bound (never unbounded spin) and explicitly rejects all-ones bus-fault / surprise-removal reads (`0xFFFF_FFFF` for 32-bit, `0xFFFF_FFFF_FFFF_FFFF` for 64-bit, `0xFFFF` for 16-bit where defined), transitioning the device cleanly to a faulted/quarantined state.
- [ ] **(c) Strict default-deny IOMMU/DMA-window and table validation:** Enforce default-deny per-device IOMMU domains with exact least-privilege IOVA windows; validate every BAR, ECAM, ACPI, and FDT region with checked arithmetic for alignment, bounds, and pairwise non-overlap before mapping or granting DMA access.
- [ ] **(d) IRQ storm rate-limiting and MCE/ECC poison-page quarantine:** Rate-limit and mask runaway interrupt lines (including stuck level-triggered IRQs and spurious MSI/MSI-X floods) to preserve bounded scheduler latency; permanently quarantine MCE/ECC-poisoned physical frames so the allocator never re-issues them.
- [ ] **(e) 4-tool formal verification:** Back driver state machines, DMA/descriptor validation, and concurrent IRQ-to-waker or refcount paths with Verus (`forall N` invariants), Loom DPOR (`LOOM_MAX_PREEMPTIONS=2`), Kani (`--solver cadical`, zero `kani::assume`), and Miri Tree Borrows with leak detection enabled (see `elysia-formal-concurrency`).
