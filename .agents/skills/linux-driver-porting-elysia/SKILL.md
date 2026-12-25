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
