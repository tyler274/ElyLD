// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unbounded Verus invariants for `ElyLD` PE32+ RISC-V64 relocations and base
//! relocation framing (`crates/elyld-pe/src/reloc.rs`, `DAB-1131`, `DAB-673`).
//!
//! Zero escapes (`assume` / `admit` / `external_body` / `unsafe` / `axiom`).

use vstd::prelude::*;

verus! {

/// Signed 20/12 split used by `R_RISCV_HI20`/`R_RISCV_LO12_*` and `PCREL_*`.
pub open spec fn riscv_hi20(value: int) -> int {
    (value + 0x800) / 0x1000
}

pub open spec fn riscv_lo12(value: int) -> int {
    value - (riscv_hi20(value) * 0x1000)
}

pub proof fn proof_riscv_hi20_lo12_reconstructs_value(value: int)
    ensures
        riscv_hi20(value) * 0x1000 + riscv_lo12(value) == value,
{
}

pub open spec fn riscv_branch_delta_valid(delta: int) -> bool {
    delta % 2 == 0 && -4096 <= delta && delta <= 4094
}

pub open spec fn riscv_jal_delta_valid(delta: int) -> bool {
    delta % 2 == 0 && -1_048_576 <= delta && delta <= 1_048_574
}

pub proof fn proof_riscv_branch_subset_of_jal(delta: int)
    requires
        riscv_branch_delta_valid(delta),
    ensures
        riscv_jal_delta_valid(delta),
{
}

pub open spec fn pe_reloc_block_size(unique_entries: nat) -> nat {
    let padded = if unique_entries % 2 == 0 { unique_entries } else { unique_entries + 1 };
    8 + padded * 2
}

pub proof fn proof_pe_reloc_block_4byte_aligned(unique_entries: nat)
    ensures
        pe_reloc_block_size(unique_entries) >= 8,
        pe_reloc_block_size(unique_entries) % 4 == 0,
{
}

pub proof fn proof_pe_riscv_non_vacuous_witnesses()
    ensures
        riscv_branch_delta_valid(-4096),
        !riscv_branch_delta_valid(4096),
        !riscv_branch_delta_valid(3),
        riscv_jal_delta_valid(0x1024),
        !riscv_jal_delta_valid(1_048_576),
        pe_reloc_block_size(1) == 12,
        pe_reloc_block_size(2) == 12,
        pe_reloc_block_size(3) == 16,
{
}

} // verus!

fn main() {}
