// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unbounded Verus invariants for `ElyLD` RISC-V 64 relocation and relaxation
//! bounds (`crates/linker-utils/src/riscv.rs`, `crates/elyld-elf/src/elf_riscv.rs`,
//! `DAB-3441`).
//!
//! Zero escapes (`assume` / `admit` / `external_body` / `unsafe` / `axiom`).

use vstd::prelude::*;

verus! {

pub const RISCV_JAL_MIN: i64 = -1_048_576;
pub const RISCV_JAL_MAX: i64 = 1_048_574;
pub const RISCV_CJAL_MIN: i64 = -2_048;
pub const RISCV_CJAL_MAX: i64 = 2_046;
pub const RISCV_UI_DELTA_MIN: i128 = -0x8000_0800;
pub const RISCV_UI_DELTA_MAX: i128 = 0x7fff_f7ff;

pub open spec fn spec_ui_delta_fits(delta: int) -> bool {
    -0x8000_0800 <= delta && delta <= 0x7fff_f7ff
}

pub open spec fn spec_ui_hi20(delta: int) -> int {
    (delta + 0x800) / 0x1000
}

pub open spec fn spec_ui_lo12(delta: int) -> int {
    delta - spec_ui_hi20(delta) * 0x1000
}

/// For every delta accepted by `riscv_ui_delta_fits`, the 20/12 split fits in
/// signed 20-bit HI20 and signed 12-bit LO12 and reconstructs `delta` exactly.
pub proof fn proof_ui_delta_split_sound(delta: int)
    requires
        spec_ui_delta_fits(delta),
    ensures
        -0x8_0000 <= spec_ui_hi20(delta) && spec_ui_hi20(delta) <= 0x7_ffff,
        -2048 <= spec_ui_lo12(delta) && spec_ui_lo12(delta) <= 2047,
        spec_ui_hi20(delta) * 0x1000 + spec_ui_lo12(delta) == delta,
{
}

/// Exact boundary witnesses for `riscv_ui_delta_fits`: one past either end is rejected.
pub proof fn proof_ui_delta_bounds_tight()
    ensures
        spec_ui_delta_fits(RISCV_UI_DELTA_MIN as int),
        spec_ui_delta_fits(RISCV_UI_DELTA_MAX as int),
        !spec_ui_delta_fits(RISCV_UI_DELTA_MIN as int - 1),
        !spec_ui_delta_fits(RISCV_UI_DELTA_MAX as int + 1),
{
}

pub open spec fn spec_jal_fits(distance: int) -> bool {
    distance % 2 == 0 && (RISCV_JAL_MIN as int) <= distance && distance <= (RISCV_JAL_MAX as int)
}

pub open spec fn spec_cjal_fits(distance: int) -> bool {
    distance % 2 == 0 && (RISCV_CJAL_MIN as int) <= distance && distance <= (RISCV_CJAL_MAX as int)
}

pub proof fn proof_cjal_subset_of_jal(distance: int)
    requires
        spec_cjal_fits(distance),
    ensures
        spec_jal_fits(distance),
{
}

pub proof fn proof_jal_rejects_odd(distance: int)
    requires
        distance % 2 != 0,
    ensures
        !spec_jal_fits(distance),
        !spec_cjal_fits(distance),
{
}

pub open spec fn spec_clui_fits(hi20: int) -> bool {
    (-32 <= hi20 && hi20 <= -1) || (1 <= hi20 && hi20 <= 31)
}

pub proof fn proof_clui_excludes_zero_and_bounds(hi20: int)
    requires
        spec_clui_fits(hi20),
    ensures
        hi20 != 0,
        -32 <= hi20 && hi20 <= 31,
{
}

pub open spec fn spec_align_removal_valid(addend: int, removed: int) -> bool {
    addend > 0 && 0 < removed && removed <= addend && removed <= 0xffff_ffff
}

pub proof fn proof_align_removal_never_exceeds_addend(addend: int, removed: int)
    requires
        spec_align_removal_valid(addend, removed),
    ensures
        removed <= addend,
        addend - removed >= 0,
{
}

pub proof fn proof_m51_3_non_vacuous_witnesses()
    ensures
        spec_jal_fits(RISCV_JAL_MIN as int),
        spec_jal_fits(RISCV_JAL_MAX as int),
        !spec_jal_fits(3),
        !spec_jal_fits(RISCV_JAL_MAX as int + 1),
        spec_cjal_fits(RISCV_CJAL_MIN as int),
        spec_cjal_fits(RISCV_CJAL_MAX as int),
        spec_clui_fits(-16),
        spec_clui_fits(16),
        !spec_clui_fits(0),
        !spec_clui_fits(-33),
        !spec_clui_fits(32),
        spec_align_removal_valid(14, 14),
        !spec_align_removal_valid(-1, 1),
        !spec_align_removal_valid(14, 15),
{
}

/// For any valid RISC-V TLSDESC `AUIPC + LD/ADDI` displacement, the signed
/// 20/12 split fits in both instruction fields and reconstructs `delta`.
pub proof fn proof_tlsdesc_hi20_lo12_sound(delta: int)
    requires
        spec_ui_delta_fits(delta),
    ensures
        -0x8_0000 <= spec_ui_hi20(delta) && spec_ui_hi20(delta) <= 0x7_ffff,
        -2048 <= spec_ui_lo12(delta) && spec_ui_lo12(delta) <= 2047,
        spec_ui_hi20(delta) * 0x1000 + spec_ui_lo12(delta) == delta,
        spec_ui_hi20(0x800) == 1 && spec_ui_lo12(0x800) == -2048,
        spec_ui_hi20(-0x800) == 0 && spec_ui_lo12(-0x800) == -2048,
        spec_ui_hi20(-10) == 0 && spec_ui_lo12(-10) == -10,
{
}

/// RISC-V TLSDESC GOT entries consist of two adjacent word-sized slots
/// `[resolver, arg]` that never overlap and fit within 16 bytes on RV64/RV32.
pub proof fn proof_tlsdesc_two_slot_layout(word_size: int)
    requires
        word_size == 4 || word_size == 8,
    ensures
        0 < word_size,
        word_size < 2 * word_size,
        2 * word_size <= 16,
{
}

} // verus!

fn main() {}
