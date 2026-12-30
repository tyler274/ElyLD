-- SPDX-FileCopyrightText: Copyright 2026 Tyler Port
-- SPDX-License-Identifier: MIT OR Apache-2.0
-- Core-only Lean 4 mechanization for ElyLD RISC-V 64 relocation and relaxation
-- invariants (DAB-3441). Zero sorry, zero custom axioms.

namespace ElyLD.M51_3RiscV64Reloc

def RISCV_JAL_MIN : Int := -1048576
def RISCV_JAL_MAX : Int := 1048574
def RISCV_CJAL_MIN : Int := -2048
def RISCV_CJAL_MAX : Int := 2046
def RISCV_UI_DELTA_MIN : Int := -2147485696
def RISCV_UI_DELTA_MAX : Int := 2147481599

def jalFits (d : Int) : Bool :=
  d % 2 == 0 && RISCV_JAL_MIN <= d && d <= RISCV_JAL_MAX

def cjalFits (d : Int) : Bool :=
  d % 2 == 0 && RISCV_CJAL_MIN <= d && d <= RISCV_CJAL_MAX

def uiDeltaFits (d : Int) : Bool :=
  RISCV_UI_DELTA_MIN <= d && d <= RISCV_UI_DELTA_MAX

def uiHi20 (d : Int) : Int :=
  (d + 2048) / 4096

def uiLo12 (d : Int) : Int :=
  d - uiHi20 d * 4096

theorem ui_delta_reconstructs (d : Int) :
    uiHi20 d * 4096 + uiLo12 d = d := by
  simp [uiLo12]
  omega

theorem ui_delta_bounds_tight_min : uiDeltaFits RISCV_UI_DELTA_MIN = true := by
  decide

theorem ui_delta_bounds_tight_max : uiDeltaFits RISCV_UI_DELTA_MAX = true := by
  decide

theorem ui_delta_below_min_rejected : uiDeltaFits (RISCV_UI_DELTA_MIN - 1) = false := by
  decide

theorem ui_delta_above_max_rejected : uiDeltaFits (RISCV_UI_DELTA_MAX + 1) = false := by
  decide

theorem ui_split_in_range (d : Int)
    (hmin : RISCV_UI_DELTA_MIN <= d)
    (hmax : d <= RISCV_UI_DELTA_MAX) :
    -524288 <= uiHi20 d ∧ uiHi20 d <= 524287 ∧ -2048 <= uiLo12 d ∧ uiLo12 d <= 2047 := by
  simp [uiHi20, uiLo12, RISCV_UI_DELTA_MIN, RISCV_UI_DELTA_MAX] at *
  omega

theorem cjal_implies_jal (d : Int) (h : cjalFits d = true) : jalFits d = true := by
  unfold cjalFits jalFits at *
  simp only [Bool.and_eq_true, RISCV_CJAL_MIN, RISCV_CJAL_MAX, RISCV_JAL_MIN, RISCV_JAL_MAX] at h ⊢
  refine ⟨⟨h.1.1, decide_eq_true ?_⟩, decide_eq_true ?_⟩
  · have hlo : (-2048 : Int) ≤ d := of_decide_eq_true h.1.2
    omega
  · have hhi : d ≤ (2046 : Int) := of_decide_eq_true h.2
    omega

theorem odd_jal_rejected (d : Int) (h : d % 2 ≠ 0) : jalFits d = false := by
  simp [jalFits]
  intro heven
  exact False.elim (h heven)

def cluiFits (hi20 : Int) : Bool :=
  (-32 <= hi20 && hi20 <= -1) || (1 <= hi20 && hi20 <= 31)

theorem clui_nonzero_and_bounded (hi20 : Int) (h : cluiFits hi20 = true) :
    hi20 ≠ 0 ∧ -32 <= hi20 ∧ hi20 <= 31 := by
  unfold cluiFits at h
  simp [Bool.or_eq_true, Bool.and_eq_true] at h
  omega

theorem align_removal_nonneg_remainder (addend removed : Int)
    (_hpos : 0 < addend) (_hlo : 0 < removed) (hle : removed <= addend) :
    0 <= addend - removed := by
  omega

theorem tlsdesc_sign_wrap_0x800 :
    uiHi20 2048 = 1 ∧ uiLo12 2048 = -2048 ∧
    uiHi20 (-2048) = 0 ∧ uiLo12 (-2048) = -2048 ∧
    uiHi20 (-10) = 0 ∧ uiLo12 (-10) = -10 := by
  decide

theorem tlsdesc_split_sound (d : Int)
    (hmin : RISCV_UI_DELTA_MIN <= d)
    (hmax : d <= RISCV_UI_DELTA_MAX) :
    uiHi20 d * 4096 + uiLo12 d = d ∧
    -524288 <= uiHi20 d ∧ uiHi20 d <= 524287 ∧
    -2048 <= uiLo12 d ∧ uiLo12 d <= 2047 := by
  exact ⟨ui_delta_reconstructs d, ui_split_in_range d hmin hmax⟩

theorem tlsdesc_two_slot_layout (wordSize : Int)
    (hws : wordSize = 4 ∨ wordSize = 8) :
    0 < wordSize ∧ wordSize < 2 * wordSize ∧ 2 * wordSize <= 16 := by
  omega

end ElyLD.M51_3RiscV64Reloc
