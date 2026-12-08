/-!
# Wave 4 — Constructive Lean 4 Soundness Proof for the Mini-CIRG Fail-Closed CI Gate

Proves constructive soundness, monotonicity, algebraic monoid properties,
negative-control fail-closed enforcement (`AutoevolveAI`), and Dudect Welch's
$|t| > 4.5$ symmetry for the Wave 4 Mini-CIRG (`GWAYA` + `AMCP` + `AutoevolveAI`
+ timing leakage) cryptographic release gate.

Strictly constructive: ZERO `sorryAx`, ZERO `Classical.choice`, ZERO custom axioms.
-/

namespace MiniCirgGate

/-- Four-tier severity accounting vector across a repository or fleet scan. -/
structure FindingCounts where
  crit : Nat
  high : Nat
  med  : Nat
  low  : Nat
deriving DecidableEq, Repr

/-- Binary fail-closed release verdict. -/
inductive GateVerdict where
  | Pass
  | Fail
deriving DecidableEq, Repr

/-- Complete Mini-CIRG gate input state for a single audit run. -/
structure GateInput where
  findings          : FindingCounts
  negControlsPassed : Bool
  leanZeroSorry     : Bool
  timingLeakFree    : Bool
deriving DecidableEq, Repr

/-- Merge two audit finding vectors additively across an AMCP fleet scan. -/
def mergeFindings (a b : FindingCounts) : FindingCounts :=
  { crit := a.crit + b.crit
    high := a.high + b.high
    med  := a.med  + b.med
    low  := a.low  + b.low }

/-- Empty (clean) finding vector. -/
def emptyFindings : FindingCounts :=
  { crit := 0, high := 0, med := 0, low := 0 }

/-- Merge two GateInputs across a multi-service fleet (fail-closed conjunction). -/
def mergeInputs (a b : GateInput) : GateInput :=
  { findings          := mergeFindings a.findings b.findings
    negControlsPassed := a.negControlsPassed && b.negControlsPassed
    leanZeroSorry     := a.leanZeroSorry && b.leanZeroSorry
    timingLeakFree    := a.timingLeakFree && b.timingLeakFree }

/-- Combine two gate verdicts (Fail is absorbing). -/
def mergeVerdict (v1 v2 : GateVerdict) : GateVerdict :=
  match v1, v2 with
  | .Pass, .Pass => .Pass
  | _,     _     => .Fail

/-- Exact fail-closed GWAYA Mini-CIRG release gate evaluator. -/
def evalGate (g : GateInput) : GateVerdict :=
  if g.findings.crit == 0 && g.findings.high == 0
      && g.negControlsPassed && g.leanZeroSorry && g.timingLeakFree then
    .Pass
  else
    .Fail

/-- Exact integer-scaled Dudect Welch t-test squared threshold predicate:
    `(|meanA - meanB|^2 * 100) > 2025 * (varA + varB)` models `|t| > 4.5`
    without floating-point rounding ambiguity (4.5^2 = 20.25 = 2025/100).
    Variances `varA varB : Nat` are strictly non-negative by construction. -/
def dudectLeakDetected (meanA meanB : Int) (varA varB : Nat) : Bool :=
  decide ((meanA - meanB) * (meanA - meanB) * 100 > 2025 * Int.ofNat (varA + varB))

/-! ## Theorem 1–4: Fail-Closed Soundness Invariants -/

theorem gate_fail_closed_on_critical (g : GateInput) (h : g.findings.crit ≥ 1) :
    evalGate g = .Fail := by
  unfold evalGate
  have hne : (g.findings.crit == 0) = false := by
    cases hc : g.findings.crit with
    | zero =>
      rw [hc] at h
      exact absurd h (by decide)
    | succ k => rfl
  simp [hne]

theorem gate_fail_closed_on_high (g : GateInput) (h : g.findings.high ≥ 1) :
    evalGate g = .Fail := by
  unfold evalGate
  have hne : (g.findings.high == 0) = false := by
    cases hh : g.findings.high with
    | zero =>
      rw [hh] at h
      exact absurd h (by decide)
    | succ k => rfl
  simp [hne]

theorem gate_fail_closed_on_neg_control_failure (g : GateInput)
    (h : g.negControlsPassed = false) :
    evalGate g = .Fail := by
  unfold evalGate
  simp [h]

theorem gate_fail_closed_on_lean_sorry (g : GateInput)
    (h : g.leanZeroSorry = false) :
    evalGate g = .Fail := by
  unfold evalGate
  simp [h]

theorem gate_fail_closed_on_timing_leak (g : GateInput)
    (h : g.timingLeakFree = false) :
    evalGate g = .Fail := by
  unfold evalGate
  simp [h]

/-! ## Theorem 6–8: Fleet Composition Homomorphism & Monotonicity -/

private theorem nat_add_eq_zero_iff (x y : Nat) :
    ((x + y) == 0) = ((x == 0) && (y == 0)) := by
  cases x with
  | zero =>
    cases y with
    | zero => rfl
    | succ k => rfl
  | succ m =>
    simp [Nat.succ_add]

theorem evalGate_merge_homomorphism (a b : GateInput) :
    evalGate (mergeInputs a b) = mergeVerdict (evalGate a) (evalGate b) := by
  unfold evalGate mergeInputs mergeFindings mergeVerdict
  simp only [nat_add_eq_zero_iff]
  cases ha_c : (a.findings.crit == 0) <;>
  cases hb_c : (b.findings.crit == 0) <;>
  cases ha_h : (a.findings.high == 0) <;>
  cases hb_h : (b.findings.high == 0) <;>
  cases ha_n : a.negControlsPassed <;>
  cases hb_n : b.negControlsPassed <;>
  cases ha_l : a.leanZeroSorry <;>
  cases hb_l : b.leanZeroSorry <;>
  cases ha_t : a.timingLeakFree <;>
  cases hb_t : b.timingLeakFree <;>
  rfl

theorem fleet_fail_left_absorbs (a b : GateInput) (h : evalGate a = .Fail) :
    evalGate (mergeInputs a b) = .Fail := by
  rw [evalGate_merge_homomorphism, h]
  rfl

theorem fleet_fail_right_absorbs (a b : GateInput) (h : evalGate b = .Fail) :
    evalGate (mergeInputs a b) = .Fail := by
  rw [evalGate_merge_homomorphism, h]
  cases evalGate a <;> rfl

/-! ## Theorem 9–10: Algebraic Monoid Laws on Findings & Verdicts -/

theorem mergeFindings_assoc (a b c : FindingCounts) :
    mergeFindings (mergeFindings a b) c = mergeFindings a (mergeFindings b c) := by
  cases a; cases b; cases c
  unfold mergeFindings
  simp [Nat.add_assoc]

theorem mergeFindings_comm (a b : FindingCounts) :
    mergeFindings a b = mergeFindings b a := by
  cases a; cases b
  unfold mergeFindings
  simp [Nat.add_comm]

theorem mergeVerdict_pass_identity (v : GateVerdict) :
    mergeVerdict .Pass v = v ∧ mergeVerdict v .Pass = v := by
  cases v <;> exact ⟨rfl, rfl⟩

/-! ## Theorem 11–12: Constructive Dudect Welch $|t| > 4.5$ Symmetry & Positive Detection -/

private theorem int_diff_sq_symm (x y : Int) :
    (x - y) * (x - y) = (y - x) * (y - x) := by
  have h : x - y = -(y - x) := by omega
  rw [h, Int.neg_mul_neg]

theorem dudect_threshold_symmetric (meanA meanB : Int) (varA varB : Nat) :
    dudectLeakDetected meanA meanB varA varB =
    dudectLeakDetected meanB meanA varB varA := by
  unfold dudectLeakDetected
  have h1 : (meanA - meanB) * (meanA - meanB) = (meanB - meanA) * (meanB - meanA) :=
    int_diff_sq_symm meanA meanB
  have h2 : varA + varB = varB + varA := Nat.add_comm varA varB
  rw [h1, h2]

theorem dudect_zero_shift_nonneg_var_no_leak (m : Int) (vA vB : Nat) :
    dudectLeakDetected m m vA vB = false := by
  unfold dudectLeakDetected
  have h0 : (m - m) * (m - m) * 100 = 0 := by omega
  have hnn : (0 : Int) ≤ Int.ofNat (vA + vB) := Int.natCast_nonneg (vA + vB)
  have h1 : ¬ ((0 : Int) > 2025 * Int.ofNat (vA + vB)) := by omega
  rw [h0]
  exact decide_eq_false h1

theorem dudect_concrete_leak_detected :
    dudectLeakDetected 150 100 10 10 = true := by
  decide

#print axioms gate_fail_closed_on_critical
#print axioms gate_fail_closed_on_high
#print axioms gate_fail_closed_on_neg_control_failure
#print axioms gate_fail_closed_on_lean_sorry
#print axioms gate_fail_closed_on_timing_leak
#print axioms evalGate_merge_homomorphism
#print axioms fleet_fail_left_absorbs
#print axioms fleet_fail_right_absorbs
#print axioms mergeFindings_assoc
#print axioms mergeFindings_comm
#print axioms mergeVerdict_pass_identity
#print axioms dudect_threshold_symmetric
#print axioms dudect_zero_shift_nonneg_var_no_leak
#print axioms dudect_concrete_leak_detected

end MiniCirgGate
