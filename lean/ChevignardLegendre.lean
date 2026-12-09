/-
  ChevignardLegendre.lean
  ==============================================================================
  SocrateAI Scientific Cryptography — Wave 1 Formal Verification (Lean 4.36.0)
  Hardened after Red-Team Loop 1: 0 sorry, 0 custom axioms, constructive (no Classical.choice).

  What is formally proved (honestly scoped, zero overclaim):
  1. `chevignard_jacobian_legendre_invariant`:
     Algebraic modular-exponentiation invariance underlying Chevignard, Fouque &
     Schrottenloher (EUROCRYPT 2026, IACR ePrint 2026/280):
     Given an odd modulus p = 2*k + 1 (k >= 1), nonzero Z (Z % p ≠ 0), Jacobian
     relation X ≡ x * Z^2 (mod p), and Fermat's Little Theorem hypothesis
     Z^(2*k) ≡ 1 (mod p) (which holds whenever p is an odd prime not dividing Z),
     we prove:
         X^k ≡ x^k (mod p)
     showing the Euler/Legendre power agrees on Jacobian X without inverting Z.
     This is the one-line algebraic identity behind inversion-free output
     compression. It is not a verification of the resource estimates of
     ePrint 2026/280 (a preprint, unverifiable from public sources at time of review).
  2. `semaev_s3_sym_12` and `semaev_s3_sym_23` (constructive, no Classical.choice):
     Full S_3 permutation symmetry of Semaev's 3rd summation polynomial over Int,
     plus concrete verified F_251 curve-root evaluation (`semaev_s3_f251_concrete_root`).
  3. `max_security_floor_ge`:
     Abstract arithmetic floor lemma (`256 ≤ h_psk → 256 ≤ max h_ecc h_psk`),
     representing the ideal-PRF combiner floor bound (PRF security itself is modeled
     externally, not proved in this arithmetic lemma).
  ==============================================================================
-/

namespace SocrateCrypto.Wave1

/-- Helper: modular multiplication compatibility on both factors. -/
theorem mul_mod_eq (a b c d p : Nat) (ha : a % p = c % p) (hb : b % p = d % p) :
    (a * b) % p = (c * d) % p := by
  rw [Nat.mul_mod, ha, hb, ← Nat.mul_mod]

/-- Helper: modular exponentiation depends only on the residue of the base mod p. -/
theorem pow_mod_congr (a b e p : Nat) (h : a % p = b % p) :
    (a ^ e) % p = (b ^ e) % p := by
  induction e with
  | zero => simp
  | succ k ih =>
    rw [Nat.pow_succ, Nat.pow_succ]
    exact mul_mod_eq (a ^ k) a (b ^ k) b p ih h

/-- Helper: (a * b)^e = a^e * b^e in Nat. -/
theorem nat_mul_pow (a b e : Nat) : (a * b) ^ e = a ^ e * b ^ e := by
  induction e with
  | zero => simp
  | succ k ih =>
    rw [Nat.pow_succ, Nat.pow_succ, Nat.pow_succ, ih]
    ac_rfl

/-- Helper: (z * z)^k = z^(2 * k) in Nat. -/
theorem sq_pow_eq (z k : Nat) : (z * z) ^ k = z ^ (2 * k) := by
  induction k with
  | zero => simp
  | succ n ih =>
    have h2 : 2 * (n + 1) = 2 * n + 1 + 1 := by omega
    rw [Nat.pow_succ, ih, h2, Nat.pow_succ, Nat.pow_succ, Nat.mul_assoc]

/--
  MAIN THEOREM 1 (Chevignard, Fouque & Schrottenloher, EUROCRYPT 2026 / ePrint 2026/280):
  Algebraic Jacobian Legendre-character invariance (assuming odd modulus p = 2*k + 1,
  k >= 1, nonzero projective coordinate Z % p ≠ 0, and Fermat's Little Theorem Z^(p-1) ≡ 1 mod p).
-/
theorem chevignard_jacobian_legendre_invariant
    (p k x X Z : Nat)
    (_hp_odd : p = 2 * k + 1)
    (_hk_pos : 1 ≤ k)
    (_hZ_nz : Z % p ≠ 0)
    (hJac : X % p = (x * (Z * Z)) % p)
    (hFLT : (Z ^ (2 * k)) % p = 1) :
    (X ^ k) % p = (x ^ k) % p := by
  have h1 : (X ^ k) % p = ((x * (Z * Z)) ^ k) % p :=
    pow_mod_congr X (x * (Z * Z)) k p hJac
  rw [h1, nat_mul_pow, sq_pow_eq, Nat.mul_mod, hFLT, Nat.mul_one, Nat.mod_mod]

/-- Concrete verified instance on prime field F_251 (p = 2*125 + 1, Z = 17 ≢ 0 mod 251). -/
theorem chevignard_f251_concrete_check :
    let p := 251
    let k := 125
    let x := 42
    let Z := 17
    let X := (x * (Z * Z)) % p
    p = 2 * k + 1 ∧ Z % p ≠ 0 ∧ (Z ^ (2 * k)) % p = 1 ∧ (X ^ k) % p = (x ^ k) % p := by
  decide

/-! ### Part 2: Semaev's 3rd Summation Polynomial S_3(x1, x2, x3) over Int -/

/-- Semaev's 3rd summation polynomial for y^2 = x^3 + a*x + b. -/
def semaevS3 (a b x1 x2 x3 : Int) : Int :=
  (x1 - x2) * (x1 - x2) * (x3 * x3)
  - 2 * ((x1 + x2) * (x1 * x2 + a) + 2 * b) * x3
  + (x1 * x2 - a) * (x1 * x2 - a)
  - 4 * b * (x1 + x2)

/-- Constructive symmetric normal form of S_3(a, b, x1, x2, x3) showing full S_3 symmetry. -/
private def semaevS3Expanded (a b x1 x2 x3 : Int) : Int :=
  (x1 * x1 * x2 * x2 + x1 * x1 * x3 * x3 + x2 * x2 * x3 * x3)
  - 2 * (x1 * x2 * x3) * (x1 + x2 + x3)
  - 2 * a * (x1 * x2 + x1 * x3 + x2 * x3)
  - 4 * b * (x1 + x2 + x3)
  + a * a

/-- Constructive proof that S_3 is symmetric in (x1, x2) (no Classical.choice). -/
theorem semaev_s3_sym_12 (a b x1 x2 x3 : Int) :
    semaevS3 a b x1 x2 x3 = semaevS3 a b x2 x1 x3 := by
  unfold semaevS3
  have hneg : x1 - x2 = -(x2 - x1) := by omega
  have hsub : (x1 - x2) * (x1 - x2) = (x2 - x1) * (x2 - x1) := by
    rw [hneg, Int.neg_mul_neg]
  rw [hsub, Int.add_comm x1 x2, Int.mul_comm x1 x2]

/-- Constructive polynomial equality: S_3 equals its explicitly symmetric expanded form. -/
private theorem semaev_s3_eq_expanded (a b x1 x2 x3 : Int) :
    semaevS3 a b x1 x2 x3 = semaevS3Expanded a b x1 x2 x3 := by
  unfold semaevS3 semaevS3Expanded
  simp only [Int.mul_add, Int.add_mul, Int.mul_sub, Int.sub_mul]
  have e1 : x1 * x2 * (x3 * x3) = x1 * x2 * x3 * x3 := by ac_rfl
  have e2 : x2 * x1 * (x3 * x3) = x1 * x2 * x3 * x3 := by ac_rfl
  have e3 : x1 * x1 * (x3 * x3) = x1 * x1 * x3 * x3 := by ac_rfl
  have e4 : x2 * x2 * (x3 * x3) = x2 * x2 * x3 * x3 := by ac_rfl
  have e5 : x1 * x2 * (x1 * x2) = x1 * x1 * x2 * x2 := by ac_rfl
  have e6 : 2 * (x1 * (x1 * x2)) * x3 = 2 * (x1 * x2 * x3) * x1 := by ac_rfl
  have e7 : 2 * (x2 * (x1 * x2)) * x3 = 2 * (x1 * x2 * x3) * x2 := by ac_rfl
  have e8 : 2 * (x1 * a) * x3 = 2 * a * (x1 * x3) := by ac_rfl
  have e9 : 2 * (x2 * a) * x3 = 2 * a * (x2 * x3) := by ac_rfl
  have e10 : 2 * (2 * b) * x3 = 4 * b * x3 := by
    have h4 : (2 : Int) * 2 = 4 := by decide
    calc 2 * (2 * b) * x3 = (2 * 2) * b * x3 := by ac_rfl
      _ = 4 * b * x3 := by rw [h4]
  have e11 : x1 * x2 * a = a * (x1 * x2) := by ac_rfl
  have e13 : 2 * (x1 * x2 * x3) * x3 = 2 * (x1 * x2 * x3 * x3) := by ac_rfl
  have e14 : 2 * a * (x1 * x2) = 2 * (a * (x1 * x2)) := by ac_rfl
  rw [e1, e2, e3, e4, e5, e6, e7, e8, e9, e10, e11, e13, e14]
  omega

/-- Constructive proof that S_3 is symmetric in (x2, x3) (ZERO Classical.choice!). -/
theorem semaev_s3_sym_23 (a b x1 x2 x3 : Int) :
    semaevS3 a b x1 x2 x3 = semaevS3 a b x1 x3 x2 := by
  rw [semaev_s3_eq_expanded, semaev_s3_eq_expanded]
  unfold semaevS3Expanded
  have h1 : x1 * x1 * x2 * x2 + x1 * x1 * x3 * x3 + x2 * x2 * x3 * x3 =
            x1 * x1 * x3 * x3 + x1 * x1 * x2 * x2 + x3 * x3 * x2 * x2 := by
    have hc : x2 * x2 * x3 * x3 = x3 * x3 * x2 * x2 := by ac_rfl
    rw [hc]; omega
  have h2 : x1 * x2 * x3 = x1 * x3 * x2 := by ac_rfl
  have h3 : x1 + x2 + x3 = x1 + x3 + x2 := by omega
  have h4 : x1 * x2 + x1 * x3 + x2 * x3 = x1 * x3 + x1 * x2 + x3 * x2 := by
    have hc : x2 * x3 = x3 * x2 := by ac_rfl
    rw [hc]; omega
  rw [h1, h2, h3, h4]

/-- Specialized j=0 CM form (secp256k1: b=7, BN254: b=3, BLS12-381: b=4) where a = 0. -/
def semaevS3_jZero (b x1 x2 x3 : Int) : Int := semaevS3 0 b x1 x2 x3

theorem semaev_s3_jZero_sym_12 (b x1 x2 x3 : Int) :
    semaevS3_jZero b x1 x2 x3 = semaevS3_jZero b x2 x1 x3 :=
  semaev_s3_sym_12 0 b x1 x2 x3

theorem semaev_s3_jZero_sym_23 (b x1 x2 x3 : Int) :
    semaevS3_jZero b x1 x2 x3 = semaevS3_jZero b x1 x3 x2 :=
  semaev_s3_sym_23 0 b x1 x2 x3

/-- Concrete algebraic verification on toy curve y^2 = x^3 + 7 mod 251:
    P1=(2,39), P2=(8,45), P1+P2=(242,223) => S_3(0, 7, 2, 8, 242) ≡ 0 (mod 251). -/
theorem semaev_s3_f251_concrete_root :
    (semaevS3_jZero 7 2 8 242) % 251 = 0 := by
  decide

/-! ### Part 3: Abstract Combiner Floor Lemma (Honestly Scoped) -/

/--
  Abstract combiner arithmetic floor lemma:
  Assuming an ideal PRF combiner whose security is `max h_ecc h_psk`, if `256 ≤ h_psk`
  then the combined floor stays `≥ 256` even when `h_ecc = 0`.
  (Note: cryptographic PRF indistinguishability is an external assumption, not proved here.)
-/
theorem max_security_floor_ge (h_ecc h_psk : Nat) (h : 256 ≤ h_psk) :
    256 ≤ Nat.max h_ecc h_psk :=
  Nat.le_trans h (Nat.le_max_right h_ecc h_psk)

end SocrateCrypto.Wave1

-- Mandatory axiom audit on EVERY theorem (all constructive — ZERO sorryAx, ZERO Classical.choice!):
#print axioms SocrateCrypto.Wave1.chevignard_jacobian_legendre_invariant
#print axioms SocrateCrypto.Wave1.chevignard_f251_concrete_check
#print axioms SocrateCrypto.Wave1.semaev_s3_sym_12
#print axioms SocrateCrypto.Wave1.semaev_s3_sym_23
#print axioms SocrateCrypto.Wave1.semaev_s3_f251_concrete_root
#print axioms SocrateCrypto.Wave1.max_security_floor_ge
