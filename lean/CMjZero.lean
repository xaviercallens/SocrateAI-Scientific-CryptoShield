/-
  CMjZero.lean
  ==========================================================================
  Constructive Lean 4.36.0 Formalization of j = 0 Complex-Multiplication
  Elliptic Curves (y^2 = x^3 + B mod p) and the Gallant-Lambert-Vanstone
  (GLV) Cube-Root-of-Unity Endomorphism phi(x, y) = (beta * x, y).

  Extends SocrateAI's Agora/Geometry/Weierstrass.lean (hexagonal lattice
  curve j = 0, CM by Z[omega]) to cryptographic prime fields F_p covering:
  - secp256k1 (Bitcoin / Ethereum, B = 7, 256-bit prime p and subgroup n)
  - BN254 / alt_bn128 (legacy zk-SNARKs, B = 3, 254-bit prime p and n)
  - BLS12-381 (EIP-2537 / Ethereum PoS, B = 4, 381-bit prime p, 255-bit n)

  Proves constructively (0 sorry, 0 custom axioms, 0 Classical.choice):
  1. Algebraic discriminant of j = 0 curve y^2 = x^3 + B is 27 * B^2.
  2. Cyclotomic implication: (beta^2 + beta + 1) % p = 0 -> beta^3 % p = 1 % p.
  3. Curve preservation: phi(x, y) = (beta*x, y) and phi^2(x, y) = (beta^2*x, y)
     and their negations (-y) all satisfy y^2 ≡ x^3 + B (mod p) (6-fold orbit).
  4. Order-3 automorphism: phi^3(x, y) ≡ (x, y) (mod p).
  5. Exact bit-for-bit verification of the real production cyclotomic &
     cube-root identities (beta mod p, lambda mod n) for secp256k1, BN254,
     and BLS12-381. The matching phi(G) = lambda*G is not proved here.

  Epistemic Tier: VERIFIED_MATH (algebraic identities only; these theorems do not
  establish or bound the hardness of any cryptographic problem)
  ==========================================================================
-/

namespace SocrateCrypto.CMjZero

/-- Algebraic discriminant 4*a^3 + 27*b^2 of a short Weierstrass curve
    (integer counterpart of Agora.Geometry.WeierstrassCurve.algebraic_discriminant). -/
def algebraicDiscriminant (a b : Int) : Int :=
  4 * a * a * a + 27 * b * b

/-- Curve membership predicate for j = 0 curves y^2 ≡ x^3 + B (mod p). -/
def onJ0CurveMod (p B x y : Int) : Prop :=
  (y * y) % p = (x * x * x + B) % p

/-- Theorem 1 (j = 0 Discriminant):
    Setting a = 0 reduces the algebraic discriminant to 27 * B^2. -/
theorem cm_j0_discriminant (B : Int) :
    algebraicDiscriminant 0 B = 27 * B * B := by
  unfold algebraicDiscriminant
  simp only [Int.mul_zero, Int.zero_add]

/-- Helper: (beta - 1) * (beta^2 + beta + 1) = beta^3 - 1. -/
private theorem cube_sub_one_factor (beta : Int) :
    (beta - 1) * (beta * beta + beta + 1) = beta * beta * beta - 1 := by
  simp only [Int.sub_eq_add_neg, Int.mul_add, Int.add_mul,
             Int.neg_mul, Int.mul_one, Int.one_mul]
  simp only [Int.mul_assoc, Int.add_assoc, Int.add_comm, Int.add_left_comm]
  omega

/-- Theorem 2 (Cyclotomic -> Cube Root of Unity mod p):
    If (beta^2 + beta + 1) % p = 0, then (beta^3) % p = 1 % p. -/
theorem cm_j0_cube_root_of_cyclotomic (p beta : Int)
    (hcyc : (beta * beta + beta + 1) % p = 0) :
    (beta * beta * beta) % p = 1 % p := by
  have hdvd : p ∣ (beta * beta + beta + 1) := Int.dvd_of_emod_eq_zero hcyc
  rcases hdvd with ⟨k, hk⟩
  have hsub : beta * beta * beta - 1 = p * ((beta - 1) * k) := by
    rw [← cube_sub_one_factor, hk, ← Int.mul_assoc, Int.mul_comm (beta - 1) p, Int.mul_assoc]
  have hbeq : beta * beta * beta = 1 + p * ((beta - 1) * k) := by omega
  rw [hbeq, Int.add_mul_emod_self_left]

/-- Theorem 3 (GLV Endomorphism Preserves j = 0 Curve):
    If beta^3 ≡ 1 (mod p) and (x, y) lies on y^2 ≡ x^3 + B (mod p),
    then phi(x, y) = (beta * x, y) also lies on y^2 ≡ x^3 + B (mod p). -/
theorem cm_j0_glv_preserves_curve (p B beta x y : Int)
    (hbeta : (beta * beta * beta) % p = 1 % p)
    (hpt : onJ0CurveMod p B x y) :
    onJ0CurveMod p B (beta * x) y := by
  unfold onJ0CurveMod at hpt ⊢
  have hcube : (beta * x) * (beta * x) * (beta * x)
      = (beta * beta * beta) * (x * x * x) := by
    simp only [Int.mul_comm, Int.mul_left_comm]
  rw [hcube]
  have hmod : ((beta * beta * beta) * (x * x * x)) % p = (x * x * x) % p := by
    rw [Int.mul_emod, hbeta, ← Int.mul_emod, Int.one_mul]
  rw [Int.add_emod, hmod, ← Int.add_emod]
  exact hpt

/-- Theorem 4 (Point Negation Preserves Curve):
    If (x, y) lies on y^2 ≡ x^3 + B (mod p), then (x, -y) also lies on the curve. -/
theorem cm_j0_neg_preserves_curve (p B x y : Int)
    (hpt : onJ0CurveMod p B x y) :
    onJ0CurveMod p B x (-y) := by
  unfold onJ0CurveMod at hpt ⊢
  rw [Int.neg_mul_neg]
  exact hpt

/-- Theorem 5 (6-Element GLV Curve Membership Family on j = 0 Curves):
    Every point (x, y) on y^2 ≡ x^3 + B (mod p) generates 6 curve-valid
    expressions {(x, ±y), (beta*x, ±y), (beta^2*x, ±y)} on the same curve.
    See `cm_j0_glv_x_distinct` below for pairwise distinctness when p ∤ x
    and p ∤ (beta - 1) (giving 6 distinct points whenever also p ∤ 2*y). -/
theorem cm_j0_glv_six_fold_orbit (p B beta x y : Int)
    (hcyc : (beta * beta + beta + 1) % p = 0)
    (hpt : onJ0CurveMod p B x y) :
    onJ0CurveMod p B x y
    ∧ onJ0CurveMod p B x (-y)
    ∧ onJ0CurveMod p B (beta * x) y
    ∧ onJ0CurveMod p B (beta * x) (-y)
    ∧ onJ0CurveMod p B (beta * (beta * x)) y
    ∧ onJ0CurveMod p B (beta * (beta * x)) (-y) := by
  have hbeta := cm_j0_cube_root_of_cyclotomic p beta hcyc
  have h1 := cm_j0_glv_preserves_curve p B beta x y hbeta hpt
  have h2 := cm_j0_glv_preserves_curve p B beta (beta * x) y hbeta h1
  exact ⟨hpt,
         cm_j0_neg_preserves_curve p B x y hpt,
         h1,
         cm_j0_neg_preserves_curve p B (beta * x) y h1,
         h2,
         cm_j0_neg_preserves_curve p B (beta * (beta * x)) y h2⟩

/-- Helper: if u % p = v % p, then p ∣ (u - v). -/
private theorem dvd_sub_of_emod_eq {u v p : Int} (h : u % p = v % p) : p ∣ (u - v) := by
  have hsub : (u - v) % p = 0 := by
    rw [Int.sub_emod, h, Int.sub_self, Int.zero_emod]
  exact Int.dvd_of_emod_eq_zero hsub

/-- Theorem 5b (Pairwise Distinctness of GLV x-Coordinates):
    For any modulus p > 1 with gcd(|x|, p) = 1, gcd(|beta|, p) = 1,
    gcd(|beta - 1|, p) = 1, and (beta^2 + beta + 1) % p = 0, the three
    orbit x-coordinates x, beta*x, and beta*(beta*x) are pairwise distinct mod p. -/
theorem cm_j0_glv_x_distinct (p : Nat) (beta x : Int)
    (hp : 1 < p)
    (hcyc : (beta * beta + beta + 1) % (p : Int) = 0)
    (hcop_x : Nat.Coprime x.natAbs p)
    (hcop_b : Nat.Coprime beta.natAbs p)
    (hcop_bm1 : Nat.Coprime (beta - 1).natAbs p) :
    x % (p : Int) ≠ (beta * x) % (p : Int)
    ∧ x % (p : Int) ≠ (beta * (beta * x)) % (p : Int)
    ∧ (beta * x) % (p : Int) ≠ (beta * (beta * x)) % (p : Int) := by
  have h_not_dvd : ∀ c : Int, Nat.Coprime c.natAbs p → ¬ ((p : Int) ∣ c) := by
    intro c hcop hdvd
    have hnat : p ∣ c.natAbs := Int.ofNat_dvd_left.mp hdvd
    have hgcd : Nat.gcd c.natAbs p = 1 := hcop
    have hp1 : p ∣ 1 := by
      have hd : p ∣ Nat.gcd c.natAbs p := Nat.dvd_gcd hnat (Nat.dvd_refl p)
      rw [hgcd] at hd
      exact hd
    have hle : p ≤ 1 := Nat.le_of_dvd (by decide) hp1
    omega
  have hcop_b_sub : Nat.Coprime ((beta - 1) * x).natAbs p := by
    rw [Int.natAbs_mul]
    exact hcop_bm1.mul_left hcop_x
  have h12 : x % (p : Int) ≠ (beta * x) % (p : Int) := by
    intro heq
    have hdvd : (p : Int) ∣ ((beta * x) - x) := dvd_sub_of_emod_eq heq.symm
    have hfac : beta * x - x = (beta - 1) * x := by
      rw [Int.sub_mul, Int.one_mul]
    rw [hfac] at hdvd
    exact h_not_dvd _ hcop_b_sub hdvd
  have h23 : (beta * x) % (p : Int) ≠ (beta * (beta * x)) % (p : Int) := by
    intro heq
    have hdvd : (p : Int) ∣ (beta * (beta * x) - beta * x) := dvd_sub_of_emod_eq heq.symm
    have hfac : beta * (beta * x) - beta * x = beta * ((beta - 1) * x) := by
      rw [Int.sub_mul, Int.one_mul, Int.mul_sub]
    rw [hfac] at hdvd
    have hcop_all : Nat.Coprime (beta * ((beta - 1) * x)).natAbs p := by
      rw [Int.natAbs_mul]
      exact hcop_b.mul_left hcop_b_sub
    exact h_not_dvd _ hcop_all hdvd
  have h13 : x % (p : Int) ≠ (beta * (beta * x)) % (p : Int) := by
    intro heq
    -- Multiply both sides by beta: beta*x ≡ beta^3 * x ≡ x (mod p), contradicting h12!
    have hmul : (beta * x) % (p : Int) = (beta * (beta * (beta * x))) % (p : Int) := by
      rw [Int.mul_emod, heq, ← Int.mul_emod]
    have hord : (beta * (beta * (beta * x))) % (p : Int) = x % (p : Int) := by
      have hbeta := cm_j0_cube_root_of_cyclotomic (p : Int) beta hcyc
      have hassoc : beta * (beta * (beta * x)) = (beta * beta * beta) * x := by
        simp only [Int.mul_assoc]
      rw [hassoc, Int.mul_emod, hbeta, ← Int.mul_emod, Int.one_mul]
    exact h12 (hmul.trans hord).symm
  exact ⟨h12, h13, h23⟩

/-- Theorem 6 (Order-3 Automorphism Identity):
    Applying phi(x, y) = (beta*x, y) three times returns x (mod p). -/
theorem cm_j0_glv_order_three (p beta x : Int)
    (hcyc : (beta * beta + beta + 1) % p = 0) :
    (beta * (beta * (beta * x))) % p = x % p := by
  have hbeta := cm_j0_cube_root_of_cyclotomic p beta hcyc
  have hassoc : beta * (beta * (beta * x)) = (beta * beta * beta) * x := by
    simp only [Int.mul_assoc]
  rw [hassoc, Int.mul_emod, hbeta, ← Int.mul_emod, Int.one_mul]

/-! ### Exact Production Cryptographic Curve Parameters (254–381 bit primes)
    What this file proves for each curve: beta is a nontrivial cube root of unity
    mod p and lambda is a nontrivial cube root of unity mod n (cyclotomic identities).
    It does NOT prove that the pair is matched, i.e. that phi(G) = (beta*Gx, Gy)
    equals lambda*G on the standard generator (secp256k1 G, BN254 G=(1,2),
    BLS12-381 H1). That pairing was checked numerically outside Lean (Python
    scalar multiplication) during an independent validation; it is not a Lean theorem. -/

-- 1. secp256k1 (Bitcoin / Ethereum, B = 7)
def secp256k1_p : Int := 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f
def secp256k1_n : Int := 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
def secp256k1_beta : Int := 0x7ae96a2b657c07106e64479eac3434e99cf0497512f58995c1396c28719501ee
def secp256k1_lambda : Int := 0x5363ad4cc05c30e0a5261c028812645a122e22ea20816678df02967c1b23bd72

theorem secp256k1_glv_beta_cyclotomic :
    (secp256k1_beta * secp256k1_beta + secp256k1_beta + 1) % secp256k1_p = 0 := by
  decide

theorem secp256k1_glv_nontrivial :
    (1 < secp256k1_beta ∧ secp256k1_beta < secp256k1_p)
    ∧ (1 < secp256k1_lambda ∧ secp256k1_lambda < secp256k1_n) := by
  decide

theorem secp256k1_glv_lambda_cyclotomic :
    (secp256k1_lambda * secp256k1_lambda + secp256k1_lambda + 1) % secp256k1_n = 0 := by
  decide

theorem secp256k1_glv_beta_cube_root :
    (secp256k1_beta * secp256k1_beta * secp256k1_beta) % secp256k1_p = 1 := by
  have h := cm_j0_cube_root_of_cyclotomic secp256k1_p secp256k1_beta secp256k1_glv_beta_cyclotomic
  simpa [secp256k1_p] using h

-- 2. BN254 / alt_bn128 (legacy zk-SNARKs, B = 3; paired eigenvalue for G=(1,2))
def bn254_p : Int := 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47
def bn254_n : Int := 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
def bn254_beta : Int := 0x30644e72e131a0295e6dd9e7e0acccb0c28f069fbb966e3de4bd44e5607cfd48
def bn254_lambda : Int := 0x30644e72e131a029048b6e193fd84104cc37a73fec2bc5e9b8ca0b2d36636f23

theorem bn254_glv_beta_cyclotomic :
    (bn254_beta * bn254_beta + bn254_beta + 1) % bn254_p = 0 := by
  decide

theorem bn254_glv_nontrivial :
    (1 < bn254_beta ∧ bn254_beta < bn254_p)
    ∧ (1 < bn254_lambda ∧ bn254_lambda < bn254_n) := by
  decide

theorem bn254_glv_lambda_cyclotomic :
    (bn254_lambda * bn254_lambda + bn254_lambda + 1) % bn254_n = 0 := by
  decide

-- 3. BLS12-381 (EIP-2537 / Ethereum PoS, B = 4; paired eigenvalue for EIP-2537 H1)
def bls12_381_p : Int :=
  0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
def bls12_381_n : Int :=
  0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
def bls12_381_beta : Int :=
  0x5f19672fdf76ce51ba69c6076a0f77eaddb3a93be6f89688de17d813620a00022e01fffffffefffe
def bls12_381_lambda : Int :=
  0x73eda753299d7d483339d80809a1d804a7780001fffcb7fcfffffffe00000001

theorem bls12_381_glv_beta_cyclotomic :
    (bls12_381_beta * bls12_381_beta + bls12_381_beta + 1) % bls12_381_p = 0 := by
  decide

theorem bls12_381_glv_nontrivial :
    (1 < bls12_381_beta ∧ bls12_381_beta < bls12_381_p)
    ∧ (1 < bls12_381_lambda ∧ bls12_381_lambda < bls12_381_n) := by
  decide

theorem bls12_381_glv_lambda_cyclotomic :
    (bls12_381_lambda * bls12_381_lambda + bls12_381_lambda + 1) % bls12_381_n = 0 := by
  decide

-- Axiom Audit: every theorem must be purely constructive (0 sorryAx, 0 Classical.choice)
#print axioms cm_j0_discriminant
#print axioms cm_j0_cube_root_of_cyclotomic
#print axioms cm_j0_glv_preserves_curve
#print axioms cm_j0_neg_preserves_curve
#print axioms cm_j0_glv_six_fold_orbit
#print axioms cm_j0_glv_x_distinct
#print axioms cm_j0_glv_order_three
#print axioms secp256k1_glv_beta_cyclotomic
#print axioms secp256k1_glv_nontrivial
#print axioms secp256k1_glv_lambda_cyclotomic
#print axioms secp256k1_glv_beta_cube_root
#print axioms bn254_glv_beta_cyclotomic
#print axioms bn254_glv_nontrivial
#print axioms bn254_glv_lambda_cyclotomic
#print axioms bls12_381_glv_beta_cyclotomic
#print axioms bls12_381_glv_nontrivial
#print axioms bls12_381_glv_lambda_cyclotomic

end SocrateCrypto.CMjZero
