/-
  SemaevS3Root.lean
  ==========================================================================
  Constructive Lean 4.36.0 Formalization of Semaev's Third Summation
  Polynomial S_3 Vanishing Theorem over Arbitrary Prime Moduli
  (Semaev, IACR ePrint 2004/031).

  Proves constructively (0 sorry, 0 custom axioms, 0 Classical.choice):
  1. Universal ring identity:
       T^2 - 4*(x1^3 + A*x1 + B)*(x2^3 + A*x2 + B)
         = (x1 - x2)^2 * S_3(A, B, x1, x2, x3)
     for every short Weierstrass curve y^2 = x^3 + A*x + B over Int.
  2. Universal modular vanishing theorem:
     For ANY modulus p : Int, if (x1, y1) and (x2, y2) satisfy
       y1^2 ≡ x1^3 + A*x1 + B (mod p)
       y2^2 ≡ x2^3 + A*x2 + B (mod p)
     with chord slope m*(x2 - x1) ≡ y2 - y1 (mod p) and
     collinear third point x3 ≡ m^2 - x1 - x2 (mod p), then:
       ((x1 - x2)^2 * S_3(A, B, x1, x2, x3)) % p = 0.
     Moreover, whenever Nat.Coprime (x1 - x2).natAbs p (true for every prime p
     and distinct x1 ≢ x2 mod p), we cancel (x1 - x2)^2 to obtain:
       S_3(A, B, x1, x2, x3) % p = 0.
  3. j = 0 specialization (A = 0, covering secp256k1, BN254, BLS12-381)
     and concrete modular verification on E(F_977): y^2 = x^3 + 7.

  Epistemic Tier: VERIFIED_MATH
  ==========================================================================
-/

namespace SocrateCrypto.Semaev

/-- Third Semaev summation polynomial S_3(A, B; x1, x2, x3) for y^2 = x^3 + A*x + B. -/
def semaevS3 (A B x1 x2 x3 : Int) : Int :=
  (x1 - x2) * (x1 - x2) * x3 * x3
  - 2 * ((x1 + x2) * (x1 * x2 + A) + 2 * B) * x3
  + ((x1 * x2 - A) * (x1 * x2 - A) - 4 * B * (x1 + x2))

/-- j = 0 specialization (A = 0): covers secp256k1 (B=7), BN254 (B=3), BLS12-381 (B=4). -/
def semaevS3_j0 (B x1 x2 x3 : Int) : Int :=
  (x1 - x2) * (x1 - x2) * x3 * x3
  - 2 * ((x1 + x2) * (x1 * x2) + 2 * B) * x3
  + (x1 * x2 * (x1 * x2) - 4 * B * (x1 + x2))

/-- Auxiliary chord-discriminant linear form T(A, B; x1, x2, x3). -/
def semaevT (A B x1 x2 x3 : Int) : Int :=
  (x1 - x2) * (x1 - x2) * x3 - (x1 + x2) * (x1 * x2 + A) - 2 * B

private theorem two_mul_two : (2 : Int) * 2 = 4 := rfl
private theorem mul_two_right (z : Int) : z * 2 = z + z := by omega
private theorem mul_four_right (z : Int) : z * 4 = z + z + z + z := by omega

local macro "int_poly_norm" : tactic =>
  `(tactic| (
    try simp only [Int.sub_eq_add_neg, Int.mul_add, Int.add_mul,
                   Int.mul_neg, Int.neg_mul, Int.neg_add, Int.neg_neg]
    try simp only [Int.mul_assoc, Int.mul_comm, Int.mul_left_comm]
    try simp only [two_mul_two, mul_two_right, mul_four_right,
                   Int.mul_add, Int.add_mul, Int.neg_add,
                   Int.mul_assoc, Int.mul_comm, Int.mul_left_comm,
                   Int.add_assoc, Int.add_comm, Int.add_left_comm]
    try omega
  ))

/-- Helper 1 (B-independent part): pure algebraic identity in (A, x1, x2). -/
private theorem semaev_const_part_A (A x1 x2 : Int) :
    ((x1 + x2) * (x1 * x2 + A)) * ((x1 + x2) * (x1 * x2 + A))
    - 4 * (x1 * x1 * x1 + A * x1) * (x2 * x2 * x2 + A * x2)
    = (x1 - x2) * (x1 - x2) * ((x1 * x2 - A) * (x1 * x2 - A)) := by
  have h2 : (x1 + x2) * (x1 + x2) - 4 * x1 * x2 = (x1 - x2) * (x1 - x2) := by
    int_poly_norm
  have h1 : 2 * ((x1 + x2) * (x1 + x2)) * (x1 * x2)
      - 4 * (x1 * x1 * x1 * x2 + x1 * (x2 * x2 * x2))
      = -2 * ((x1 - x2) * (x1 - x2)) * (x1 * x2) := by
    int_poly_norm
  have h0 : ((x1 + x2) * (x1 * x2)) * ((x1 + x2) * (x1 * x2))
      - 4 * (x1 * x1 * x1) * (x2 * x2 * x2)
      = (x1 - x2) * (x1 - x2) * ((x1 * x2) * (x1 * x2)) := by
    int_poly_norm
  have hQuadL : ∀ s p c1 c2 : Int,
      (s * (p + A)) * (s * (p + A)) - 4 * (c1 + A * x1) * (c2 + A * x2)
      = A * A * (s * s - 4 * x1 * x2)
        + A * (2 * (s * s) * p - 4 * (c1 * x2 + x1 * c2))
        + ((s * p) * (s * p) - 4 * c1 * c2) := by
    intro s p c1 c2
    int_poly_norm
  have hQuadR : ∀ d2 p : Int,
      d2 * ((p - A) * (p - A))
      = A * A * d2 + A * (-2 * d2 * p) + d2 * (p * p) := by
    intro d2 p
    int_poly_norm
  rw [hQuadL (x1 + x2) (x1 * x2) (x1 * x1 * x1) (x2 * x2 * x2),
      hQuadR ((x1 - x2) * (x1 - x2)) (x1 * x2),
      h2, h1, h0]

/-- Helper 2 (B-linear part):
    4*B*(x1+x2)*(x1*x2+A) - 4*B*(x1^3+A*x1 + x2^3+A*x2) = -4*B*(x1-x2)^2*(x1+x2). -/
private theorem semaev_const_part_B (A B x1 x2 : Int) :
    4 * B * ((x1 + x2) * (x1 * x2 + A))
    - 4 * B * ((x1 * x1 * x1 + A * x1) + (x2 * x2 * x2 + A * x2))
    = -4 * B * ((x1 - x2) * (x1 - x2) * (x1 + x2)) := by
  have hcore : (x1 + x2) * (x1 * x2 + A) - ((x1 * x1 * x1 + A * x1) + (x2 * x2 * x2 + A * x2))
      = -((x1 - x2) * (x1 - x2) * (x1 + x2)) := by
    int_poly_norm
  have hfac : ∀ u v : Int, 4 * B * u - 4 * B * v = 4 * B * (u - v) := by
    intro u v
    rw [Int.mul_sub]
  rw [hfac, hcore, Int.mul_neg, ← Int.neg_mul, ← Int.neg_mul]

/-- Theorem 1 (Universal Semaev Discriminant Identity over Int):
    T(A, B; x1, x2, x3)^2 - 4*(x1^3 + A*x1 + B)*(x2^3 + A*x2 + B)
      = (x1 - x2)^2 * S_3(A, B; x1, x2, x3). -/
theorem semaev_discriminant_identity (A B x1 x2 x3 : Int) :
    (semaevT A B x1 x2 x3) * (semaevT A B x1 x2 x3)
    - 4 * (x1 * x1 * x1 + A * x1 + B) * (x2 * x2 * x2 + A * x2 + B)
    = (x1 - x2) * (x1 - x2) * semaevS3 A B x1 x2 x3 := by
  let d2 := (x1 - x2) * (x1 - x2)
  let C := (x1 + x2) * (x1 * x2 + A) + 2 * B
  let P1 := x1 * x1 * x1 + A * x1
  let P2 := x2 * x2 * x2 + A * x2
  have hT : semaevT A B x1 x2 x3 = d2 * x3 - C := by
    unfold semaevT
    dsimp only [d2, C]
    have h : ∀ u v w : Int, u - v - w = u - (v + w) := fun _ _ _ => by omega
    exact h ((x1 - x2) * (x1 - x2) * x3) ((x1 + x2) * (x1 * x2 + A)) (2 * B)
  have hS : semaevS3 A B x1 x2 x3
      = d2 * x3 * x3 - 2 * C * x3 + ((x1 * x2 - A) * (x1 * x2 - A) - 4 * B * (x1 + x2)) := rfl
  have hConst : C * C - 4 * (P1 + B) * (P2 + B)
      = d2 * ((x1 * x2 - A) * (x1 * x2 - A) - 4 * B * (x1 + x2)) := by
    have hA := semaev_const_part_A A x1 x2
    have hB := semaev_const_part_B A B x1 x2
    have hSplitL : ∀ u v w : Int,
        (u + 2 * B) * (u + 2 * B) - 4 * (v + B) * (w + B)
        = (u * u - 4 * v * w) + (4 * B * u - 4 * B * (v + w)) := by
      intro u v w
      int_poly_norm
    have hSplitR : ∀ d u v : Int,
        d * (u - 4 * B * v) = d * u + (-4 * B * (d * v)) := by
      intro d u v
      int_poly_norm
    dsimp only [C, P1, P2, d2]
    rw [hSplitL ((x1 + x2) * (x1 * x2 + A)) (x1 * x1 * x1 + A * x1) (x2 * x2 * x2 + A * x2),
        hSplitR ((x1 - x2) * (x1 - x2)) ((x1 * x2 - A) * (x1 * x2 - A)) (x1 + x2),
        hA, hB]
  rw [hT, hS]
  have hQuad : ∀ d c x q r : Int,
      (d * x - c) * (d * x - c) - 4 * q * r
      = d * (d * x * x - 2 * c * x) + (c * c - 4 * q * r) := by
    intro d c x q r
    int_poly_norm
  change (d2 * x3 - C) * (d2 * x3 - C) - 4 * (P1 + B) * (P2 + B)
      = d2 * (d2 * x3 * x3 - 2 * C * x3 + ((x1 * x2 - A) * (x1 * x2 - A) - 4 * B * (x1 + x2)))
  rw [hQuad d2 C x3 (P1 + B) (P2 + B), hConst, ← Int.mul_add]

/-- Theorem 2 (Chord-Slope Reduction for T):
    T(A, B; x1, x2, m^2 - x1 - x2)
      = (m*(x2 - x1))^2 - (x1^3 + A*x1 + B) - (x2^3 + A*x2 + B). -/
theorem semaevT_chord_reduction (A B x1 x2 m : Int) :
    semaevT A B x1 x2 (m * m - x1 - x2)
    = (m * (x2 - x1)) * (m * (x2 - x1))
      - (x1 * x1 * x1 + A * x1 + B)
      - (x2 * x2 * x2 + A * x2 + B) := by
  unfold semaevT
  int_poly_norm

/-- Modular congruence helper: if a % p = b % p, then p ∣ (a - b). -/
private theorem dvd_sub_of_emod_eq {a b p : Int} (h : a % p = b % p) : p ∣ (a - b) := by
  have hsub : (a - b) % p = 0 := by
    rw [Int.sub_emod, h, Int.sub_self, Int.zero_emod]
  exact Int.dvd_of_emod_eq_zero hsub

/-- Modular congruence helper: if p ∣ (a - b), then a % p = b % p. -/
private theorem emod_eq_of_dvd_sub {a b p : Int} (h : p ∣ (a - b)) : a % p = b % p := by
  rcases h with ⟨k, hk⟩
  have ha : a = b + p * k := by omega
  rw [ha, Int.add_mul_emod_self_left]

/-- Theorem 3 (Universal Modular Semaev S_3 Vanishing Theorem):
    For ANY modulus p : Int and ANY short Weierstrass curve y^2 = x^3 + A*x + B,
    if P1 = (x1, y1) and P2 = (x2, y2) lie on the curve mod p with chord slope
    m*(x2 - x1) ≡ y2 - y1 (mod p) and collinear third point x3 ≡ m^2 - x1 - x2 (mod p),
    then ((x1 - x2)^2 * S_3(A, B, x1, x2, x3)) % p = 0. -/
theorem semaev_s3_weighted_vanishes_mod
    (p A B x1 y1 x2 y2 x3 m : Int)
    (h1 : (y1 * y1) % p = (x1 * x1 * x1 + A * x1 + B) % p)
    (h2 : (y2 * y2) % p = (x2 * x2 * x2 + A * x2 + B) % p)
    (hm : (m * (x2 - x1)) % p = (y2 - y1) % p)
    (hx3 : x3 % p = (m * m - x1 - x2) % p) :
    ((x1 - x2) * (x1 - x2) * semaevS3 A B x1 x2 x3) % p = 0 := by
  have hT_x3 : semaevT A B x1 x2 x3 % p = semaevT A B x1 x2 (m * m - x1 - x2) % p := by
    unfold semaevT
    have hx3_dvd : p ∣ (x3 - (m * m - x1 - x2)) := dvd_sub_of_emod_eq hx3
    rcases hx3_dvd with ⟨k, hk⟩
    apply emod_eq_of_dvd_sub
    refine ⟨(x1 - x2) * (x1 - x2) * k, ?_⟩
    have hdiff : ∀ d u v c : Int, (d * u - c) - (d * v - c) = d * (u - v) := by
      intro d u v c
      int_poly_norm
    have hstep := hdiff ((x1 - x2) * (x1 - x2)) x3 (m * m - x1 - x2)
      ((x1 + x2) * (x1 * x2 + A) + 2 * B)
    have hsub1 : (x1 - x2) * (x1 - x2) * x3 - (x1 + x2) * (x1 * x2 + A) - 2 * B
        = (x1 - x2) * (x1 - x2) * x3 - ((x1 + x2) * (x1 * x2 + A) + 2 * B) := by omega
    have hsub2 : (x1 - x2) * (x1 - x2) * (m * m - x1 - x2) - (x1 + x2) * (x1 * x2 + A) - 2 * B
        = (x1 - x2) * (x1 - x2) * (m * m - x1 - x2) - ((x1 + x2) * (x1 * x2 + A) + 2 * B) := by omega
    rw [hsub1, hsub2, hstep, hk]
    have hassoc : ∀ d : Int, d * (p * k) = p * (d * k) := by
      intro d
      rw [← Int.mul_assoc, Int.mul_comm d p, Int.mul_assoc]
    exact hassoc ((x1 - x2) * (x1 - x2))
  have hT_neg : semaevT A B x1 x2 (m * m - x1 - x2) % p = (-2 * y1 * y2) % p := by
    rw [semaevT_chord_reduction]
    have hm2 : ((m * (x2 - x1)) * (m * (x2 - x1))) % p = ((y2 - y1) * (y2 - y1)) % p := by
      rw [Int.mul_emod, hm, ← Int.mul_emod]
    have hstep1 : ((m * (x2 - x1)) * (m * (x2 - x1)) - (x1 * x1 * x1 + A * x1 + B)) % p
        = ((y2 - y1) * (y2 - y1) - y1 * y1) % p := by
      rw [Int.sub_emod, hm2, ← h1, ← Int.sub_emod]
    have hdiff_id : (y2 - y1) * (y2 - y1) - y1 * y1 - y2 * y2 = -2 * y1 * y2 := by
      int_poly_norm
    rw [Int.sub_emod, hstep1, ← h2, ← Int.sub_emod, hdiff_id]
  have hT_all : semaevT A B x1 x2 x3 % p = (-2 * y1 * y2) % p := hT_x3.trans hT_neg
  rw [← semaev_discriminant_identity]
  have hT2 : ((semaevT A B x1 x2 x3) * (semaevT A B x1 x2 x3)) % p
      = ((-2 * y1 * y2) * (-2 * y1 * y2)) % p := by
    rw [Int.mul_emod, hT_all, ← Int.mul_emod]
  have hP12 : ((x1 * x1 * x1 + A * x1 + B) * (x2 * x2 * x2 + A * x2 + B)) % p
      = ((y1 * y1) * (y2 * y2)) % p := by
    rw [Int.mul_emod, ← h1, ← h2, ← Int.mul_emod]
  have h4P : (4 * (x1 * x1 * x1 + A * x1 + B) * (x2 * x2 * x2 + A * x2 + B)) % p
      = (4 * ((y1 * y1) * (y2 * y2))) % p := by
    rw [Int.mul_assoc, Int.mul_emod, hP12, ← Int.mul_emod]
  have hZero : (-2 * y1 * y2) * (-2 * y1 * y2) - 4 * ((y1 * y1) * (y2 * y2)) = 0 := by
    int_poly_norm
  rw [Int.sub_emod, hT2, h4P, ← Int.sub_emod, hZero, Int.zero_emod]

/-- Theorem 4 (Exact Modular Root Cancellation Theorem):
    Under the hypotheses of Theorem 3, whenever x1 - x2 is coprime to p
    (in particular for EVERY prime field F_p and distinct x1 ≢ x2 mod p),
    S_3(A, B, x1, x2, x3) ≡ 0 (mod p). -/
theorem semaev_s3_collinear_vanishes_mod
    (p : Nat) (A B x1 y1 x2 y2 x3 m : Int)
    (hcop : Nat.Coprime (x1 - x2).natAbs p)
    (h1 : (y1 * y1) % (p : Int) = (x1 * x1 * x1 + A * x1 + B) % (p : Int))
    (h2 : (y2 * y2) % (p : Int) = (x2 * x2 * x2 + A * x2 + B) % (p : Int))
    (hm : (m * (x2 - x1)) % (p : Int) = (y2 - y1) % (p : Int))
    (hx3 : x3 % (p : Int) = (m * m - x1 - x2) % (p : Int)) :
    semaevS3 A B x1 x2 x3 % (p : Int) = 0 := by
  have hw := semaev_s3_weighted_vanishes_mod (p : Int) A B x1 y1 x2 y2 x3 m h1 h2 hm hx3
  have hdvd : (p : Int) ∣ ((x1 - x2) * (x1 - x2) * semaevS3 A B x1 x2 x3) :=
    Int.dvd_of_emod_eq_zero hw
  have hcop2 : Nat.Coprime ((x1 - x2) * (x1 - x2)).natAbs p := by
    rw [Int.natAbs_mul]
    exact hcop.mul_left hcop
  have hdvd_nat : p ∣ (((x1 - x2) * (x1 - x2)).natAbs * (semaevS3 A B x1 x2 x3).natAbs) := by
    have hnat := Int.ofNat_dvd_left.mp hdvd
    rw [Int.natAbs_mul] at hnat
    exact hnat
  have hs3_nat : p ∣ (semaevS3 A B x1 x2 x3).natAbs :=
    hcop2.symm.dvd_of_dvd_mul_left hdvd_nat
  have hs3_int : (p : Int) ∣ semaevS3 A B x1 x2 x3 := Int.ofNat_dvd_left.mpr hs3_nat
  exact Int.emod_eq_zero_of_dvd hs3_int

/-- Theorem 5 (j = 0 Specialization):
    Setting A = 0 reduces S_3(0, B, x1, x2, x3) to semaevS3_j0 B x1 x2 x3
    (secp256k1 B=7, BN254 B=3, BLS12-381 B=4). -/
theorem semaev_s3_j0_eq (B x1 x2 x3 : Int) :
    semaevS3 0 B x1 x2 x3 = semaevS3_j0 B x1 x2 x3 := by
  simp only [semaevS3, semaevS3_j0, Int.add_zero, Int.sub_zero]

/-- Theorem 6 (Concrete Toy secp256k1-Family Verification on E(F_977): y^2 = x^3 + 7):
    P1 = (1, 424), P2 = (2, 70), P3 = (257, 661) (where P1 + P2 = (257, 316) = -P3)
    with chord slope m = 623 satisfy P1 + P2 + P3 = O on E(F_977), and
    S_3(0, 7; 1, 2, 257) ≡ 0 (mod 977). -/
theorem semaev_s3_f977_secp_family_root :
    semaevS3_j0 7 1 2 257 % 977 = 0 := by
  rw [← semaev_s3_j0_eq]
  exact semaev_s3_collinear_vanishes_mod 977 0 7 1 424 2 70 257 623
    (by decide) (by decide) (by decide) (by decide) (by decide)

-- Axiom Audit: every theorem must be purely constructive (0 sorryAx, 0 Classical.choice)
#print axioms semaev_discriminant_identity
#print axioms semaevT_chord_reduction
#print axioms semaev_s3_weighted_vanishes_mod
#print axioms semaev_s3_collinear_vanishes_mod
#print axioms semaev_s3_j0_eq
#print axioms semaev_s3_f977_secp_family_root

end SocrateCrypto.Semaev
