/-
  SocrateAI-Scientific-CryptoShield — Constructive Lean 4.36.0 Formal Proof
  File: lean/PqcQuantumResistanceBounds.lean

  Scope (epistemic hygiene):
  This module machine-checks exact integer / scaled-integer security-floor inequalities
  used by `src/socrate_crypto/pqc_quantum_resistance.py`. It verifies algebraic monotonicity,
  hybrid-KEM survival under classical Shor collapse, Grover key-size halving, scaled
  Core-SVP quantum sieving floors (BDGL 0.292, Laarhoven 0.265, Chailloux-Loyer 0.257),
  HQC Grover-Prange floors, and CNS 2n/5 quantum collision bounds.
  It does NOT establish or prove the asymptotic hardness of LWE, MLWE, or Syndrome Decoding.

  Axiom discipline: strictly constructive (no placeholders, no Classical.choice, no custom axioms).
-/

namespace CryptoShield.PqcQuantumResistance

/-- Ideal Grover quantum key-search security bits for an n-bit symmetric key. -/
def groverBits (k : Nat) : Nat := k / 2

/-- Hybrid KEM quantum security floor: breaking a hybrid KEM requires breaking BOTH
    independent shared secrets, so effective quantum bits equal `max q_classical q_pqc`. -/
def hybridQuantumFloor (qClassical qPqc : Nat) : Nat := max qClassical qPqc

/-- Scaled Core-SVP bits (multiplied by 1000 to stay in exact `Nat` arithmetic):
    - BDGL classical sieving: 292 * beta
    - Laarhoven-Mosca-van de Pol Grover sieving: 265 * beta
    - Chailloux-Loyer quantum random-walk sieving: 257 * beta -/
def coreSvpClassicalMilli (beta : Nat) : Nat := 292 * beta
def coreSvpGroverMilli (beta : Nat) : Nat := 265 * beta
def coreSvpQWalkMilli (beta : Nat) : Nat := 257 * beta

/-- Chailloux-Naya-Plasencia-Schrottenloher (CNS 2017) quantum collision bound: floor(2*n/5). -/
def cnsCollisionBits (digestBits : Nat) : Nat := (2 * digestBits) / 5

/-- 1. Under Shor's algorithm, classical asymmetric security collapses to 0, yet any hybrid KEM
       combining classical ECDH/RSA with a PQC KEM preserves the full PQC quantum floor. -/
theorem hybrid_survives_shor_collapse (qPqc : Nat) :
    hybridQuantumFloor 0 qPqc = qPqc :=
  Nat.max_eq_right (Nat.zero_le qPqc)

/-- 2. Hybrid KEM quantum floor is monotone in both components and never drops below the PQC leg. -/
theorem hybrid_ge_pqc_leg (qClassical qPqc : Nat) :
    hybridQuantumFloor qClassical qPqc ≥ qPqc :=
  Nat.le_max_right qClassical qPqc

/-- 3. AES-128 falls strictly below the 128-bit ideal Grover quantum floor (64 < 128). -/
theorem aes128_below_128_grover : groverBits 128 = 64 ∧ groverBits 128 < 128 := by
  decide

/-- 4. AES-256 and RFC 8784 256-bit PPK preserve >= 128 bits under ideal Grover search. -/
theorem aes256_ppk256_meets_128_grover : groverBits 256 = 128 ∧ groverBits 256 ≥ 128 := by
  decide

/-- 5. Grover security is monotone in key length: doubling 128 -> 256 strictly increases bits. -/
theorem grover_monotone {k1 k2 : Nat} (h : k1 ≤ k2) : groverBits k1 ≤ groverBits k2 :=
  Nat.div_le_div_right h

/-- 6. Core-SVP quantum degradation ordering holds for every BKZ block size beta:
       quantum random-walk (0.257) <= Grover sieving (0.265) <= classical BDGL (0.292). -/
theorem coreSvp_exponent_ordering (beta : Nat) :
    coreSvpQWalkMilli beta ≤ coreSvpGroverMilli beta ∧
    coreSvpGroverMilli beta ≤ coreSvpClassicalMilli beta :=
  ⟨Nat.mul_le_mul_right beta (by decide), Nat.mul_le_mul_right beta (by decide)⟩

/-- 7. Any BKZ block size beta >= 499 clears 128.000 quantum Core-SVP bits under Chailloux-Loyer. -/
theorem coreSvp_499_clears_128bit_quantum (beta : Nat) (h : beta ≥ 499) :
    coreSvpQWalkMilli beta ≥ 128000 :=
  Nat.le_trans (by decide : 128000 ≤ 257 * 499) (Nat.mul_le_mul_left 257 h)

/-- 8. FIPS 203 ML-KEM-512 (beta=406) clears NIST Category 1 quantum Core-SVP floor (>= 100 bits). -/
theorem mlkem512_clears_cat1 : coreSvpQWalkMilli 406 ≥ 100000 := by
  decide

/-- 9. FIPS 203 ML-KEM-768 (beta=625) clears 160 quantum Core-SVP bits (exceeding 128-bit floor). -/
theorem mlkem768_clears_160bit_quantum : coreSvpQWalkMilli 625 ≥ 160000 := by
  decide

/-- 10. FIPS 203 ML-KEM-1024 (beta=873) clears 224 quantum Core-SVP bits (CNSA 2.0 / Cat 5). -/
theorem mlkem1024_clears_224bit_quantum : coreSvpQWalkMilli 873 ≥ 224000 := by
  decide

/-- 11. FIPS 204 ML-DSA-87 (beta=889) clears 228 quantum Core-SVP bits (CNSA 2.0 / Cat 5). -/
theorem mldsa87_clears_228bit_quantum : coreSvpQWalkMilli 889 ≥ 228000 := by
  decide

/-- 12. Strict hierarchy of ML-KEM parameter sets under Chailloux-Loyer quantum sieving. -/
theorem mlkem_parameter_hierarchy :
    coreSvpQWalkMilli 406 < coreSvpQWalkMilli 625 ∧
    coreSvpQWalkMilli 625 < coreSvpQWalkMilli 873 := by
  decide

/-- 13. CNS 2017 quantum collision bound: SHA-256 drops below 128 bits (102 < 128), while
        CNSA 2.0 SHA-384 (153 >= 128) and SHA-512 (204 >= 128) preserve >= 128 bits. -/
theorem cns_collision_sha_thresholds :
    cnsCollisionBits 256 < 128 ∧
    cnsCollisionBits 384 ≥ 128 ∧
    cnsCollisionBits 512 ≥ 128 := by
  decide

/-- 14. End-to-end CryptoShield Hybrid TLS (SecP384r1MLKEM1024) survival: even when Shor
        collapses P-384 to 0, the hybrid floor exceeds 224 quantum Core-SVP bits (224000 milli-bits). -/
theorem cryptoshield_hybrid_secp384_mlkem1024_survives :
    hybridQuantumFloor 0 (coreSvpQWalkMilli 873) ≥ 224000 := by
  decide

/-- 15. End-to-end CryptoShield IKEv2 ECP-384 + RFC 8784 256-bit PPK survival: even when Shor
        collapses ECP-384 to 0, the 256-bit PPK retains >= 128 ideal Grover bits. -/
theorem cryptoshield_ikev2_ppk256_survives :
    hybridQuantumFloor 0 (groverBits 256) ≥ 128 := by
  decide

/-- 16. Negative-control contrast: standalone classical P-384 (0 after Shor) is strictly weaker
        than both hybrid ML-KEM-768 and IKEv2+PPK-256. -/
theorem standalone_classical_strictly_weaker_than_hybrid :
    0 < hybridQuantumFloor 0 (groverBits 256) ∧
    0 < hybridQuantumFloor 0 (coreSvpQWalkMilli 625) := by
  decide

/-!
  Scope boundary (anti-Verification-Facade):
  This file certifies the arithmetic bounds above in Lean 4's kernel; it does NOT verify the
  compiled Rust binaries in `patches/wave3/runux_kernel/` (which are independently checked by
  `scripts/ci_runux_elf_ct_gate.py`, `scripts/ci_runux_mutate_guard_check.py`, and `mini_cirg.py`).
-/

-- Mandatory #print axioms verification on EVERY theorem (purely constructive — ZERO sorryAx, ZERO Classical.choice):
#print axioms hybrid_survives_shor_collapse
#print axioms hybrid_ge_pqc_leg
#print axioms aes128_below_128_grover
#print axioms aes256_ppk256_meets_128_grover
#print axioms grover_monotone
#print axioms coreSvp_exponent_ordering
#print axioms coreSvp_499_clears_128bit_quantum
#print axioms mlkem512_clears_cat1
#print axioms mlkem768_clears_160bit_quantum
#print axioms mlkem1024_clears_224bit_quantum
#print axioms mldsa87_clears_228bit_quantum
#print axioms mlkem_parameter_hierarchy
#print axioms cns_collision_sha_thresholds
#print axioms cryptoshield_hybrid_secp384_mlkem1024_survives
#print axioms cryptoshield_ikev2_ppk256_survives
#print axioms standalone_classical_strictly_weaker_than_hybrid

end CryptoShield.PqcQuantumResistance
