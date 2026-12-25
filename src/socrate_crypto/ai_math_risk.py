"""AI-accelerated mathematics risk matrix for widely deployed algorithms (MODEL_OUTPUT).

Evaluates widely used cryptographic algorithms across:
1. The claimed effect of a Lean-verified proof of the Riemann Hypothesis (RH) and
   Generalized Riemann Hypothesis (GRH) attributed to Alpoge and Claude (Nov 2026). The
   claim is EXTERNAL_CLAIM_UNVERIFIED (unverifiable from public sources at time of review).
   Even if true, RH/GRH breaks no deployed algorithm, so ``direct_rh_grh_break_risk`` is 0.0.
2. A hand-set "AI algebraic surface" score per algorithm (HYPOTHETICAL judgement).
3. Classical, STNFS and quantum pressure, pulled from ``socrate_crypto.risk_engine`` for
   ECC entries (PREPRINT anchors and EXTRAPOLATED scalings) and hand-set for the others.
4. A policy score (``official_policy_score``). It no longer contains the HYPOTHETICAL r/3
   stress term; that term is exposed separately as ``hypothetical_stress_score`` and is not
   used for the tier.

Composite scores and tiers are ``MODEL_OUTPUT (hand-weighted)``. Evidence strings use the
tags VERIFIED_MATH, PUBLISHED_VALUE, OFFICIAL_POLICY, PREPRINT, EXTRAPOLATED, HYPOTHETICAL
and EXTERNAL_CLAIM_UNVERIFIED (see ``socrate_crypto.epistemic``).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Dict, List, Optional

from .curves import get_curve
from .epistemic import MODEL_OUTPUT_HAND_WEIGHTED
from .risk_engine import assess_curve


@dataclass(frozen=True)
class AlgorithmAiMathAssessment:
    """Risk and usage profile for a deployed cryptographic algorithm."""

    rank: int
    algorithm: str
    category: str  # Pairing ECC | Classical ECC | Finite-Field / RSA | Unknown-Order | PQC Lattice | PQC Code/Hash | Symmetric | Hash
    risk_tier: str  # CRITICAL | HIGH | ELEVATED | MONITOR_STRUCTURAL | RESILIENT
    composite_risk_score: float  # 0..100 (higher = higher risk under combined AI-math + quantum + policy)
    # Component sub-scores (0..100)
    direct_rh_grh_break_risk: float  # Always 0.0: RH/GRH (even if proven) breaks no deployed algorithm
    ai_algebraic_surface_score: float  # HYPOTHETICAL hand-set judgement of algebraic structure
    peer_cryptanalysis_quantum_score: float  # Classical/STNFS/quantum pressure (PREPRINT/EXTRAPOLATED inputs)
    official_policy_score: float  # Policy urgency only (no stress term); see evidence for each flag's tag
    hypothetical_stress_score: float  # HYPOTHETICAL r/3 term (ECC only), reported but NOT in the composite
    # Contextual metadata
    direct_rh_grh_effect: str
    math_hardness_problem: str
    global_usage_rank: str  # UBIQUITOUS | VERY_HIGH | HIGH | SPECIALIZED | LEGACY
    primary_real_world_usage: str
    key_evidence_and_epistemic_tier: str
    recommended_action: str
    composite_epistemic_tag: str = MODEL_OUTPUT_HAND_WEIGHTED


def _ecc_peer_quantum_score(curve_name: str) -> float:
    """Derive current peer-reviewed + quantum risk score directly from socrate_crypto.risk_engine."""
    a = assess_curve(get_curve(curve_name))
    return round(0.45 * a.classical_peer_score + 0.30 * a.algebraic_optimization_score + 0.25 * a.quantum_compression_score, 1)


def _ecc_policy_score(curve_name: str) -> float:
    """Policy score (flags only, no stress term) from socrate_crypto.risk_engine."""
    return assess_curve(get_curve(curve_name)).policy_score


def _ecc_stress_score(curve_name: str) -> float:
    """HYPOTHETICAL r/3 stress score from socrate_crypto.risk_engine (reported, never scored)."""
    return assess_curve(get_curve(curve_name)).hypothetical_stress_score


def evaluate_all_deployed_algorithms() -> List[AlgorithmAiMathAssessment]:
    """Evaluate and rank the 16 most widely used cryptographic algorithms (highest risk first)."""

    raw_specs = [
        # --- 1. PAIRING-FRIENDLY ECC ---
        dict(
            algorithm="BN254 (alt_bn128 Pairings)",
            category="Pairing ECC",
            ai_algebraic_surface_score=95.0,  # k=12 special tower + CM/GLV + 254b subgroup
            peer_cryptanalysis_quantum_score=_ecc_peer_quantum_score("BN254"),
            official_policy_score=_ecc_policy_score("BN254"),
            hypothetical_stress_score=_ecc_stress_score("BN254"),
            direct_rh_grh_effect="NONE (STNFS/ECDLP unaffected by RH/GRH)",
            math_hardness_problem="ECDLP (254b) + F_(p^12)* DLP (STNFS)",
            global_usage_rank="SPECIALIZED",
            primary_real_world_usage="Ethereum EIP-196/197 zk-SNARKs, Groth16 rollups, privacy pools (Tornado/RAILGUN)",
            key_evidence_and_epistemic_tier=(
                "[PREPRINT] Botrel ePrint 2026/2831 STNFS 2^95.4 scalar ops; "
                "[EXTERNAL_CLAIM_UNVERIFIED] '~60-78b effective' warning (no paper located); "
                "[EXTERNAL_CLAIM_UNVERIFIED] Flagged by NSA PP-26-4956."
            ),
            recommended_action="PLAN EXIT: Migrate proofs/contracts to hash-based STARKs or PQ-safe proof systems.",
        ),
        dict(
            algorithm="Deprecated / Binary ECC (P-192, P-224, K-233, B-233)",
            category="Classical ECC",
            ai_algebraic_surface_score=90.0,  # Binary Weil descent, Frobenius, Semaev S_m, <256b
            peer_cryptanalysis_quantum_score=max(
                _ecc_peer_quantum_score("K-233"), _ecc_peer_quantum_score("P-192")
            ),
            official_policy_score=max(_ecc_policy_score("K-233"), _ecc_policy_score("P-192")),
            hypothetical_stress_score=max(_ecc_stress_score("K-233"), _ecc_stress_score("P-192")),
            direct_rh_grh_effect="NONE",
            math_hardness_problem="Small prime / F_(2^m) binary ECDLP (Weil descent + Frobenius)",
            global_usage_rank="LEGACY",
            primary_real_world_usage="Legacy IoT, smartcards, older embedded TLS/X.509",
            key_evidence_and_epistemic_tier=(
                "[PUBLISHED_VALUE] ~96-116b Pollard rho; [HYPOTHETICAL] Weil-descent surface; "
                "[PREPRINT] 1,098 logical qubits for P-224 (ePrint 2026/280); [HYPOTHETICAL] ~988 for K-233 "
                "(this repository's extrapolation with an unanchored binary-field factor); "
                "[OFFICIAL_POLICY] binary curves deprecated in NIST SP 800-186; [EXTERNAL_CLAIM_UNVERIFIED] NSA PP-26-4956."
            ),
            recommended_action="RETIRE: Replace with hybrid ML-KEM / ML-DSA (RSA-3072/4096 as interim WebPKI hedge; P-384 does not hedge an ECDLP advance).",
        ),
        dict(
            algorithm="BLS12-381 (Pairing Signatures & ZK)",
            category="Pairing ECC",
            ai_algebraic_surface_score=86.0,  # k=12 tower (STNFS on F_(p^12)) + GLV; 255b r is the intended design
            peer_cryptanalysis_quantum_score=_ecc_peer_quantum_score("BLS12-381"),
            official_policy_score=_ecc_policy_score("BLS12-381"),
            hypothetical_stress_score=_ecc_stress_score("BLS12-381"),
            direct_rh_grh_effect="NONE",
            math_hardness_problem="255-bit prime-subgroup ECDLP + F_(p^12)* DLP (STNFS)",
            global_usage_rank="HIGH",
            primary_real_world_usage="Ethereum PoS validator consensus, Filecoin, Zcash Sapling, threshold BLS",
            key_evidence_and_epistemic_tier=(
                "[PREPRINT] Botrel ePrint 2026/2831 STNFS 2^120.4; [VERIFIED_MATH] 255b prime subgroup (~127b Pollard rho), "
                "rho ~1.5 is the intended BLS12 design; [EXTERNAL_CLAIM_UNVERIFIED] Flagged by NSA PP-26-4956; "
                "[HYPOTHETICAL, not in tier] r/3 = 85.0b."
            ),
            recommended_action="ACCELERATE MIGRATION: Transition consensus/signatures to hash-based PQ (leanXMSS / SLH-DSA).",
        ),
        # --- 2. WIDELY DEPLOYED 256-BIT ECC & FINITE-FIELD DH/DSA ---
        dict(
            algorithm="NIST P-256 (secp256r1 / prime256v1)",
            category="Classical ECC",
            ai_algebraic_surface_score=78.0,  # Hand-set; cites unverifiable Oct-Nov 2026 AI ECC disclosure claims
            peer_cryptanalysis_quantum_score=_ecc_peer_quantum_score("P-256"),
            official_policy_score=_ecc_policy_score("P-256"),
            hypothetical_stress_score=_ecc_stress_score("P-256"),
            direct_rh_grh_effect=(
                "NONE. [VERIFIED_MATH] Seed reproducible as a 1997 srand48(ts)/drand48 output (chance match < 2^-115): "
                "this strongly limits seed-manipulation freedom but does not by itself exclude choice of run or acceptance criteria"
            ),
            math_hardness_problem="256-bit prime-field ECDLP",
            global_usage_rank="UBIQUITOUS",
            primary_real_world_usage="WebPKI HTTPS/TLS 1.3 certs & CAs, FIDO2/Passkeys, JWT ES256, Apple/Android Secure Enclave, SSH",
            key_evidence_and_epistemic_tier=(
                "[EXTERNAL_CLAIM_UNVERIFIED] Chrome 164 distrust of P-256 CA keys on Mar 15, 2027 and NSA PP-26-4956 exclusion; "
                "[PREPRINT] 1,193 logical qubits (ePrint 2026/280); "
                "[EXTERNAL_CLAIM_UNVERIFIED] claimed Oct-Nov 2026 AI classical ECC weakness."
            ),
            recommended_action="PRIORITY: Hybrid ML-KEM for key exchange now; CA roots to RSA-3072/4096 (interim WebPKI hedge) then ML-DSA. P-384 does not hedge an ECDLP advance.",
        ),
        dict(
            algorithm="secp256k1 (ECDSA / Schnorr)",
            category="Classical ECC",
            ai_algebraic_surface_score=82.0,  # GLV endomorphism + small coeffs (a=0,b=7) + 256b subgroup
            peer_cryptanalysis_quantum_score=_ecc_peer_quantum_score("secp256k1"),
            official_policy_score=_ecc_policy_score("secp256k1"),
            hypothetical_stress_score=_ecc_stress_score("secp256k1"),
            direct_rh_grh_effect="NONE",
            math_hardness_problem="256-bit Koblitz/GLV prime-field ECDLP (a=0, b=7)",
            global_usage_rank="VERY_HIGH",
            primary_real_world_usage="Bitcoin, Ethereum EOA transaction signatures, Lightning, Nostr (~trillions USD value)",
            key_evidence_and_epistemic_tier=(
                "[PREPRINT] Google QAI/Stanford/EF (arXiv:2603.28846): <=1,200 logical / <500k physical qubits in minutes; "
                "[VERIFIED_MATH] GLV sqrt(6) rho speedup; [EXTERNAL_CLAIM_UNVERIFIED] Flagged by NSA PP-26-4956; "
                "[HYPOTHETICAL, not in tier] r/3 = 85.3b."
            ),
            recommended_action="HIGH PRIORITY: Stop address reuse (mitigate on-spend attack); adopt PQ hash/lattice signature upgrades.",
        ),
        dict(
            algorithm="Curve25519 (X25519 / Ed25519 Standalone)",
            category="Classical ECC",
            ai_algebraic_surface_score=78.0,  # 253-bit subgroup + small coeffs (Regev advantage)
            peer_cryptanalysis_quantum_score=_ecc_peer_quantum_score("Curve25519"),
            official_policy_score=_ecc_policy_score("Curve25519"),
            hypothetical_stress_score=_ecc_stress_score("Curve25519"),
            direct_rh_grh_effect="NONE",
            math_hardness_problem="253-bit Montgomery/Edwards prime-subgroup ECDLP",
            global_usage_rank="UBIQUITOUS",
            primary_real_world_usage="TLS 1.3 ECDHE, SSH, Signal, WireGuard, Solana, Git/package signing",
            key_evidence_and_epistemic_tier=(
                "[EXTERNAL_CLAIM_UNVERIFIED] Implicated by NSA PP-26-4956 (flagging EdDSA & <P-384 curves); "
                "[EXTRAPOLATED] ~1,181 logical qubits (fit to ePrint 2026/280 points); "
                "[HYPOTHETICAL] Regev small-coefficient depth advantage."
            ),
            recommended_action="KEM HYBRID NOW: Upgrade X25519 -> `X25519MLKEM768` (plus RFC 8784 PPK / WireGuard PSK); plan Ed25519 -> ML-DSA.",
        ),
        dict(
            algorithm="Finite-Field DH / DSA (<= 2048-bit & IKE Groups 22-24)",
            category="Finite-Field / RSA",
            ai_algebraic_surface_score=80.0,  # Subexponential GNFS/SNFS index calculus already known!
            peer_cryptanalysis_quantum_score=76.0,  # Classical ~112b GNFS + Shor <1M phys qubits
            official_policy_score=82.0,  # Hand-set; cites the unverifiable NSA PP-26-4956 Actions 1 & 2
            hypothetical_stress_score=0.0,
            direct_rh_grh_effect="NONE (GNFS smoothness heuristics already assumed GRH; no speedup)",
            math_hardness_problem="Multiplicative group F_p* DLP (GNFS subexponential L[1/3, 1.923])",
            global_usage_rank="LEGACY",
            primary_real_world_usage="Legacy IPsec/IKEv1-v2 VPNs, older SSH/TLS/PGP deployments",
            key_evidence_and_epistemic_tier=(
                "[PUBLISHED_VALUE] Classical GNFS ~112 bits at 2048b (Logjam/precomputation risk); "
                "[EXTERNAL_CLAIM_UNVERIFIED] Flagged for removal in NSA PP-26-4956 Actions 1 & 2."
            ),
            recommended_action="REMOVE: Replace with TLS 1.3 hybrid ML-KEM groups / IKEv2 RFC 9370 ML-KEM + RFC 8784 PPK.",
        ),
        # --- 3. RSA (2048 vs 3072/4096) & UNKNOWN-ORDER CLASS GROUPS ---
        dict(
            algorithm="RSA-2048 (PKCS#1 / PSS / OAEP)",
            category="Finite-Field / RSA",
            ai_algebraic_surface_score=64.0,  # Subexponential GNFS exists; AI could refine poly selection/sieving constants
            peer_cryptanalysis_quantum_score=72.0,  # ~112b classical GNFS; Gidney 2025 <1M noisy qubits in <1 week
            official_policy_score=72.0,  # Hand-set: 112-bit tier, NIST IR 8547 ipd deprecated after 2030
            hypothetical_stress_score=0.0,
            direct_rh_grh_effect="IF THE CLAIM HOLDS: keygen only (Miller primality test unconditional); no factoring shortcut",
            math_hardness_problem="Integer factorization of 2048-bit semiprime N = p*q (GNFS L[1/3, 1.923])",
            global_usage_rank="UBIQUITOUS",
            primary_real_world_usage="Enterprise WebPKI leaf/CA certs, S/MIME, banking, legacy VPNs, code signing",
            key_evidence_and_epistemic_tier=(
                "[PREPRINT] Gidney (May 2025, arXiv:2505.15917): <1M noisy qubits in <1 week (20x drop); "
                "[OFFICIAL_POLICY] NIST IR 8547 ipd (Nov 2024): 112-bit RSA deprecated after 2030, disallowed after 2035; "
                "[EXTERNAL_CLAIM_UNVERIFIED] Below NSA PP-26-4956 Action 3 minimum (RSA-3072)."
            ),
            recommended_action="PHASE OUT: Upgrade roots to RSA-3072/4096 and migrate to ML-DSA / ML-KEM.",
        ),
        dict(
            algorithm="Imaginary Quadratic Class Groups & VDFs (Wesolowski / Pietrzak)",
            category="Unknown-Order",
            ai_algebraic_surface_score=62.0,  # Subexponential index calculus L[1/2] + Shor quantum break
            peer_cryptanalysis_quantum_score=58.0,  # Classical subexponential L[1/2]; quantum polynomial (Hallgren/Shor)
            official_policy_score=40.0,  # Hand-set: non-NIST specialised protocols
            hypothetical_stress_score=0.0,
            direct_rh_grh_effect="IF THE CLAIM HOLDS: conditional GRH class-group/regulator bounds would become unconditional (no break)",
            math_hardness_problem="Class group order / repeated squaring in Cl(Delta_K)",
            global_usage_rank="SPECIALIZED",
            primary_real_world_usage="Chia / Ethereum VDF research, cryptographic accumulators, time-lock puzzles",
            key_evidence_and_epistemic_tier=(
                "[EXTERNAL_CLAIM_UNVERIFIED] Claimed Alpoge+Claude GRH proof (unverifiable from public sources at time of review) "
                "would make regulator/smoothness bounds unconditional; [PUBLISHED_VALUE] Still broken by Hallgren/Shor quantum algorithms."
            ),
            recommended_action="MONITOR & PLAN PQ: No break from RH/GRH; plan hash-based/STARK VDFs for quantum era.",
        ),
        dict(
            algorithm="NIST P-384 & P-521 (ECDSA / ECDH)",
            category="Classical ECC",
            ai_algebraic_surface_score=52.0,  # Same ECDLP family as P-256: no structural hedge, only a larger generic margin
            peer_cryptanalysis_quantum_score=round(
                0.5 * (_ecc_peer_quantum_score("P-384") + _ecc_peer_quantum_score("P-521")), 1
            ),
            official_policy_score=_ecc_policy_score("P-384"),
            hypothetical_stress_score=_ecc_stress_score("P-384"),
            direct_rh_grh_effect=(
                "NONE. [VERIFIED_MATH] Seeds reproducible as 1997 srand48(ts)/drand48 outputs (chance match < 2^-115): "
                "this strongly limits seed-manipulation freedom but does not by itself exclude choice of run or acceptance criteria"
            ),
            math_hardness_problem="384-bit / 521-bit prime-field ECDLP",
            global_usage_rank="HIGH",
            primary_real_world_usage="NSA CNSA 1.0 NSS systems, WebPKI Root/Intermediate CAs, SecP384r1MLKEM1024 hybrids",
            key_evidence_and_epistemic_tier=(
                "[OFFICIAL_POLICY] CNSA 1.0 curve; NIST IR 8547 ipd (Nov 2024): ECC disallowed after 2035; "
                "[EXTERNAL_CLAIM_UNVERIFIED] interim stopgap in NSA PP-26-4956 Action 3 & Chrome 164; "
                "[PREPRINT] Quantum-broken at 1,494 / 1,895 logical qubits (ePrint 2026/280). "
                "P-384 is NOT a mitigation against a structural ECDLP advance."
            ),
            recommended_action="COMPLIANCE ONLY (CNSA 1.0): not a hedge against an ECDLP advance; pair key exchange with ML-KEM-1024 and move signatures to ML-DSA-87 (RSA-3072/4096 as interim WebPKI hedge).",
        ),
        dict(
            algorithm="RSA-3072 / RSA-4096",
            category="Finite-Field / RSA",
            ai_algebraic_surface_score=48.0,  # GNFS subexponential, higher classical margin (~128-140b), quantum broken
            peer_cryptanalysis_quantum_score=46.0,  # ~128-140b classical; ~1.5-2M noisy qubits quantum
            official_policy_score=28.0,  # Hand-set: 128-bit tier, NIST IR 8547 ipd disallowed after 2035
            hypothetical_stress_score=0.0,
            direct_rh_grh_effect="IF THE CLAIM HOLDS: keygen only (Miller primality test unconditional); no factoring shortcut",
            math_hardness_problem="Integer factorization of 3072/4096-bit semiprimes (GNFS)",
            global_usage_rank="VERY_HIGH",
            primary_real_world_usage="WebPKI Root CAs, PGP/GPG, NSS interim roots, government/enterprise code signing",
            key_evidence_and_epistemic_tier=(
                "[EXTERNAL_CLAIM_UNVERIFIED] Interim root baseline in NSA PP-26-4956 Action 3 & Chrome 164; "
                "[PUBLISHED_VALUE] Quantum-vulnerable via Shor; [OFFICIAL_POLICY] NIST IR 8547 ipd (Nov 2024): "
                "128-bit RSA disallowed after 2035 (no 2030 deprecation step). Only drop-in WebPKI hedge against a classical-only ECDLP break."
            ),
            recommended_action="INTERIM WEBPKI HEDGE: Use as CA root while deploying ML-DSA-87 (and LMS/XMSS for firmware).",
        ),
        # --- 4. POST-QUANTUM CRYPTOGRAPHY (LATTICE vs CODE vs HASH) ---
        dict(
            algorithm="ML-KEM (FIPS 203) & ML-DSA (FIPS 204) [Module-Lattices]",
            category="PQC Lattice",
            ai_algebraic_surface_score=38.0,  # Hand-set: structured cyclotomic rings
            peer_cryptanalysis_quantum_score=14.0,  # Hand-set; no practical attack known
            official_policy_score=5.0,  # CNSA 2.0 and NIST FIPS 203/204 target standard
            hypothetical_stress_score=0.0,
            direct_rh_grh_effect="NONE (Unrelated to zeta/Dirichlet L-functions)",
            math_hardness_problem="Module-LWE & Module-SIS over R_q = Z_q[X]/(X^256 + 1)",
            global_usage_rank="VERY_HIGH",
            primary_real_world_usage="TLS 1.3 hybrid ML-KEM groups (Chrome/Cloudflare/Apple), NSA CNSA 2.0 KEM/DSA",
            key_evidence_and_epistemic_tier=(
                "[EXTERNAL_CLAIM_UNVERIFIED] Claimed CIRG (Nov 30, 2026) assessment of a quantum quasi-polynomial "
                "structured-lattice algorithm as 'galactic' (>>2^1000 ops); [OFFICIAL_POLICY] FIPS 203/204 and NSA CNSA 2.0."
            ),
            recommended_action="DEPLOY NOW (WITH CRYPTO-AGILITY): Primary PQC target; monitor AI-assisted structured-lattice research & maintain non-lattice backups.",
        ),
        dict(
            algorithm="HQC (NIST Mar 2025 Code-Based KEM)",
            category="PQC Code/Hash",
            ai_algebraic_surface_score=28.0,  # Quasi-cyclic syndrome decoding has mild algebraic structure, distinct from lattices
            peer_cryptanalysis_quantum_score=12.0,  # Best attacks exponential ISD / Grover
            official_policy_score=10.0,  # NIST non-lattice backup standard in development
            hypothetical_stress_score=0.0,
            direct_rh_grh_effect="NONE",
            math_hardness_problem="Quasi-Cyclic Syndrome Decoding (Hamming metric)",
            global_usage_rank="SPECIALIZED",
            primary_real_world_usage="NIST PQC non-lattice KEM diversification hedge alongside ML-KEM",
            key_evidence_and_epistemic_tier=(
                "[OFFICIAL_POLICY] Selected by NIST (March 2025) specifically to hedge against future structured-lattice breakthroughs."
            ),
            recommended_action="STRATEGIC HEDGE: Track NIST HQC FIPS finalization as secondary KEM backup to ML-KEM.",
        ),
        # --- 5. SYMMETRIC & HASH-ONLY PRIMITIVES (LOWEST AI-MATH RISK) ---
        dict(
            algorithm="AES-128",
            category="Symmetric",
            ai_algebraic_surface_score=18.0,  # Compact algebraic S-box (F_(2^8)), but 10-round diffusion resists algebraic attacks
            peer_cryptanalysis_quantum_score=22.0,  # Grover gives ~64b quantum bound (though depth-limited); non-CNSA 2.0
            official_policy_score=25.0,  # CNSA 2.0 mandates AES-256 (excludes AES-128 for NSS)
            hypothetical_stress_score=0.0,
            direct_rh_grh_effect="NONE",
            math_hardness_problem="Pseudorandom permutation (SPN block cipher, 128-bit key)",
            global_usage_rank="UBIQUITOUS",
            primary_real_world_usage="TLS 1.3 AES-128-GCM web traffic, consumer disk/cloud encryption",
            key_evidence_and_epistemic_tier=(
                "[PUBLISHED_VALUE] Unbroken classically (~126b biclique); "
                "[OFFICIAL_POLICY] Excluded from CNSA 2.0 (which mandates AES-256) though still NIST-approved commercially."
            ),
            recommended_action="UPGRADE TO AES-256 for long-lived/NSS secrets; otherwise remains classically solid.",
        ),
        dict(
            algorithm="SLH-DSA (FIPS 205) & LMS / XMSS (SP 800-208) [Hash-Based Signatures]",
            category="PQC Code/Hash",
            ai_algebraic_surface_score=8.0,  # Purely unstructured symmetric hash preimage/collision hardness!
            peer_cryptanalysis_quantum_score=6.0,  # Security reduces solely to SHA-2/SHAKE; immune to Shor & algebraic math
            official_policy_score=5.0,  # FIPS 205; CNSA 2.0 lists LMS/XMSS (not SLH-DSA) for firmware/software signing
            hypothetical_stress_score=0.0,
            direct_rh_grh_effect="NONE",
            math_hardness_problem="Cryptographic hash one-wayness & second-preimage resistance (zero algebraic trapdoor)",
            global_usage_rank="HIGH",
            primary_real_world_usage="CNSA 2.0 firmware/OS code signing (LMS/XMSS), conservative PQ signatures (SLH-DSA)",
            key_evidence_and_epistemic_tier=(
                "[PUBLISHED_VALUE] Security reduces to hash-function properties (no number-theoretic structure); "
                "[OFFICIAL_POLICY] FIPS 205 (SLH-DSA) and SP 800-208 (LMS/XMSS). CNSA 2.0 lists LMS/XMSS for "
                "software/firmware signing and ML-DSA-87 for general signatures; it does not list SLH-DSA."
            ),
            recommended_action="GOLD-STANDARD LONG-TERM HEDGE: Prioritize for firmware signing, root anchors, and blockchain PQ roadmaps.",
        ),
        dict(
            algorithm="AES-256 / ChaCha20-Poly1305 & SHA-384 / SHA-512 / SHA-3",
            category="Symmetric / Hash",
            ai_algebraic_surface_score=5.0,  # Unstructured ARX/sponge/SPN nonlinear diffusion; no number-theoretic shortcut
            peer_cryptanalysis_quantum_score=5.0,  # >=128b even against idealized Grover; CNSA 2.0 bedrock
            official_policy_score=0.0,  # Approved under CNSA 2.0 & NIST
            hypothetical_stress_score=0.0,
            direct_rh_grh_effect="NONE",
            math_hardness_problem="Unstructured symmetric permutation / sponge / Merkle-Damgard hardness (256-512b)",
            global_usage_rank="UBIQUITOUS",
            primary_real_world_usage="Global TLS bulk encryption, disk/database encryption, HMAC/HKDF, CNSA 2.0 symmetric & hash layer",
            key_evidence_and_epistemic_tier=(
                "[PUBLISHED_VALUE] No algebraic group/number-field structure of the kind exploited by Shor or index calculus; "
                "[OFFICIAL_POLICY] Core of NSA CNSA 2.0."
            ),
            recommended_action="RETAIN AS BEDROCK: Ensure 256-bit keys / 384-512-bit hashes for NSS and long-horizon confidentiality.",
        ),
    ]

    scored: List[AlgorithmAiMathAssessment] = []
    for item in raw_specs:
        # Weighted composite score:
        #   0.35 * AI-math algebraic surface
        #   0.35 * current peer-reviewed classical/STNFS/quantum pressure
        #   0.30 * policy urgency (flags only; the HYPOTHETICAL r/3 term is NOT included)
        # Direct RH/GRH break risk is recorded as 0.0: RH/GRH, even if proven, breaks no algorithm.
        composite = round(
            0.35 * item["ai_algebraic_surface_score"]
            + 0.35 * item["peer_cryptanalysis_quantum_score"]
            + 0.30 * item["official_policy_score"],
            1,
        )
        if composite >= 78.0:
            tier = "CRITICAL"
        elif composite >= 64.0:
            tier = "HIGH"
        elif composite >= 42.0:
            tier = "ELEVATED"
        elif composite >= 20.0:
            tier = "MONITOR_STRUCTURAL"
        else:
            tier = "RESILIENT"

        scored.append(
            AlgorithmAiMathAssessment(
                rank=0,
                algorithm=item["algorithm"],
                category=item["category"],
                risk_tier=tier,
                composite_risk_score=composite,
                direct_rh_grh_break_risk=0.0,
                ai_algebraic_surface_score=item["ai_algebraic_surface_score"],
                peer_cryptanalysis_quantum_score=item["peer_cryptanalysis_quantum_score"],
                official_policy_score=item["official_policy_score"],
                hypothetical_stress_score=item["hypothetical_stress_score"],
                direct_rh_grh_effect=item["direct_rh_grh_effect"],
                math_hardness_problem=item["math_hardness_problem"],
                global_usage_rank=item["global_usage_rank"],
                primary_real_world_usage=item["primary_real_world_usage"],
                key_evidence_and_epistemic_tier=item["key_evidence_and_epistemic_tier"],
                recommended_action=item["recommended_action"],
            )
        )

    scored.sort(
        key=lambda x: (
            -x.composite_risk_score,
            -x.ai_algebraic_surface_score,
            -x.peer_cryptanalysis_quantum_score,
        )
    )
    ranked: List[AlgorithmAiMathAssessment] = []
    for idx, rec in enumerate(scored, start=1):
        d = asdict(rec)
        d["rank"] = idx
        ranked.append(AlgorithmAiMathAssessment(**d))
    return ranked


def ai_math_markdown_report(assessments: List[AlgorithmAiMathAssessment]) -> str:
    """Render full AI-math cryptographic risk evaluation as GitHub-flavored Markdown."""
    lines = [
        "# AI-Accelerated Mathematics (Alpöge/Claude RH-GRH Claim & Late-2026 Disclosures): Cryptographic Algorithm Risk Ranking",
        "",
        "> Scores and tiers are a `MODEL_OUTPUT (hand-weighted)`. Tiers are computed **without** the `HYPOTHETICAL` "
        "cube-root r/3 stress term, which is shown in its own column. Items marked `EXTERNAL_CLAIM_UNVERIFIED` are "
        "unverifiable from public sources at time of review.",
        "",
        "## 1. Key Distinction: Direct RH/GRH Effect vs. AI-Accelerated Algebraic Cryptanalysis",
        "",
        "- **`EXTERNAL_CLAIM_UNVERIFIED` (claimed Nov 20, 2026, Alpöge & Claude, Lean 4 / Mathlib):** a claimed formal proof of the **Riemann Hypothesis (RH)** and **Generalized Riemann Hypothesis (GRH)** for Dirichlet $L$-functions (plus claimed pending statements for `ERH`, `abc`, `Vojta`, effective `Roth`/`Mordell`). The claim is unverifiable from public sources at time of review. Even if it holds, RH/GRH **breaks no deployed cryptographic algorithm** (`direct_rh_grh_break_risk = 0.0` across all 16 algorithms); it would make conditional results such as deterministic Miller primality testing and class-group/VDF bounds unconditional.",
        "- **Where structure matters (`PREPRINT` + `OFFICIAL_POLICY` + `HYPOTHETICAL` judgement):** primitives with rich algebraic or number-theoretic structure (pairing towers, Weil descent, elliptic curves, structured cyclotomic rings) offer more surface to automated mathematical search than unstructured symmetric primitives. The repository also cites, as `EXTERNAL_CLAIM_UNVERIFIED`: (1) claimed Oct–Nov 2026 confidential AI classical ECC discoveries said to drive **NSA `PP-26-4956`** and **Chrome 164 (Mar 15, 2027)**, and (2) a claimed Nov 30, 2026 **CIRG** assessment of a quantum quasi-polynomial structured-lattice algorithm (said to be galactic, non-practical). Quantum and STNFS figures come from preprints (`ePrint 2026/2831`, `ePrint 2026/280`, `arXiv:2603.28846`, `arXiv:2505.15917`).",
        "",
        "## 2. Most-Used Cryptographic Algorithms Ranked by Combined Risk (Order & Real-World Usage)",
        "",
        "| Rank | Algorithm | Risk Tier | Composite Score | Direct RH/GRH Break? | AI Algebraic Surface | Peer/Quantum Score | Policy Score | Hyp. r/3 Stress (not in tier) | Usage Scale | Primary Real-World Usage |",
        "| ---: | :--- | :--- | ---: | :---: | ---: | ---: | ---: | ---: | :---: | :--- |",
    ]
    for a in assessments:
        lines.append(
            f"| {a.rank} | **{a.algorithm}** | `{a.risk_tier}` | {a.composite_risk_score:.1f} | "
            f"No (0.0) | {a.ai_algebraic_surface_score:.0f} | {a.peer_cryptanalysis_quantum_score:.1f} | "
            f"{a.official_policy_score:.1f} | {a.hypothetical_stress_score:.1f} | `{a.global_usage_rank}` | {a.primary_real_world_usage} |"
        )
    lines.extend(["", "## 3. Actionable Breakdown by Usage Domain", ""])
    for a in assessments:
        lines.append(f"### #{a.rank} — {a.algorithm} (`{a.risk_tier}`, score {a.composite_risk_score:.1f}/100)")
        lines.append(f"- **Usage ({a.global_usage_rank}):** {a.primary_real_world_usage}")
        lines.append(f"- **Hardness Assumption:** {a.math_hardness_problem}")
        lines.append(f"- **Direct RH/GRH Effect:** {a.direct_rh_grh_effect}")
        lines.append(f"- **Evidence & Epistemic Tier:** {a.key_evidence_and_epistemic_tier}")
        lines.append(f"- **Recommended Action:** {a.recommended_action}")
        lines.append("")
    return "\n".join(lines)


def get_ai_math_claim_signals() -> List[Dict[str, object]]:
    """Return Phase 5A structured 4-axis AI-math claim signals (BSD, ATG, lattices, crypto-notes)."""
    from .ai_math_signals import list_ai_math_claim_signals

    return list_ai_math_claim_signals()

