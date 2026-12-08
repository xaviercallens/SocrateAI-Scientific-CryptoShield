"""AI-Accelerated Mathematics (Alpoge/Claude RH-GRH & Late-2026 Disclosures) Risk Matrix.

Evaluates the most widely used cryptographic algorithms worldwide across:
1. Direct mathematical effect of Levent Alpoge & Claude's Lean-verified Riemann Hypothesis
   (RH) and Generalized Riemann Hypothesis (GRH) proofs (Nov 20, 2026) and pending Dec 2026
   ERH / abc / Vojta / effective Mordell statements.
2. Second-order AI-assisted mathematical cryptanalysis exposure (algebraic/number-theoretic
   attack surface exposed to frontier AI theorem provers & automated search, evidenced by
   Oct-Nov 2026 confidential ECC disclosures and Nov 30, 2026 CIRG-assessed structured-
   lattice quantum quasi-polynomial algorithm).
3. Peer-reviewed 2025-2026 classical, STNFS pairing, and quantum resource reductions
   (pulled directly from `socrate_crypto.risk_engine` for ECC entries).
4. Global usage domains, blast radius, and NSA PP-26-4956 / CNSA 2.0 / Chrome 164 deadlines.

Strictly separates `VERIFIED_MATH` / `PEER_REVIEWED`, `OFFICIAL_POLICY`, and
`HYPOTHETICAL_STRESS_TEST` / `AI_MATH_STRUCTURAL_EXPOSURE`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Dict, List, Optional

from .curves import get_curve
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
    direct_rh_grh_break_risk: float  # Always 0.0 (RH/GRH breaks ZERO algorithms!)
    ai_algebraic_surface_score: float  # Susceptibility of underlying algebraic structure to AI math discovery
    peer_cryptanalysis_quantum_score: float  # Current classical/STNFS/quantum compression risk
    policy_deadline_score: float  # NSA PP-26-4956 / Chrome 164 / CNSA 2.0 / NIST IR 8547 urgency
    # Contextual metadata
    direct_rh_grh_effect: str
    math_hardness_problem: str
    global_usage_rank: str  # UBIQUITOUS | VERY_HIGH | HIGH | SPECIALIZED | LEGACY
    primary_real_world_usage: str
    key_evidence_and_epistemic_tier: str
    recommended_action: str


def _ecc_peer_quantum_score(curve_name: str) -> float:
    """Derive current peer-reviewed + quantum risk score directly from socrate_crypto.risk_engine."""
    a = assess_curve(get_curve(curve_name))
    return round(0.45 * a.classical_peer_score + 0.30 * a.algebraic_optimization_score + 0.25 * a.quantum_compression_score, 1)


def _ecc_policy_score(curve_name: str) -> float:
    """Derive policy & hypothetical stress score directly from socrate_crypto.risk_engine."""
    return assess_curve(get_curve(curve_name)).policy_and_stress_score


def evaluate_all_deployed_algorithms() -> List[AlgorithmAiMathAssessment]:
    """Evaluate and rank the 16 most widely used cryptographic algorithms (highest risk first)."""

    raw_specs = [
        # --- 1. PAIRING-FRIENDLY ECC ---
        dict(
            algorithm="BN254 (alt_bn128 Pairings)",
            category="Pairing ECC",
            ai_algebraic_surface_score=95.0,  # k=12 special tower + CM/GLV + 254b subgroup
            peer_cryptanalysis_quantum_score=_ecc_peer_quantum_score("BN254"),
            policy_deadline_score=_ecc_policy_score("BN254"),
            direct_rh_grh_effect="NONE (STNFS/ECDLP unaffected by RH/GRH)",
            math_hardness_problem="ECDLP (254b) + F_(p^12)* DLP (STNFS)",
            global_usage_rank="SPECIALIZED",
            primary_real_world_usage="Ethereum EIP-196/197 zk-SNARKs, Groth16 rollups, privacy pools (Tornado/RAILGUN)",
            key_evidence_and_epistemic_tier=(
                "[PEER_REVIEWED] Botrel ePrint 2026/2831 STNFS 2^95.4 scalar ops (~60-78b effective warning); "
                "[OFFICIAL_POLICY] Flagged by NSA PP-26-4956."
            ),
            recommended_action="IMMEDIATE EXIT: Migrate proofs/contracts to hash-based STARKs or PQ-safe proof systems.",
        ),
        dict(
            algorithm="Deprecated / Binary ECC (P-192, P-224, K-233, B-233)",
            category="Classical ECC",
            ai_algebraic_surface_score=90.0,  # Binary Weil descent, Frobenius, Semaev S_m, <256b
            peer_cryptanalysis_quantum_score=max(
                _ecc_peer_quantum_score("K-233"), _ecc_peer_quantum_score("P-192")
            ),
            policy_deadline_score=max(_ecc_policy_score("K-233"), _ecc_policy_score("P-192")),
            direct_rh_grh_effect="NONE",
            math_hardness_problem="Small prime / F_(2^m) binary ECDLP (Weil descent + Frobenius)",
            global_usage_rank="LEGACY",
            primary_real_world_usage="Legacy IoT, smartcards, older embedded TLS/X.509",
            key_evidence_and_epistemic_tier=(
                "[PEER_REVIEWED] 95.8-115.8b Pollard-rho, Weil-descent surface, 988-1,098 logical qubits (ePrint 2026/280); "
                "[OFFICIAL_POLICY] Deprecated NIST SP 800-186 & NSA PP-26-4956."
            ),
            recommended_action="IMMEDIATE RETIREMENT: Replace with ML-KEM-1024 / ML-DSA-87 or P-384 bridge.",
        ),
        dict(
            algorithm="BLS12-381 (Pairing Signatures & ZK)",
            category="Pairing ECC",
            ai_algebraic_surface_score=86.0,  # k=12 tower + 255b prime subgroup trap + GLV
            peer_cryptanalysis_quantum_score=_ecc_peer_quantum_score("BLS12-381"),
            policy_deadline_score=_ecc_policy_score("BLS12-381"),
            direct_rh_grh_effect="NONE",
            math_hardness_problem="255-bit prime-subgroup ECDLP + F_(p^12)* DLP (STNFS)",
            global_usage_rank="HIGH",
            primary_real_world_usage="Ethereum PoS validator consensus, Filecoin, Zcash Sapling, threshold BLS",
            key_evidence_and_epistemic_tier=(
                "[PEER_REVIEWED] Botrel ePrint 2026/2831 STNFS 2^120.4 + 255b subgroup (381b is base field only); "
                "[OFFICIAL_POLICY] Flagged by NSA PP-26-4956; [HYPOTHETICAL_STRESS_TEST] r/3 = 85.0b."
            ),
            recommended_action="ACCELERATE MIGRATION: Transition consensus/signatures to hash-based PQ (leanXMSS / SLH-DSA).",
        ),
        # --- 2. WIDELY DEPLOYED 256-BIT ECC & FINITE-FIELD DH/DSA ---
        dict(
            algorithm="NIST P-256 (secp256r1 / prime256v1)",
            category="Classical ECC",
            ai_algebraic_surface_score=78.0,  # Targeted by Oct-Nov 2026 AI ECC disclosures (confidential)
            peer_cryptanalysis_quantum_score=_ecc_peer_quantum_score("P-256"),
            policy_deadline_score=_ecc_policy_score("P-256"),
            direct_rh_grh_effect="NONE (1997 drand48 seed verified Oct 2026 -> no NSA backdoor)",
            math_hardness_problem="256-bit prime-field ECDLP",
            global_usage_rank="UBIQUITOUS",
            primary_real_world_usage="WebPKI HTTPS/TLS 1.3 certs & CAs, FIDO2/Passkeys, JWT ES256, Apple/Android Secure Enclave, SSH",
            key_evidence_and_epistemic_tier=(
                "[OFFICIAL_POLICY] Chrome 164 distrusts P-256 CA keys Mar 15, 2027; excluded by NSA PP-26-4956; "
                "[PEER_REVIEWED] 1,193 logical qubits (ePrint 2026/280); "
                "[CONFIDENTIAL_DISCLOSURE] Oct-Nov 2026 AI classical ECC weakness."
            ),
            recommended_action="URGENT (<Mar 15, 2027): Replace P-256 CA roots (P-384/RSA-3072+), deploy RFC 10024 hybrids & ML-DSA.",
        ),
        dict(
            algorithm="secp256k1 (ECDSA / Schnorr)",
            category="Classical ECC",
            ai_algebraic_surface_score=82.0,  # GLV endomorphism + small coeffs (a=0,b=7) + 256b subgroup
            peer_cryptanalysis_quantum_score=_ecc_peer_quantum_score("secp256k1"),
            policy_deadline_score=_ecc_policy_score("secp256k1"),
            direct_rh_grh_effect="NONE",
            math_hardness_problem="256-bit Koblitz/GLV prime-field ECDLP (a=0, b=7)",
            global_usage_rank="VERY_HIGH",
            primary_real_world_usage="Bitcoin, Ethereum EOA transaction signatures, Lightning, Nostr (~trillions USD value)",
            key_evidence_and_epistemic_tier=(
                "[PEER_REVIEWED] Google QAI/Stanford/EF (arXiv:2603.28846): <=1,200 logical / <500k physical qubits in minutes + GLV sqrt(6); "
                "[OFFICIAL_POLICY] Flagged by NSA PP-26-4956; [HYPOTHETICAL_STRESS_TEST] r/3 = 85.3b."
            ),
            recommended_action="HIGH PRIORITY: Stop address reuse (mitigate on-spend attack); adopt PQ hash/lattice signature upgrades.",
        ),
        dict(
            algorithm="Curve25519 (X25519 / Ed25519 Standalone)",
            category="Classical ECC",
            ai_algebraic_surface_score=78.0,  # 253-bit subgroup + small coeffs (Regev advantage)
            peer_cryptanalysis_quantum_score=_ecc_peer_quantum_score("Curve25519"),
            policy_deadline_score=_ecc_policy_score("Curve25519"),
            direct_rh_grh_effect="NONE",
            math_hardness_problem="253-bit Montgomery/Edwards prime-subgroup ECDLP",
            global_usage_rank="UBIQUITOUS",
            primary_real_world_usage="TLS 1.3 ECDHE, SSH, Signal, WireGuard, Solana, Git/package signing",
            key_evidence_and_epistemic_tier=(
                "[OFFICIAL_POLICY] Explicitly implicated by NSA PP-26-4956 (flagging EdDSA & <P-384 curves); "
                "[PEER_REVIEWED] ~1,181 logical qubits + Regev small-coeff depth advantage."
            ),
            recommended_action="IMMEDIATE KEM HYBRID: Upgrade X25519 -> RFC 10024 `X25519MLKEM768`; plan Ed25519 -> ML-DSA.",
        ),
        dict(
            algorithm="Finite-Field DH / DSA (<= 2048-bit & IKE Groups 22-24)",
            category="Finite-Field / RSA",
            ai_algebraic_surface_score=80.0,  # Subexponential GNFS/SNFS index calculus already known!
            peer_cryptanalysis_quantum_score=76.0,  # Classical ~112b GNFS + Shor <1M phys qubits
            policy_deadline_score=82.0,  # Explicitly flagged by NSA PP-26-4956 Action 1 & 2
            direct_rh_grh_effect="NONE (GNFS smoothness heuristics already assumed GRH; no speedup)",
            math_hardness_problem="Multiplicative group F_p* DLP (GNFS subexponential L[1/3, 1.923])",
            global_usage_rank="LEGACY",
            primary_real_world_usage="Legacy IPsec/IKEv1-v2 VPNs, older SSH/TLS/PGP deployments",
            key_evidence_and_epistemic_tier=(
                "[PEER_REVIEWED] Classical GNFS ~112 bits at 2048b (Logjam/precomputation risk); "
                "[OFFICIAL_POLICY] Explicitly flagged for removal in NSA PP-26-4956 Actions 1 & 2."
            ),
            recommended_action="IMMEDIATE REMOVAL: Replace with TLS 1.3 RFC 10024 hybrids / IKEv2 ML-KEM.",
        ),
        # --- 3. RSA (2048 vs 3072/4096) & UNKNOWN-ORDER CLASS GROUPS ---
        dict(
            algorithm="RSA-2048 (PKCS#1 / PSS / OAEP)",
            category="Finite-Field / RSA",
            ai_algebraic_surface_score=64.0,  # Subexponential GNFS exists; AI could refine poly selection/sieving constants
            peer_cryptanalysis_quantum_score=72.0,  # ~112b classical GNFS; Gidney 2025 <1M noisy qubits in <1 week
            policy_deadline_score=72.0,  # Below PP-26-4956 Action 3 RSA-3072 baseline; NIST IR 8547 >2030
            direct_rh_grh_effect="BENEFICIAL_KEYGEN_ONLY (Miller primality unconditional; ZERO factoring shortcut)",
            math_hardness_problem="Integer factorization of 2048-bit semiprime N = p*q (GNFS L[1/3, 1.923])",
            global_usage_rank="UBIQUITOUS",
            primary_real_world_usage="Enterprise WebPKI leaf/CA certs, S/MIME, banking, legacy VPNs, code signing",
            key_evidence_and_epistemic_tier=(
                "[PEER_REVIEWED] Gidney (May 2025, arXiv:2505.15917): <1M noisy qubits in <1 week (20x drop); "
                "[OFFICIAL_POLICY] Below NSA PP-26-4956 Action 3 minimum (RSA-3072); NOT targeted by Dec 2026 ECC alert."
            ),
            recommended_action="PHASE OUT: Upgrade roots to RSA-3072+/P-384 immediately and migrate to ML-DSA-87 / ML-KEM.",
        ),
        dict(
            algorithm="Imaginary Quadratic Class Groups & VDFs (Wesolowski / Pietrzak)",
            category="Unknown-Order",
            ai_algebraic_surface_score=62.0,  # Subexponential index calculus L[1/2] + Shor quantum break
            peer_cryptanalysis_quantum_score=58.0,  # Classical subexponential L[1/2]; quantum polynomial (Hallgren/Shor)
            policy_deadline_score=40.0,  # Non-NIST specialized protocols
            direct_rh_grh_effect="BENEFICIAL_PROOFS (Turns conditional GRH class-group/regulator bounds into unconditional theorems!)",
            math_hardness_problem="Class group order / repeated squaring in Cl(Delta_K)",
            global_usage_rank="SPECIALIZED",
            primary_real_world_usage="Chia / Ethereum VDF research, cryptographic accumulators, time-lock puzzles",
            key_evidence_and_epistemic_tier=(
                "[VERIFIED_MATH] Alpoge+Claude GRH proof strengthens theoretical regulator/smoothness bounds unconditionally; "
                "[PEER_REVIEWED] Still quantum-broken via Hallgren/Shor."
            ),
            recommended_action="MONITOR & PLAN PQ: No break from RH/GRH; plan hash-based/STARK VDFs for quantum era.",
        ),
        dict(
            algorithm="NIST P-384 & P-521 (ECDSA / ECDH)",
            category="Classical ECC",
            ai_algebraic_surface_score=52.0,  # Same ECDLP family as P-256, but 384/521b retains >=128b even at n/3
            peer_cryptanalysis_quantum_score=round(
                0.5 * (_ecc_peer_quantum_score("P-384") + _ecc_peer_quantum_score("P-521")), 1
            ),
            policy_deadline_score=_ecc_policy_score("P-384"),
            direct_rh_grh_effect="NONE (1997 drand48 seeds verified Oct 2026 -> no NSA backdoor)",
            math_hardness_problem="384-bit / 521-bit prime-field ECDLP",
            global_usage_rank="HIGH",
            primary_real_world_usage="NSA CNSA 1.0 NSS systems, WebPKI Root/Intermediate CAs, SecP384r1MLKEM1024 hybrids",
            key_evidence_and_epistemic_tier=(
                "[OFFICIAL_POLICY] Acceptable interim stopgap in NSA PP-26-4956 Action 3 & Chrome 164; deprecated >2030 (NIST IR 8547); "
                "[PEER_REVIEWED] Quantum-broken at 1,494 / 1,895 logical qubits (ePrint 2026/280)."
            ),
            recommended_action="INTERIM BRIDGE ONLY: Use for pre-Mar 2027 CA replacement; pair with ML-KEM-1024 and transition to ML-DSA-87.",
        ),
        dict(
            algorithm="RSA-3072 / RSA-4096",
            category="Finite-Field / RSA",
            ai_algebraic_surface_score=48.0,  # GNFS subexponential, higher classical margin (~128-140b), quantum broken
            peer_cryptanalysis_quantum_score=46.0,  # ~128-140b classical; ~1.5-2M noisy qubits quantum
            policy_deadline_score=28.0,  # Acceptable interim baseline in PP-26-4956 Action 3; deprecated >2030
            direct_rh_grh_effect="BENEFICIAL_KEYGEN_ONLY (Unconditional deterministic Miller primality; ZERO factoring shortcut)",
            math_hardness_problem="Integer factorization of 3072/4096-bit semiprimes (GNFS)",
            global_usage_rank="VERY_HIGH",
            primary_real_world_usage="WebPKI Root CAs, PGP/GPG, NSS interim roots, government/enterprise code signing",
            key_evidence_and_epistemic_tier=(
                "[OFFICIAL_POLICY] Explicit interim root baseline in NSA PP-26-4956 Action 3 & Chrome 164; "
                "[PEER_REVIEWED] Quantum-vulnerable via Shor; NIST IR 8547 deprecated >2030, disallowed >2035."
            ),
            recommended_action="INTERIM BRIDGE ONLY: Use as temporary CA root while deploying ML-DSA-87 and LMS/XMSS.",
        ),
        # --- 4. POST-QUANTUM CRYPTOGRAPHY (LATTICE vs CODE vs HASH) ---
        dict(
            algorithm="ML-KEM (FIPS 203) & ML-DSA (FIPS 204) [Module-Lattices]",
            category="PQC Lattice",
            ai_algebraic_surface_score=38.0,  # Structured cyclotomic rings -> probed by Nov 2026 AI quantum quasi-poly paper!
            peer_cryptanalysis_quantum_score=14.0,  # CIRG Nov 30, 2026: "galactic" >> 2^1000 ops; practical security intact
            policy_deadline_score=5.0,  # Mandatory CNSA 2.0 & NIST target standard!
            direct_rh_grh_effect="NONE (Unrelated to zeta/Dirichlet L-functions)",
            math_hardness_problem="Module-LWE & Module-SIS over R_q = Z_q[X]/(X^256 + 1)",
            global_usage_rank="VERY_HIGH",
            primary_real_world_usage="TLS 1.3 RFC 10024 hybrids (Chrome/Cloudflare/Apple), NSA CNSA 2.0 mandatory KEM/DSA",
            key_evidence_and_epistemic_tier=(
                "[PEER_REVIEWED] CIRG (Nov 30, 2026) verified Anthropic AI quantum quasi-poly attack is 'galactic' (>>2^1000 ops), "
                "zero practical threat to n=256 ML-KEM/ML-DSA; [OFFICIAL_POLICY] NSA CNSA 2.0 primary mandate."
            ),
            recommended_action="DEPLOY NOW (WITH CRYPTO-AGILITY): Primary PQC target; monitor AI-assisted structured-lattice research & maintain non-lattice backups.",
        ),
        dict(
            algorithm="HQC (NIST Mar 2025 Code-Based KEM)",
            category="PQC Code/Hash",
            ai_algebraic_surface_score=28.0,  # Quasi-cyclic syndrome decoding has mild algebraic structure, distinct from lattices
            peer_cryptanalysis_quantum_score=12.0,  # Best attacks exponential ISD / Grover
            policy_deadline_score=10.0,  # NIST non-lattice backup standard in development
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
            policy_deadline_score=25.0,  # CNSA 2.0 mandates AES-256 (excludes AES-128 for NSS)
            direct_rh_grh_effect="NONE",
            math_hardness_problem="Pseudorandom permutation (SPN block cipher, 128-bit key)",
            global_usage_rank="UBIQUITOUS",
            primary_real_world_usage="TLS 1.3 AES-128-GCM web traffic, consumer disk/cloud encryption",
            key_evidence_and_epistemic_tier=(
                "[PEER_REVIEWED] Unbroken classically (~126b biclique); "
                "[OFFICIAL_POLICY] Excluded from CNSA 2.0 (which mandates AES-256) though still NIST-approved commercially."
            ),
            recommended_action="UPGRADE TO AES-256 for long-lived/NSS secrets; otherwise remains classically solid.",
        ),
        dict(
            algorithm="SLH-DSA (FIPS 205) & LMS / XMSS (SP 800-208) [Hash-Based Signatures]",
            category="PQC Code/Hash",
            ai_algebraic_surface_score=8.0,  # Purely unstructured symmetric hash preimage/collision hardness!
            peer_cryptanalysis_quantum_score=6.0,  # Security reduces solely to SHA-2/SHAKE; immune to Shor & algebraic math
            policy_deadline_score=5.0,  # CNSA 2.0 mandatory for firmware/software signing (LMS/XMSS); FIPS 205
            direct_rh_grh_effect="NONE",
            math_hardness_problem="Cryptographic hash one-wayness & second-preimage resistance (zero algebraic trapdoor)",
            global_usage_rank="HIGH",
            primary_real_world_usage="NSA CNSA 2.0 firmware/OS code signing (LMS/XMSS), ultra-conservative PQ backups (SLH-DSA / leanXMSS)",
            key_evidence_and_epistemic_tier=(
                "[PEER_REVIEWED] Minimalist security assumptions; virtually immune to number-theoretic or algebraic AI breakthroughs; "
                "[OFFICIAL_POLICY] FIPS 205 & CNSA 2.0 firmware mandate."
            ),
            recommended_action="GOLD-STANDARD LONG-TERM HEDGE: Prioritize for firmware signing, root anchors, and blockchain PQ roadmaps.",
        ),
        dict(
            algorithm="AES-256 / ChaCha20-Poly1305 & SHA-384 / SHA-512 / SHA-3",
            category="Symmetric / Hash",
            ai_algebraic_surface_score=5.0,  # Unstructured ARX/sponge/SPN nonlinear diffusion; no number-theoretic shortcut
            peer_cryptanalysis_quantum_score=5.0,  # >=128b even against idealized Grover; CNSA 2.0 bedrock
            policy_deadline_score=0.0,  # Fully approved indefinitely under CNSA 2.0 & NIST
            direct_rh_grh_effect="NONE",
            math_hardness_problem="Unstructured symmetric permutation / sponge / Merkle-Damgard hardness (256-512b)",
            global_usage_rank="UBIQUITOUS",
            primary_real_world_usage="Global TLS bulk encryption, disk/database encryption, HMAC/HKDF, CNSA 2.0 symmetric & hash layer",
            key_evidence_and_epistemic_tier=(
                "[VERIFIED_MATH / PEER_REVIEWED] No algebraic group/number-field structure for AI theorem provers to exploit; "
                "[OFFICIAL_POLICY] Unchanged core of NSA CNSA 2.0."
            ),
            recommended_action="RETAIN AS BEDROCK: Ensure 256-bit keys / 384-512-bit hashes for NSS and long-horizon confidentiality.",
        ),
    ]

    scored: List[AlgorithmAiMathAssessment] = []
    for item in raw_specs:
        # Weighted composite score:
        #   0.35 * AI-math algebraic surface
        #   0.35 * current peer-reviewed classical/STNFS/quantum pressure
        #   0.30 * official policy & operational cutoff urgency
        # (Direct RH/GRH break risk is explicitly recorded as 0.0 to reflect verified math!)
        composite = round(
            0.35 * item["ai_algebraic_surface_score"]
            + 0.35 * item["peer_cryptanalysis_quantum_score"]
            + 0.30 * item["policy_deadline_score"],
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
                policy_deadline_score=item["policy_deadline_score"],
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
        "# AI-Accelerated Mathematics (Alpöge/Claude RH-GRH & Late-2026 Disclosures): Cryptographic Algorithm Risk Ranking",
        "",
        "## 1. Key Distinction: Direct RH/GRH Proof vs. AI-Accelerated Algebraic Cryptanalysis",
        "",
        "- **`VERIFIED_MATH` (Nov 20, 2026 — Alpöge & Claude, Lean 4 / Mathlib):** Formally proving the **Riemann Hypothesis (RH)** and **Generalized Riemann Hypothesis (GRH)** for Dirichlet $L$-functions (plus pending Dec 2026 statements for `ERH`, `abc`, `Vojta`, effective `Roth`/`Mordell`) **breaks ZERO deployed cryptographic algorithms** (`direct_rh_grh_break_risk = 0.0` across all 16 algorithms). Instead, GRH converts conditional deterministic primality testing (Miller) and class-group/VDF bounds into **unconditional theorems**.",
        "- **The Real Threat (`PEER_REVIEWED` + `OFFICIAL_POLICY` + `AI_MATH_STRUCTURAL_EXPOSURE`):** Frontier AI theorem-proving & automated mathematical search disproportionately threaten primitives with **rich algebraic/number-theoretic structure** (pairing towers, Weil descent, small subgroups, elliptic curves, structured cyclotomic rings), already evidenced by: (1) Oct–Nov 2026 confidential AI classical ECC discoveries driving **NSA `PP-26-4956`** and **Chrome 164 (Mar 15, 2027)**, (2) Anthropic's Nov 30, 2026 **CIRG-assessed** quantum quasi-polynomial structured-lattice algorithm (galactic/non-practical today, yet zero progress on unstructured lattices), and (3) 2025–2026 quantum & STNFS breakthroughs (`ePrint 2026/2831`, `ePrint 2026/280`, `arXiv:2603.28846`, `arXiv:2505.15917`).",
        "",
        "## 2. Most-Used Cryptographic Algorithms Ranked by Combined Risk (Order & Real-World Usage)",
        "",
        "| Rank | Algorithm | Risk Tier | Composite Score | Direct RH/GRH Break? | AI Algebraic Surface | Peer/Quantum Score | Policy Score | Usage Scale | Primary Real-World Usage |",
        "| ---: | :--- | :--- | ---: | :---: | ---: | ---: | ---: | :---: | :--- |",
    ]
    for a in assessments:
        lines.append(
            f"| {a.rank} | **{a.algorithm}** | `{a.risk_tier}` | {a.composite_risk_score:.1f} | "
            f"No (0.0) | {a.ai_algebraic_surface_score:.0f} | {a.peer_cryptanalysis_quantum_score:.1f} | "
            f"{a.policy_deadline_score:.1f} | `{a.global_usage_rank}` | {a.primary_real_world_usage} |"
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
