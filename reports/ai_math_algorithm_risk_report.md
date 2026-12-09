# AI-Accelerated Mathematics (Alpöge/Claude RH-GRH Claim & Late-2026 Disclosures): Cryptographic Algorithm Risk Ranking

> Scores and tiers are a `MODEL_OUTPUT (hand-weighted)`. Tiers are computed **without** the `HYPOTHETICAL` cube-root r/3 stress term, which is shown in its own column. Items marked `EXTERNAL_CLAIM_UNVERIFIED` are unverifiable from public sources at time of review.

## 1. Key Distinction: Direct RH/GRH Effect vs. AI-Accelerated Algebraic Cryptanalysis

- **`EXTERNAL_CLAIM_UNVERIFIED` (claimed Nov 20, 2026, Alpöge & Claude, Lean 4 / Mathlib):** a claimed formal proof of the **Riemann Hypothesis (RH)** and **Generalized Riemann Hypothesis (GRH)** for Dirichlet $L$-functions (plus claimed pending statements for `ERH`, `abc`, `Vojta`, effective `Roth`/`Mordell`). The claim is unverifiable from public sources at time of review. Even if it holds, RH/GRH **breaks no deployed cryptographic algorithm** (`direct_rh_grh_break_risk = 0.0` across all 16 algorithms); it would make conditional results such as deterministic Miller primality testing and class-group/VDF bounds unconditional.
- **Where structure matters (`PREPRINT` + `OFFICIAL_POLICY` + `HYPOTHETICAL` judgement):** primitives with rich algebraic or number-theoretic structure (pairing towers, Weil descent, elliptic curves, structured cyclotomic rings) offer more surface to automated mathematical search than unstructured symmetric primitives. The repository also cites, as `EXTERNAL_CLAIM_UNVERIFIED`: (1) claimed Oct–Nov 2026 confidential AI classical ECC discoveries said to drive **NSA `PP-26-4956`** and **Chrome 164 (Mar 15, 2027)**, and (2) a claimed Nov 30, 2026 **CIRG** assessment of a quantum quasi-polynomial structured-lattice algorithm (said to be galactic, non-practical). Quantum and STNFS figures come from preprints (`ePrint 2026/2831`, `ePrint 2026/280`, `arXiv:2603.28846`, `arXiv:2505.15917`).

## 2. Most-Used Cryptographic Algorithms Ranked by Combined Risk (Order & Real-World Usage)

| Rank | Algorithm | Risk Tier | Composite Score | Direct RH/GRH Break? | AI Algebraic Surface | Peer/Quantum Score | Policy Score | Hyp. r/3 Stress (not in tier) | Usage Scale | Primary Real-World Usage |
| ---: | :--- | :--- | ---: | :---: | ---: | ---: | ---: | ---: | :---: | :--- |
| 1 | **Finite-Field DH / DSA (<= 2048-bit & IKE Groups 22-24)** | `CRITICAL` | 79.2 | No (0.0) | 80 | 76.0 | 82.0 | 0.0 | `LEGACY` | Legacy IPsec/IKEv1-v2 VPNs, older SSH/TLS/PGP deployments |
| 2 | **BN254 (alt_bn128 Pairings)** | `HIGH` | 77.6 | No (0.0) | 95 | 90.6 | 42.0 | 38.0 | `SPECIALIZED` | Ethereum EIP-196/197 zk-SNARKs, Groth16 rollups, privacy pools (Tornado/RAILGUN) |
| 3 | **Deprecated / Binary ECC (P-192, P-224, K-233, B-233)** | `HIGH` | 72.5 | No (0.0) | 90 | 81.1 | 42.0 | 38.0 | `LEGACY` | Legacy IoT, smartcards, older embedded TLS/X.509 |
| 4 | **RSA-2048 (PKCS#1 / PSS / OAEP)** | `HIGH` | 69.2 | No (0.0) | 64 | 72.0 | 72.0 | 0.0 | `UBIQUITOUS` | Enterprise WebPKI leaf/CA certs, S/MIME, banking, legacy VPNs, code signing |
| 5 | **BLS12-381 (Pairing Signatures & ZK)** | `HIGH` | 65.7 | No (0.0) | 86 | 65.8 | 42.0 | 38.0 | `HIGH` | Ethereum PoS validator consensus, Filecoin, Zcash Sapling, threshold BLS |
| 6 | **NIST P-256 (secp256r1 / prime256v1)** | `ELEVATED` | 61.2 | No (0.0) | 78 | 43.8 | 62.0 | 38.0 | `UBIQUITOUS` | WebPKI HTTPS/TLS 1.3 certs & CAs, FIDO2/Passkeys, JWT ES256, Apple/Android Secure Enclave, SSH |
| 7 | **secp256k1 (ECDSA / Schnorr)** | `ELEVATED` | 59.9 | No (0.0) | 82 | 53.0 | 42.0 | 38.0 | `VERY_HIGH` | Bitcoin, Ethereum EOA transaction signatures, Lightning, Nostr (~trillions USD value) |
| 8 | **Curve25519 (X25519 / Ed25519 Standalone)** | `ELEVATED` | 56.5 | No (0.0) | 78 | 47.4 | 42.0 | 38.0 | `UBIQUITOUS` | TLS 1.3 ECDHE, SSH, Signal, WireGuard, Solana, Git/package signing |
| 9 | **Imaginary Quadratic Class Groups & VDFs (Wesolowski / Pietrzak)** | `ELEVATED` | 54.0 | No (0.0) | 62 | 58.0 | 40.0 | 0.0 | `SPECIALIZED` | Chia / Ethereum VDF research, cryptographic accumulators, time-lock puzzles |
| 10 | **RSA-3072 / RSA-4096** | `MONITOR_STRUCTURAL` | 41.3 | No (0.0) | 48 | 46.0 | 28.0 | 0.0 | `VERY_HIGH` | WebPKI Root CAs, PGP/GPG, NSS interim roots, government/enterprise code signing |
| 11 | **NIST P-384 & P-521 (ECDSA / ECDH)** | `MONITOR_STRUCTURAL` | 29.9 | No (0.0) | 52 | 24.8 | 10.0 | 0.0 | `HIGH` | NSA CNSA 1.0 NSS systems, WebPKI Root/Intermediate CAs, SecP384r1MLKEM1024 hybrids |
| 12 | **AES-128** | `MONITOR_STRUCTURAL` | 21.5 | No (0.0) | 18 | 22.0 | 25.0 | 0.0 | `UBIQUITOUS` | TLS 1.3 AES-128-GCM web traffic, consumer disk/cloud encryption |
| 13 | **ML-KEM (FIPS 203) & ML-DSA (FIPS 204) [Module-Lattices]** | `RESILIENT` | 19.7 | No (0.0) | 38 | 14.0 | 5.0 | 0.0 | `VERY_HIGH` | TLS 1.3 hybrid ML-KEM groups (Chrome/Cloudflare/Apple), NSA CNSA 2.0 KEM/DSA |
| 14 | **HQC (NIST Mar 2025 Code-Based KEM)** | `RESILIENT` | 17.0 | No (0.0) | 28 | 12.0 | 10.0 | 0.0 | `SPECIALIZED` | NIST PQC non-lattice KEM diversification hedge alongside ML-KEM |
| 15 | **SLH-DSA (FIPS 205) & LMS / XMSS (SP 800-208) [Hash-Based Signatures]** | `RESILIENT` | 6.4 | No (0.0) | 8 | 6.0 | 5.0 | 0.0 | `HIGH` | CNSA 2.0 firmware/OS code signing (LMS/XMSS), conservative PQ signatures (SLH-DSA) |
| 16 | **AES-256 / ChaCha20-Poly1305 & SHA-384 / SHA-512 / SHA-3** | `RESILIENT` | 3.5 | No (0.0) | 5 | 5.0 | 0.0 | 0.0 | `UBIQUITOUS` | Global TLS bulk encryption, disk/database encryption, HMAC/HKDF, CNSA 2.0 symmetric & hash layer |

## 3. Actionable Breakdown by Usage Domain

### #1 — Finite-Field DH / DSA (<= 2048-bit & IKE Groups 22-24) (`CRITICAL`, score 79.2/100)
- **Usage (LEGACY):** Legacy IPsec/IKEv1-v2 VPNs, older SSH/TLS/PGP deployments
- **Hardness Assumption:** Multiplicative group F_p* DLP (GNFS subexponential L[1/3, 1.923])
- **Direct RH/GRH Effect:** NONE (GNFS smoothness heuristics already assumed GRH; no speedup)
- **Evidence & Epistemic Tier:** [PUBLISHED_VALUE] Classical GNFS ~112 bits at 2048b (Logjam/precomputation risk); [EXTERNAL_CLAIM_UNVERIFIED] Flagged for removal in NSA PP-26-4956 Actions 1 & 2.
- **Recommended Action:** REMOVE: Replace with TLS 1.3 hybrid ML-KEM groups / IKEv2 RFC 9370 ML-KEM + RFC 8784 PPK.

### #2 — BN254 (alt_bn128 Pairings) (`HIGH`, score 77.6/100)
- **Usage (SPECIALIZED):** Ethereum EIP-196/197 zk-SNARKs, Groth16 rollups, privacy pools (Tornado/RAILGUN)
- **Hardness Assumption:** ECDLP (254b) + F_(p^12)* DLP (STNFS)
- **Direct RH/GRH Effect:** NONE (STNFS/ECDLP unaffected by RH/GRH)
- **Evidence & Epistemic Tier:** [PREPRINT] Botrel ePrint 2026/2831 STNFS 2^95.4 scalar ops; [EXTERNAL_CLAIM_UNVERIFIED] '~60-78b effective' warning (no paper located); [EXTERNAL_CLAIM_UNVERIFIED] Flagged by NSA PP-26-4956.
- **Recommended Action:** PLAN EXIT: Migrate proofs/contracts to hash-based STARKs or PQ-safe proof systems.

### #3 — Deprecated / Binary ECC (P-192, P-224, K-233, B-233) (`HIGH`, score 72.5/100)
- **Usage (LEGACY):** Legacy IoT, smartcards, older embedded TLS/X.509
- **Hardness Assumption:** Small prime / F_(2^m) binary ECDLP (Weil descent + Frobenius)
- **Direct RH/GRH Effect:** NONE
- **Evidence & Epistemic Tier:** [PUBLISHED_VALUE] ~96-116b Pollard rho; [HYPOTHETICAL] Weil-descent surface; [PREPRINT] 1,098 logical qubits for P-224 (ePrint 2026/280); [HYPOTHETICAL] ~988 for K-233 (this repository's extrapolation with an unanchored binary-field factor); [OFFICIAL_POLICY] binary curves deprecated in NIST SP 800-186; [EXTERNAL_CLAIM_UNVERIFIED] NSA PP-26-4956.
- **Recommended Action:** RETIRE: Replace with hybrid ML-KEM / ML-DSA (RSA-3072/4096 as interim WebPKI hedge; P-384 does not hedge an ECDLP advance).

### #4 — RSA-2048 (PKCS#1 / PSS / OAEP) (`HIGH`, score 69.2/100)
- **Usage (UBIQUITOUS):** Enterprise WebPKI leaf/CA certs, S/MIME, banking, legacy VPNs, code signing
- **Hardness Assumption:** Integer factorization of 2048-bit semiprime N = p*q (GNFS L[1/3, 1.923])
- **Direct RH/GRH Effect:** IF THE CLAIM HOLDS: keygen only (Miller primality test unconditional); no factoring shortcut
- **Evidence & Epistemic Tier:** [PREPRINT] Gidney (May 2025, arXiv:2505.15917): <1M noisy qubits in <1 week (20x drop); [OFFICIAL_POLICY] NIST IR 8547 ipd (Nov 2024): 112-bit RSA deprecated after 2030, disallowed after 2035; [EXTERNAL_CLAIM_UNVERIFIED] Below NSA PP-26-4956 Action 3 minimum (RSA-3072).
- **Recommended Action:** PHASE OUT: Upgrade roots to RSA-3072/4096 and migrate to ML-DSA / ML-KEM.

### #5 — BLS12-381 (Pairing Signatures & ZK) (`HIGH`, score 65.7/100)
- **Usage (HIGH):** Ethereum PoS validator consensus, Filecoin, Zcash Sapling, threshold BLS
- **Hardness Assumption:** 255-bit prime-subgroup ECDLP + F_(p^12)* DLP (STNFS)
- **Direct RH/GRH Effect:** NONE
- **Evidence & Epistemic Tier:** [PREPRINT] Botrel ePrint 2026/2831 STNFS 2^120.4; [VERIFIED_MATH] 255b prime subgroup (~127b Pollard rho), rho ~1.5 is the intended BLS12 design; [EXTERNAL_CLAIM_UNVERIFIED] Flagged by NSA PP-26-4956; [HYPOTHETICAL, not in tier] r/3 = 85.0b.
- **Recommended Action:** ACCELERATE MIGRATION: Transition consensus/signatures to hash-based PQ (leanXMSS / SLH-DSA).

### #6 — NIST P-256 (secp256r1 / prime256v1) (`ELEVATED`, score 61.2/100)
- **Usage (UBIQUITOUS):** WebPKI HTTPS/TLS 1.3 certs & CAs, FIDO2/Passkeys, JWT ES256, Apple/Android Secure Enclave, SSH
- **Hardness Assumption:** 256-bit prime-field ECDLP
- **Direct RH/GRH Effect:** NONE. [VERIFIED_MATH] Seed reproducible as a 1997 srand48(ts)/drand48 output (chance match < 2^-115): this strongly limits seed-manipulation freedom but does not by itself exclude choice of run or acceptance criteria
- **Evidence & Epistemic Tier:** [EXTERNAL_CLAIM_UNVERIFIED] Chrome 164 distrust of P-256 CA keys on Mar 15, 2027 and NSA PP-26-4956 exclusion; [PREPRINT] 1,193 logical qubits (ePrint 2026/280); [EXTERNAL_CLAIM_UNVERIFIED] claimed Oct-Nov 2026 AI classical ECC weakness.
- **Recommended Action:** PRIORITY: Hybrid ML-KEM for key exchange now; CA roots to RSA-3072/4096 (interim WebPKI hedge) then ML-DSA. P-384 does not hedge an ECDLP advance.

### #7 — secp256k1 (ECDSA / Schnorr) (`ELEVATED`, score 59.9/100)
- **Usage (VERY_HIGH):** Bitcoin, Ethereum EOA transaction signatures, Lightning, Nostr (~trillions USD value)
- **Hardness Assumption:** 256-bit Koblitz/GLV prime-field ECDLP (a=0, b=7)
- **Direct RH/GRH Effect:** NONE
- **Evidence & Epistemic Tier:** [PREPRINT] Google QAI/Stanford/EF (arXiv:2603.28846): <=1,200 logical / <500k physical qubits in minutes; [VERIFIED_MATH] GLV sqrt(6) rho speedup; [EXTERNAL_CLAIM_UNVERIFIED] Flagged by NSA PP-26-4956; [HYPOTHETICAL, not in tier] r/3 = 85.3b.
- **Recommended Action:** HIGH PRIORITY: Stop address reuse (mitigate on-spend attack); adopt PQ hash/lattice signature upgrades.

### #8 — Curve25519 (X25519 / Ed25519 Standalone) (`ELEVATED`, score 56.5/100)
- **Usage (UBIQUITOUS):** TLS 1.3 ECDHE, SSH, Signal, WireGuard, Solana, Git/package signing
- **Hardness Assumption:** 253-bit Montgomery/Edwards prime-subgroup ECDLP
- **Direct RH/GRH Effect:** NONE
- **Evidence & Epistemic Tier:** [EXTERNAL_CLAIM_UNVERIFIED] Implicated by NSA PP-26-4956 (flagging EdDSA & <P-384 curves); [EXTRAPOLATED] ~1,181 logical qubits (fit to ePrint 2026/280 points); [HYPOTHETICAL] Regev small-coefficient depth advantage.
- **Recommended Action:** KEM HYBRID NOW: Upgrade X25519 -> `X25519MLKEM768` (plus RFC 8784 PPK / WireGuard PSK); plan Ed25519 -> ML-DSA.

### #9 — Imaginary Quadratic Class Groups & VDFs (Wesolowski / Pietrzak) (`ELEVATED`, score 54.0/100)
- **Usage (SPECIALIZED):** Chia / Ethereum VDF research, cryptographic accumulators, time-lock puzzles
- **Hardness Assumption:** Class group order / repeated squaring in Cl(Delta_K)
- **Direct RH/GRH Effect:** IF THE CLAIM HOLDS: conditional GRH class-group/regulator bounds would become unconditional (no break)
- **Evidence & Epistemic Tier:** [EXTERNAL_CLAIM_UNVERIFIED] Claimed Alpoge+Claude GRH proof (unverifiable from public sources at time of review) would make regulator/smoothness bounds unconditional; [PUBLISHED_VALUE] Still broken by Hallgren/Shor quantum algorithms.
- **Recommended Action:** MONITOR & PLAN PQ: No break from RH/GRH; plan hash-based/STARK VDFs for quantum era.

### #10 — RSA-3072 / RSA-4096 (`MONITOR_STRUCTURAL`, score 41.3/100)
- **Usage (VERY_HIGH):** WebPKI Root CAs, PGP/GPG, NSS interim roots, government/enterprise code signing
- **Hardness Assumption:** Integer factorization of 3072/4096-bit semiprimes (GNFS)
- **Direct RH/GRH Effect:** IF THE CLAIM HOLDS: keygen only (Miller primality test unconditional); no factoring shortcut
- **Evidence & Epistemic Tier:** [EXTERNAL_CLAIM_UNVERIFIED] Interim root baseline in NSA PP-26-4956 Action 3 & Chrome 164; [PUBLISHED_VALUE] Quantum-vulnerable via Shor; [OFFICIAL_POLICY] NIST IR 8547 ipd (Nov 2024): 128-bit RSA disallowed after 2035 (no 2030 deprecation step). Only drop-in WebPKI hedge against a classical-only ECDLP break.
- **Recommended Action:** INTERIM WEBPKI HEDGE: Use as CA root while deploying ML-DSA-87 (and LMS/XMSS for firmware).

### #11 — NIST P-384 & P-521 (ECDSA / ECDH) (`MONITOR_STRUCTURAL`, score 29.9/100)
- **Usage (HIGH):** NSA CNSA 1.0 NSS systems, WebPKI Root/Intermediate CAs, SecP384r1MLKEM1024 hybrids
- **Hardness Assumption:** 384-bit / 521-bit prime-field ECDLP
- **Direct RH/GRH Effect:** NONE. [VERIFIED_MATH] Seeds reproducible as 1997 srand48(ts)/drand48 outputs (chance match < 2^-115): this strongly limits seed-manipulation freedom but does not by itself exclude choice of run or acceptance criteria
- **Evidence & Epistemic Tier:** [OFFICIAL_POLICY] CNSA 1.0 curve; NIST IR 8547 ipd (Nov 2024): ECC disallowed after 2035; [EXTERNAL_CLAIM_UNVERIFIED] interim stopgap in NSA PP-26-4956 Action 3 & Chrome 164; [PREPRINT] Quantum-broken at 1,494 / 1,895 logical qubits (ePrint 2026/280). P-384 is NOT a mitigation against a structural ECDLP advance.
- **Recommended Action:** COMPLIANCE ONLY (CNSA 1.0): not a hedge against an ECDLP advance; pair key exchange with ML-KEM-1024 and move signatures to ML-DSA-87 (RSA-3072/4096 as interim WebPKI hedge).

### #12 — AES-128 (`MONITOR_STRUCTURAL`, score 21.5/100)
- **Usage (UBIQUITOUS):** TLS 1.3 AES-128-GCM web traffic, consumer disk/cloud encryption
- **Hardness Assumption:** Pseudorandom permutation (SPN block cipher, 128-bit key)
- **Direct RH/GRH Effect:** NONE
- **Evidence & Epistemic Tier:** [PUBLISHED_VALUE] Unbroken classically (~126b biclique); [OFFICIAL_POLICY] Excluded from CNSA 2.0 (which mandates AES-256) though still NIST-approved commercially.
- **Recommended Action:** UPGRADE TO AES-256 for long-lived/NSS secrets; otherwise remains classically solid.

### #13 — ML-KEM (FIPS 203) & ML-DSA (FIPS 204) [Module-Lattices] (`RESILIENT`, score 19.7/100)
- **Usage (VERY_HIGH):** TLS 1.3 hybrid ML-KEM groups (Chrome/Cloudflare/Apple), NSA CNSA 2.0 KEM/DSA
- **Hardness Assumption:** Module-LWE & Module-SIS over R_q = Z_q[X]/(X^256 + 1)
- **Direct RH/GRH Effect:** NONE (Unrelated to zeta/Dirichlet L-functions)
- **Evidence & Epistemic Tier:** [EXTERNAL_CLAIM_UNVERIFIED] Claimed CIRG (Nov 30, 2026) assessment of a quantum quasi-polynomial structured-lattice algorithm as 'galactic' (>>2^1000 ops); [OFFICIAL_POLICY] FIPS 203/204 and NSA CNSA 2.0.
- **Recommended Action:** DEPLOY NOW (WITH CRYPTO-AGILITY): Primary PQC target; monitor AI-assisted structured-lattice research & maintain non-lattice backups.

### #14 — HQC (NIST Mar 2025 Code-Based KEM) (`RESILIENT`, score 17.0/100)
- **Usage (SPECIALIZED):** NIST PQC non-lattice KEM diversification hedge alongside ML-KEM
- **Hardness Assumption:** Quasi-Cyclic Syndrome Decoding (Hamming metric)
- **Direct RH/GRH Effect:** NONE
- **Evidence & Epistemic Tier:** [OFFICIAL_POLICY] Selected by NIST (March 2025) specifically to hedge against future structured-lattice breakthroughs.
- **Recommended Action:** STRATEGIC HEDGE: Track NIST HQC FIPS finalization as secondary KEM backup to ML-KEM.

### #15 — SLH-DSA (FIPS 205) & LMS / XMSS (SP 800-208) [Hash-Based Signatures] (`RESILIENT`, score 6.4/100)
- **Usage (HIGH):** CNSA 2.0 firmware/OS code signing (LMS/XMSS), conservative PQ signatures (SLH-DSA)
- **Hardness Assumption:** Cryptographic hash one-wayness & second-preimage resistance (zero algebraic trapdoor)
- **Direct RH/GRH Effect:** NONE
- **Evidence & Epistemic Tier:** [PUBLISHED_VALUE] Security reduces to hash-function properties (no number-theoretic structure); [OFFICIAL_POLICY] FIPS 205 (SLH-DSA) and SP 800-208 (LMS/XMSS). CNSA 2.0 lists LMS/XMSS for software/firmware signing and ML-DSA-87 for general signatures; it does not list SLH-DSA.
- **Recommended Action:** GOLD-STANDARD LONG-TERM HEDGE: Prioritize for firmware signing, root anchors, and blockchain PQ roadmaps.

### #16 — AES-256 / ChaCha20-Poly1305 & SHA-384 / SHA-512 / SHA-3 (`RESILIENT`, score 3.5/100)
- **Usage (UBIQUITOUS):** Global TLS bulk encryption, disk/database encryption, HMAC/HKDF, CNSA 2.0 symmetric & hash layer
- **Hardness Assumption:** Unstructured symmetric permutation / sponge / Merkle-Damgard hardness (256-512b)
- **Direct RH/GRH Effect:** NONE
- **Evidence & Epistemic Tier:** [PUBLISHED_VALUE] No algebraic group/number-field structure of the kind exploited by Shor or index calculus; [OFFICIAL_POLICY] Core of NSA CNSA 2.0.
- **Recommended Action:** RETAIN AS BEDROCK: Ensure 256-bit keys / 384-512-bit hashes for NSS and long-horizon confidentiality.

