# Independent Validation of SocrateAI-Scientific-CryptoShield (December 2026)

*Validation date: 9 December 2026. Baseline: `v2.0.2`. Status of fixes: planned in the `v2.1.0` release series.*

This is the first external review of the project. Earlier "red-team", "3-loop" and "4-loop" sign-offs recorded in this repository were internal reviews by the authors' AI agents (`.agents/agents/`); no external audit had been performed before this one.

## 1. Scope

The validation covered the `v2.0.2` sources:

- **Mathematics and evidence**: the curve catalog (`curves.py`), classical and quantum cost models (`classical_models.py`, `quantum_models.py`), the risk engines (`risk_engine.py`, `ai_math_risk.py`), the NIST seed provenance module (`nist_seeds.py`) and the five Lean 4 files in `lean/`.
- **Wire policy**: the Python and Rust TLS/IKEv2 policy (`runux_policy.py`, `patches/wave3/runux_kernel/`), the firewall daemon and the shipped deployment configurations.
- **Detectors and feed**: the leak-resilience loop, the Mini-CIRG timing and secret detectors, the PKI/config auditor, the signed threat feed and CrowdShield.
- **Planner and recommendations**: the Plan B patch planner, the standard-algorithm matcher and the CBOM generator.
- **Claims**: README, release notes, `SECURITY.md` and the reports.

No test was run against live third-party systems.

## 2. Method

- Three review streams worked independently and read-only: mathematics, attacks and leak detectors, and claims and mitigation strategy. Findings were then re-run by hand where possible.
- Curve parameters were recomputed from first principles: primality of p and n, G on the curve, n·G = O, defining polynomials for BN254 and BLS12, and comparison with OpenSSL and the Python `cryptography` package.
- Model outputs were re-derived, and sensitivity runs removed one hypothetical term at a time to see which tiers depend on it.
- Wire-policy findings were reproduced with real-shaped OpenSSL and browser ClientHellos; detector findings with crafted bypass and false-positive corpora; feed findings with forged feeds.
- Claims were checked against public sources reachable at the time of review. Items that could not be checked are labelled **unverifiable from public sources at time of review**. They were not removed.

## 3. Confirmed sound

- **Curve parameters** for P-192/224/256/384/521, secp256k1, brainpoolP256r1/P384r1, BN254 (k = 12, h1 = 1), Curve25519/448 (twist-secure) and K-233; the GLV β/λ constants in `lean/CMjZero.lean` (φ(G) = λG checked numerically).
- **NIST seed provenance.** A plain POSIX `srand48(ts)` followed by `drand48()`, taking `floor(drand48()·256)` per byte and 20 bytes per candidate, regenerates all 10 ANSI X9.62 / FIPS 186-2 seeds bit for bit at stream offset `20·(idx−1)`. The X9.62 SHA-1 seed → b relation was re-verified independently. The search space is at most 2^45 (any 32-bit timestamp × 2^13 candidates) against a 160-bit seed, so a chance match has probability at most 2^-115 per curve. The check is not circular: it uses an independent generator without jump-ahead and the seeds published by OpenSSL. **Interpretation:** this strongly limits seed-manipulation freedom. It does not by itself exclude a choice among runs or of the acceptance criteria applied to candidates. The attribution of the discovery is unverifiable from public sources at time of review.
- **Semaev S3** (`classical_models.semaev_s3_eval`) vanished on 3000/3000 collinear triples on an independent curve, with roots {x(P1+P2), x(P1−P2)}. The S3 identity in `lean/SemaevS3Root.lean` is a genuine formalisation.
- **Lean**: all five files kernel-check on v4.36.0 with only `propext` and `Quot.sound` as axioms. They machine-check algebraic identities and CI-gate logic. They do not establish or bound the hardness of any cryptographic problem.
- **GCM forbidden attack** recovers H from real AES-256-GCM nonce reuse, and the forged tag is accepted by `cryptography`. **AES-256-GCM-SIV** matches the RFC 8452 C.2 vectors and 60/60 random cases.
- **Single-fault ECDSA** algebra and its toy curve (F_65539, #E = 65731 prime) are valid.
- **TLS and IKEv2 parsers**: 60,000 fuzzed inputs, 0 exceptions, at most 0.3 ms each. Codepoints 0x11EB/0x11EC/0x11ED/0x0201/0x0202 and USE_PPK 16435/16436/16437 are correct.
- **SARIF 2.1.0** output is valid; every OID and codepoint present in the matcher is correct; the web GUI's authentication and bind defaults are sound; the ServerHello selected-group check is the right control.

## 4. Findings

Severity scale: CRITICAL, MAJOR, MINOR; "Note" marks wording-only items. Change sets in the `v2.1.0` series: **A** wire policy, **B** evidence tiers, mathematics and claims, **C** detectors and threat feed, **D** planner and recommendations.

### 4.1 Wire policy (availability)

| ID | Severity | Finding | Change set |
| :--- | :--- | :--- | :---: |
| W1 | CRITICAL | A ClientHello is dropped when it merely *offers* a suite or group below the policy floor, including forward-secret DHE suites and OpenSSL's default ffdhe2048. Real OpenSSL 3.x and browser hellos that also offer `X25519MLKEM768` are dropped. Policy should judge the server's selection; offered legacy items should only be logged unless a strict flag is set. | A |
| W2 | CRITICAL | The default drop of ECH extension 0xFE0D blocks Chrome, which sends GREASE ECH by default. | A |
| W3 | CRITICAL | `--strict-client-groups` is enabled in shipped Docker, quickstart and systemd configurations, so every browser is dropped. | A |
| W4 | MAJOR | The firewall has no observe (monitor) mode and no counters for the hybrid-offer share; client populations blocked by enforcement are not documented. | A |
| W5 | MAJOR | IKEv2 CREATE_CHILD_SA, INFORMATIONAL, IKE_INTERMEDIATE and IKE_FOLLOWUP_KE are rejected, so rekey, DPD and RFC 9370 fail; SKF (RFC 7383), notify-only responder replies and the UDP/4500 non-ESP marker are mishandled; ADDKE transforms are not policed. | A |
| W6 | MINOR | Per-group key-share lengths, session-id length and key-share/supported-groups consistency are not enforced; the "hybrid" group set contains pure ML-KEM codepoints. | A |
| W7 | MAJOR | A global connection cap and a 30 s idle timeout let one client lock others out and cut long-lived connections; no PROXY protocol or fail-open guidance. | A |

### 4.2 Mathematics, metadata and evidence tiers

| ID | Severity | Finding | Change set |
| :--- | :--- | :--- | :---: |
| M1 | MAJOR | BLS12-381 and BLS12-461 listed `cofactor = 1`. The G1 cofactors are 0x396c8c005555e1568c00aaab0000aaab (≈ 2^125.84) and 0x1555554ffffd55aaab01556aaa7fffeaaaaaaab (≈ 2^152.4, from x = −2^77 + 2^50 + 2^33). | B |
| M2 | MINOR | B-233 listed `subgroup_bits = 232`; n has 233 bits (h = 2). | B |
| M3 | MAJOR | A "critical subgroup trap" with a score bonus was attached to BLS12-381. A subgroup smaller than the base field (ρ ≈ 1.5) is the intended BLS12 design, and the 255-bit r gives ≈ 127-bit Pollard rho. | B |
| M4 | CRITICAL | A hypothetical cube-root r/3 term fed the composite score and was reused in the policy score, changing tiers. No classical O(r^{1/3}) ECDLP algorithm is known (Bernstein–Lange 2012 reach r^{1/3} online only after r^{2/3} precomputation). | B |
| M5 | MAJOR | Outputs were tagged peer-reviewed or verified module-wide although many are extrapolations, fitted or unsourced constants, or preprints (Chevignard fallback fit and docstring mismatch, Google QAI scaling, Regev constants, Gröbner d_reg and "fb_encoding_barrier", binary-field factor, quartic gate term, BLS12-461 STNFS two-point fit, BN254 hard-coded classical score, unsourced "60–78-bit" BN254 warning, the RH/GRH claim). The extension-degree path accepted d = 8 for degree 233. | B |
| M6 | MINOR | Pollard rho used ceil(log2 r) and overstated by up to 0.5 bit; USD cost constants were unsourced. | B |
| M7 | MINOR | The Legendre check is a one-line identity, not a verification of ePrint 2026/280; `inversions_used_in_jacobian_walk: 0` was hard-coded. | B |
| M8 | Note | The README did not state that the Lean files do not establish or bound cryptographic hardness; a `CMjZero.lean` comment claimed φ(G) = λG, which the file does not prove. | B |
| M9 | Note | "No NSA backdoor" overstated the seed result (see section 3 for the accurate wording); the discovery attribution is unverifiable. | B |

### 4.3 Detectors and threat feed

| ID | Severity | Finding | Change set |
| :--- | :--- | :--- | :---: |
| D1 | MAJOR | The HNP solver is a float64 LLL on a fixed 17-bit instance and fails at secp256k1 size even with 128 leaked bits; exact-integer LLL, a candidate check and a parametrised API are needed, and the docs should say "toy-parameter demonstration". | C |
| D2 | MINOR | `k_det` is HMAC(d, z) mod (q−1)+1, not RFC 6979; the GCM forbidden-attack scope (one block, equal length, no AAD) is not documented. | C |
| D3 | MINOR | An AES key is passed in a process argument (`openssl enc -K`), visible in `ps`. | C |
| D4 | MAJOR | The timing detector lacks an interleaving harness: block-collected timings flag `hmac.compare_digest` (4/10 null false positives), and two-sided trimming hides rare slow paths. | C |
| D5 | MAJOR | The secret scanner relies on an extension allowlist and misses extensionless keys, JWK `"d"`, PGP and PuTTY keys, and PEM inside common text formats; 15 of 20 encoding bypasses evade it. | C |
| D6 | MINOR | False positives: certificate-only PKCS#12 truststores, SHA-256 hex seeds, BIP-39 matches on prose. The "0 false positives" claim must be scoped to certificates and SHA-256 hex. | C |
| F1 | MAJOR | The threat feed has no expiry, a single pinned key without rotation, `require_signed=False` as library default, and accepts a forged unsigned feed with seq+1 under those defaults; signatures are ECDSA only. | C |
| F2 | MINOR | CrowdShield quorum counts self-generated anonymous ids (not Sybil-resistant); submission reveals the GitHub identity. | C |

### 4.4 Planner and recommendations

| ID | Severity | Finding | Change set |
| :--- | :--- | :--- | :---: |
| P1 | MAJOR | The SSH rewrite turns `ssh-rsa` into `ecdsa-sha2-nistp384` (locking out RSA users and moving into the at-risk family) and leaves KexAlgorithms untouched. | D |
| P2 | MAJOR | The nginx rewrite drops classical fallbacks and fails on OpenSSL < 3.5; the IKE rewrite moves `modp2048` to `ecp384` instead of RFC 9370 ML-KEM + PPK. | D |
| P3 | MAJOR | P-384 is offered as the primary replacement in an ECC-break tool. | D (code), B (reports) |
| P4 | MAJOR | Shared-secret HS384 JWTs are recommended beyond the single-issuer/single-verifier case. | D (code), B (reports) |
| P5 | MINOR | NIST IR 8547 is misstated; CNSA 2.0 is said to list SLH-DSA for firmware; `secp384r1:X448` is called "hardened classical". | D (code), B (reports) |
| P6 | MINOR | CBOM: missing `cryptoProperties.oid`, stale version string, `--dir` does not decode certificates, P-384 marked compliant while HNDL-unsafe, matcher OID/name gaps, and a masked token that keeps six secret characters. | D |

### 4.5 Claims and wording

| ID | Severity | Finding | Change set |
| :--- | :--- | :--- | :---: |
| C1 | MAJOR | "Independent Red-Team APPROVED" and "3-Loop APPROVED (N findings closed)" described review by the authors' own AI agents. | B |
| C2 | Note | Unverifiable from public sources at time of review, to be labelled and not removed: ePrint 2026/280, ePrint 2026/2831, arXiv:2603.28846, "RFC 10024" (its codepoints match IANA regardless), "NSA PP-26-4956", the Chrome 164 date, the "Alpöge & Claude RH/GRH" claim and the CIRG quasi-polynomial lattice claim. Recognised and correct: RFC 8446/8784/9370/8452/7748/8032/8554/8391, FIPS 203/204/205, SP 800-208, Gidney arXiv:2505.15917, Häner et al. 2020, Regev 2023, Ekerå–Gärtner 2024, Semaev 2004, dudect (ePrint 2016/1123). | B |
| C3 | Note | The GCP live report validated `require_hybrid_pqc=false, strict_client_groups=false`, not the v2 defaults; the "19/19" figures need that caveat. The report published the VM's public IP. | B |

## 5. Effect of the evidence-tier corrections on the risk rankings

Tiers are now computed without the hypothetical r/3 term, which is reported in its own column. The changes in change set B are: no r/3 term in any tier, no BLS12 subgroup-gap bonus, no BN254 hard-coded classical score, and exact log2 r in Pollard rho.

**Curve ranking (`rank-curves`)**

| Curve | Before | After |
| :--- | :--- | :--- |
| BN254 | CRITICAL (88.0) | HIGH (77.9) |
| K-233 | CRITICAL (81.4) | HIGH (72.2) |
| BLS12-381 | HIGH (74.4) | ELEVATED (60.9) |
| P-192 | HIGH (71.8) | HIGH (62.3) |
| B-233 | HIGH (69.2) | ELEVATED (59.7) |
| P-224 | HIGH (62.7) | ELEVATED (53.2) |
| BLS12-461 | HIGH (62.7) | ELEVATED (53.6) |
| secp256k1 | ELEVATED (60.4) | ELEVATED (50.9) |
| P-256 | ELEVATED (57.9) | ELEVATED (48.4) |
| Curve25519 | ELEVATED (55.3) | ELEVATED (46.1) |
| BrainpoolP256r1 | ELEVATED (52.9) | INTERIM_STOPGAP (43.6) |
| BrainpoolP384r1 | INTERIM_STOPGAP (34.2) | INTERIM_STOPGAP (34.2) |
| Curve448 | INTERIM_STOPGAP (31.1) | INTERIM_STOPGAP (31.1) |
| P-384 | INTERIM_STOPGAP (26.4) | INTERIM_STOPGAP (26.4) |
| P-521 | INTERIM_STOPGAP (17.0) | INTERIM_STOPGAP (17.0) |

**Algorithm ranking (`evaluate-ai-math`)**

| Algorithm | Before | After |
| :--- | :--- | :--- |
| BN254 pairings | CRITICAL (89.3) | HIGH (77.6) |
| Deprecated / binary ECC | CRITICAL (83.7) | HIGH (72.5) |
| Finite-field DH/DSA ≤ 2048 | CRITICAL (79.2) | CRITICAL (79.2) |
| BLS12-381 | CRITICAL (78.8) | HIGH (65.7) |
| NIST P-256 | HIGH (72.6) | ELEVATED (61.2) |
| secp256k1 | HIGH (71.2) | ELEVATED (59.9) |
| RSA-2048 | HIGH (69.2) | HIGH (69.2) |
| Curve25519 | HIGH (67.8) | ELEVATED (56.5) |
| Class groups / VDFs | ELEVATED (54.0) | ELEVATED (54.0) |
| RSA-3072/4096 | MONITOR_STRUCTURAL (41.3) | MONITOR_STRUCTURAL (41.3) |
| NIST P-384 & P-521 | MONITOR_STRUCTURAL (29.9) | MONITOR_STRUCTURAL (29.9) |
| AES-128 | MONITOR_STRUCTURAL (21.5) | MONITOR_STRUCTURAL (21.5) |
| ML-KEM & ML-DSA | RESILIENT (19.7) | RESILIENT (19.7) |
| HQC | RESILIENT (17.0) | RESILIENT (17.0) |
| SLH-DSA & LMS/XMSS | RESILIENT (6.4) | RESILIENT (6.4) |
| AES-256 / ChaCha20 / SHA-2/3 | RESILIENT (3.5) | RESILIENT (3.5) |

Scores and tiers remain a hand-weighted model output. BN254 now sits just below the CRITICAL threshold (77.9 against 78), so its tier should not be read as precise.

## 6. Strategic conclusion: if elliptic-curve cryptography weakens

- **Order of exposure:** (1) recorded ECDHE traffic (harvest now, decrypt later), which is irreversible, so key exchange comes first; (2) long-lived ECDSA/EdDSA keys with known public keys (CAs, code signing, JWKS, SSH CAs, exposed secp256k1 keys); (3) short-lived leaf keys.
- **P-384 is not a mitigation against a structural ECDLP advance.** Diversify away from ECC instead:
  - confidentiality: hybrid ML-KEM (TLS, SSH `mlkem768x25519-sha256`, IKEv2 RFC 9370), plus RFC 8784 PPK and WireGuard PSK as an independent symmetric layer;
  - authentication: RSA-3072/4096 as the only drop-in WebPKI hedge against a classical-only break, and ML-DSA/SLH-DSA (with LMS/XMSS for firmware) where clients allow.
- **Where the tool genuinely shortens time-to-rotate:** inventory (scanner, matcher, CBOM), the fail-closed CI gate with SARIF, detection of P-256 and RSA-2048 CAs (`audit-pki --pem`), policy kept as data, and the patch templates once P1/P2 are fixed. The inline firewall is suitable only in monitor mode until W1–W5 are fixed.

## 7. What remains after the planned changes

- **Sources:** no source in the new registry (`src/socrate_crypto/epistemic.py`) has been retrieved and time-stamped yet; all carry `source_status: "unverifiable_offline"`. Maintainers should add `source_url` and `retrieved_utc` as each source is checked, and re-label C2 items if they become verifiable.
- **Policy flags:** the curve and algorithm policy scores still rely on the "NSA PP-26-4956" and "Chrome 164" flags, which are labelled `EXTERNAL_CLAIM_UNVERIFIED` but still contribute to the score.
- **Hand-set scores:** the "AI algebraic surface" scores and several non-ECC sub-scores in the algorithm ranking are judgement calls (`HYPOTHETICAL`), not measurements.
- **Remaining legacy tags:** detector, feed and matcher modules still use the older `PEER_REVIEWED` label in places; the workspace rules in `AGENTS.md` and the v1.0.0 whitepaper under `deliverables/` still describe the older three-tier scheme and the original claims.
- **Seed provenance (optional):** a "first success" check, which would confirm that no earlier candidate in each run also met the generation criteria, was not performed.
- **Evidence artefacts:** `reports/gcp_live_attack_suite_results.json` still contains the VM address as recorded; the Markdown report is redacted.
- **Wire-policy statements** in the README and the GCP report describe the `v2.0.x` behaviour; they should be re-checked once change set A lands.
