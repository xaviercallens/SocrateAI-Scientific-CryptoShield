# Security Policy & Red-Alert Team Review Charter — SocrateAI CryptoShield `v2.0.0`

## 1. Open Call for Independent Red-Alert Cryptographic Review

**Trust in defensive cryptography comes from adversarial scrutiny, not marketing.**  
SocrateAI Scientific CryptoShield `v2.0.0` is intentionally engineered to be **independently reproduced, attacked, and falsified** by cryptographers, systems security engineers, and Red-Alert teams.

We actively invite security researchers and enterprise security teams to challenge:
1. **Zero-Unsafe Rust Edge Shield (`patches/wave3/runux_kernel/`):** Try to smuggle legacy `TLS <= 1.2`, `P-256`, standalone `X25519`, `ECH` (`0xFE0D`), `0-RTT` (`0x002A`), fragmented multi-record `ClientHello` payloads (`> 32 KiB` / `> 4` records), `QUIC` (`UDP:8443`), or malformed IKEv2 / missing RFC 8784 `USE_PPK` frames past `runux-crypto-fw`.
2. **10-Scenario Leak-Resilience Gate (`src/socrate_crypto/leak_resilience_loop.py`):** Audit our LLL partial-nonce HNP verifier, single-fault RFC 6979 vs FIPS 186-5 Hedged ECDSA verifier, $\text{GF}(2^{128})$ Forbidden Attack & RFC 8452 `AES-256-GCM-SIV` KAT, Order-2/Cropped Dudect Welch's $t$-test, and extension-agnostic non-PEM/ASN.1 binary key detector.
3. **Signed Threat-Intel Feed & CrowdShield (`threat_feed.py`, `crowd_intel.py`):** Test pinned offline ECDSA-P384 domain-separated signature verification, anti-rollback & anti-downgrade invariants, SSRF defenses, zero-PII enforcement, and Byzantine quorum resistance.
4. **Constructive Lean 4.36.0 Proofs (`lean/*.lean`):** Independently re-check all 5 proof files with `lean` and verify `0 sorry`, `0 admit`, and `0 Classical.choice`.

---

## 2. Honest Threat Model & Architectural Boundaries

CryptoShield `v2.0.0` provides a **hardened first-level cryptographic shield deployable in 2–3 minutes**, NOT a magical silver bullet. Every operator should understand both what it enforces and where defense-in-depth is mandatory:

| Security Layer | Enforced by CryptoShield `v2.0.0` | Honest Architectural Boundary (Defense-in-Depth Required) |
| :--- | :--- | :--- |
| **L4/L5 Wire Policy (`runux-crypto-fw`)** | Default-ON RFC 10024 Hybrid PQC TLS 1.3, bounded multi-record `0x16` reassembly, `QUIC`/`ECH`/`0-RTT` drops, IKEv2 `ECP-384` + mandatory RFC 8784 `USE_PPK` | Zero TLS termination & zero private keys held at the edge; does **not** inspect encrypted L7 payloads (SQLi/SSRF/DLP require an L7 WAF/IAM/DLP) |
| **Classical `P-384` Interim Opt-Out** | Explicit `--allow-classical-p384-interim` flag emitting an auditable HNDL warning | Classical `P-384` stops Chrome 164 CA distrust and weak-curve downgrades, **not** quantum Harvest-Now-Decrypt-Later (migrate origins to RFC 10024 ML-KEM hybrids) |
| **Constant-Time & Memory Hygiene** | Rust branchless `ct_eq`, `ct_eq_padded`, `SeqCst` Drop zeroize, `ulimits core=0`, `LimitCORE=0`, Python `ZeroizingSecretBuf`, `prctl(PR_SET_DUMPABLE, 0)`, Order-2/Cropped Dudect | Software cannot eliminate shared-CPU microarchitectural cache/DMP leakage (*GoFetch*/*KyberSlash*) on multi-tenant Spot VMs — keep long-term root signing keys in **HSM / KMS / TPM** |
| **Stateful Hash Signatures (`LMS`/`XMSS`)** | CI-enforced post-restore reseed sentinel (`O_EXCL \| O_NOFOLLOW`) & `crypto-stateful-hashsig-no-hsm` scanner rule | Stateful `LMS`/`XMSS` requires hardware monotonic NV counters (or stateless `ML-DSA-87` / `SLH-DSA`) |
| **Epistemic Integrity** | Strict separation between `VERIFIED_MATH`/`PEER_REVIEWED`, `OFFICIAL_POLICY`, `COMMUNITY_TELEMETRY`, and `HYPOTHETICAL_STRESS_TEST` | Advisory `JEPA-Sec Micro` anomaly scores can never relax deterministic `runux-crypto-fw` DROP rules |

---

## 3. Supported Versions

| Version | Security Support Status |
| :--- | :--- |
| **`v2.0.0`** | **Active** — Full security patches, signed Threat-Intel Feed updates, bi-hourly Plan B emergency waves |
| `v1.6.0-leak-shield` | Superseded by `v2.0.0` (upgrade recommended for hardened Docker QUIC/core-dump defaults & cloud quickstart) |
| `< v1.6.0` | Upgrade to `v2.0.0` |

---

## 4. Reporting a Vulnerability or Red-Alert Finding

- **Public non-sensitive bug / evasion reproducer / benchmark discrepancy:** Open a GitHub Issue with label `red-alert-review` and include a minimal, self-contained reproducer (against localhost or synthetic fixtures only).
- **Sensitive security vulnerability (bypass in `runux-crypto-fw`, signature verification flaw in `threat_feed.py`, XSS/CSRF/SSRF in `shield_gui.py`, or Lean axiom leak):**
  - Use **GitHub Private Vulnerability Reporting (Security Advisories)** on `xaviercallens/SocrateAI-Scientific-CryptoShield` so we can reproduce, patch, add a permanent regression test, run independent 3-loop Red-Team verification, and credit you in the advisory.
- **Strict Defensive Boundary:** Never test against third-party hosts or live infrastructure you do not own. All testing must run on `127.0.0.1`, synthetic fixtures, or your own authorized Docker/Cloud test instances.
