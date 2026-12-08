# Cybersecurity — Objective Validation Rules (2026 ECC & PQC Edition)

*Upgrades `omer-metin/skills-for-antigravity` `validations.md` with enforceable ECC, TLS 1.3, Chrome 164, and NSA PP-26-4956 rules implemented in `socrate_crypto.tls_pki_auditor`.*

| Rule ID | Severity | Standard | Detection Criterion | Required Fix Action |
| :--- | :---: | :--- | :--- | :--- |
| `chrome164-p256-ca-distrust` | **CRITICAL** | Chrome 164 (Mar 15, 2027) / NSA PP-26-4956 | X.509 certificate with `CA:TRUE` and `P-256` / `prime256v1` / `secp256r1` key | Re-chain to `P-384` or `RSA >= 3072` CA before Mar 15, 2027; prepare `ML-DSA-87` CA |
| `ecc-bn254-pairing-critical` | **CRITICAL** | Botrel `ePrint 2026/2831` / NSA PP-26-4956 | Code/config matches `\b(bn254\|alt_bn128\|bn128\|ecPairing)\b` | Exit `BN254`; migrate proofs to hash-based STARKs or PQ schemes |
| `ecc-binary-or-legacy-curve` | **CRITICAL** | NIST SP 800-186 / NSA PP-26-4956 | References to `P-192`, `P-224`, `K-233`, `B-233`, `sect233*` | Retire curve immediately; move to CNSA 2.0 (`ML-KEM-1024`/`ML-DSA-87`) or `P-384` bridge |
| `sec-hardcoded-private-key` | **CRITICAL** | OWASP / `omer-metin` | `-----BEGIN (EC \|RSA \|OPENSSH )?PRIVATE KEY-----` in repo | Remove key, rotate credential immediately, move to HSM/KMS |
| `pp26-4956-rsa-below-3072` | **CRITICAL/HIGH** | NSA PP-26-4956 Action 3 | X.509 RSA key `< 3072` bits | Upgrade to `RSA-3072/4096` or `P-384` interim root, then `ML-DSA-87` |
| `ecc-p256-standalone` | **HIGH** | NSA PP-26-4956 / Chrome 164 | Standalone `P-256` / `prime256v1` / `secp256r1` / `ES256` | Move TLS KEM to RFC 10024 hybrid; plan signature migration to `P-384` -> `ML-DSA` |
| `ecc-25519-standalone` | **HIGH** | NSA PP-26-4956 / NIST IR 8547 | Standalone `X25519`/`Ed25519`/`Curve25519` without `MLKEM` | Wrap `X25519` inside `X25519MLKEM768` (RFC 10024); plan `ML-DSA` signatures |
| `ecc-bls12-381-pairing` | **HIGH** | Botrel `ePrint 2026/2831` / NSA PP-26-4956 | `BLS12-381` / `bls12_381` pairing references | Track migration to PQ hash-based signatures (`leanXMSS`/`SLH-DSA`) |
| `ecc-secp256k1-standalone` | **HIGH** | `arXiv:2603.28846` / NSA PP-26-4956 | `secp256k1` signing references | Implement crypto-agile key rotation & PQ hash/lattice signature roadmap |
| `crypto-deprecated-dh-ike` | **HIGH** | NSA PP-26-4956 Action 2 | `modp1024/1536/2048` or IKE groups 22–24 | Remove weak DH/IKE groups; enforce TLS 1.3 + RFC 10024 hybrids |
| `tls-legacy-protocol` | **HIGH** | NSA PP-26-4956 Action 2 | `TLSv1.0/1.1/1.2` or `SSLv2/3` | Enforce TLS 1.3 minimum with PQ/T hybrid key exchange |
| `crypto-weak-hash` | **MEDIUM** | CNSA 2.0 / FIPS 180-4 | `MD5` / `SHA-1` in cryptographic signatures or MACs | Replace with `SHA-384` / `SHA-512` (CNSA 2.0) |

## Verification Gate
A target passes interim December 2026 compliance only when:
1. `chrome_164_mar2027_compliant == True` (zero `P-256` CA keys in any chain),
2. Zero `CRITICAL` findings (`BN254`, binary/legacy curves, `<3072`-bit RSA CA, hardcoded keys), and
3. `rfc_10024_hybrid_detected == True` for TLS 1.3 endpoints or explicit documented migration schedule to `ML-KEM` / `ML-DSA`.
