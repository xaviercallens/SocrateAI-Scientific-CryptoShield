# Plan B — Standard Cryptographic Algorithm Matching & Migration Matrix (`v1.6.0-leak-shield`)

> **Epistemic Separation:** Every entry strictly separates three evidentiary tiers:
> - **`VERIFIED_MATH` / `PEER_REVIEWED`**: Reproducible algebraic bounds & peer-reviewed publications (`ePrint 2026/280`, `arXiv:2603.28846`, `ePrint 2026/2831`).
> - **`OFFICIAL_POLICY`**: Published government, browser, and IETF/NIST mandates (`NSA PP-26-4956`, `CNSA 2.0`, `NIST IR 8547`, `FIPS 203/204/205`, `FIPS 186-5 Hedged ECDSA`, `SP 800-208`, `RFC 8452`, `RFC 8784`, `RFC 10024`, Google Chrome 164 Mar 15, 2027 P-256 CA distrust).
> - **`HYPOTHETICAL_STRESS_TEST`**: Isolated sensitivity models (such as cube-root $O(2^{r/3})$ stress bounds), explicitly labeled inline whenever referenced.

## Complete Plan B Workstream Mapping (43 Standard Cryptographic Profiles)

| Workstream | Priority | Standard Algorithm | Epistemic | Status | Classical (b) | QR/HNDL-Safe? | Plan B Quick Match (Non-PQC / Symmetric) | Long-Term PQC Target |
| :---: | :---: | :--- | :---: | :--- | ---: | :---: | :--- | :--- |
| `B1` | **P0** | `RSA-1024-3DES-RC4-LEGACY` | `OFFICIAL_POLICY` | `FORBIDDEN` | 80.0 | NO | Remove immediately -> AES-256-GCM + NIST-P384 / RSA-3072+ on TLS 1.3 | AES-256-GCM + ML-KEM-1024 (FIPS 203) + ML-DSA-87 (FIPS 204) |
| `B1` | **P0** | `LEGACY-ECC-SUB256` | `OFFICIAL_POLICY` | `FORBIDDEN` | 95.8 | NO | Remove immediately -> NIST-P384 (secp384r1) + TLS 1.3 + runux-crypto-fw edge drop | ML-KEM-1024 (FIPS 203) + ML-DSA-87 (FIPS 204) |
| `B1` | **P0** | `TLS-LEGACY-1.0-1.2` | `OFFICIAL_POLICY` | `FORBIDDEN` | 112.0 | NO | TLS 1.3 (RFC 8446, 0x0304) with TLS_AES_256_GCM_SHA384 + secp384r1 | TLS 1.3 + RFC 10024 PQ/T Hybrid (X25519MLKEM768 / SecP384r1MLKEM1024) |
| `B1` | **P0** | `NIST-P256` | `OFFICIAL_POLICY` | `DEPRECATED_DEADLINE` | 127.8 | NO | NIST-P384 (secp384r1 / ecdsa-with-SHA384) + TLS 1.3 (Let's Encrypt E5/E6 -> ISRG Root X2/X1) | RFC 10024 X25519MLKEM768 (0x11EC) / SecP384r1MLKEM1024 (0x11ED) + ML-DSA-87 (FIPS 204) |
| `B1` | **P0** | `RSA-2048` | `OFFICIAL_POLICY` | `DEPRECATED_DEADLINE` | 112.0 | NO | NIST-P384 (ecdsa-with-SHA384) or RSA-3072/4096 (verified >=3072b modulus) + TLS 1.3 | ML-DSA-87 (FIPS 204) / SLH-DSA (FIPS 205) + RFC 10024 Hybrid TLS |
| `B1` | **P1** | `BRAINPOOL-P256` | `OFFICIAL_POLICY` | `DEPRECATED_DEADLINE` | 127.8 | NO | Migrate TLS/WebPKI to NIST-P384 (secp384r1) + TLS 1.3 | RFC 10024 SecP384r1MLKEM1024 (0x11ED) / FrodoKEM-ML-KEM Hybrid + ML-DSA-87 |
| `B1` | **P1** | `BRAINPOOL-P384-P512` | `OFFICIAL_POLICY` | `DEPRECATED_DEADLINE` | 191.8 | NO | Use NIST-P384 for public WebPKI TLS 1.3; retain BP-384/512 only where BSI TR-02102 mandates it + add PQC hybrid | RFC 10024 SecP384r1MLKEM1024 (0x11ED) / FrodoKEM-ML-KEM Hybrid + ML-DSA-87 |
| `B1` | **P0** | `AES-ECB-FORBIDDEN` | `OFFICIAL_POLICY` | `FORBIDDEN` | 0.0 | NO | Replace ECB immediately -> AES-256-GCM (AEAD with unique 96-bit nonce) | AES-256-GCM (FIPS 197 + SP 800-38D) |
| `B1` | **P1** | `AES-CBC-LEGACY` | `OFFICIAL_POLICY` | `DEPRECATED_DEADLINE` | 128.0 | NO | Migrate non-AEAD CBC suites to AES-256-GCM (TLS 1.3 / IKEv2 AEAD) | AES-256-GCM (CNSA 2.0 AEAD standard) |
| `B1` | **P1** | `AES-128-GCM` | `OFFICIAL_POLICY` | `AT_RISK_HNDL` | 128.0 | NO | Upgrade cipher preference to AES-256-GCM (TLS_AES_256_GCM_SHA384, 0x1302) for CNSA 2.0 alignment | AES-256-GCM (FIPS 197 + SP 800-38D) + SHA-384/512 |
| `B2` | **P0** | `BN254` | `PEER_REVIEWED` | `FORBIDDEN` | 95.4 | NO | Deploy 25-bucket rolling BN254TimelockGuard.sol -> recompile onto EIP-2537 BLS12-381 (0x0b..0x11, 120.4b) | Hash-Based STARK / FRI Verifier (SP1 / Plonky3 / RISC0 — zero pairing assumption) |
| `B3` | **P0** | `LEGACY-DH-IKE-GROUPS-FORBIDDEN` | `OFFICIAL_POLICY` | `FORBIDDEN` | 66.0 | NO | Remove immediately -> IKEv2 ECP-384 (Group 20) or MODP-4096 (Group 16) + Mandatory RFC 8784 256-bit PPK | IKEv2 RFC 9370 Intermediate Exchange (ML-KEM-1024) + RFC 8784 Mandatory 256-bit PPK |
| `B3` | **P1** | `MODP-1536-2048-FFDHE2048` | `OFFICIAL_POLICY` | `DEPRECATED_DEADLINE` | 112.0 | NO | Upgrade to IKEv2 ECP-384 (Group 20) or MODP-4096 (Group 16) + Mandatory RFC 8784 256-bit PPK | IKEv2 RFC 9370 (ML-KEM-1024) + RFC 8784 Mandatory 256-bit PPK |
| `B3` | **P1** | `Curve25519-X25519` | `OFFICIAL_POLICY` | `AT_RISK_HNDL` | 126.3 | NO | WireGuard 256-bit PresharedKey / Rosenpass PSK sidecar (VPN); X25519MLKEM768 or secp384r1 (TLS 1.3) | RFC 10024 X25519MLKEM768 (0x11EC) / ML-KEM-1024 (FIPS 203) + 256-bit Symmetric PSK/PPK |
| `B3` | **P1** | `Curve448-X448` | `OFFICIAL_POLICY` | `AT_RISK_HNDL` | 222.8 | NO | Pair standalone X448 ECDH with RFC 8784 PPK / 256-bit PSK or switch TLS 1.3 KEX to RFC 10024 ML-KEM hybrid | ML-KEM-1024 (FIPS 203) + RFC 10024 SecP384r1MLKEM1024 (0x11ED) |
| `B4` | **P0** | `COMPROMISED-PRIVATE-KEY-MATERIAL` | `OFFICIAL_POLICY` | `FORBIDDEN` | 0.0 | NO | Revoke exposed private key immediately; rotate onto HSM/KMS, step-ca P-384 short-lived certs, or Cosign OIDC | HSM-backed ML-DSA-87 / SLH-DSA / Cosign keyless OIDC signing |
| `B4` | **P0** | `JWT-ALG-NONE` | `OFFICIAL_POLICY` | `FORBIDDEN` | 0.0 | NO | Fail-closed reject 'none' -> enforce ES384 / PS384 (verified >=3072b) or HS384 (>=48B) / HS512 (>=64B) with TTL <= 15 min | ML-DSA-87 (COSE/JOSE PQC) or internal symmetric HS384/HS512 with short TTL |
| `B4` | **P0** | `WEAK-HASH-SHA1-MD5` | `OFFICIAL_POLICY` | `FORBIDDEN` | 63.0 | NO | Remove immediately -> SHA-384 / SHA-512 (CNSA 2.0) or SHA3-384/512 | SHA-384 / SHA-512 (FIPS 180-4 CNSA 2.0 >= 192b quantum resistance) |
| `B4` | **P0** | `SSH-SHA1-DSA-FORBIDDEN` | `OFFICIAL_POLICY` | `FORBIDDEN` | 63.0 | NO | Disable ssh-rsa/ssh-dss immediately -> ecdsa-sha2-nistp384 + 8h step-ssh certs + mlkem768x25519-sha256 KEX | OpenSSH mlkem768x25519-sha256 KEX + ML-DSA-87 SSH certificates |
| `B4` | **P1** | `JWS-ES256-HS256-RS256` | `OFFICIAL_POLICY` | `DEPRECATED_DEADLINE` | 112.0 | NO | ES384 / PS384 (verified RSA >= 3072b) for public JWKS, or HS384 (>=48B) / HS512 (>=64B) internal + TTL <= 15 min | ML-DSA-65/87 (COSE/JOSE PQC drafts) or internal symmetric HS384/HS512 with short TTL |
| `B4` | **P1** | `SSH-ED25519-ECDSA256` | `OFFICIAL_POLICY` | `DEPRECATED_DEADLINE` | 126.3 | NO | ecdsa-sha2-nistp384 + 8h short-lived step-ssh certs + sntrup761x25519-sha512 / mlkem768x25519-sha256 KEX | OpenSSH mlkem768x25519-sha256 KEX + ML-DSA-87 SSH certificates + Cosign dual-sign |
| `B4` | **P1** | `Ed448-SIGNATURE` | `OFFICIAL_POLICY` | `DEPRECATED_DEADLINE` | 222.8 | NO | Use NIST-P384 (ecdsa-with-SHA384) for WebPKI/PP-26-4956 interim compliance + short-lived certs | ML-DSA-87 (FIPS 204) / SLH-DSA (FIPS 205) |
| `B5` | **P1** | `secp256k1` | `PEER_REVIEWED` | `AT_RISK_HNDL` | 127.0 | NO | Zero address reuse (hash-hidden P2WPKH/fresh EOAs; avoid P2TR) + CommitRevealCustodyVault.sol + FIPS 186-5 Hedged ECDSA (RFC 6979 + fresh CSPRNG + constant-time ladder + post-sign self-verify) | Bitcoin BIP-360 (P2MR) + Post-Quantum L1/AA Signature Verification (EIP-7702 / ERC-4337 ML-DSA/SLH-DSA) |
| `COMPLIANT` | **INTERIM_OK** | `TLS-1.3` | `OFFICIAL_POLICY` | `INTERIM_OK` | 192.0 | NO | Required transport protocol floor; pair with AES-256-GCM + RFC 10024 ML-KEM hybrid KEX for HNDL protection | TLS 1.3 + RFC 10024 SecP384r1MLKEM1024 (0x11ED) + ML-DSA-87 |
| `COMPLIANT` | **INTERIM_OK** | `BLS12-381` | `PEER_REVIEWED` | `INTERIM_OK` | 120.4 | NO | Acceptable interim bridge off BN254 (+25b STNFS via EIP-2537); pair with withdrawal rate-limits for high TVL | Hash-Based STARK / FRI (SP1 / Plonky3) & Post-Quantum Consensus Signatures (SLH-DSA / leanXMSS) |
| `COMPLIANT` | **INTERIM_OK** | `NIST-P384` | `OFFICIAL_POLICY` | `INTERIM_OK` | 191.8 | NO | Interim compliant (192b Pollard-rho; [HYPOTHETICAL_STRESS_TEST: 128b even under r/3]); mandate FIPS 186-5 Hedged ECDSA (RFC 6979 + fresh CSPRNG entropy + constant-time ladder + post-sign self-verify) + RFC 10024 hybrid KEX | SecP384r1MLKEM1024 (0x11ED) + ML-DSA-87 (FIPS 204) before NIST IR 8547 2030 deprecation |
| `COMPLIANT` | **INTERIM_OK** | `NIST-P521` | `OFFICIAL_POLICY` | `INTERIM_OK` | 260.3 | NO | Interim compliant (260b classical margin); add RFC 10024 ML-KEM hybrid for HNDL | ML-KEM-1024 (FIPS 203) + ML-DSA-87 (FIPS 204) |
| `COMPLIANT` | **INTERIM_OK** | `RSA-3072-4096` | `OFFICIAL_POLICY` | `INTERIM_OK` | 128.0 | NO | Acceptable interim floor when modulus >= 3072b is verified; prefer P-384 and pair KEX with RFC 10024/8784 | ML-DSA-87 (FIPS 204) / SLH-DSA (FIPS 205) |
| `COMPLIANT` | **INTERIM_OK** | `SHA-256` | `OFFICIAL_POLICY` | `INTERIM_OK` | 128.0 | NO | Acceptable for commercial integrity/hashing; upgrade to SHA-384/SHA-512 for CNSA 2.0 compliance | SHA-384 / SHA-512 (CNSA 2.0 >= 192b quantum security floor) |
| `COMPLIANT` | **COMPLIANT_PQC** | `CHACHA20-POLY1305` | `OFFICIAL_POLICY` | `COMMERCIAL_PQC_COMPLIANT` | 256.0 | YES | Commercial 256-bit AEAD safe against Grover; prefer AES-256-GCM (0x1302) for strict CNSA 2.0 / FIPS 140-3 | AES-256-GCM + SHA-384 (CNSA 2.0) or ChaCha20-Poly1305 (commercial) |
| `COMPLIANT` | **COMPLIANT_PQC** | `AES-256-GCM-SIV` | `OFFICIAL_POLICY` | `COMMERCIAL_PQC_COMPLIANT` | 256.0 | YES | Nonce-misuse-resistant 256-bit AEAD (RFC 8452) defeating GCM Forbidden Attack on VM/container snapshot rollback; still rotate keys post-restore | AES-256-GCM-SIV (RFC 8452 snapshot-safe AEAD) or CNSA 2.0 AES-256-GCM with HSM-enforced unique nonces |
| `COMPLIANT` | **COMPLIANT_PQC** | `SHA3-384-512` | `OFFICIAL_POLICY` | `COMMERCIAL_PQC_COMPLIANT` | 192.0 | YES | FIPS 202 quantum-safe >=192b hash; use FIPS 180-4 SHA-384/SHA-512 when strict CNSA 2.0 is required | SHA-384 / SHA-512 (CNSA 2.0) or SHA3-384 / SHA3-512 (NIST FIPS 202) |
| `COMPLIANT` | **COMPLIANT_PQC** | `ROSENPASS-HYBRID-PSK` | `OFFICIAL_POLICY` | `COMMERCIAL_PQC_COMPLIANT` | 256.0 | YES | Continuously rotates 256-bit WireGuard PSKs using post-quantum Classic McEliece + ML-KEM | Rosenpass PQ-PSK (commercial) or IKEv2 RFC 9370 ML-KEM-1024 + RFC 8784 PPK (CNSA 2.0) |
| `COMPLIANT` | **COMPLIANT_PQC** | `OPENSSH-HYBRID-PQC-KEX` | `OFFICIAL_POLICY` | `COMMERCIAL_PQC_COMPLIANT` | 192.0 | YES | Closes SSH HNDL immediately; combine with ecdsa-sha2-nistp384 short-lived step-ssh certificates | OpenSSH ML-KEM-1024 hybrid KEX + ML-DSA-87 SSH certificates |
| `COMPLIANT` | **COMPLIANT_PQC** | `RFC10024-X25519MLKEM768` | `OFFICIAL_POLICY` | `COMMERCIAL_PQC_COMPLIANT` | 192.0 | YES | Production commercial web PQ/T hybrid KEX (upgrade to SecP384r1MLKEM1024 / 0x11ED for NSS/CNSA 2.0) | ML-KEM-768 (commercial) or ML-KEM-1024 (CNSA 2.0 FIPS 203) + ML-DSA-87 (FIPS 204) |
| `COMPLIANT` | **COMPLIANT_PQC** | `NIST-PQC-CAT1-CAT3` | `OFFICIAL_POLICY` | `COMMERCIAL_PQC_COMPLIANT` | 128.0 | YES | Valid commercial NIST PQC parameter set; upgrade to ML-KEM-1024 & ML-DSA-87 for CNSA 2.0 | ML-KEM-1024 (FIPS 203) + ML-DSA-87 (FIPS 204) for NSS/CNSA 2.0 |
| `COMPLIANT` | **COMPLIANT_PQC** | `SLH-DSA-FIPS205` | `OFFICIAL_POLICY` | `COMMERCIAL_PQC_COMPLIANT` | 256.0 | YES | Conservative stateless hash-based signature (zero lattice assumptions); use ML-DSA-87 or LMS/XMSS if CNSA 2.0 mandated | SLH-DSA (FIPS 205) / ML-DSA-87 (FIPS 204) |
| `COMPLIANT` | **COMPLIANT_PQC** | `SHA-384-512` | `OFFICIAL_POLICY` | `CNSA_2_0_COMPLIANT` | 192.0 | YES | Already CNSA 2.0 compliant — no hash migration required | SHA-384 / SHA-512 (FIPS 180-4 CNSA 2.0) |
| `COMPLIANT` | **COMPLIANT_PQC** | `JWS-HS384-HS512` | `OFFICIAL_POLICY` | `CNSA_2_0_COMPLIANT` | 192.0 | YES | Restrict strictly to single-issuer / same-trust-domain internal tokens (>=48B/64B secret, zero external verifier blast radius); mandate asymmetric ES384 (Hedged) whenever multiple verifier microservices exist | Single-issuer internal HS384/HS512 ONLY, or asymmetric ML-DSA-87 (FIPS 204) / Hedged ES384 for multi-service verifiers |
| `COMPLIANT` | **COMPLIANT_PQC** | `AES-256-GCM` | `OFFICIAL_POLICY` | `CNSA_2_0_COMPLIANT` | 256.0 | YES | CNSA 2.0 compliant ONLY with strict nonce uniqueness; warn against VM/container snapshot nonce reuse (Forbidden Attack) — use AES-256-GCM-SIV (RFC 8452) or enforce post-restore key rotation on snapshot-capable hosts | AES-256-GCM (strictly unique nonces / post-restore key rotation) or AES-256-GCM-SIV (RFC 8452) on snapshot-capable hosts |
| `COMPLIANT` | **COMPLIANT_PQC** | `RFC8784-PPK-AND-WG-PSK-256` | `OFFICIAL_POLICY` | `CNSA_2_0_COMPLIANT` | 256.0 | YES | Already meets Plan B highest-ROI HNDL defense (rotate >=256-bit keys periodically) | Combine with IKEv2 RFC 9370 ML-KEM-1024 + RFC 8784 Mandatory 256-bit PPK |
| `COMPLIANT` | **COMPLIANT_PQC** | `STATEFUL-HASH-SIG-LMS-XMSS` | `OFFICIAL_POLICY` | `CNSA_2_0_COMPLIANT` | 256.0 | YES | Mandate hardware HSM/TPM monotonic state counter (NEVER VM/container disk state, as WOTS+ leaf reuse breaks security) or migrate to stateless SLH-DSA / ML-DSA-87 | LMS/XMSS strictly inside HSM/TPM monotonic-counter hardware, or stateless SLH-DSA (FIPS 205) / ML-DSA-87 (FIPS 204) |
| `COMPLIANT` | **COMPLIANT_PQC** | `CNSA2-MLKEM1024-MLDSA87` | `OFFICIAL_POLICY` | `CNSA_2_0_COMPLIANT` | 256.0 | YES | Target CNSA 2.0 / NIST FIPS 203 & 204 Category 5 end-state — no migration required | ML-KEM-1024 (FIPS 203) + ML-DSA-87 (FIPS 204) |

---

## Reproducible CLI Usage

```bash
# Print full Plan B standard algorithm matching matrix (or filter by B1..B5 / COMPLIANT)
PYTHONPATH=src python3 -m socrate_crypto.cli match-standards
PYTHONPATH=src python3 -m socrate_crypto.cli match-standards --workstream B1 --json

# Match any standard identifier (OID, TLS/IKE hex/group, JWS alg, OpenSSH token, curve name)
PYTHONPATH=src python3 -m socrate_crypto.cli match-standards --query 1.2.840.10045.3.1.7
PYTHONPATH=src python3 -m socrate_crypto.cli match-standards --query 0xC030
PYTHONPATH=src python3 -m socrate_crypto.cli match-standards --query alt_bn128
PYTHONPATH=src python3 -m socrate_crypto.cli match-standards --query AES-256-GCM-SIV

# Map an entire CycloneDX 1.6 CBOM against Plan B workstreams & drop-in patch artifacts
PYTHONPATH=src python3 -m socrate_crypto.cli match-standards --cbom reports/wave1_sample_cbom.json
```
