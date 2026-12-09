# Wave 1 (`v0.1.0-wave1`) — 3-Loop Internal AI-Agent Red-Team Attack & Fix Audit Log

> **Note (December 2026 independent validation):** the reviews recorded here are internal reviews by the authors' AI agents (`.agents/agents/`); no external audit had been performed. "APPROVED" means the internal agents found no open issue, not an external sign-off. See [`independent_validation_2026-12.md`](independent_validation_2026-12.md) for the first external review and its findings.


*Date: December 8, 2026*  
*Internal Auditor Agent (authors' AI agent): `wave1-redteam-auditor` (zero-context read-only adversarial agent)*  
*Final Gate Verdict: **`APPROVED` (`0 CRITICAL`, `0 HIGH`, `0 MEDIUM`, `2 LOW` non-blocking Wave 2 polish)**

---

## Convergence Summary Across All 3 Closed Loops

| Loop | CRITICAL | HIGH | MEDIUM | LOW | Verdict | Key Outcome |
| :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Loop 1** | 3 | 7 | 4 | 2 | `CHANGES_REQUIRED` | Caught PEM denylist bypasses (`P-224`/explicit `EC-256`/`DSA`), `CA:TRUE` CN spoofing, `BN254TimelockGuard.sol` cap-splitting & role conflation, case-sensitive regex evasions, RSA-PSS SHA-1 blind spot, `cosign_dual_sign.sh` missing P-384 sign, `sshd` missing `RequiredRSASize`, CycloneDX 1.6 enum bugs, composite-order toy curve in Attack 2, and Lean `Classical.choice` / docstring overclaims. |
| **Loop 2** | **0** | 5 | 2 | 0 | `CHANGES_REQUIRED` | Verified Lean 4.36.0 (`0 warnings`, `0 sorryAx`, `0 Classical.choice`) + 10 Loop 1 fixes; caught reversed CA-first PEM chain promotion bug, inline `#`/`//` comment RFC 10024 spoofing, RSA-1024/Ed25519 CA Chrome 164 gate gap, `BN254TimelockGuard.sol` proposer rotation & unpause race, `cbom.py` SSH/alias/SP 800-57 gaps, `TRUSTED CERTIFICATE` header, and `cosign_dual_sign.sh` dry-run escaping. |
| **Loop 3** | **0** | **0** | **0** | 2 *(Wave 2 notes)* | **`APPROVED`** | All 7 Loop 2 reproducers confirmed fixed; `20/20` tests green (`-W error::SyntaxWarning`), `4/4` skills strict-portable lint clean, `lean/ChevignardLegendre.lean` constructive 0-`sorry` verified, `patches/wave1/` byte-identical to generator. |

---

## Detailed Defect & Remediation Ledger

### Loop 1 Findings Resolved (`16 / 16`)
- **`C1` (`tls_pki_auditor.py`):** Switched PEM auditing from denylist to **strict allowlist** (`P-384`, `P-521`, `RSA >= 3072`, `ML-DSA`, `SLH-DSA`), rejecting `P-224`, `P-192`, `secp256k1`, explicit-parameter `EC-*`, `DSA`, and unknown curves.
- **`C2` (`tls_pki_auditor.py`):** Scoped `CA:TRUE` strictly to the `X509v3 Basic Constraints` extension block (blocking `/CN=leaf CA:TRUE` spoofing) and promoted X.509 v1 self-signed roots & chain issuers.
- **`C3` (`BN254TimelockGuard.sol`):** Separated `proposer` (verifier) from `guardian` (multisig), added 2-step guardian transfer, enforced true per-epoch TVL cap (`epochQueuedAmount[epochId]`), added `nonReentrant`, zero-checks, `!ex.vetoed`, `IBridgeVault` release hook, and aligned contract name to filename.
- **`H1` (`tls_pki_auditor.py`):** Enabled `re.IGNORECASE`, expanded curve/DH/SSH/hash aliases (`nistp256`, `ecp256`, `p-256`, `BN254`, `dh_group_14`, `ssh-rsa`, `ssh-dss`, `hmac-sha1`, `BEGIN DSA PRIVATE KEY`), added `.sh`/`.cnf`/`sshd_config`/`Dockerfile` scanning, and stripped comments before checking `rfc_10024_hybrid_detected`.
- **`H2` (`tls_pki_auditor.py`):** Parsed indented `Hash Algorithm:` under `rsassaPss` to catch RSA-PSS SHA-1 signatures.
- **`H3` (`cosign_dual_sign.sh`):** Made `--apply` fail closed unless `HSM_P384_KEY` exists and executes `openssl dgst -sha384 -sign`.
- **`H4` (`sshd_p384_hardened.conf`):** Added `RequiredRSASize 3072`, `CASignatureAlgorithms`, and `KbdInteractiveAuthentication no`.
- **`H5` (`cbom.py`):** Adopted valid CycloneDX 1.6 `primitive` enums (`signature`, `key-agree`, `hash`, `other`), moved `isCA` to `properties`, emitted linked `subjectPublicKeyRef` & `signatureAlgorithmRef` algorithm components, mapped each token to its exact curve, and classified keys as `related-crypto-material` and hashes as `algorithm`.
- **`H6` (`strongswan_rfc8784_ppk.conf`):** Corrected secret include path to `/etc/swanctl/conf.d/ppk.conf`, added `local`/`remote` auth blocks, and added `reauth_time = 4h`.
- **`H7` (`attack_sim.py`):** Replaced composite-order `E(F_307)` (`294`) with prime-order `y^2 = x^3 + x + 6 mod 307` (`q = 331`, cofactor `1`) and enforced full SP 800-56A `q * Q == O` validation.
- **`M1` (`nginx_p384_tls13.conf`):** Replaced `X448` with `secp384r1:secp521r1` and removed obsolete OCSP stapling.
- **`M2` (`jwt_es384_hs384_policy.json`):** Added `min_rsa_key_bits: 3072`, `min_ec_curve: P-384`, and `ES256K`/`EdDSA`/`PS256` to blocked algorithms.
- **`M3` (`lean/ChevignardLegendre.lean`):** Added `p = 2*k+1`, `1 ≤ k`, `Z % p ≠ 0` preconditions, proved `semaev_s3_sym_23` constructively (removing `Classical.choice`), honestly scoped `max_security_floor_ge`, and printed axioms on all 6 theorems.
- **`M4` / `L1` / `L2`:** Fixed Hasse bound `p + 1 + 2*isqrt(p) + 2`, documented RFC 8784 `SK_d` vs `IKE_AUTH` caveat, upgraded CBOM `metadata.tools.components` + content-hashed `serialNumber`, and fixed `F_977` docstring.

### Loop 2 Findings Resolved (`7 / 7`)
- **`L2-H1`:** Position-independent chain-issuer CA promotion (`any(other.position != c.position and other.issuer == c.subject ...)`).
- **`L2-H2`:** Quote- and URL-aware (`://`) inline `#`/`//` comment stripping + `diffie-hellman-group-exchange-sha1` & `diffie-hellman-group(?:2|5)-sha\d+` detection.
- **`L2-H3`:** Chrome 164 CA compliance gate rejects `RSA < 2048` and `Ed25519`/`Ed448` CAs.
- **`L2-H4`:** Added `updateProposer`, `cancelPendingGuardian`, `vetoExitBatch`, `exitId != bytes32(0)`, `pendingGuardian != proposer` check in `acceptGuardian`, and `UNPAUSE_GRACE_PERIOD = 6 hours` in `BN254TimelockGuard.sol`.
- **`L2-H5`:** Added `get_curve()` alias lookup + NIST SP 800-57 RSA/DSA classical-bit mapping in `cbom.py`, fixed SSH protocol classification (`"ssh"`), and separated `prime239v1` from `K-233`.
- **`L2-M1`:** Added `TRUSTED CERTIFICATE` and `X509 CERTIFICATE` PEM header support.
- **`L2-M2`:** Fixed `cosign_dual_sign.sh` dry-run quoting with zero Python `SyntaxWarning`.

### Non-Blocking Wave 2 Polish Items (Carried to Wave 2 Backlog)
1. `cbom.py`: Route `subjectPublicKeyRef` through an intermediate `related-crypto-material` (`public-key`) component linking to its `algorithm` component.
2. `BN254TimelockGuard.sol`: Upgrade fixed 24h epoch cap to a rolling sliding-window rate limiter to eliminate theoretical 2× boundary bursts.
