# Emergency Non-PQC Hardening Proposal & Engineering Feasibility Study (December 2026)

*Prepared by SocrateAI Scientific Cryptography — December 8, 2026*  
*Companion to [ecc_optimization_risk_report.md](./ecc_optimization_risk_report.md) and [ai_math_algorithm_risk_report.md](./ai_math_algorithm_risk_report.md)*

> **Corrections from the December 2026 independent validation ([report](independent_validation_2026-12.md)).** Read the study below with these corrections; they take precedence over the original text.
> - **P-384 is not a mitigation against a structural ECDLP advance.** It is the same problem with larger parameters. Treat it as CNSA 1.0 compliance only. For WebPKI/CA authentication, the interim hedge against a classical-only ECDLP break is **RSA-3072/4096**; for internal PKI and the target state, **ML-DSA / SLH-DSA** (LMS/XMSS for firmware).
> - **`secp384r1:X448` as a "hardened classical" profile gains nothing against an ECDLP-wide break.** Confidentiality needs hybrid **ML-KEM** (TLS `X25519MLKEM768`, SSH `mlkem768x25519-sha256`, IKEv2 RFC 9370) plus an independent symmetric layer (**RFC 8784 PPK**, **WireGuard PSK**).
> - **`HS384`/`HS512` shared-secret JWTs** are only appropriate when the single issuer is also the single verifier; otherwise prefer `ES384` → `PS384` → `ML-DSA`.
> - **NIST IR 8547:** the November 2024 initial public draft deprecates **112-bit** RSA/ECC (e.g. RSA-2048, P-224) after 2030 and **disallows RSA/ECC at 128 bits and above** (P-256, P-384, RSA-3072) after 2035. It does not deprecate P-384 or RSA-3072 in 2030. A later version dated 27 Oct 2026 elsewhere in this repository is unverifiable from public sources at time of review.
> - The `r/3` stress figures quoted below are `HYPOTHETICAL` (no classical $O(r^{1/3})$ ECDLP algorithm is known) and no longer affect any risk tier. Preprint figures (`ePrint 2026/280`, `ePrint 2026/2831`) are `PREPRINT`; Chrome 164, NSA PP-26-4956, the "~60–78b" BN254 warning and the confidential AI disclosures are `EXTERNAL_CLAIM_UNVERIFIED` (unverifiable from public sources at time of review). Risk scores quoted in this study (e.g. 89.3, 72.6) predate the tier recalculation.

---

## 1. Executive Mission & Non-PQC Bridge Philosophy

Full migration to Post-Quantum Cryptography (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `LMS`/`XMSS`) requires multi-year PKI, hardware HSM, protocol, and client-ecosystem upgrades. Yet organizations face **immediate December 2026–March 2027 pressures**:
- **Classical Erosion (`PREPRINT`, unverifiable from public sources at time of review):** `BN254` STNFS down to $2^{95.4}$ scalar ops (`ePrint 2026/2831`, ~60–78b effective warning), `BLS12-381` at $2^{120.4}$ with a **255-bit prime subgroup**, and legacy `RSA-2048` / `DH-2048` at ~112 bits classical.
- **Operational Cutoffs (`EXTERNAL_CLAIM_UNVERIFIED`, unverifiable from public sources at time of review):** **Google Chrome 164** hard-blocks TLS chains using **`ECDSA P-256` CA keys on March 15, 2027**; **NSA Advisory `PP-26-4956` (Dec 2, 2026)** flags all curves outside `P-384`/`P-521`, `EdDSA`, pairings, and `< 3072`-bit RSA.
- **AI-Accelerated Mathematical Risk (`EXTERNAL_CLAIM_UNVERIFIED` / `HYPOTHETICAL`):** Oct–Nov 2026 confidential classical ECC findings (Anthropic/OpenAI) signal that **256-bit prime subgroups** can no longer be treated as a durable 128-bit classical floor (dropping to ~85 bits under a hypothetical $O(2^{r/3})$ stress test, whereas `P-384` retains **128 bits**).

### The Four Zero-PQC Emergency Defense Levers
This proposal uses **only algorithms, protocols, and configuration flags already shipped in production software today** (zero new PQC PKI required) across four levers:
1. **Drop-In Parameter Escalation:** Upgrade `P-256` $\to$ `P-384` (`secp384r1`), `RSA-2048` $\to$ `RSA-3072/4096`, `DH-2048` $\to$ `ECP-384` / `MODP-3072+`, and `BN254` $\to$ `BLS12-381` (live via Ethereum `EIP-2537` since May 2025).
2. **Symmetric Pre-Shared Key (PSK / PPK) Mixing (Zero-PQC HNDL Shield):** Inject a rotated **256-bit symmetric secret** (`WireGuard PresharedKey`, `IKEv2 RFC 8784 PPK`, or internal `TLS 1.3 PSK`) into key derivation. Because `AES-256`/`BLAKE2s`/`SHA-384` carry the lowest AI-math and quantum risk (`3.5/100`), PSK mixing neutralizes **both** classical ECC breaks **and** future quantum HNDL immediately with zero new asymmetric crypto.
3. **Exposure-Window & Key-Lifetime Compression:** Enforce zero address reuse (hash-hidden public keys on `secp256k1`), shorten JWT/SSH cert lifetimes to minutes/hours, and wrap high-value vaults/bridges with commit-reveal hash locks and time-delayed circuit breakers—making a high-cost classical $2^{85}$ attack economically infeasible.
4. **Implementation & Protocol Hygiene:** Enforce TLS 1.3, RFC 6979 deterministic nonces, strict point-on-curve/twist validation, and strip IKE groups 22–24 / SHA-1.

---

## 2. Master Feasibility Matrix (Top 6 Most-Used & Most-At-Risk Targets)

| Priority | Target Algorithm & Usage | Quick Non-PQC Patch | Deploy Effort | Latency / Size Cost | Compatibility | Classical / AI-Math Fix | HNDL Fix? | Feasibility Grade |
| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **P0** | **`BN254` (`alt_bn128`)** zk-SNARKs & Privacy Pools *(Risk 89.3)* | TVL cap + optimistic withdrawal delay (72h) $\to$ recompile onto **EIP-2537 `BLS12-381`** or **hash-based STARK wrapper** | Hours (guard) / 2–6 wks (verifier) | +30–80% verifier gas (EIP-2537 precompiles live) | Contract migration / user withdrawal required | **High** (+25b STNFS or full pairing exit) | Only w/ STARK | **B+** *(Requires state migration)* |
| **P0** | **`NIST P-256` WebPKI CAs & TLS** *(Risk 72.6, Ubiquitous)* | Re-chain CAs to **`P-384`** (e.g., Let's Encrypt `E5`/`E6` $\to$ `ISRG Root X2`/`X1`) or **`RSA-3072+`** + TLS 1.3 `secp384r1` | **1–5 days** (ACME + LB config) | +0.3–0.6 ms/handshake; +64 B/sig | **99.9%+** (all browsers/OS since 2015) | **Full interim** (192b rho; 128b at $r/3$; Chrome 164 OK) | No *(unless optional 1-line RFC 10024 toggle)* | **A+** *(Drop-in, zero code)* |
| **P1** | **`Curve25519` / IKE DH-2048** VPNs & Tunnels *(Risk 67.8–79.2, Ubiquitous)* | **WireGuard `PresharedKey` (256b)**; **IKEv2 `RFC 8784` PPK** + `ECP-384`; remove IKE groups 22–24 | **Hours – 3 days** (config + key sync) | **~0%** latency/CPU overhead | **100%** (built into WG since 2018 & strongSwan/Libreswan) | **Complete** (256b symmetric floor) | **YES (Full 256b symmetric!)** | **A+** *(Best ROI patch in crypto)* |
| **P1** | **`RSA-2048` & `Ed25519` / `P-256`** SSH, Auth JWT (`ES256`), Code Signing *(Risk 67.8–72.6, Ubiquitous)* | `sshd_config` $\to$ `nistp384`/`RSA-4096` + short-lived SSH certs; JWT `ES256` $\to$ `ES384` (`HS384` only if single issuer = single verifier) + 10m TTL; dual-sign releases | **1–7 days** (config + key rotation) | +0.2–1.0 ms/sign; +32–256 B/token | **99%+** (watch legacy embedded SSH/IoT) | **High** (128b+ floor + tiny attack window) | Partial (short-lived sessions) | **A** *(High compatibility)* |
| **P1** | **`secp256k1`** Bitcoin / Ethereum Wallets & Custody *(Risk 71.2, Very High)* | **Zero address reuse** (hash-hidden pubkeys in `P2WPKH`/fresh EOAs) + M-of-N vaults + ERC-4337 hash-lock / timelock guards | **1 day (hygiene)** / 1–3 wks (vaults) | Minimal sweep tx fees | **100% L1 compatible** (zero hardfork!) | **High** (exposure cut from years $\to$ ~10 min) | N/A (signatures, not encryption) | **A-** *(Operational discipline)* |
| **P2** | **`BLS12-381`** Consensus & Bridges *(Risk 78.8, High)* | **Dual-signature finality checkpoints** (`P-384`/`RSA-4096` committee anchors) + faster validator key rotation | **2–4 weeks** (client/bridge config) | Minimal (amortized per epoch) | Requires validator/bridge coordination | **Moderate–High** (blocks long-range forgery) | N/A (signatures) | **B** *(Protocol coordination)* |

---

## 3. Detailed High-Level Proposals & Dry-Run Blueprints

### Patch 1: WebPKI, TLS 1.3 & Certificate Authorities (`P-256` & `RSA-2048` $\to$ `P-384` / `RSA-3072+`)
- **Risk Neutralized:** Hard outage on **March 15, 2027 (Chrome 164)** for any `P-256` root/intermediate CA; NSA `PP-26-4956` Action 1–3 flags; hypothetical $O(2^{r/3})$ 256-bit subgroup cliff (`P-384` retains 128 bits even at $r/3$).
- **Why It's Easy Today:** Let's Encrypt's **`E5` and `E6`** intermediates already use **`P-384`** chaining to **`ISRG Root X2` (`P-384`)** and cross-signed **`ISRG Root X1` (`RSA-4096`)**. Commercial CAs (DigiCert, Sectigo, GlobalSign) also issue `P-384` and `RSA-3072/4096` chains on request.
- **Concrete Deployment Steps (Dry-Run Template):**
  1. **Audit current chains first** using our repo verifier:
     ```bash
     PYTHONPATH=src python3 -m socrate_crypto audit-pki --pem /path/to/fullchain.pem
     ```
  2. **Re-issue leaf + chain onto `P-384`** (Certbot / ACME example):
     ```bash
     certbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d example.com
     ```
  3. **Harden TLS edge** (`nginx` / `HAProxy` / `Envoy`) to TLS 1.3 + `P-384`/`X448` + `AES-256-GCM`:
     ```nginx
     ssl_protocols TLSv1.3;
     # Classical-only profile: gains nothing against an ECDLP-wide break (see corrections above).
     # Prefer X25519MLKEM768 first where OpenSSL >= 3.5 is present, keeping classical fallbacks.
     ssl_ecdh_curve secp384r1:X448;
     ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
     ```
- **Feasibility & Caveats:**
  - *Compatibility:* `P-384` and `RSA-3072` work on virtually 100% of browsers/mobile clients (iOS 11+, Android 7+, Windows 10+, OpenSSL 1.1.1+). Only ancient IoT devices locked to TLS 1.2 + `P-256` need isolated legacy gateways.
  - *Performance:* `secp384r1` ECDHE adds ~0.3–0.6 ms CPU per fresh handshake (~2.5× `P-256`), largely amortized by TLS 1.3 session tickets.

---

### Patch 2: VPNs, WireGuard, IPsec & Internal Tunnels (Symmetric PSK / PPK Mixing — Zero-PQC HNDL Fix!)
- **Risk Neutralized:** Standalone `Curve25519` (`X25519`) and deprecated IPsec/IKE DH groups (groups 22–24, `modp2048`). **Uniquely mitigates BOTH AI-assisted classical breaks AND future quantum HNDL** without upgrading to PQC libraries!
- **Why It's Easy Today:** Symmetric mixing is already standardized and built into every modern VPN daemon.
- **Concrete Deployment Steps:**
  1. **WireGuard (1-line config patch per peer):**
     ```ini
     # Generate via: wg genpsk
     [Peer]
     PublicKey = <existing_x25519_pubkey>
     PresharedKey = <base64_256bit_symmetric_key>
     ```
     *Effect:* WireGuard mixes `PresharedKey` directly into its `BLAKE2s` Noise chain alongside `X25519`. Even if `X25519` were broken in 1 second, recorded traffic stays protected by a **256-bit symmetric secret** (rotate PSKs quarterly via automation).
  2. **IPsec / IKEv2 (`strongSwan` / `Libreswan`):**
     - Enable **RFC 8784 PPK** (`ppk_id`, `ppk_required = yes`) with a 256-bit out-of-band symmetric PPK.
     - Replace DH `modp2048` / groups 22–24 with **`ecp384`** (Group 20) or **`modp4096`** (Group 16) + `aes256gcm16-prfsha384`.
- **Feasibility & Caveats:**
  - *Overhead:* Zero extra round-trips, zero packet bloat, <1% CPU overhead.
  - *Operational constraint:* Requires secure out-of-band PSK distribution & rotation (e.g., HashiCorp Vault, AWS KMS, Ansible Vault, or existing enterprise MDM/config-management plane).

---

### Patch 3: SSH, JWT / OAuth / OIDC & Artifact Signing (`Ed25519` / `ES256` / `RSA-2048`)
- **Risk Neutralized:** NSA `PP-26-4956` flagging of `Ed25519`/`P-256`/`RSA-2048`; long-lived static signing-key exposure.
- **Concrete Deployment Steps:**
  1. **OpenSSH (`sshd_config` — drop-in hardening):**
     ```sshconfig
     # Generate P-384 host key: ssh-keygen -t ecdsa -b 384 -f /etc/ssh/ssh_host_ecdsa384_key
     HostKey /etc/ssh/ssh_host_ecdsa384_key
     KexAlgorithms ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512
     HostKeyAlgorithms ecdsa-sha2-nistp384,rsa-sha2-512
     PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp384,rsa-sha2-512
     ```
     *(Bonus: If running OpenSSH 9.0+, `sntrup761x25519-sha512@openssh.com` is already built in with zero extra dependencies!)*
     Replace static `~/.ssh/authorized_keys` with **short-lived SSH certificates** (1–8 hour validity) minted by a `P-384` or `RSA-4096` SSH CA.
  2. **JWT / OAuth 2.0 / OIDC:**
     - Switch public OIDC signing from `ES256` (`P-256`) / `RS256` (2048b) to **`ES384`** (`P-384`) or **`PS384`** (`RSA-3072`).
     - Only where the single issuer is also the single verifier (one service checks its own tokens), symmetric **`HS384` / `HS512`** (`HMAC-SHA-384/512`) backed by KMS-rotated keys is acceptable; any token verified by another service should use `ES384` → `PS384` → `ML-DSA`. *(Original text, superseded:)* switching all internal microservice tokens to HS384/HS512 was described as **completely eliminating ECC/RSA exposure**.
     - Enforce **5–15 minute access-token TTLs** and **7–30 day JWKS key rotation**.
  3. **Hardware Silicon Caveat (FIDO2 / WebAuthn / Apple Secure Enclave / TPM 2.0):**
     - *Honest Feasibility Limit:* Millions of deployed hardware authenticators and Secure Enclaves hardcode `P-256` in silicon and **cannot** be patched to `P-384`.
     - *Compensating Controls:* Bind FIDO2 sessions to `P-384`/hybrid TLS transport, require fresh re-authentication + step-up approval for high-value actions, shorten session lifetimes, and verify RFC 6979 / hardware-enforced nonces.
  4. **Software / Package / Container Signing:**
     - Add **dual-signature envelopes** (keep existing `Ed25519` for legacy verifiers + add an independent **`P-384` or `RSA-4096` detached signature** + immutable `SHA-512` hash pinning in transparency logs / SBOMs).

---

### Patch 4: Blockchain Custody & Wallets (`secp256k1` — Zero-Hardfork Protection)
- **Risk Neutralized:** Classical $2^{85}$ hypothetical subgroup attack, GLV endomorphism speedup, and future `arXiv:2603.28846` mempool/static-key extraction without waiting for Bitcoin/Ethereum L1 protocol upgrades.
- **Concrete Deployment Steps:**
  1. **Enforce Strict Hash-Hidden Public Keys (Zero Address Reuse):**
     - **Bitcoin:** Hold funds exclusively in unspent **`P2WPKH` (`bc1q...`)** or **`P2WSH`** addresses (NOT `P2TR` Taproot for long-term cold storage, because Taproot puts the tweaked 32-byte x-only public key directly on-chain!). In `P2WPKH`, the public key $Q = dG$ is hidden behind `RIPEMD160(SHA256(Q))` until spend. Once spent, **sweep 100% of funds to a fresh unused address** so no funded address ever has an exposed public key!
     - **Ethereum:** Keep cold treasuries in fresh EOAs that have **never sent an outgoing transaction** (address is `Keccak256(Q)[-20:]`; $Q$ is only revealed via `ecrecover` on the first outgoing tx).
     - *Why this works:* Even if a state-level adversary had a classical $2^{85}$ attack taking weeks and millions of dollars, they have **zero public key to attack** until the 12-second (Ethereum) or 10-minute (Bitcoin) confirmation window!
  2. **High-Value Treasury Vault Architecture (ERC-4337 / Script Guards):**
     - Wrap institutional treasuries in **M-of-N multi-sig** across distinct unrevealed keys + **two-step commit-reveal withdrawals** (Step 1 commits `SHA-256(withdrawal_details || secret_nonce)` on-chain; Step 2 reveals the preimage after a confirmation/timelock delay, preventing mempool front-running!).
     - Enforce **RFC 6979 deterministic signing** on constant-time hardware signers to eliminate HNP nonce-bias lattice recovery.
- **Feasibility & Caveats:**
  - *Compatibility:* 100% compatible with mainnet Bitcoin and Ethereum **today** (zero consensus change).
  - *Limitation:* Does not protect dormant legacy `P2PK` / reused addresses whose public keys are already permanently on-chain (those must be swept to fresh hash-hidden addresses by their owners).

---

### Patch 5: Zero-Knowledge Proofs & Pairing Protocols (`BN254` & `BLS12-381`)
- **Risk Neutralized:** `BN254` STNFS collapse ($2^{95.4}$ scalar ops, `ePrint 2026/2831`; ~60–78b effective warning) and `BLS12-381` STNFS ($2^{120.4}$) + 255-bit subgroup ceiling.
- **Concrete Deployment Steps:**
  1. **Immediate `BN254` Circuit Breakers (Hours–Days):**
     - Cap TVL / pause new deposits on legacy `BN254` privacy pools and bridges; notify users to migrate funds.
     - Add an **optimistic challenge window (e.g., 24–72h withdrawal delay)** + off-chain redundant hash-proof / guardian verification on large `BN254` rollup/bridge exits so a forged `BN254` proof cannot drain liquidity before detection.
  2. **Non-PQC Verifier Step-Up (Weeks 2–8):**
     - **Option A (Minimal Circuit Change):** Re-target Groth16 / PLONK circuits from `BN254` (`EIP-196/197`) to **Ethereum `EIP-2537` (`BLS12-381`)** precompiles (live on Ethereum mainnet since May 7, 2025 Pectra). Gains **+25 bits** of STNFS security immediately ($2^{95.4} \to 2^{120.4}$), though still retains the 255-bit subgroup ceiling.
     - **Option B (Recommended Durable Exit):** Replace pairing-based SNARK verifiers with **hash-based STARK / FRI proof verifiers** (e.g., Plonky3 / RISC0 / SP1 STARK mode) — relies purely on `SHA-256`/`Poseidon`/`BLAKE3`, completely eliminating both STNFS and elliptic curve subgroup risk!
  3. **`BLS12-381` Consensus / Bridges (Weeks 2–4):**
     - Layer **dual-anchor finality checkpoints** (periodic `P-384` / `RSA-4096` / hash-root attestations alongside fast `BLS12-381` aggregation) and shorten validator key lifetimes to block long-horizon subgroup attacks while `leanXMSS` matures.

---

## 4. Phased Emergency Rollout & Verification Checklist

| Phase | Window | Target Actions | Automated Verification Gate (`socrate_crypto`) |
| :--- | :---: | :--- | :--- |
| **Wave 0 (Triage)** | **0–72 hours** | Pause/cap `BN254` pools; sweep reused `secp256k1` cold keys to hash-hidden `P2WPKH`/fresh EOAs; enable WireGuard `PresharedKey`; inventory all certs & configs. | `PYTHONPATH=src python3 -m socrate_crypto audit-pki --dir <repo>` |
| **Wave 1 (Hardening)** | **Days 4–30** | Deploy IKEv2 `RFC 8784` PPK + `ECP-384`; harden `sshd_config` to `nistp384`/short-lived SSH certs; migrate JWT `ES256` $\to$ `ES384` (`HS384` only for single issuer = single verifier; otherwise `PS384` / `ML-DSA`) (10m TTL); remove IKE groups 22–24 & `<256b` curves. | Zero `CRITICAL` findings in `audit-pki --dir`; all VPN tunnels PSK/PPK-wrapped |
| **Wave 2 (Chrome Cliff)** | **Before Mar 15, 2027** | Replace every `P-256` & `RSA-2048` root/intermediate CA chain with `P-384` (e.g., Let's Encrypt `E5`/`E6`) or `RSA-3072+`; migrate `BN254` verifiers to `EIP-2537` or STARKs; stage dual-signed code releases. | `PYTHONPATH=src python3 -m socrate_crypto audit-pki --pem <chain.pem>` $\implies$ `chrome_164_mar2027_compliant: true` & `nsa_pp26_4956_interim_compliant: true` |

---

## 5. Honest Residual-Risk Disclosure (What Non-PQC Patches Do *Not* Solve)

To maintain strict scientific honesty, stakeholders must recognize three boundaries of non-PQC bridge patches:
1. **Public Internet TLS HNDL:** Upgrading public HTTPS from `P-256` to `P-384` neutralizes Chrome 164 distrust and hypothetical classical $O(2^{r/3})$ 256-bit cliffs, **but `P-384` remains vulnerable to future fault-tolerant quantum computers** (`1,494` logical qubits under `ePrint 2026/280`). For public-facing data with >3–5 year confidentiality requirements, the single-line **RFC 10024** hybrid toggle (`X25519MLKEM768` / `SecP384r1MLKEM1024`) remains the only non-PSK HNDL shield.
2. **Hardware-Locked `P-256` Silicon:** Deployed FIDO2 keys, smartcards, and mobile Secure Enclaves locked to `P-256` require compensating session/MFA controls until next-generation hardware refreshes.
3. **Regulatory Horizon (`NIST IR 8547` & `CNSA 2.0`):** `P-384` and `RSA-3072/4096` are strictly **interim stopgaps**. Under the November 2024 initial public draft of `NIST IR 8547`, RSA/ECC at 128 bits and above is **disallowed after 2035** (only the 112-bit tier, e.g. RSA-2048, is deprecated after 2030). The CNSA 2.0 transition dates quoted in this repository (e.g. new NSS hardware from **January 1, 2027**) should be checked against the current NSA CNSA 2.0 documents.
