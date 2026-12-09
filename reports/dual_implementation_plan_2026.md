# Dual Implementation Plan: SocrateAI Portfolio Synergy (Plan A) & Industry Quick-Win Patch Kit (Plan B)

> **Corrections from the December 2026 independent validation ([report](independent_validation_2026-12.md)).** These take precedence over the text below:
> - P-384 is not a mitigation against a structural ECDLP advance; keep it for CNSA 1.0 compliance only. Interim WebPKI/CA hedge: RSA-3072/4096. Target authentication: ML-DSA / SLH-DSA (LMS/XMSS for firmware). Confidentiality: hybrid ML-KEM plus RFC 8784 PPK / WireGuard PSK. `secp384r1:X448` gains nothing against an ECDLP-wide break.
> - NIST IR 8547 (November 2024 initial public draft): 112-bit RSA/ECC deprecated after 2030; RSA/ECC at 128 bits and above disallowed after 2035. A version dated 27 Oct 2026 is unverifiable from public sources at time of review. CNSA 2.0 lists ML-DSA-87 and LMS/XMSS (for firmware), not SLH-DSA.
> - `ePrint`/`arXiv` items are `PREPRINT`; "RFC 10024", "NSA PP-26-4956", Chrome 164, the Alpöge & Claude RH/GRH claim and the CIRG lattice claim are `EXTERNAL_CLAIM_UNVERIFIED` (unverifiable from public sources at time of review). `r/3` figures are `HYPOTHETICAL` and no longer affect any risk tier; risk scores quoted here predate the tier recalculation.

*Prepared: December 8, 2026 — Grounded in live literature review, GitHub open-source ecosystem audit, and local workspace + `xaviercallens` public portfolio scan.*

> [!IMPORTANT]
> **Two Parallel Tracks, One Shared Verification Core (`SocrateAI-Scientific-Crypto`):**
> - **Plan A (SocrateAI Differentiated Moats — 3 Portfolio Directions):** Leverages your unique Lean 4 corpus (`Weierstrass.lean`, `SocrateAI-Lean-Lib`, `Lean-QuantumInfo`), `RunuX` Rust Linux kernel (`esp4`/`esp6`/`ebpf_firewall`), and `AutoevolveAI`/`GWAYA`/`TNN-UniversModel` verification & V-JEPA stack.
> - **Plan B (Industry Quick-Win Non-PQC Patch Kit — P0/P1 Matrix):** Leverages battle-tested GitHub open-source projects (`CBOMkit`, `cert-manager`, `step-ca`, `gnark`, `Plonky3`/`SP1`, `Rosenpass`, `strongSwan`, `ssh-audit`, `Cosign`, `Safe`/`EIP-7702`, `BIP-360`) to ship immediately deployable non-PQC patches before **March 15, 2027 (Chrome 164)**.

```mermaid
flowchart LR
    subgraph Core["Shared Core: SocrateAI-Scientific-Crypto"]
        C1["socrate_crypto Engine (Risk, Seeds, PKI Auditor)"]
        C2["Antigravity Skills & Multi-Agent Pipeline (.agents/)"]
    end

    subgraph PlanA["Plan A: Portfolio Synergy (3 Directions)"]
        A1["Dir 1: Lean 4 Formal Proofs (Weierstrass + KroneckerJacobi + GolayCode + ArkLib/CompElliptic)"]
        A2["Dir 2: RunuX Rust Kernel Shield (esp4/6 RFC 8784 PPK + ebpf_firewall PP-26-4956 + V-JEPA ai_detector)"]
        A3["Dir 3: Mini-CIRG & Distributed Mesh (AutoevolveAI KGE + GWAYA Gate + Elenchus + HiveMind/AMCP)"]
    end

    subgraph PlanB["Plan B: Industry Quick-Win Patch Kit (Non-PQC)"]
        B1["P0.1 WebPKI/TLS: P-384 / LE E5-E6 (CBOMkit + cert-manager + step-ca + Caddy)"]
        B2["P0.2 BN254 ZK: Delay Guard -> EIP-2537 BLS12-381 / STARK (OpenZeppelin + gnark + SP1/Plonky3)"]
        B3["P1.1 VPN/IKE: 256b PSK/PPK (WireGuard + Rosenpass + strongSwan RFC 8784)"]
        B4["P1.2 SSH/JWT/Sign: ES384 / PS384 / ML-DSA / Dual-Sign (ssh-audit + step-ssh + jose + Cosign)"]
        B5["P1.3 secp256k1 Custody: Hash-Hidden Keys + Vaults (P2WPKH/BIP-360 + Safe EIP-7702/ERC-4337)"]
    end

    Core --> A1
    Core --> A2
    Core --> A3
    Core --> B1
    Core --> B2
    Core --> B3
    Core --> B4
    Core --> B5
    A2 -. "Enforces P0.1 & P1.1 at Kernel Layer" .-> B3
    A3 -. "Audits All Plan B Patches Fail-Closed" .-> B1
    A1 -. "Certifies Math Behind P0.2 & ECC Bounds" .-> B2
```

---

## 1. Literature Review & Open-Source GitHub Ecosystem Map (Verified Dec 2026)

Instead of rebuilding solved tooling, both plans build directly on active, production-grade open-source projects and 2025–2026 peer-reviewed standards:

| Domain | Peer-Reviewed / Standards Anchors (2025–2026) | Existing GitHub / OSS Repositories to Leverage Directly |
| :--- | :--- | :--- |
| **Lean 4 Crypto & Formal Verification** | Botrel (`ePrint 2026/2831`, Lean 4 STNFS), Chevignard et al. (`ePrint 2026/280`, EUROCRYPT 2026), Alpöge & Claude (Nov 2026 Lean 4 / Mathlib kernel checks `con-leche`/`con-ron`) | `leanprover-community/mathlib4` (`WeierstrassCurve`, `LegendreSymbol`), `Verified-zkEVM/ArkLib`, `Verified-zkEVM/clean`, `CompPoly`, `VCVio`, `zksecurity/compelliptic-lean4-35` (Daira Hopwood) |
| **WebPKI / TLS / Chrome 164 (Mar 15, 2027)** | Google Chrome 164 `P-256` CA distrust policy, NSA `PP-26-4956` (Dec 2, 2026), IETF `RFC 10024` (Aug 2026), NIST `IR 8547` (ipd Nov 2024; an "Oct 27, 2026" version is unverifiable from public sources at time of review) | `cbomkit/cbomkit` (`cbomkit-theia`, `cbomkit-action`, PQCA CycloneDX CBOM), `cert-manager/cert-manager`, `smallstep/certificates` (`step-ca`), `caddyserver/caddy` (`caddy-kms`), `certbot/certbot` (Let's Encrypt `E5`/`E6` `P-384`), `cloudflare/circl` |
| **BN254 / ZK Migration (`EIP-2537` & STARKs)** | Botrel *Twisted Towers* (`ePrint 2026/2831`: `BN254` $2^{95.4}$, `BLS12-381` $2^{120.4}$), Ethereum Pectra **`EIP-2537`** (live May 7, 2025) | `Consensys/gnark` & `gnark-crypto`, `iden3/snarkjs`, `succinctlabs/sp1`, `Plonky3/Plonky3`, `OpenZeppelin/openzeppelin-contracts` (`TimelockController`, `Pausable`) |
| **VPN / WireGuard / IPsec PSK & PPK** | IETF **`RFC 8784`** (IKEv2 PPK), WireGuard Noise `BLAKE2s` PSK mixing, NSA `PP-26-4956` Action 2 (remove IKE groups 22–24) | `rosenpass/rosenpass` (formally verified Rust WireGuard PSK injector), `strongswan/strongswan`, `libreswan/libreswan`, `WireGuard/wireguard-tools` |
| **SSH, JWT & Software Supply Chain** | NSA `PP-26-4956` Action 1 & 4, RFC 7518 (`ES384`/`PS384`/`HS384`), Sigstore keyless OIDC transparency | `jtesta/ssh-audit`, `smallstep/cli` (`step ssh`), `panva/jose`, `lestrrat-go/jwx`, `sigstore/cosign` (Fulcio + Rekor) |
| **`secp256k1` Custody (Zero L1 Hardfork)** | Google QAI / Stanford / EF (`arXiv:2603.28846`), Bitcoin **`BIP-360` (P2MR)**, Ethereum **`EIP-7702`** (live Pectra) & **`ERC-4337`**, RFC 6979 | `bitcoin-core/secp256k1`, `safe-global/safe-smart-account`, `safe/safe-eip7702`, `base/eip-7702-proxy`, `eth-infinitism/account-abstraction`, `OpenZeppelin/openzeppelin-contracts` |

---

## 2. PLAN A — SocrateAI Portfolio Synergy Implementation Plan (3 Directions)

### Direction A1: 0-Sorry Lean 4 Formal Cryptanalysis & Optimal Lattice/Code Library
- **Reused Portfolio Assets:** Local `xdev/K3T2cosmotheory/.../Agora/Geometry/Weierstrass.lean`, `SocrateAI-Lean-Lib` (`KroneckerJacobi.lean`, `GolayCode.lean`, `GolayM24.lean`, `EtaQuotient*.lean`), local `Lean-QuantumInfo`, `triangular-universal-optimality-lean`, `SocrateAI-CohnKumar-8D-Numeric`, `Mirror-Map-Sieve`.
- **Reused External OSS:** `mathlib4` (`WeierstrassCurve`, `ZMod`, `legendreSym`), `zksecurity/compelliptic-lean4-35`, `Verified-zkEVM/ArkLib`.
- **Concrete Deliverables (in `SocrateAI-Scientific-Crypto/lean/`):**
  1. **Sprint A1.1 (Week 1) — `ChevignardLegendre.lean` (0 `sorry`, 0 axioms):** Formal proof over `ZMod p` (odd prime `p`) that Jacobian coordinates $(X : Y : Z)$ ($Z \neq 0$) satisfy `legendreSym p X = legendreSym p (X * Z⁻¹ * Z⁻¹)`, formally certifying the core inversion-free qubit-halving theorem of EUROCRYPT 2026 (`ePrint 2026/280`).
  2. **Sprint A1.2 (Week 2) — `SemaevS3.lean` & `CMjZero.lean` (0 `sorry`):** Port `Weierstrass.lean` to `ZMod p` for $j = 0$ curves (`secp256k1`, `BN254`, `BLS12-381`), formalizing the GLV cubic endomorphism $\omega^3 = 1$ and the exact Semaev $S_3(x_1, x_2, x_3) = 0$ polynomial identity verified empirically in `src/socrate_crypto/classical_models.py`.
  3. **Sprint A1.3 (Weeks 3–4) — `GolayLeechReconciliation.lean`:** Bridge `SocrateAI-Lean-Lib/Quantum/GolayCode.lean` ($[24,12,8]$) and $E_8$ into formally verified nearest-plane decoding radius bounds for (a) lattice KEM reconciliation bandwidth compression, (b) PUF/hardware-key fuzzy extractors, and (c) `HQC` / QEC code-distance auditing.
- **Verification Gate:** `lake build` with strict zero `sorry`, zero custom axioms, and `lean4-formal-hygiene` statement-similarity audit against Mathlib4.

### Direction A2: `RunuX` Rust Linux Kernel Crypto Shield + V-JEPA Side-Channel Telemetry
- **Reused Portfolio Assets:** `rust-linux-mini-kernel` (`crates/esp4`, `esp6`, `xfrm6_*`, `ebpf_firewall`, `laya_firewall`, `security_keyring`, `security_keys`, `immutable_logs`, `ai_detector`, `specifications/Specs.lean`), `xavuntu-AIRustLinux`, `SocrateAI-Scientific-TNN-UniversModel` (V-JEPA).
- **Reused External OSS:** `rosenpass/rosenpass` (Rust WireGuard PSK daemon design), `strongSwan` `RFC 8784` PPK state machine, `cbomkit` CycloneDX telemetry schema.
- **Concrete Deliverables:**
  1. **Sprint A2.1 (Weeks 1–2) — Kernel `PP-26-4956` Action 6 eBPF/Laya Inspector:** Add a deterministic packet/TLS-ClientHello & XFRM policy rule module in `ebpf_firewall` / `laya_firewall` mirroring `socrate_crypto.tls_pki_auditor` rules: detect & log (to `immutable_logs`) or block TLS `< 1.3`, IKE groups 22–24, standalone `P-256` / `X25519` negotiation where `P-384` or `X25519MLKEM768` is required, and `RSA < 3072`.
  2. **Sprint A2.2 (Weeks 2–3) — Mandatory 256-Bit Symmetric PPK Mixing in `esp4`/`esp6`/`xfrm6_state`:** Implement an `RFC 8784`-compatible 256-bit symmetric key-mix hook in `RunuX`'s `#[no_std]` Rust IPsec stack backed by `security_keyring` + Lean 4 invariant in `specifications/Specs.lean` proving keys cannot be exported to unprivileged userspace.
  3. **Sprint A2.3 (Weeks 4–6) — V-JEPA (`TNN-UniversModel`) Anomaly Hook in `ai_detector`:** Feed kernel timing/handshake histograms into a self-supervised V-JEPA latent predictor to flag non-constant-time scalar-multiplication leakage, ECDSA nonce bias, and curve downgrade attacks in real time.
- **Verification Gate:** `cargo test` + QEMU `x86_64`/`riscv64`/`aarch64` boot integration tests in `rust-linux-mini-kernel` + `lake build` on `Specs.lean`.

### Direction A3: Automated "Mini-CIRG" Verification & Distributed Audit Mesh
- **Reused Portfolio Assets:** `AutoevolveAI` (ANSE KGE, 1,495 tests, 254 Lean 4 theorems), `GWAYA-GwenLayaOpenModel` (fail-closed AST/toolchain gate), `RamanujanNeuroSymbolic` (Socratic Elenchus prover–skeptic–negative-control), `OpenAI-NSE-Epistemic-Audit`, `HiveMind` / `La Ruche`, `AMCP`, plus our `.agents/` skills & agents in `SocrateAI-Scientific-Crypto`.
- **Reused External OSS:** `cbomkit/cbomkit-action` (CI CBOM generation), `jtesta/ssh-audit`, `CIRG` (`cirg.org`) assessment taxonomy.
- **Concrete Deliverables:**
  1. **Sprint A3.1 (Week 1) — `GWAYA` + `SocrateAI-Crypto` Fail-Closed CI Gate:** Combine `GWAYA` AST stub auditing with `socrate_crypto audit-pki` and `cbomkit` CycloneDX export so any PR introducing `BN254`, `P-256` CA roots, `TLS < 1.3`, or unverified nonce generation fails CI automatically.
  2. **Sprint A3.2 (Weeks 2–3) — Epistemic Audit Harness for AI-Math Claims:** Package the `OpenAI-NSE-Epistemic-Audit` + Socratic Elenchus negative-control harness inside `SocrateAI-Scientific-Crypto` to test future 2027 ECC/lattice announcements against toy-field benchmarks (`HiveMind` GPU swarm) before triggering panic migrations.
  3. **Sprint A3.3 (Weeks 3–4) — `AMCP` Multi-Node Fleet Auditor:** Dispatch `cybersecurity-ecc-defender` agents over `AMCP` to continuously scan TLS endpoints, SSH hosts, and Kubernetes `cert-manager` issuers for March 15, 2027 Chrome 164 drift.

---

## 3. PLAN B — Industry Quick-Win Non-PQC Patch Implementation Plan (P0 / P1 Matrix)

Each P0/P1 workstream below maps directly to your priority matrix, pairs **existing open-source tools** with **new runnable patch-generator & verifier subcommands** we can ship right inside `SocrateAI-Scientific-Crypto` (`src/socrate_crypto/patch_kit.py`), and includes hard acceptance gates.

### Workstream B1 [P0] — `NIST P-256` & `RSA-2048` WebPKI / TLS CAs *(Deadline: Before March 15, 2027 Chrome 164)*
- **Target Metrics:** Effort `1–5 days` · Overhead `+0.3–0.6 ms/handshake; +64 B/sig` · Compat `99.9%+` · Feasibility **`A+`**.
- **Existing OSS Leveraged:** `cbomkit/cbomkit` (discovery) + `cert-manager/cert-manager` (K8s) + `smallstep/certificates` (`step-ca` internal PKI) + `caddyserver/caddy` / `certbot` (Let's Encrypt **`E5`/`E6` `P-384` $\to$ `ISRG Root X2`/`X1`**).
- **Implementation Steps:**
  1. **Discovery (Day 1):** Run `cbomkit-theia` + `PYTHONPATH=src python3 -m socrate_crypto audit-pki --pem <chain.pem> --dir <repo>` across every ingress/CDN/load balancer to locate all `P-256` intermediate/root CAs and `RSA-2048` roots.
  2. **Public ACME Cutover (Days 2–3):** Switch `certbot` (`--key-type ecdsa --elliptic-curve secp384r1`), `cert-manager` (`privateKey.algorithm: ECDSA, size: 384`), or `Caddy` to Let's Encrypt `E5`/`E6` (`P-384`) or a `P-384`/`RSA-3072+` commercial CA chain.
  3. **Internal CA Cutover (Days 3–4):** Bootstrap a `P-384` intermediate via `step-ca` (`step ca init --key-type EC --curve P-384`) and roll out trust bundles.
  4. **TLS Edge Hardening (Day 5):** Enforce `TLSv1.3` + `TLS_AES_256_GCM_SHA384` on nginx/HAProxy/Envoy with `X25519MLKEM768` first where supported (`secp384r1:X448` alone is not hardening against an ECDLP-wide break; original text: optionally prepend `X25519MLKEM768` as a 1-line HNDL bonus where OpenSSL 3.5+/BoringSSL is already deployed).
- **Acceptance Gate:** `socrate_crypto audit-pki --pem` returns `chrome_164_mar2027_compliant: true` and `nsa_pp26_4956_interim_compliant: true` across 100% of external and internal endpoints.

### Workstream B2 [P0] — `BN254` (`alt_bn128`) zk-SNARKs & Privacy Pools *(Risk 89.3)*
- **Target Metrics:** Effort `Hours (guard) / 2–6 wks (verifier)` · Overhead `+30–80% verifier gas (EIP-2537)` · Feasibility **`B+`**.
- **Existing OSS Leveraged:** `OpenZeppelin/openzeppelin-contracts` (`TimelockController`, `Pausable`), Ethereum **`EIP-2537`** (live since May 7, 2025 Pectra), `Consensys/gnark` & `gnark-crypto`, `iden3/snarkjs`, `succinctlabs/sp1` / `Plonky3/Plonky3`.
- **Implementation Steps:**
  1. **Phase 1 — Emergency Circuit Breaker (Hours 1–48):** Deploy TVL caps + `OpenZeppelin` `TimelockController` (24–72h optimistic withdrawal delay) + guardian anomaly pause on `BN254` bridges/pools; publish migration advisory for legacy privacy pools.
  2. **Phase 2A — Fast Pairing Step-Up (Weeks 1–3):** Re-compile existing Groth16/PLONK circuits in `gnark` (`ecc.BLS12_381`) or `snarkjs` targeting live **`EIP-2537` (`BLS12-381`)** precompiles (+25 bits STNFS jump: $2^{95.4} \to 2^{120.4}$).
  3. **Phase 2B — Full Pairing Exit (Weeks 3–6, Recommended):** Migrate settlement proof verification to hash-based STARK/FRI (`SP1` / `Plonky3` STARK mode) to eliminate both STNFS and 255-bit subgroup exposure permanently.
- **Acceptance Gate:** Zero active liquidity guarded solely by un-timelocked `BN254` (`ecPairing`) precompiles; `socrate_crypto audit-pki --dir` reports `0` `ecc-bn254-pairing-critical` findings in new contracts.

### Workstream B3 [P1] — `Curve25519` & Legacy DH/IKE VPNs & Tunnels *(Highest ROI — Zero-PQC HNDL Shield!)*
- **Target Metrics:** Effort `Hours–3 days` · Overhead `~0% CPU / packet size` · Compat `100%` · Feasibility **`A+`**.
- **Existing OSS Leveraged:** `WireGuard` native `PresharedKey`, `rosenpass/rosenpass` (automated Rust PSK rotator), `strongswan/strongswan` & `libreswan/libreswan` (`RFC 8784` PPK).
- **Implementation Steps:**
  1. **WireGuard Immediate Patch (Hours 1–12):** Generate per-peer 256-bit PSKs (`wg genpsk`) and distribute via Vault/KMS/Ansible—or deploy **`rosenpass`** sidecars to automatically rotate high-entropy 256-bit PSKs into WireGuard every ~2 minutes with zero WireGuard protocol changes.
  2. **IPsec / IKEv2 Patch (Days 1–3):** Enable **`RFC 8784` PPK** (`ppk_id`, `ppk_required = yes` in `strongSwan` `swanctl.conf`), set proposal to `aes256gcm16-prfsha384-ecp384` (Group 20) or `modp4096` (Group 16), and delete IKE groups 22–24 / `modp2048`.
- **Acceptance Gate:** 100% of WireGuard peers show non-zero `preshared key` in `wg show`; 100% of IPsec SAs negotiate `PPK` + `ECP-384`/`MODP-4096`; `socrate_crypto audit-pki --dir` reports `0` `crypto-deprecated-dh-ike` findings.

### Workstream B4 [P1] — `Ed25519` / `P-256` / `RSA-2048` SSH, JWT (`ES256`) & Code Signing
- **Target Metrics:** Effort `1–7 days` · Overhead `+0.2–1.0 ms/sign` · Compat `99%+` · Feasibility **`A`**.
- **Existing OSS Leveraged:** `jtesta/ssh-audit`, `smallstep/cli` (`step ssh`), `panva/jose` / `lestrrat-go/jwx`, `sigstore/cosign` (Fulcio + Rekor).
- **Implementation Steps:**
  1. **SSH Fleet (Days 1–2):** Deploy `sshd_config` (`ecdh-sha2-nistp384`, `diffie-hellman-group16-sha512`, `ecdsa-sha2-nistp384`, `rsa-sha2-512` 4096-bit; optionally `sntrup761x25519-sha512` on OpenSSH 9.0+), migrate static keys to 1–8h **`step ssh`** certificates, and validate with `ssh-audit` (configured with CNSA 1.0 `P-384` policy).
  2. **JWT / OAuth / OIDC (Days 2–4):** Rotate public JWS keys from `ES256`/`RS256(2048)` to **`ES384`** (`P-384`) or **`PS384`** (`RSA-3072`) via dual-JWKS rollover in `jose`/`jwx`; use symmetric **`HS384`/`HS512`** only where the single issuer is also the single verifier, otherwise `ES384` → `PS384` → `ML-DSA` for internal microservice tokens; cut TTLs to **5–15 min**.
  3. **Release / Artifact Signing (Days 4–7):** Enable keyless ephemeral OIDC signing via **`sigstore/cosign`** (Rekor transparency log) + add a secondary **`P-384` / `RSA-4096`** detached signature for long-lived offline verification.
  4. **Silicon Caveat (`P-256` FIDO2 / Secure Enclave):** Apply compensating controls (short sessions + step-up MFA + `P-384`/hybrid TLS transport binding).
- **Acceptance Gate:** Zero static `RSA-2048` or `nistp256` SSH host keys; JWT issuer publishes `ES384`/`PS384` JWKS with TTL $\le 15$ min; CI artifacts carry dual signatures + Rekor inclusion proof.

### Workstream B5 [P1] — `secp256k1` Bitcoin & Ethereum Custody *(Zero L1 Hardfork)*
- **Target Metrics:** Effort `1 day (sweep) / 1–3 wks (vaults)` · Compat `100% L1` · Feasibility **`A-`**.
- **Existing OSS Leveraged:** `bitcoin-core/secp256k1` (RFC 6979), Bitcoin `P2WPKH`/`P2WSH` + tracking **`BIP-360` (P2MR)**, Ethereum **`EIP-7702`** (`safe/safe-eip7702`, `base/eip-7702-proxy`), `safe-global/safe-smart-account`, `eth-infinitism/account-abstraction` (`ERC-4337`), `OpenZeppelin` `TimelockController`.
- **Implementation Steps:**
  1. **Day 1 — Custody Hygiene Sweep:** Audit treasury addresses for exposed public keys (reused addresses, legacy `P2PK`, or `P2TR` Taproot cold keys); sweep cold Bitcoin to fresh unspent **`P2WPKH`/`P2WSH`** addresses and cold Ethereum to fresh **never-spent EOAs** (hiding public key $Q$ behind `SHA-256`/`Keccak-256` until spend).
  2. **Weeks 1–3 — Programmable Commit-Reveal Vaults:** Upgrade active Ethereum operational treasuries via **`EIP-7702` + `Safe`** (or `ERC-4337`) adding M-of-N distinct signers + two-step `SHA-256` commit-reveal hash-locks + `TimelockController` withdrawal delays; monitor **`BIP-360` (P2MR)** for Bitcoin tapscript cold storage.
- **Acceptance Gate:** `0%` of cold treasury balance sits on addresses with on-chain exposed `secp256k1` public keys; all signing devices verified constant-time + RFC 6979.

---

## 4. Synchronized 6-Week Execution Schedule (Plan A + Plan B)

| Week | Plan B (Industry Quick-Win Patch Kit — Shipped in `socrate_crypto`) | Plan A (SocrateAI Portfolio Synergy — Moats) |
| :---: | :--- | :--- |
| **Week 1** | Build `socrate_crypto patch-kit` generator + execute **B1** (WebPKI `P-384` / LE `E5`/`E6` + `CBOMkit`), **B2 Phase 1** (`BN254` timelock guards), **B3** (WireGuard PSK / `Rosenpass` + `RFC 8784` PPK), **B5 Day 1** (`secp256k1` sweep). | **A1.1:** Ship 0-sorry `ChevignardLegendre.lean` over `ZMod p`. **A3.1:** Wire `GWAYA` + `socrate_crypto` fail-closed CI gate. |
| **Week 2** | Execute **B4** (`sshd_config` `P-384` + `ssh-audit`, JWT `ES384` (`HS384` only for single issuer = single verifier), `Cosign` dual-signing); validate all internal CAs with `step-ca`. | **A1.2:** Ship `SemaevS3.lean` + `CMjZero.lean`. **A2.1:** Implement `RunuX` `ebpf_firewall` / `laya_firewall` `PP-26-4956` Action 6 inspector. |
| **Weeks 3–4** | Execute **B2 Phase 2** (`gnark`/`snarkjs` `EIP-2537` `BLS12-381` or `SP1`/`Plonky3` STARK verifier) & **B5 Phase 2** (`Safe`/`EIP-7702` commit-reveal vaults). | **A1.3:** Ship `GolayLeechReconciliation.lean` ($E_8$/$\Lambda_{24}$). **A2.2:** Implement `RunuX` `esp4`/`esp6` `RFC 8784` PPK mixing + `Specs.lean`. **A3.2–3:** Mini-CIRG audit harness + `AMCP` scanner. |
| **Weeks 5–6** | Full dress-rehearsal compliance sign-off (well ahead of **Mar 15, 2027 Chrome 164**); publish reproducible Industry Quick-Win Patch Kit templates & CycloneDX CBOM verifier. | **A2.3:** Integrate `TNN-UniversModel` V-JEPA side-channel/TLS anomaly model into `RunuX` `ai_detector` + `HiveMind` benchmarks. |
