---
description: Bi-Hourly Plan B Emergency Cryptographic Patch Wave Loop (Benchmarks on Local + GCP Spot VM, Professional Crypto PDF, Red-Team Sign-Off, PR & Merge)
---

# SocrateAI CryptoShield — Bi-Hourly Plan B Emergency Crypto Patch Wave Loop (`0 */2 * * *`)

Every 2 hours, advance the next **Plan B Emergency Cryptographic Patch Wave** on a dedicated Git branch (`wave/planb-<id>-<date>`):

## Wave Rotation Schedule (Urgent Algorithm Patching)
1. **Wave B1 (`P0` WebPKI / TLS / Proxies / Cloud):** `P-256` → `P-384` + `RFC 10024` (`X25519MLKEM768` / `SecP384r1MLKEM1024`), `TLS <= 1.2` / `3DES` / `AES-ECB` / `AES-CBC` elimination, Chrome 164 (Mar 15, 2027), Nginx/Caddy/HAProxy/Envoy/Apache/K8s/Traefik/AWS ALB.
2. **Wave B2 (`P0` BN254 / ZK Pairings):** `BN254` (`95.4b` STNFS) → 25-bucket rolling `BN254TimelockGuard.sol` → `EIP-2537` `BLS12-381` (`120.4b`) → Hash-Based STARK/FRI (`StarkBridgeSettlementAdapter.sol`, `gnark`, Groth16/Plonk).
3. **Wave B3 (`P1` VPN / IPsec / WireGuard HNDL Shield):** IKEv2 Groups `1/2/5/22–24` & `MODP <= 2048` elimination, mandatory `RFC 8784` 256-bit PPK (StrongSwan/Libreswan/RunuX ESP), WireGuard 256-bit PSK + Rosenpass sidecar.
4. **Wave B4 (`P1` SSH / JWT / OIDC / Weak Hash / Supply Chain):** Compromised private keys, `alg: none`, `MD5`/`SHA-1`, `ssh-rsa`/`ssh-dss`, `ES256`/`HS256`/`RS256` → fail-closed `ES384`/`HS384`/`HS512`, `step-ssh` 8h P-384 certs, OpenSSH hybrid KEX, Cosign dual-sign.
5. **Wave B5 (`P1` `secp256k1` Custody — Zero L1 Hardfork):** Exposed `P2PK`/`P2TR`/reused EOAs → hash-hidden `P2WPKH`/fresh EOAs + `CommitRevealCustodyVault.sol` + BIP-360 (`P2MR`) / EIP-7702 readiness.
6. **Wave B6 (Cross-Wave Consolidation, Standard Matcher, 10-Scenario Leak Shield, CrowdShield & JEPA-Sec):** Expand 43+ standard algorithm coverage (including `AES-256-GCM-SIV` / `RFC 8452` and asymmetric `ES384`/`ML-DSA-87` blast-radius isolation), enforce the 10-scenario adversarial leak-resilience gate, CrowdShield quorum / ECDSA-P384 signed Threat-Intel feed updates, and `JEPA-Sec Micro` / `GWAYA` edge benchmarks.

## Mandatory 8-Step Wave Protocol (Zero Shortcuts)
1. **Branch Isolation:** Create `wave/planb-<wave>-<YYYYMMDD-HH>` from clean `main`.
2. **Emergency Crypto Patch & Expanded Tests:** Implement high-leverage hardening/templates/rules for the active wave + expanded unit, negative-control, and adversarial regression tests (`tests/test_socrate_crypto.py`).
3. **Local + Live GCP Spot VM Benchmarks:**
   - Start `runux-crypto-fw-vm` (`us-central1-a`, project `${GCP_PROJECT}`) if `TERMINATED`, deploy/sync latest binary if updated, run `scripts/benchmark_wave_spot_vm.py` measuring real p50/p95/p99 TLS 1.3 `X25519MLKEM768`/`SecP384r1MLKEM1024` (default-ON `--require-hybrid-pqc`) and interim `P-384` vs `HRR+CCS` latency, `P-256`/`X25519`/`QUIC`/`ECH`/`0x002A` early-data drop latency, multi-record fragmented PQC `ClientHello` reassembly, IKEv2 `RFC 8784` PPK echo latency, burst throughput, memory RSS (`MB`), and `systemd-analyze security`, saving reproducible JSON to `reports/benchmarks/`.
   - Stop `runux-crypto-fw-vm` cleanly after benchmark capture to keep Spot VM cost minimal (~$2/mo).
4. **10-Scenario Adversarial Leak-Resilience Gate (Mandatory Before Red-Team):**
   - Execute `PYTHONPATH=src python3 -W error::SyntaxWarning -m socrate_crypto.cli leak-audit --strict` (`10/10` scenarios: HNDL PQC default-ON, post-`ServerHello` cert/QUIC/ECH, HNP 4-bit partial-nonce + single-fault deterministic vs FIPS 186-5 Hedged ECDSA, GF($2^{128}$) GCM Forbidden Attack / `AES-256-GCM-SIV` + WOTS+ two-time leaf forgery, Order-2 Dudect + Rust constant-length `PpkSecret`, RAM/core-dump `ZeroizingSecretBuf`, non-PEM `gwaya-gate` exfiltration battery, shared `HS384` verifier blast radius, multi-record PQC TLS + `0x002A`/delayed smuggling, and pinned ECDSA-P384 threat-feed supply chain).
   - Execute `PYTHONPATH=src python3 -m socrate_crypto.cli threat-feed --verify --require-signed`.
5. **Independent Red-Team Verification:** Invoke `crypto-redteam-attacker` on the wave branch diff across all 10 adversarial leak scenarios; close all confirmed CRITICAL/HIGH/MEDIUM findings until `APPROVED`.
6. **Professional Cryptographic PDF Report:** Generate `deliverables/plan_b_waves/<Wave>_Crypto_Validation_Report.pdf` (via `scripts/generate_crypto_wave_pdf.py` + LibreOffice) covering Executive Summary, Epistemic Separation (`VERIFIED_MATH` / `PEER_REVIEWED` / `OFFICIAL_POLICY` / `COMMUNITY_TELEMETRY` / `HYPOTHETICAL_STRESS_TEST`), 10-Scenario Leak-Resilience Matrix (including honest hardware/L7 defense-in-depth scope boundaries), Patch Proposal, Local & Live Spot VM Benchmark Tables, Formal Lean 4 Proofs, and Red-Team Sign-Off.
7. **Full Verification Gate:** `PYTHONPATH=src python3 -W error::SyntaxWarning -m unittest discover -s tests -v`, Rust `cargo test` + `cargo build --release` + `sdk/rust_embed_example`, `bash deploy/local_validate_firewall.sh`, `python3 .agents/skills/crypto-redteam-verifier/scripts/run_attack_sim_selftest.py --selftest`, `5/5` Lean 4 proofs, and `SKILLS_LINT`.
8. **Pull Request, Merge, Tag & Fast-Restart Backup:**
   - Push wave branch to `origin`, open a GitHub PR via `gh pr create` (or `--no-ff` merge commit on `main` if `gh` is unauthenticated, recording exact PR/merge status), merge into `main`, tag the wave, push `origin main --tags`, and refresh `~/SocrateAI-Backups/latest-fast-restart.tar.gz`.
