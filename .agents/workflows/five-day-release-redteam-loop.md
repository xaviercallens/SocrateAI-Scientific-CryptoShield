---
name: five-day-release-redteam-loop
description: >-
  5-day daily major release workflow (Tue Dec 8 -> Mon Dec 14 global industry
  communication) with mandatory per-wave literature/Lean-4 corpus ingestion,
  best-OSS selection, independent subagent testing, and a 3-loop red-team
  attack -> report -> fix -> re-verify cycle before each release tag.
---

# Workflow: 5-Day Production Release & 3-Loop Red-Team Verification

**Target Global Communication Date:** Monday, December 14, 2026 (`v1.0.0`)  
**Paired Agents:** `ecc-threat-orchestrator`, `ecc-math-cryptanalyst`, `cybersecurity-ecc-defender`, `crypto-redteam-attacker`

## Daily Major Release Schedule
- **Wave 1 (`v0.1.0-wave1` — Tue Dec 8):** Highest-value Industry Quick-Win Patch Kit (P0/P1), CycloneDX 1.6 CBOM exporter, 0-sorry Lean 4 `ChevignardLegendre.lean`, 4 defensive attack simulations, Trail of Bits skill upgrades, 3-loop red-team verification.
- **Wave 2 (`v0.2.0-wave2` — Wed Dec 9):** `SemaevS3.lean` + `CMjZero.lean`, `BN254` $\to$ `EIP-2537`/`STARK` verifier tooling, `secp256k1` exposed-key custody scanner & `Safe`/`EIP-7702` commit-reveal reference contract.
- **Wave 3 (`v0.3.0-wave3` — Thu Dec 10):** `RunuX` Rust `#[no_std]` `ebpf_firewall` `PP-26-4956` Action 6 module + `esp4`/`esp6` `RFC 8784` PPK mixing specs + `GolayLeechReconciliation.lean` ($E_8$/$\Lambda_{24}$).
- **Wave 4 (`v0.4.0-wave4` — Fri Dec 11):** Mini-CIRG (`GWAYA` fail-closed CI gate + `AutoevolveAI` negative controls + `AMCP` fleet scanner + `TNN-UniversModel` V-JEPA timing/TLS anomaly pipeline).
- **Wave 5 (`v1.0.0-rc1` Sat–Sun Dec 12–13 $\to$ `v1.0.0` Mon Dec 14):** Full end-to-end compliance dress rehearsal, global industry executive whitepaper, press/disclosure kit, and release publication.
- **Wave 6 (`v1.6.0-leak-shield` — Post-Red-Team 10-Scenario Leak Hardening):** Default-ON `--require-hybrid-pqc` (`X25519MLKEM768` / `SecP384r1MLKEM1024`), bounded multi-record PQC TLS `0x16` reassembly (`<= 32 KiB`), `QUIC` (`UDP:443`) / `ECH` (`0xFE0D`) / `0x002A` early-data fail-closed blocks, `AES-256-GCM-SIV` (`RFC 8452`) + post-snapshot reseed guard, FIPS 186-5 Hedged ECDSA & HNP partial-nonce verifier, Order-1 + Order-2 Dudect + Rust constant-length `PpkSecret`, `ZeroizingSecretBuf` + `RLIMIT_CORE=0`, non-PEM (`hex`/`Base64`/`DER`/`PKCS#12`/`BIP-39`) `gwaya-gate` scanner, asymmetric `ES384`/`ML-DSA-87` blast-radius isolation, pinned ECDSA-P384 signed threat-intel feed (`--require-signed`), and mandatory `cli leak-audit --strict` closed-loop gate.
- **Final Real-World Validation Gate (Local Rust Host + Low-Cost GCP `e2-micro` VM):**
  1. **Local Live Rust Host Validation:** Execute `bash deploy/local_validate_firewall.sh` — compiles zero-unsafe `runux-crypto-fw` release binary (`cargo test` covering ECH / `0x002A` early-data / fragmented multi-record PQC `ClientHello` reassembly + `cargo build --release`), verifies default-ON hybrid PQC enforcement live (classical `P-384` DROPPED without `--allow-classical-p384-interim`), live UDP RFC 9000 QUIC Initial DROP, live `openssl s_client` (`P-256` DROP, `X25519` DROP, `P-384` ALLOW & `HRR+CCS` ALLOW under explicit interim flag), live UDP IKEv2 (`Group 22`/missing-`USE_PPK` DROP, `ECP-384+USE_PPK` & `SK`-framed `IKE_AUTH` ALLOW), and `/metrics` JSON telemetry.
  2. **10-Scenario Leak-Resilience & Signed Threat-Feed Gate:** Execute `PYTHONPATH=src python3 -W error::SyntaxWarning -m socrate_crypto.cli leak-audit --strict` (`10/10` PASS) and `PYTHONPATH=src python3 -m socrate_crypto.cli threat-feed --verify --require-signed`.
  3. **Cloud Platform Live Validation (GCP Low-Cost `e2-micro` VM):** After explicit human approval, provision hardened `e2-micro` intelligent firewall via `bash deploy/gcp_firewall/deploy_gcp_vm.sh --apply`, execute live external probes via `bash deploy/gcp_firewall/validate_gcp_vm.sh --ip <EXT_IP>`, record signed telemetry log, and clean up via `--teardown`.

## Mandatory Per-Wave Protocol (Repeat Every Wave)
1. **Literature & Lean 4 Ingestion (`research/wave<N>/`):** Download latest primary preprints, standards advisories, and Lean 4 formal proofs from recent AI mathematics / cryptanalysis disclosures.
2. **OSS & Portfolio Selection:** Select the highest-leverage upstream GitHub repos + user portfolio modules to reuse rather than rebuild.
3. **Implementation & Unit Verification:** Build wave deliverables, update skills, run `unittest`, `leak-audit --strict`, `threat-feed --verify --require-signed`, `lean`, and strict skill linting.
4. **3-Loop Independent Red-Team Attack Cycle (`crypto-redteam-attacker`):**
   - **Loop 1:** Independent adversarial agent attacks all new patches, parsers, CBOMs, attack sims, 10-scenario leak defenses, and Lean proofs $\to$ files structured Attack Report #1 $\to$ builder patches every confirmed finding.
   - **Loop 2:** Re-attack with deeper boundary/evasion/fragmentation/non-PEM/timing/signature-tampering inputs $\to$ Attack Report #2 $\to$ builder patches every confirmed finding.
   - **Loop 3:** Final independent red-team sign-off (`ZERO CRITICAL / ZERO HIGH / ZERO MEDIUM` remaining) + full green test/leak-audit/lint/Lean gate $\to$ publish `reports/wave<N>_attack_loops.md` (or `reports/redteam_10_scenario_leak_hardening_report.md`), `reports/wave<N>_release_notes.md`, and git tag.
