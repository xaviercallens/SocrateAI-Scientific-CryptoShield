---
name: crypto-redteam-verifier
description: >-
  Defensive cryptographic red-team, constant-time/zeroize auditing, Lean 4
  proof verification, and 3-loop attack-simulation skill (synthesizing
  trailofbits/skills constant-time-analysis, zeroize-audit, writing-lean-proofs,
  and post-patch-validation). Use to run adversarial tests against ECC patches,
  CBOM exports, PKI auditors, and Lean 4 formal proofs before every wave release.
---

# Cryptographic Red-Team & Post-Patch Verifier (Trail of Bits + SocrateAI)

*Synthesizes security-auditing patterns from `trailofbits/skills` (`constant-time-analysis`, `zeroize-audit`, `writing-lean-proofs`, `post-patch-validation`) with SocrateAI's defensive attack-simulation and 3-loop red-team verification harness.*

## Capabilities

- **Defensive Attack Simulation (`socrate_crypto.attack_sim`):** Reproduces ECDSA nonce-reuse key recovery, invalid-curve CRT leakage, total ECC key compromise vs. 256-bit PSK/PPK mixing, hidden `P-256` intermediate CA Chrome 164 traps, `BN254` midnight 2x epoch-burst vs. rolling 24h guard, and `secp256k1` mempool front-running vs. Commit-Reveal Vault—proving every emergency patch defeats its corresponding attack.
- **10-Scenario Adversarial Leak-Resilience Gate (`socrate_crypto.leak_resilience_loop` / `cli leak-audit --strict`):** Verifies all 10 standard-crypto leak defenses end-to-end: (1) default-ON hybrid PQC anti-HNDL, (2) post-`ServerHello` cert audit + `QUIC`/`ECH` fail-closed blocks, (3) LLL 4-bit partial-nonce HNP + deterministic RFC 6979 single-fault vs FIPS 186-5 Hedged ECDSA, (4) exact GF($2^{128}$) AES-GCM Forbidden Attack vs `AES-256-GCM-SIV` (`RFC 8452`) + WOTS+ two-time leaf forgery & snapshot reseed guard, (5) Order-1 + Order-2 Dudect equal-mean variance leak detection + Rust `ct_eq_padded`/`copy_to_fixed` constant-length PPK, (6) `ZeroizingSecretBuf` + `RLIMIT_CORE=0` / `PR_SET_DUMPABLE=0` RAM-leak hardening, (7) non-PEM (`hex`/`Base64`/`DER`/`PKCS#12`/`BIP-39`) `gwaya-gate` exfiltration scanner with clean SHA-256 negative controls, (8) shared `HS384` verifier blast-radius warning vs asymmetric `ES384`/`ML-DSA-87`, (9) bounded multi-record PQC TLS `0x16` reassembly (`<= 32 KiB`) + `0x002A` early-data/delayed TCP smuggling defense, and (10) pinned ECDSA-P384 threat-feed signature verification (`--require-signed`) with explicit hardware/L7 scope boundaries.
- **Trail of Bits Low-Level Checks:** Consult [references/trailofbits_crypto_checks.md](./references/trailofbits_crypto_checks.md) for constant-time scalar-multiplication checks, secret zeroization audits (C/Rust), Solidity precompile/commit-reveal safety, Lean 4 axiom/zero-`sorry` audits, and post-patch regression checks.
- **3-Loop Adversarial Closed-Loop Verification:** Runs 3 sequential Attack -> Report -> Fix -> Re-Verify iterations with an independent red-team subagent before tagging any wave release (`0 CRITICAL / 0 HIGH / 0 MEDIUM` required).

## Executable Self-Test & Attack Suite

1. Run the skill self-test (executes all defensive attack simulations + 10-scenario leak-resilience audit + Wave 3 byte-parity check + Lean 4 axiom check + patch-kit self-audit):
   ```bash
   python3 .agents/skills/crypto-redteam-verifier/scripts/run_attack_sim_selftest.py --selftest
   ```
2. Run the 10-scenario leak-resilience gate & pinned threat-feed check via CLI:
   ```bash
   PYTHONPATH=src python3 -W error::SyntaxWarning -m socrate_crypto.cli leak-audit --strict
   PYTHONPATH=src python3 -m socrate_crypto.cli threat-feed --verify --require-signed
   ```
3. Run the defensive attack suite via CLI:
   ```bash
   PYTHONPATH=src python3 -m socrate_crypto attack-sim
   ```
4. Verify all 5 Lean 4 proofs have **0 `sorry`**, **0 warnings**, and **0 `Classical.choice`**:
   ```bash
   lean lean/ChevignardLegendre.lean && lean lean/SemaevS3Root.lean && lean lean/CMjZero.lean && lean lean/GolayLeechReconciliation.lean && lean lean/MiniCirgGateSoundness.lean
   ```

## Safety Boundaries
- Restrict all attack simulations to toy prime fields ($p < 10^6$), self-generated OpenSSL fixtures, and local test repositories.
- Never target live third-party endpoints, production keys, or unauthorized infrastructure.
