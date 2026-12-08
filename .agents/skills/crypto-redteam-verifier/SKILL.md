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
- **Trail of Bits Low-Level Checks:** Consult [references/trailofbits_crypto_checks.md](./references/trailofbits_crypto_checks.md) for constant-time scalar-multiplication checks, secret zeroization audits (C/Rust), Solidity precompile/commit-reveal safety, Lean 4 axiom/zero-`sorry` audits, and post-patch regression checks.
- **3-Loop Adversarial Closed-Loop Verification:** Runs 3 sequential Attack -> Report -> Fix -> Re-Verify iterations with an independent red-team subagent before tagging any daily wave release.

## Executable Self-Test & Attack Suite

1. Run the skill self-test (executes all 6 defensive attack simulations + Lean 4 axiom check + patch-kit self-audit):
   ```bash
   python3 .agents/skills/crypto-redteam-verifier/scripts/run_attack_sim_selftest.py --selftest
   ```
2. Run the full defensive attack suite via CLI:
   ```bash
   PYTHONPATH=src python3 -m socrate_crypto attack-sim
   ```
3. Verify all Lean 4 proofs have **0 `sorry`**, **0 warnings**, and **0 `Classical.choice`**:
   ```bash
   lean lean/ChevignardLegendre.lean && lean lean/SemaevS3Root.lean && lean lean/CMjZero.lean
   ```

## Safety Boundaries
- Restrict all attack simulations to toy prime fields ($p < 10^6$), self-generated OpenSSL fixtures, and local test repositories.
- Never target live third-party endpoints, production keys, or unauthorized infrastructure.
