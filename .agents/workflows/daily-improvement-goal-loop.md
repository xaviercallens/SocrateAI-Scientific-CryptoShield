---
name: daily-improvement-goal-loop
description: >-
  Recurring daily autonomous improvement loop with measurable cryptographic,
  formal-verification, Plan B industry-patch, and red-team resilience goals.
---

# Workflow: Daily Continuous Cryptographic Improvement Loop (Goal-Driven)

**Cadence:** Daily at 08:00 local time (scheduled daemon cron `0 8 * * *`)  
**Defensive Boundary:** Strictly read-only research, self-generated test fixtures, toy finite fields, and authorized local/cloud test instances. Never mutate live external PKI/TLS/cloud production configs without explicit human approval.

## Daily Measurable Goals

1. **Goal 1 — Threat & Standards Intelligence Watch:**
   - Check for new peer-reviewed ECC/PQC optimization preprints (IACR ePrint / arXiv), Chrome 164 CA policy milestones (cutoff Mar 15, 2027), NSA `PP-26-4956` / CNSA 2.0 / NIST IR 8547 / IETF RFC 10024 / RFC 8784 / EIP-2537 updates.
   - Maintain strict epistemic separation (`VERIFIED_MATH`/`PEER_REVIEWED`, `OFFICIAL_POLICY`, `HYPOTHETICAL_STRESS_TEST`).

2. **Goal 2 — Automated 8-Pillar Verification & Health Check:**
   - Execute `PYTHONPATH=src python3 -m socrate_crypto.cli dress-rehearsal --include-live-local`.
   - Confirm `0` regressions across Python `unittest`, Rust `#![no_std]` `cargo test` + `sdk/rust_embed_example`, `5/5` constructive Lean 4.36.0 proofs (`0 warnings`, `0 sorryAx`, `0 Classical.choice`, `0 custom axioms`), and `SKILLS_LINT: PASS`.

3. **Goal 3 — Plan B General-Industry Patch Expansion & Hardening:**
   - Identify one concrete high-impact improvement across Workstreams B1–B5 (reverse proxies, Kubernetes, VPN/IPsec PSK/PPK, JWT/SSH/Cosign, BN254/STARK, secp256k1 custody, or Mini-CIRG SARIF/CBOM).
   - Implement cleanly with zero bloat and unit tests.

4. **Goal 4 — Independent Red-Team Loop & Permanent Regression Lock:**
   - Invoke `crypto-redteam-attacker` on any new/modified code or templates.
   - Remediate all confirmed findings (`0 CRITICAL / 0 HIGH` gate) and add permanent regression tests in `tests/test_socrate_crypto.py`.

5. **Goal 5 — Commit, Push & Refresh Fast-Restart Backup Archive:**
   - Commit verified improvements cleanly, push to `origin`, and run `bash scripts/backup_fast_restart.sh` to refresh `~/SocrateAI-Backups/latest-fast-restart.tar.gz` + SHA-256 sidecar.
