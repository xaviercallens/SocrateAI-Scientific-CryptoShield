---
description: Hourly User Return-of-Experience (REX) & Plan B Emergency Cryptographic Improvement Loop (1h cadence, Red-Team gated, auto-merged to main)
---

# Hourly User Return-of-Experience (REX) & Plan B Improvement Loop

Runs every **1 hour** (`0 * * * *`) on the SocrateAI CryptoShield repository root to continuously improve SocrateAI CryptoShield from real user Return of Experience (`reports/user_rex_backlog.json`, `COMMUNITY_TELEMETRY`) AND rotate through Plan B Emergency Cryptographic Patch Waves (`B5 -> B6 -> B1 -> B2 -> B3 -> B4`).

## Mandatory Safety & Concurrency Guardrails
1. **Clean Working Tree Check:** Run `git status --porcelain` first. If uncommitted edits from another session exist, defer cleanly without touching working files.
2. **Epistemic Separation:** Keep `COMMUNITY_TELEMETRY` (User REX), `VERIFIED_MATH`/`PEER_REVIEWED`, `OFFICIAL_POLICY`, and `HYPOTHETICAL_STRESS_TEST` strictly separated.
3. **Zero-PII & Secret Hygiene:** Reject any REX input containing emails, IPs, private keys, tokens, or personal host paths. Never allow `.cryptoshieldignore` or inline suppressions to hide secret/key-leak findings.
4. **GCP Spot VM Cost Guardrail:** Whenever the authorized Spot VM (`runux-crypto-fw-vm`, `us-central1-a`) is started for benchmarks, ALWAYS stop it via `trap` / `gcloud compute instances stop` afterward (keep monthly spend ~\$2/mo).

## Hourly Execution Protocol
1. **Triage Top User REX / Next Wave:**
   ```bash
   PYTHONPATH=src python3 -m socrate_crypto.cli rex --triage --backlog reports/user_rex_backlog.json
   ```
   Select the #1 priority-ranked `OPEN` REX item (e.g., `REX-003` Wave B5 custody, `REX-004` Postgres/Redis/Kafka TLS 1.3 templates, `REX-005` `socrate-crypto doctor`, or newly submitted user feedback). If zero `OPEN` REX items remain, advance the next Plan B rotation wave (`B5 -> B6 -> B1..B4`).
2. **Create Dedicated Hourly Branch from `main`:**
   `git checkout -b wave/hourly-rex-<id-or-wave>-<YYYYMMDD-HH>`
3. **Implement Focused Improvement + Regression Tests:**
   - Deliver one focused, production-hardened improvement solving the triaged REX item or Plan B wave.
   - Add positive, negative, and adversarial unit tests in `tests/test_socrate_crypto.py`.
   - Mark the closed REX item `RESOLVED` via `socrate-crypto rex --resolve <REX-ID> --resolution-note "..." --release-tag <tag>`.
4. **Independent Red-Team Audit (`crypto-redteam-attacker`):**
   - Launch `crypto-redteam-attacker` on the branch diff and close EVERY `CRITICAL`, `HIGH`, and `MEDIUM` finding until explicit **`APPROVED`** verdict.
5. **Full Verification Gates (+ Spot VM Benchmark & PDF when firewall/Plan-B templates change):**
   - Full Python suite (`PYTHONPATH=src python3 -W error::SyntaxWarning -m unittest discover -s tests -v`)
   - Rust `#![no_std]` (`cargo test --manifest-path patches/wave3/runux_kernel/Cargo.toml`)
   - Lean 4.36.0 (`5/5` modules, `0` sorry, `0` custom axioms)
   - `socrate-crypto leak-audit --strict` (`10/10` scenarios) + `threat-feed --verify --require-signed` + `SKILLS_LINT`
   - When firewall/Plan-B/benchmark code changes, run `scripts/benchmark_wave_spot_vm.py` on live GCP Spot VM (`runux-crypto-fw-vm`, stopping VM afterward) and emit a verified Cryptographic PDF via `scripts/generate_crypto_wave_pdf.py`.
6. **Commit, Push, Merge to `main`, Tag & Backup:**
   - Commit cleanly on the hourly branch and `git push -u origin <branch>`.
   - If `gh auth status` succeeds -> `gh pr create` + `gh pr merge --merge`; else `git checkout main && git merge --no-ff <branch>`.
   - Tag release, `git push origin main <tag>`, refresh `RELEASE_TAG=<tag> bash scripts/backup_fast_restart.sh`, and emit the concise hourly scorecard.
