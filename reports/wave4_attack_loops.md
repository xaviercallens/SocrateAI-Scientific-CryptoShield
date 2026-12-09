# Wave 4 Red-Team Attack Loops Report (`v0.4.0-wave4`)

> **Note (December 2026 independent validation):** the reviews recorded here are internal reviews by the authors' AI agents (`.agents/agents/`); no external audit had been performed. "APPROVED" means the internal agents found no open issue, not an external sign-off. See [`independent_validation_2026-12.md`](independent_validation_2026-12.md) for the first external review and its findings.


**Date:** December 8, 2026  
**Internal Auditor (authors' AI agent):** `Wave 4 Red-Team Auditor` (`crypto-redteam-attacker`, Trail of Bits constant-time/zeroize/Lean-axiom + adversarial boundary testing)  
**Scope:** `lean/MiniCirgGateSoundness.lean`, `src/socrate_crypto/mini_cirg.py`, `src/socrate_crypto/attack_sim.py` (Attacks 9–10), `src/socrate_crypto/cli.py`, `src/socrate_crypto/{tls_pki_auditor,bn254_migration,runux_policy}.py`, `.github/workflows/cryptoshield-ci.yml`, `sdk/**`, `examples/community_quickstart_demo.py`, `tests/test_socrate_crypto.py`  
**Final Verdict:** **`APPROVED` (0 CRITICAL, 0 HIGH, 0 MEDIUM, 0 LOW residual findings)**

---

## Severity Convergence Across 3 Internal Loops

| Severity | Loop 1 | Loop 2 | Loop 3 (Final) | Status |
| :--- | :---: | :---: | :---: | :--- |
| **CRITICAL** | 3 (`W4-L1-C1..C3`) | 1 (`W4-L2-C1`) | **0** | All 4 closed & regression-locked |
| **HIGH** | 5 (`W4-L1-H1..H5`) | 5 (`W4-L2-H1..H5`) | **0** | All 10 closed & regression-locked |
| **MEDIUM** | 5 (`W4-L1-M1..M5`) | 4 (`W4-L2-M1..M4`) | **0** | All 9 closed & regression-locked |
| **LOW** | 2 (`W4-L1-L1..L2`) | 0 | **0** | All 2 closed & regression-locked |
| **Total** | **15** | **10** | **0** | **25/25 CLOSED — `APPROVED`** |

---

## Loop 1 Findings (15 Findings — All Closed & Verified in Loop 2)

| ID | Severity | Finding | Remediation |
| :--- | :---: | :--- | :--- |
| `W4-L1-C1` | CRITICAL | SARIF exporter dropped `location` (`sub/file:line`), `summary`/`remediation`, and custody fields (`script_or_account_type`/`rule_id`) | Parsed `location` into relative POSIX URI + `startLine >= 1`, escalated rule severity to max seen, added `partialFingerprints`, preserved all custody fields |
| `W4-L1-C2` | CRITICAL | `gwaya-gate --dir .` skipped `.pem`/`.crt`/`.cer` CAs and returned `PASS` on empty directories | Auto-discovered X.509 PEMs inside `target_dir` and failed closed (`minicirg-no-scannable-artifacts`) when 0 artifacts scanned |
| `W4-L1-C3` | CRITICAL | `docker-compose.quickstart.yml` passed `host.docker.internal:9443`, rejected by `SocketAddr::parse` (`exit 2`) | Added `ToSocketAddrs` DNS resolution in `runux_crypto_fw.rs`, added `extra_hosts` in Compose, `.dockerignore`, and `HEALTHCHECK` |
| `W4-L1-H1` | HIGH | Dudect Welch's $t$-test overflowed to `NaN` on `[1e308]`/`[1e200]` and accepted bools/strings/negatives | Strict finite non-negative non-bool validation + scale-invariant normalization + `max(999.0, 10*threshold)` sentinel |
| `W4-L1-H2` | HIGH | Telemetry anomaly detector vulnerable to `ALLOW` dilution, 1-line malformed suppression, bogus-verdict denominator inflation, and unmapped drop reasons | Mapped all `runux-crypto-fw` drop reasons, excluded bogus verdicts from `total_events`, added `z_malformed` + dilution-resistant absolute burst thresholds |
| `W4-L1-H3` | HIGH | Unpinned `git clone` in GitHub Action template, unguarded SARIF upload, missing Lean 4 CI step | Pinned `CRYPTOSHIELD_REF`, pinned `numpy>=1.26,<3.0`, guarded SARIF upload with `hashFiles`, added Lean 4 v4.36.0 verification to CI |
| `W4-L1-H4` | HIGH | AMCP fleet scanner crashed on non-string `dir`, lacked `base_dir` traversal containment, allowed duplicate names | Moved path resolution inside `try:`, enforced strict `base_dir` containment, rejected duplicate target names fail-closed |
| `W4-L1-H5` | HIGH | `AutoevolveAI` Control 2 had commented `# ffdhe2048` and weak `any(...)` check | Added `ffdhe2048` to `crypto-deprecated-dh-ike`, used active directives, asserted ALL 3 rule IDs fire |
| `W4-L1-M1..M5` | MEDIUM | Lean `varA/varB : Int` allowed negative variances; Python gate lacked `lean_dir`/`timing_traces`; CLI tracebacks; custody-only CBOM skipped; symlink escape | Changed `varA varB : Nat` in Lean; wired `lean_dir` & `timing_traces` into `run_gwaya_ci_gate`; added CLI JSON errors, custody CBOM, `.dockerignore`, symlink containment |
| `W4-L1-L1..L2` | LOW | Premature README approval claim & AMCP custody field drop | Fixed honestly in `README.md` and `scan_amcp_fleet` |

---

## Loop 2 Findings (10 Findings — All Closed & Verified in Loop 3)

| ID | Severity | Finding | Remediation |
| :--- | :---: | :--- | :--- |
| `W4-L2-C1` | CRITICAL | `test_defensive_attack_simulations_and_patch_defenses` still asserted `len == 8` after Wave 4 added Attacks 9–10 | Updated assertion to `10`; full suite passes `38/38 OK` |
| `W4-L2-H1` | HIGH | `_verify_lean_dir_zero_sorry` allowed custom `axiom cheat : False` & skipped nested subdirs | Switched to `rglob("*.lean")` with symlink containment, stripped Lean comments to reject custom `axiom `, enforced strict `{"propext", "Quot.sound"}` allowlist |
| `W4-L2-H2` | HIGH | `path.parts` matched ancestor directories named `target`/`.venv` above `target_dir`, skipping PEMs/configs | Changed to `path.relative_to(target_dir).parts` across `mini_cirg.py`, `tls_pki_auditor.py`, and `bn254_migration.py` |
| `W4-L2-H3` | HIGH | Circular symlinks raised unhandled `RuntimeError` from `path.resolve()` | Caught `(ValueError, OSError, RuntimeError)` in all three directory scanners |
| `W4-L2-H4` | HIGH | High-offset timestamps (`[1e16]` vs `[1e16+2.0]`) produced false-negative `PASS_CONSTANT_TIME` | Applied shift-then-scale normalization (`da = arr_a - min`, `scale = max`) preserving precision on `1e16+delta` AND overflow safety on `1e308` |
| `W4-L2-H5` | HIGH | Multi-bucket split dilution (36 drops across 4 buckets + 10k `ALLOW`) stayed `ELEVATED` | Added aggregate `dropped >= 15 -> CRITICAL_ATTACK` guard & `z_unclass` feature |
| `W4-L2-M1` | MEDIUM | Custody CBOM lacked `serialNumber`, `metadata.timestamp`, and miscounted `exposed_accounts` | Added `urn:uuid:...`, UTC ISO timestamp, and accurate `pubkey_exposed_on_chain` sum |
| `W4-L2-M2` | MEDIUM | Corrupt explicit `--pem` crashed `cli.py` with `subprocess.CalledProcessError` traceback | Fail-closed `pem-parse-error-fail-closed` finding (`exit 1`, clean JSON) + caught `CalledProcessError`/`RuntimeError` in `cli.py` |
| `W4-L2-M3` | MEDIUM | `git clone --branch` fails on 40-char commit SHAs | Switched template to `git init` + `git fetch --depth 1` + `git checkout --detach FETCH_HEAD` |
| `W4-L2-M4` | MEDIUM | Windows backslashes in SARIF `location` not normalized to POSIX `/` | Normalized `\\` → `/` in `_normalize_sarif_uri_and_line` |

---

## Loop 3 Verification Gate
- **Python Suite:** `38/38 OK` (`-W error::SyntaxWarning`).
- **Rust Suite:** `6/6 OK` (`#![no_std]` lib + `runux-crypto-fw` daemon) + `sdk/rust_embed_example`: `PASS`.
- **Lean 4.36.0:** `5/5` constructive proofs (`0` warnings, `0` `sorryAx`, `0` `Classical.choice`, `0` custom axioms).
- **Skill Portability Lint:** `SKILLS_LINT: PASS (skills=4, selftests=4, errors=0, warnings=0)`.
- **Community Quickstart Showcase:** `COMMUNITY QUICKSTART DEMO: PASS`.
