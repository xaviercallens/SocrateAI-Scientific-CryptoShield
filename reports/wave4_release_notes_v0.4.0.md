# Release Notes — `v0.4.0-wave4` (Mini-CIRG Fail-Closed CI Gate, Constructive Lean 4 Soundness & Open-Source Embeddable CryptoShield SDK)

> **Note (December 2026 independent validation):** the reviews recorded here are internal reviews by the authors' AI agents (`.agents/agents/`); no external audit had been performed. "APPROVED" means the internal agents found no open issue, not an external sign-off. See [`independent_validation_2026-12.md`](independent_validation_2026-12.md) for the first external review and its findings.


**Release Date:** December 8, 2026  
**Tag:** `v0.4.0-wave4`  
**Red-Team Sign-Off:** **`APPROVED`** (3-loop internal AI-agent audit; 25/25 findings closed across Loops 1–2; 0 CRITICAL / 0 HIGH / 0 MEDIUM / 0 LOW remaining)

---

## Highlights

### 1. Mini-CIRG 4-Pillar Fail-Closed Cryptographic Defense Engine ([`src/socrate_crypto/mini_cirg.py`](../src/socrate_crypto/mini_cirg.py))
- **`GWAYA` Fail-Closed CI/CD Release Gate + OASIS SARIF 2.1.0 Exporter (`cli.py gwaya-gate`):**
  - Unified fail-closed scanning across TLS/SSH/VPN configs, Solidity/Rust BN254 contracts, auto-discovered X.509 `.pem`/`.crt`/`.cer` chains (Chrome 164 & NSA PP-26-4956), offline `secp256k1` custody manifests, optional Lean 4 zero-sorry verification, and optional Dudect constant-time timing traces.
  - Emits GitHub Code Scanning-ready **OASIS SARIF 2.1.0** (relative POSIX URIs, exact line numbers, max-severity rule escalation, deterministic `partialFingerprints`) and **CycloneDX 1.6 CBOM**.
- **`AutoevolveAI` Negative-Control Self-Verification Harness:**
  - Automatically injects 5 live synthetic vulnerability controls (P-256 CA, weak TLS 1.2 + P-256 + `ffdhe2048` config, BN254 `ecPairing`, RunuX wire downgrades, and a Dudect timing leak) before certifying any repo — failing closed if any detector is blinded or disabled.
- **`AMCP` Fleet Cryptographic Posture Scanner (`cli.py amcp-fleet`):**
  - Monotone fail-closed multi-repo/service aggregation with strict `base_dir` path-traversal containment and duplicate-target rejection.
- **`TNN-UniversModel` Timing & Live Telemetry Anomaly Pipeline (`cli.py analyze-telemetry`):**
  - Shift-then-scale Dudect Welch's $t$-test (`ePrint 2016/1123`, $|t| > 4.5$) immune to both `float64` overflow (`1e308`) and high-offset timestamp cancellation (`1e16 + delta`).
  - Dilution-resistant 8-D latent anomaly engine over `runux-crypto-fw` JSONL telemetry defeating single-bucket, multi-bucket split, and log-corruption attacks.

### 2. Constructive Lean 4.36.0 Proof #5 ([`lean/MiniCirgGateSoundness.lean`](../lean/MiniCirgGateSoundness.lean))
- **14 constructive theorems** (`0` warnings, `0` `sorryAx`, `0` `Classical.choice`, `0` custom axioms) proving fail-closed soundness on critical/high/negative-control/Lean/timing failures, fleet merge homomorphism, monoid laws, and Dudect Welch $|t| > 4.5$ symmetry with non-negative `Nat` variances.
- Repository now ships **5 constructive Lean 4 proofs** totaling **56 verified theorems**.

### 3. Open-Source Community Embeddability SDK & Live Showcase
- **60-Second Community Showcase:** [`examples/community_quickstart_demo.py`](../examples/community_quickstart_demo.py) — end-to-end breach detection → emergency patch → wire shield & anomaly verification.
- **Drop-In GitHub Actions SARIF Gate:** [`sdk/github-action/cryptoshield-gate-template.yml`](../sdk/github-action/cryptoshield-gate-template.yml) (tag or 40-char SHA pinned) + live repo CI [`.github/workflows/cryptoshield-ci.yml`](../.github/workflows/cryptoshield-ci.yml).
- **Zero-Unsafe Rust Crate Embedding Example:** [`sdk/rust_embed_example/`](../sdk/rust_embed_example/) (`cargo run` verified).
- **Zero-Termination Docker Sidecar:** [`sdk/docker/Dockerfile.runux-crypto-fw`](../sdk/docker/Dockerfile.runux-crypto-fw) + [`sdk/docker/docker-compose.quickstart.yml`](../sdk/docker/docker-compose.quickstart.yml) (DNS `ToSocketAddrs` support, `extra_hosts`, `HEALTHCHECK`, `.dockerignore`, non-root `65532:65532`, `read_only`, `cap_drop: ALL`).

### 4. Verification Totals
- **38/38** Python unit & red-team regression tests (`-W error::SyntaxWarning`)
- **10/10** defensive attack simulations (`attack-sim`)
- **6/6** Rust zero-unsafe `#![no_std]` & daemon unit tests + `sdk/rust_embed_example` PASS
- **5/5** constructive Lean 4.36.0 proofs (`0` warnings, `0` `sorryAx`, `0` `Classical.choice`, `0` custom axioms)
- **19/19** live GCP `e2-micro` Spot VM WAN integration & adversarial attack scenarios (`1.12 MB` RSS, `systemd 1.2 OK`) (one-off run with `require_hybrid_pqc=false` and `strict_client_groups=false`, not the later v2 defaults)
- **`SKILLS_LINT: PASS`** (`skills=4, selftests=4, errors=0, warnings=0`)
