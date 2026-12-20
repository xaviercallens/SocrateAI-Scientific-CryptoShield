# Changelog

All notable changes to **SocrateAI-Scientific-CryptoShield** are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning for rule changes:

- **Minor (`vX.Y+1.0`)**: New detection rule, stricter severity/policy, or new CLI feature.
- **Patch (`vX.Y.Z+1`)**: False-positive fix, crash/portability fix, or finding-location correction.
- **Baseline Regeneration Notice**: Highlighted explicitly whenever finding locations or fingerprints change so `--baseline` users know to re-run `--write-baseline`.

---

## [Unreleased]

### Added
- **Hardware-Bounded Linux Max Quantum Sweep & Vector Curves (`pqc_linux_max_sweep.py`, `reports/pqc_linux_max_sweep.{json,md}`, `reports/pqc_keylength_qubits_curves.svg`):** Uses lazy optional `numpy` (`_optional.require_numpy`) to push full-statevector Grover live decryption from **`k = 2` up to `k = 22` bits** (`4,194,304` keys, `64 MB` RAM, **`9.14 s`**, **`1,304.2×` speedup**, `p = 1.00000`, OLS slope **`0.5067`**, `R² = 0.999875`) on a `2 vCPU / 8 GB` Linux VM. Pairs exact classical RAM-ceiling table (`8 GB` limit at `k = 29` `complex128` / `30` `float64`), extended toy RSA Shor period-finding (`4..12` bits, `N = 15..3599`, `13/13` broken), unified RSA/ECC/Symmetric/ML-KEM qubit projection matrix, and a pure-stdlib 4-panel SVG chart.
- **Empirical Encrypt → Quantum-Decrypt → Complexity → Increase-Key Loop (`pqc_complexity_loop.py`, `scripts/run_alice_bob_complexity_loop.py`, CLI `keylength-loop`, `reports/pqc_complexity_loop.{json,md}`, `reports/alice_bob_complexity_loop.{json,md}`):**
  - Fits empirical OLS log-log complexity exponents directly from live Grover runs (`k = 2..13` bits: `log₂(Q) = 0.5136·k - 0.525`, `R² = 0.99945` vs. classical `1.0000·k`, `57.69×` speedup at `13` bits) and Shor RSA qubit scaling (`qubits = 2.0000·n + 3.00`, `R² = 1.00000`).
  - Maps a 35-cell **2D Toy-LWE Noise × Dimension phase diagram** (`n = 2..6 × |e| ∈ {0,1,2,4,8,12,18}`, `q = 97`): `B=20` broken by Kannan LLL, `R=14` resisted with honest Regev bit decryption intact, `E=1` noise overflow (`n=4, |e|<=18`), showing transition `8→12` (`n=2`) tightening down to `2→4` (`n=6`).
  - Live **Alice & Bob Qiskit SDK** complexity loop (`2..6` bits on `EMU:40Q:LOGICAL_NOISELESS` / `LOGICAL_TARGET`, circuit depth, multi-qubit gates, runtime) + `EMU:6Q:PHYSICAL_CATS` `100 µs` phase-flip bias sweep (`nbar = 4, 6, 8, 12`, `0` remote QPU calls).
- **Step-by-Step Quantum Decryption Key-Length Resistance Sweep (`pqc_keylength_sweep.py`, `scripts/run_alice_bob_keylength_sweep.py`, CLI `keylength-sweep`, `reports/pqc_keylength_sweep.{json,md}`, `reports/alice_bob_keylength_sweep.{json,md}`):** Starting at **2-bit keys** and stepping upward `+1` bit at a time:
  - Live exact Grover statevector sweep (`2..12` bits, `11/11` broken live; `2`-bit broken in `1` query at `p=1.0000`, `12`-bit in `50` queries at `40.96×` speedup) + analytical extrapolation pinpointing **`256` bits** as the minimum `128`-bit ideal quantum-resistant symmetric/PPK floor.
  - Live exact Shor QFT RSA sweep (`4..8` bits, `N=15..143`, `8/8` decrypted `c → m` end-to-end) confirming no practical RSA modulus achieves post-quantum resistance.
  - Live Kannan LLL Toy LWE sweep (`n=2..6, q=97`): `|e|<=1` broken `5/5`, `|e|<=18` resisted `5/5`, paired with FIPS 203 `ML-KEM-512/768/1024` Core-SVP floors (`104.3 / 160.6 / 224.6` q-bits).
  - Live **Alice & Bob Qiskit SDK** Grover sweep (`2..6` bits on `EMU:40Q:LOGICAL_NOISELESS` & `LOGICAL_TARGET`, `1024` shots, `0` remote QPU calls, `2.86s`, `100%` plaintext recovery + decoy negative controls).
- **Phase 4d — Comment-Free, `rustc`-Verified 208-Candidate `jepa-SecLM` v3 & `HiveMind` Hand-Off (`jepa_seclm_v3.py`, `artifacts/jepa_seclm/pqc_rust_jepa_seclm_v3.*`, `docs/HIVEMIND_JEPA_SECLM_HANDOFF.md`):** Expanded untouched `v1` (`48`) and `v2` (`64`) into **52 strictly disjoint `#![no_std]` Rust tasks** (`26 train / 26 test`, **208 candidates: `104 pass / 104 fail`** across 8 families: `quantum_bounds`, `fips203`, `hybrid_kem`, `runux_kcore`, `ct_zeroize`, `pki_tls`, `oci_safety`, `policy_custody`). Verified fail-closed: **`zero_comments=true` (`0` hits)**, **`rustc 1.100.0` compiled `208/208`**, **`length_auroc=0.5458`**, **`max_test_train_jaccard=0.3902`**, SHA-256 seal `250bee6f38693e0bba38206cfed418417058e47475350cfb5d905df3f8361fa5`.
- **Phase 3 — Offline OCI/Docker Cert-Store Auditor & Automated Drift Issue Planner (`oci_cert_auditor.py`, `drift_issues.py`, `.github/workflows/cryptoshield-drift.yml`):**
  - `socrate-crypto oci-audit --image <tar|dir>`: Strictly offline, read-only, zero-execution auditor for Docker/Podman `manifest.json` and OCI `oci-layout` / `index.json` images (tar or directory). Applies OCI `.wh.<name>` and `.wh..wh..opq` layer whiteouts, rejects symlinks/hardlinks/devices/FIFOs/`..` traversal fail-closed, bounds per-entry & total scanned bytes, detects baked-in private keys (`sec-oci-private-key-in-layer`, `CRITICAL`, non-suppressible), inventories `.p12`/`.pfx`/`.jks`/`cacerts` keystores, and audits PEM + binary DER X.509 certificate chains via `rules.pki_x509.audit_pem_chain`.
  - `socrate-crypto drift-plan --drift <drift.json> [--existing <issues.json>]`: Idempotent GitHub Issue planner consuming `quick-protect --drift-out` JSON, deduplicating by fingerprint (`<!-- cryptoshield-fp:... -->`), embedding `rule_catalog.render_rule_explanation` remediation inline, and outputting deterministic `create` / `skip_existing` / `close_resolved` actions.
  - `.github/workflows/cryptoshield-drift.yml`: SHA-pinned weekly/manual workflow (`permissions: contents: read` at workflow level; `issues: write` scoped to the drift job; dry-run by default unless `open_issues=true`).
- **Live Alice & Bob SDK Quantum Decryption & PQC Encryption Tests (`scripts/run_alice_bob_pqc_tests.py`, `research/quantum_computing_refs/qrisp_shor_n15_a2.qasm`, `reports/alice_bob_sdk_pqc_tests.{json,md}`, `docs/ALICE_BOB_SDK_PQC_TESTS.md`):** Executed live on `qiskit 2.6.3` + `qiskit-alice-bob-provider 3.11.1` (`AliceBobLocalProvider`, CPU-only, `0` remote QPU calls): 13-qubit Qrisp Shor `N=15, a=2` breaks toy RSA (`[3,5]`, `c=13 -> m=7`) and 3-qubit Grover recovers symmetric key `'101'` (`p=0.9609` / `0.9395`) on `EMU:40Q:LOGICAL_NOISELESS` & `LOGICAL_TARGET`; `EMU:6Q:PHYSICAL_CATS` confirms bit-flip suppression (`0.007 -> 0.000` at `nbar=4 -> 12`); pure-`core` Rust `ML-KEM-768/1024` + `SecP384r1MLKEM1024 + PPK-256` passes `5/5` FIPS 202, `4/4` FIPS 203, `12/12` adversarial, Toy LWE, and PR #32 quantum suite gates.
- **Phase 4c — Unified Quantum Loop v2, Comment-Free `jepa-SecLM` v2 & Audited RustCrypto Template (`jepa_seclm_v2.py`, `Cargo.audited.toml.example`):** Unified PR #32's exact-statevector QFT/Grover/LLL-LWE/ISD/CNS suite into `scripts/run_pqc_quantum_loop.py` (`oss_pqc_quantum_loop/v2`), exported a comment-free (`comment_hits=0`), length-deconfounded (`length_auroc=0.5654`), `64`-candidate (`8 train / 8 test`) `jepa-SecLM` v2 shard (`artifacts/jepa_seclm/pqc_rust_jepa_seclm_v2.*`) alongside untouched `v1`, and added MIT/Apache-2.0 `patches/wave3/runux_kernel/Cargo.audited.toml.example` while keeping the default crate zero-dependency offline.
- **OSS Rust PQC Workflow, Full FIPS 203 Cross-Verifier & `HiveMind` `jepa-SecLM` Shard (`pqc_acvp_verifier.py`, `jepa_seclm_dataset.py`, `scripts/run_pqc_quantum_loop.py`, `.github/workflows/pqc-quantum-resistance-loop.yml`, `docs/IMPLEMENTATION_PLAN_OSS_RUST_PQC_JEPA_SECLM.md`):** Verified full `KeyGen`/`Encaps`/`Decaps`/implicit-rejection parity across `ML-KEM-768` & `ML-KEM-1024`, added Toy LWE vs. Shor structural check, automated weekly SHA-pinned read-only CI loop, and exported a SHA-256-sealed, length-deconfounded (`length_auroc=0.5573`), Jaccard-audited (`max=0.3046`) `48`-candidate `hivemind.jepa_x2.honest_auroc/1` shard (`artifacts/jepa_seclm/pqc_rust_jepa_seclm_v1.jsonl`) for `HiveMind` `jepa-SecLM` training.
- **Pure-`core` Post-Quantum Encryption in Rust + RunuX (`fips202.rs`, `mlkem_fips203.rs`, `pqc_envelope.rs`, `runux-pqc-probe`):** `#![no_std]`, zero-`alloc`, zero-`unsafe`, zero-dependency reference implementations of **NIST FIPS 202** (`SHA3-256/512`, `SHAKE128/256`), **NIST FIPS 203** (`ML-KEM-768` Cat 3, `ML-KEM-1024` Cat 5 with modulus check & IND-CCA2 implicit rejection), and an **RFC 10024 / NIST SP 800-227-style hybrid combiner + RFC 8784 PPK + Encrypt-then-MAC** envelope protected by RunuX `kcore::udp::checksum`, monotonic `ReplayWindow`, downgrade rejection, and `Drop` zeroization (`EXPERIMENTAL_REFERENCE_CRYPTO`).
- **Quantum Computing Resistance Test Loop (`qc_resistance_bench.py`, `research/quantum_computing_refs/qc_resistance_anchors.json`, `reports/pqc_qc_resistance_benchmark.json`, `docs/PQC_RUNUX_AND_QC_RESISTANCE.md`):** Anchored with SHA-256 provenance to `xaviercallens/SocrateAI-Scientific-QuantumComputing@6feeb17` (`cat_minimax` + Wave 18 Zeckendorf-Regev), verifying cross-language FIPS 202/203 parity, toy Shor (`N=35,77,143`), exact Grover `O(√N)` scaling, and 12 live adversarial checks against `runux-pqc-probe`.
- **RunuX `kcore` Rust Kernel Integration (`patches/wave3/runux_kernel/src/runux_kcore/`, `src/socrate_crypto/runux_kcore_bundle.py`, `docs/RUNUX_KERNEL_INTEGRATION.md`):** Vendored verbatim pure-`core`, zero-`alloc`, zero-`unsafe`, MIT-licensed primitives from [`xaviercallens/runux`](https://github.com/xaviercallens/runux) (`7e60f35`: `bitmap.rs`, `logring.rs`, `queue.rs`, `udp.rs`) with SHA-256 provenance (`UPSTREAM_PROVENANCE.json`), `deny.toml` license gate, `BoundedSlotPool`/`EspSaSlotTable`, `TelemetryRing<16384>`, `AuditEventQueue<256>`, RFC 1071 checksum-verified Ethernet/IPv4/UDP IKEv2 & QUIC frame guards, additive `/metrics` fields, and `GET /runux-status`.
- **Modular `socrate_crypto.rules` Package (Monolith Split Wave 1):** Extracted X.509 certificate & live TLS auditing (`rules/pki_x509.py`) and binary/ASN.1/PKCS#12/BIP-39 secret inspection (`rules/binary_secrets.py`) out of `tls_pki_auditor.py` (`-861` lines) with 100% backward-compatible re-exports and SHA-256 cache fingerprinting across the split modules.
- **Weekly OSS Precision & Speed Benchmark (`precision_benchmark.py`, `scripts/oss_precision_benchmark.py`, `.github/workflows/oss-precision-benchmark.yml`):** Curated 25-repository OSS benchmark corpus + offline labeled ground-truth precision/recall gate (`>= 98%` precision, `0` FPs).

### Fixed
- **JS/TS JSDoc Comment False Positives:** Enabled multiline `/* ... */` / `/** ... */` comment stripping on `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` files before active code rules while keeping runtime string literals and fail-closed `sec-*` secret checks intact.
- **`runux-crypto-fw` Hard `per_ip` Bound & Zero Release Warnings:** Enforced explicit `max_tracked_ips` upper bound inside `Metrics::try_acquire_ip` (sized from `--max-conns`) and gated test-only `Metrics::new()` under `#[cfg(test)]`.

---

## [2.25.1] — 2026-12-16

> **Baseline Regeneration Notice:** PR #13 changes certificate finding locations from `inline.pem[cert#N:...]` to the real source path (`pki/legacy.crt[cert#0:...]`, `k8s/tls.yaml:7#tls.crt[cert#0:...]`, `ks/store.p12#keystore[cert#0:...]`). Baselines written with `v2.25.0` that contain certificate findings will report those certificate findings as *new* once after upgrading. Regenerate your baseline with:
> ```bash
> socrate-crypto quick-protect --dir . --write-baseline .cryptoshield-baseline.json
> ```

### Added
- **PyPI Trusted Publishing & Signed Releases (`.github/workflows/release.yml`):** Tag-triggered (`v*.*.*`) workflow publishing wheels/sdists to PyPI via OIDC Trusted Publishing (zero API tokens), attaching GitHub Artifact Build Provenance attestations and the project's CycloneDX 1.6 SBOM + `SHA256SUMS.txt` to each GitHub Release.
- **Rule Explainability (`rule_catalog.py`):** Declarative `RuleRecord` catalog + `socrate-crypto explain <rule_id>` and `socrate-crypto quick-protect --explain <rule_id>` showing why a rule matches, how to fix it, known false-positive notes, and suppression syntax (including fail-closed `sec-*` non-suppressibility).
- **Commit-Speed Scanning (`--changed-since`, `--cache-dir`):**
  - `quick-protect --changed-since <git-ref>` scans only files added/modified since `<git-ref>` plus untracked files for fast pre-commit/PR checks (while CI on `main` runs full scans).
  - `quick-protect --cache-dir <dir>` enables deterministic per-file SHA-256 caching (strictly outside `target_dir`, invalidated automatically on rule or file changes).
- **Drift Export (`--drift-out`):** `quick-protect --baseline <file> --drift-out <file>` writes a structured per-new-finding drift report ready for automated issue creation when newly weak endpoints appear.
- **Modular Estate Coverage (`src/socrate_crypto/estate_mesh_db_rules.py`):**
  - `service-mesh-mtls-weak`: Istio `PeerAuthentication` (`PERMISSIVE` / `DISABLE`), `DestinationRule` (`tls.mode: DISABLE`), and Linkerd `all-unauthenticated` / `unauthenticated: {}`.
  - `database-server-tls-weak`: PostgreSQL `ssl = off` / `ssl_min_protocol_version` `< TLSv1.3` and MySQL/MariaDB `require_secure_transport = OFF` / legacy `tls_version`.
  - `cloud-kms-hsm-policy-weak`: Terraform & Pulumi Cloud KMS/HSM disabled rotation (`enable_key_rotation = false` / `enableKeyRotation: false`), wildcard `Principal: "*"` + `kms:*` policies, and Pulumi quantum-vulnerable RSA-2048/P-256 specs.
- **Governance & Documentation:** [`ROADMAP.md`](ROADMAP.md), one-page [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), [`.github/CODEOWNERS`](.github/CODEOWNERS), and SHA-pinned OpenSSF Scorecard workflow ([`.github/workflows/scorecard.yml`](.github/workflows/scorecard.yml)).

### Fixed
- **Certificate Source Locations (PR #13):** `quick-protect --dir`, `audit-pki --dir`, SARIF exports, and baseline fingerprints now report the actual certificate file, Kubernetes manifest line + key, or Java keystore path instead of `inline.pem`.
- **Main CI & Dependabot (PR #12):** Quoted `action.yml` line 36 (`security-events: write`) so Dependabot and GitHub Actions parse it cleanly; fixed shallow-clone `git bundle` exit `128` in `scripts/backup_fast_restart.sh`; pinned `elan-init.sh` to an immutable commit SHA.
- **False Positives & Dead Regex Branches (PR #12):** Added stdlib `ast`-based Python docstring masking (eliminating Flask `hashlib.sha1` docstring false positives while keeping raw secrets and runtime calls caught); fixed `crypto-weak-hash` regex boundary so `hashlib.new("sha1")` and `createHash("sha1")` match; deduplicated Apigee XML `<Algorithm>` findings; scoped Kong `anonymous:` with paired `acl` plugins (`MEDIUM` when unpaired); allowed Darwin root-owned `/tmp`/`/var`/`/etc` ancestor symlinks on macOS.

---

## [2.25.0] — 2026-12-15

See archived per-version notes in [`RELEASE_NOTES_v2.25.0.md`](RELEASE_NOTES_v2.25.0.md). Highlights:
- Unified independent validation fixes (PRs #1–#5), enterprise-estate coverage + K8s/OpenShift embedded certs + Java keystores (PRs #7, #9), Alice & Bob cat-qubit design watch (PR #8), small-team adoption kit (`--baseline`, `--sarif-out`, `action.yml`, `.pre-commit-hooks.yaml`, PR #10), CI SHA pinning & Dependabot (PR #11), Wave B5.4 (105 templates incl. Option B dual strongSwan 5.9/6.0), and one-command `socrate-crypto quick-protect`.

## [2.0.0] — 2026-12-09

- Initial turnkey release: zero-unsafe Rust edge shield (`runux-crypto-fw`), 10-scenario leak-resilience gate, 43-profile algorithm matcher, pinned ECDSA-P384 signed threat-intel feed, bilingual Web GUI, and 5 constructive Lean 4.36.0 proofs (`0 sorry`).
