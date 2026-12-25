# SocrateAI CryptoShield — Post-v2.25.0 Roadmap & Improvement Plan

This roadmap incorporates the first independent validation ([`reports/independent_validation_2026-12.md`](reports/independent_validation_2026-12.md)) and user adoption feedback after `v2.25.0`. Every item is ordered by real-world adoption leverage: **installability → precision/trust → speed → modularity → estate coverage → contributor growth**.

---

## Release Train & Semantic Versioning Policy

CryptoShield uses a single [`CHANGELOG.md`](CHANGELOG.md) and **Semantic Versioning for rule changes**:
- **Patch (`vX.Y.Z+1`)**: False-positive fixes, crash fixes, packaging/CI fixes, and location-format corrections.
- **Minor (`vX.Y+1.0`)**: New detection rules, stricter severity/thresholds, new CLI flags, or new estate coverage families.
- **Major (`vX+1.0.0`)**: Breaking CLI flag removals or incompatible report/CBOM schema changes.
- **Baseline Regeneration Notice**: Any release that changes finding locations or fingerprint tokens includes an explicit `Baseline Regeneration Notice` in [`CHANGELOG.md`](CHANGELOG.md) so teams using `--baseline` know when to run `socrate-crypto quick-protect --write-baseline`.

---

## Phased Delivery Plan

### Phase 1 — `v2.25.1` (Shipped in Current Loop)
*Goal: Make `pip install socrate-crypto` real, close PR #13 cert-location usability, eliminate adoption friction, and ship initial speed + governance + mesh/DB/KMS foundations.*

| Direction | Deliverable | Status |
| :--- | :--- | :---: |
| **1. Real Install & Provenance** | Integrate PR #13 (certificate findings report actual source file / K8s manifest line / keystore instead of `inline.pem`), bump to `v2.25.1`, add tag-triggered [`.github/workflows/release.yml`](.github/workflows/release.yml) with **PyPI Trusted Publishing** (OIDC, zero API token), GitHub **build provenance attestations**, and project **CycloneDX 1.6 SBOM** attached to every GitHub Release. | Shipped |
| **2. Precision & Rule Explainability** | Add declarative [`rule_catalog.py`](src/socrate_crypto/rule_catalog.py) + `socrate-crypto explain <rule>` and `socrate-crypto quick-protect --explain <rule>` showing trigger rationale, remediation, false-positive notes, and suppression syntax. | Shipped |
| **3. Commit-Speed Scanning** | Add `--changed-since <ref>` (git diff + untracked files) for sub-second pre-commit/PR runs and deterministic SHA-256 per-file caching (`--cache-dir <dir>`), keeping full scans for CI on `main`. | Shipped |
| **4. Modular Architecture Seed** | Extract new estate coverage into standalone module [`estate_mesh_db_rules.py`](src/socrate_crypto/estate_mesh_db_rules.py) + [`test_validation_mesh_db_kms_rules.py`](tests/test_validation_mesh_db_kms_rules.py) with declarative `RuleRecord` entries as the blueprint for splitting `tls_pki_auditor.py`. | Shipped |
| **5. Boring Release Train** | Introduce single [`CHANGELOG.md`](CHANGELOG.md) with SemVer rule policy and explicit `v2.25.1` baseline-regeneration notice for PR #13. | Shipped |
| **6. Contributor & Supply-Chain Hygiene** | Add [`.github/CODEOWNERS`](.github/CODEOWNERS), SHA-pinned [`.github/workflows/scorecard.yml`](.github/workflows/scorecard.yml) (OpenSSF Scorecard), and 10 curated `good first issue` blueprints below. | Shipped |
| **7. Next Estate Coverage & Drift** | Ship **Service-Mesh mTLS** (Istio `PeerAuthentication`/`DestinationRule`, Linkerd `Server`/`AuthorizationPolicy`), **Database Server TLS** (PostgreSQL `ssl`/`ssl_min_protocol_version`, MySQL/MariaDB `require_secure_transport`/`tls_version`), **Cloud KMS/HSM policies** (Terraform + Pulumi), and **`--drift-out`** per-new-finding drift export against `--baseline`. | Shipped |
| **8. One-Page Threat Model** | Add [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) linked from [`README.md`](README.md) and [`SECURITY.md`](SECURITY.md). | Shipped |

### Phase 2 — `v2.26.0` (Precision Benchmark + Monolith Split Wave 1)
*Goal: Publish empirical rule precision across real OSS repos and break up the `tls_pki_auditor.py` monolith.*

1. **Weekly OSS Precision Harness (Direction 2):**
   - Scheduled GitHub Action running `quick-protect` weekly across 20–30 popular OSS repos (Flask, Django, Requests, FastAPI, SQLAlchemy, Kubernetes manifests, ingress-nginx, cert-manager, Bitnami Helm charts, Envoy, Caddy).
   - Publish per-rule precision tables (`TP / (TP + FP)`) in `reports/oss_precision_benchmark.md`.
   - Convert every confirmed false positive into a minimal regression fixture (following PR #12's Python docstring model) and target `< 2%` FP rate on all `HIGH`/`CRITICAL` rules.
2. **Split `tls_pki_auditor.py` (~14.4k lines) into Rule-Family Modules (Direction 4):**
   - `rules/tls_proxies.py` (Nginx, Caddy, HAProxy, Envoy, Traefik, Apache)
   - `rules/jvm_dotnet.py` (JCA, JDK `java.security`, ASP.NET, .NET TLS)
   - `rules/gateways_auth.py` (Apigee, Azure APIM, Kong, JWT, OIDC/SAML)
   - `rules/payments_hsm.py` (PCI PIN, TDEA, TR-31, PKCS#11, Cloud KMS/HSM)
   - `rules/k8s_mesh_db.py` (K8s manifests, OpenShift Routes, Istio/Linkerd, PostgreSQL/MySQL)
   - `rules/pki_keystores.py` (PEM/DER/PKCS#12/JKS/K8s base64 cert extraction & X.509 checks)
   - Split `tests/test_socrate_crypto.py` (~15.7k lines) into per-family test modules matching `rules/*`.
   - Every rule registers a declarative `RuleRecord` (`id`, `family`, `severity`, `file_types`, `fixture`, `reference`) so contributors can add a rule in < 50 lines without reading the engine.

### Phase 3 — `v2.27.0` (Container Cert Stores + Automated Drift Issue Opener)
*Goal: Close the remaining enterprise infrastructure blind spots.*

1. **Container Image Certificate Store Auditing (Direction 7 — Shipped):**
   - Offline OCI image tar / `skopeo` / `docker save` layer scanner (`src/socrate_crypto/oci_cert_auditor.py`, CLI `socrate-crypto oci-audit --image <tar|dir>`) reading `/etc/ssl/certs`, `/etc/pki/ca-trust`, JVM `cacerts`, and app-bundled `.p12`/`.jks`/`.pem`/`.der`/`.key` files across ordered layers with whiteout support and zero image execution.
2. **Automated Drift Mode GitHub Action (Direction 7 — Shipped):**
   - `src/socrate_crypto/drift_issues.py` (`socrate-crypto drift-plan`) + SHA-pinned [`.github/workflows/cryptoshield-drift.yml`](.github/workflows/cryptoshield-drift.yml) consuming `quick-protect --baseline .cryptoshield-baseline.json --drift-out drift.json` to deduplicate by fingerprint and plan/open **one GitHub Issue per newly weak endpoint or secret regression** (with `explain` remediation inline, dry-run by default).
3. **PyPI Trusted Publisher Activation (One-Time Maintainer Step):**
   - Register `xaviercallens/SocrateAI-Scientific-CryptoShield` + `.github/workflows/release.yml` + environment `pypi` on [pypi.org/manage/account/publishing](https://pypi.org/manage/account/publishing/), then push tag `v2.25.1` to publish the first signed wheel + provenance + SBOM automatically.
   - Enable branch protection on `main` requiring 1 reviewer (`.github/CODEOWNERS`) and passing `cryptoshield-verify` + `py-compat` checks.

### Phase 4 — `v2.28.0` (Standardized PQC Encryption in Rust + RunuX & Quantum Resistance Loop)
*Goal: Provide a pure-`core`, zero-`unsafe` `#![no_std]` post-quantum encryption layer integrated with RunuX and continuously stress-tested against `SocrateAI-Scientific-QuantumComputing`.*

1. **RunuX `kcore` Kernel Foundation (PR #30 — Integrated):**
   - Pure-`core`, MIT-licensed `bitmap.rs`, `logring.rs`, `queue.rs`, `udp.rs` vendored bit-for-bit from `xaviercallens/runux@7e60f35` with SHA-256 provenance (`UPSTREAM_PROVENANCE.json`), `deny.toml` license gate, bounded `TelemetryRing<16384>`, `AuditEventQueue<256>`, hard `max_tracked_ips` cap, and `GET /runux-status`.
2. **Standardized Pure-`core` Post-Quantum Encryption (`patches/wave3/runux_kernel/src/`):**
   - **`fips202.rs`**: `#![no_std]`, zero-`alloc`, zero-`unsafe` `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256` (`Keccak-f[1600]`), bit-for-bit verified against NIST FIPS 202 KATs (`hashlib`).
   - **`mlkem_fips203.rs`**: Pure-`core` reference **FIPS 203 `ML-KEM-768` (NIST Category 3) and `ML-KEM-1024` (NIST Category 5)** with NTT/invNTT, `Compress_d`/`Decompress_d`, `SampleNTT`, `SamplePolyCBD`, IND-CCA2 implicit rejection `J(z || c)`, and `AtomicU8 SeqCst` Drop zeroization.
   - **`pqc_envelope.rs`**: Standardized **RFC 10024 / NIST SP 800-227 Hybrid KEM Combiner** (`SecP384r1MLKEM1024`, `X25519MLKEM768`, `ML-KEM-1024+PPK256`, `ML-KEM-768+PPK256`) + `SHAKE256` stream & keyed `SHA3-256` Encrypt-then-MAC (`ct_eq` verified), RunuX `kcore::udp::checksum` frame integrity, monotonic nonce anti-replay, downgrade rejection, and `Drop` zeroization.
   - **Honest labeling**: Marked `EXPERIMENTAL_REFERENCE_CRYPTO` until independently audited for micro-architectural side channels / FIPS 140-3; regulated production deployments pair with OpenSSL 3.5+, liboqs, BoringSSL, or RustCrypto `ml-kem` + `aes-gcm-siv`.
3. **Continuous Quantum Resistance Testing Loop (`src/socrate_crypto/qc_resistance_bench.py`):**
   - Anchored with SHA-256 provenance to [`xaviercallens/SocrateAI-Scientific-QuantumComputing@6feeb17`](https://github.com/xaviercallens/SocrateAI-Scientific-QuantumComputing) (`cat_minimax` Alice & Bob 2026 physical-qubit estimates for `RSA-2048` / `ECDLP-256` + Wave 18 Zeckendorf-Regev `6.9689×` logical-qubit reduction & `3/3` subset-consensus LLL recovery at `25%` corrupt shots).
   - Executable resistance battery verifying: (a) classical RSA/ECC vulnerability on toy instances (`N=35, 77, 143`), (b) Grover `O(√N)` scaling vs `2^128` effective floor on `AES-256` / `RFC 8784 PPK-256` / `SHA3-256`, (c) Core-SVP lattice margins for `ML-KEM-768/1024`, and (d) live adversarial tamper/downgrade/implicit-rejection tests against the compiled `runux-pqc-probe` Rust binary.
4. **Next Iteration (Phase 4b/4c/4d — Implemented, see [`docs/IMPLEMENTATION_PLAN_OSS_RUST_PQC_JEPA_SECLM.md`](docs/IMPLEMENTATION_PLAN_OSS_RUST_PQC_JEPA_SECLM.md) & [`docs/HIVEMIND_JEPA_SECLM_HANDOFF.md`](docs/HIVEMIND_JEPA_SECLM_HANDOFF.md)):**
   - **Shipped:** Full cross-language FIPS 203 `ML-KEM-768` & `ML-KEM-1024` KAT parity (`pqc_acvp_verifier.py`), Toy LWE structural check, free OSS GitHub Actions workflow ([`.github/workflows/pqc-quantum-resistance-loop.yml`](.github/workflows/pqc-quantum-resistance-loop.yml)), audited RustCrypto template (`Cargo.audited.toml.example`), Alice & Bob Qiskit SDK live tests (`reports/alice_bob_sdk_pqc_tests.json`), and SHA-256-sealed `jepa-SecLM` **`v1` (`48`) / `v2` (`64`, comment-free) / `v3` (`208` candidates, comment-free, `208/208` `rustc`-compiled, `length_auroc=0.5458`, `max_jaccard=0.3902`)** shards for **`xaviercallens/HiveMind`**.
   - **Next (Phase 4e):** Official NIST ACVP JSON vector drop-in, `HiveMind` GPU `ker(V_0)` `SIGReg` / `DAPO` training run consuming `pqc_rust_jepa_seclm_v3.jsonl`, and continued `tls_pki_auditor.py` monolith split waves.

### Phase 5 — `v2.29.0` (Dec 2026 AI-Math Evolution, Comparator-Grade Proofs, Multi-Silicon CT & Crypto-Agility)
*Goal: Respond rigorously to the December 2026 wave of AI-assisted mathematical results (`OpenAI BSD / Arithmetic Tensor Geometry + MIT Lean Comparator`, `Anthropic 222 crypto-notes + formal-math/lattices`, `Symbolic Software Verification Facade audit`, `UWaterloo Rubinstein report`, and coordinated `DoW/NSA/CISA`, `NIST`, `ANSSI`, `BSI` advisories) without hype, panic rotations, or verification theatre.*
*Detailed engineering blueprint: [`docs/IMPLEMENTATION_PLAN_DEC2026_AI_MATH_EVOLUTION.md`](docs/IMPLEMENTATION_PLAN_DEC2026_AI_MATH_EVOLUTION.md).*

| Wave / PR | Scope & Deliverables | Epistemic Discipline | Status |
| :--- | :--- | :--- | :---: |
| **Foundation (PR #53)** | 21 primary Dec 2026 sources + compiled receipts (`formal-math/lattices` $n \ge 2^{29}/2^{30}$, `000090`, `000003 fastpq` FIPS 203 interop), isolated `evaluate_subexponential_ecdlp_sensitivity()`, P3/P5/P6 fixes, and 4 CI gates (`.github/workflows/cryptoshield-ct-lean-mutate.yml`: ELF CT `0` float/`0` mem-`cmov`, Lean 4 `#print axioms` on `v4.34.1` & `v4.36.0`, RunuX `check`/`guard` mutation `32/33 + 1 equivalent`, opt-in MIT/CC0 interop). | `VERIFIED_MATH` / `OFFICIAL_POLICY` / `HYPOTHETICAL_STRESS_TEST` strictly separated; legacy `EXTERNAL_CLAIM_UNVERIFIED` intact. | Open (CI 15/15 PASS) |
| **Foundation (PR #54)** | Anti-*Verification Facade* hardening: `mini_cirg.py` silicon-dependent CT caveat (`Apple M1/M2/M3 GoFetch DMP` under DIT, `AMD Zen 5 Hertzbleed DVFS`, `cross_silicon_proven: false`) & Lean proof scope caveat, 1-page [`docs/SOUNDNESS_SCOPE.md`](docs/SOUNDNESS_SCOPE.md), Crucible-inspired FIPS 203 ML-KEM-768/1024 edge-case Rust tests, and `jepa_seclm_v3.py` anti-LLM-as-Judge provenance guard + de-anonymization canary (Note `000090` defense). | Zero overlap with PR #53; `candidate_set_sha256` preserved bit-for-bit. | Open (CI 6/6 PASS) |
| **Phase 5A — PR A (`P0`)** | **Structured AI-Math Signal Taxonomy & Crossover Calculator:** add `OPENAI-BSD-RANK-2026-12-19`, `OPENAI-ATG-2026-12-11`, and `OPENAI-TATE-SHAFAREVICH-2026-12-19` to `epistemic.py` & `ai_math_risk.py` with 4-axis metadata (`direct_break_risk = 0.0` for BSD/RH, `transferable_method_watch`, `verification_stage`, `concrete_parameter_threshold`); add automatic asymptotic-vs-Pollard-$\rho$/Core-SVP crossover calculator in `classical_models.py`. | Strictly isolated from `risk_engine.assess_curve()` composite scores (M4 invariant). | Planned |
| **Phase 5B — PR B (`P1`)** | **Comparator-Grade Lean 4 & Supply-Chain Audit:** split `lean/` into minimal human-auditable `lean/specs/` vs `lean/proofs/` with automated statement-drift & concrete-non-vacuity CI checks (anti-Notes `000005`/`000006`/`000007`), plus `ai-crypto-unverified-badge` rule flagging experimental AI-generated crypto crates/deps lacking ACVP/FIPS 140-3 or hardware CT audits. | `VERIFIED_MATH` (zero `sorryAx`, zero `Classical.choice`, concrete NIST/CNSA bounds). | Planned |
| **Phase 5C — PR C (`P1`)** | **Multi-ISA / Multi-Opt-Level Binary CT & Native Rust `dudect`:** extend ELF CT gate to `aarch64` + `-C opt-level=2/3/s` (`llvm-objdump`), add native `--release` Rust `dudect` harness on `mlkem768::decaps_internal` / `ct_eq` / `chacha20_poly1305` with CPU-attestation receipts, and add an Apple Silicon ML-KEM DMP advisory rule in `audit-pki` / `quick-protect`. | Empirical timing scoped strictly per measured CPU (`cross_silicon_proven: false`). | Planned |
| **Phase 5D — PR D (`P2`)** | **Multi-Family PQC Resilience, Break-Glass Drill & `jepa-SecLM` v4:** add "High-Resilience Multi-Family" profile (`ML-KEM + HQC` SP 800-227 / `RFC 8784 PPK-256` + `SLH-DSA/LMS` hash-only signatures + `BN254 → STARK` zero-ECC ZK path), `socrate-crypto drill --scenario ecdlp-break` CBOM emergency-rotation planner, signed threat feed v2 schema (`action_required` enum), and `jepa-SecLM` v4 shard targeting Dec 2026 implementation failure modes. | Signed v1 feed preserved untouched; v2 feed requires maintainer offline signing key. | Planned |

---

## 10 Curated `good first issue` Blueprints (Direction 6)

Ready to be opened and labeled `good first issue` to grow external contributors:

1. **Config Rule — Redis TLS:** Flag `tls-protocols` containing `TLSv1`/`TLSv1.1` and `tls-auth-clients no` in `redis.conf` with hardened twin fixture.
2. **Config Rule — MongoDB `mongod.conf`:** Flag `net.tls.mode: disabled|allowTLS` and `allowConnectionsWithoutCertificates: true` with hardened twin.
3. **Config Rule — Traefik Dynamic YAML:** Flag `tls.options.*.minVersion: VersionTLS10|VersionTLS11` and weak cipher suites.
4. **Config Rule — RabbitMQ `rabbitmq.conf`:** Flag `ssl_options.verify = verify_none` and legacy `ssl_options.versions` (`tlsv1.1`/`tlsv1`).
5. **FP Fixture — JavaScript/TypeScript JSDoc comments:** Add regression fixtures ensuring JSDoc examples mentioning `createHash('sha1')` or `RS256` do not false-trigger.
6. **FP Fixture — Go/Rust doc comments & test vectors:** Verify `//` and `///` doc comments referencing deprecated curves stay silent while real calls fire.
7. **K8s Rule — cert-manager `Issuer` / `ClusterIssuer`:** Flag `privateKey.algorithm: ECDSA` with `size: 256` or `RSA` with `size: 2048` on CA issuers.
8. **Cloud KMS — GCP Terraform `google_kms_crypto_key`:** Flag missing or `> 365d` `rotation_period` on symmetric/asymmetric keys.
9. **Explain Catalog Coverage:** Add detailed `false_positive_notes` and remediation examples for all Wave B2–B5 blockchain/custody rules in `rule_catalog.py`.
10. **Documentation — GitLab CI & Bitbucket Pipelines snippet:** Add a 10-line copy-paste job using `quick-protect --changed-since` + `--baseline` to `docs/SMALL_TEAMS.md`.
