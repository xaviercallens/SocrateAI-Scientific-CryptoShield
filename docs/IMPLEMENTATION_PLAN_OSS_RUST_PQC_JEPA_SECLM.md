# Implementation Plan — Free & Open-Source Rust PQC Encryption, Quantum Resistance Loop & `jepa-SecLM` (`HiveMind`)

This plan connects three open-source repositories under permissive/reproducible tooling with **zero paid APIs and zero proprietary tokens**:

1. **[`xaviercallens/SocrateAI-Scientific-CryptoShield`](https://github.com/xaviercallens/SocrateAI-Scientific-CryptoShield)** — `#![no_std]`, zero-`unsafe`, pure-`core` Rust PQC + RunuX kernel layer, policy engine, and CI loop.
2. **[`xaviercallens/SocrateAI-Scientific-QuantumComputing`](https://github.com/xaviercallens/SocrateAI-Scientific-QuantumComputing)** (`6feeb17`) — cat-qubit, Zeckendorf-Regev, subset-consensus LLL, Grover, and Shor resistance benchmarks.
3. **[`xaviercallens/HiveMind`](https://github.com/xaviercallens/HiveMind)** — **`jepa-SecLM`** (`ker(V_0)` `ThinProjectedLoRALinear`, `SIGReg`, `DAPO`) security-model training consuming oracle-verified, length-deconfounded, SHA-256-sealed shards.

---

## 1. Architecture & Free Open-Source Stack

| Layer | Free / Open-Source Component | License | Epistemic Tag | Status |
| :--- | :--- | :---: | :--- | :---: |
| **Kernel Primitives** | Vendored RunuX `kcore` (`bitmap`, `logring`, `queue`, `udp`) from `xaviercallens/runux@7e60f35` | MIT | `VERIFIED_CODE` | Shipped (PR #30) |
| **Hash / XOF** | Pure-`core` `fips202.rs` (`SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`) | MIT | `VERIFIED_MATH / OFFICIAL_POLICY` | Shipped (PR #31) |
| **Post-Quantum KEM** | Pure-`core` `mlkem_fips203.rs` (`ML-KEM-768` Cat 3, `ML-KEM-1024` Cat 5) | MIT | `EXPERIMENTAL_REFERENCE_CRYPTO` | Shipped + full cross-language parity (PR #32) |
| **Authenticated Envelope** | `pqc_envelope.rs` (RFC 10024-style combiner + RFC 8784 PPK-256 + `SHAKE256` + keyed `SHA3-256` `ct_eq` + RunuX RFC 1071 header checksum + `ReplayWindow`) | MIT | `EXPERIMENTAL_REFERENCE_CRYPTO / OFFICIAL_POLICY` | Shipped (PR #31) |
| **Production Audited Option (Phase 4c)** | Optional Cargo feature `audited-rustcrypto` (`ml-kem`, `aes-gcm-siv`, `sha3`, `zeroize`, `ml-dsa`) — keeps default offline build zero-dependency | MIT / Apache-2.0 | `OFFICIAL_POLICY` | Planned |
| **Quantum Resistance Loop** | `qc_resistance_bench.py` + `pqc_acvp_verifier.py` + `scripts/run_pqc_quantum_loop.py` | MIT | `VERIFIED_MATH / EXTRAPOLATED / PUBLISHED_VALUE` | Shipped |
| **CI Automation** | `.github/workflows/pqc-quantum-resistance-loop.yml` (weekly `Mon 08:15 UTC`, `contents: read`, SHA-pinned) | MIT | `OPERATIONAL_GATE` | Shipped |
| **`jepa-SecLM` Feed (`HiveMind`)** | `jepa_seclm_dataset.py` → `artifacts/jepa_seclm/pqc_rust_jepa_seclm_v1.jsonl` (`hivemind.jepa_x2.honest_auroc/1` + dense reward oracle) | MIT | `VERIFIED_ORACLE` | Shipped |

> **Honest Production Boundary:** `fips202.rs`, `mlkem_fips203.rs`, and `pqc_envelope.rs` are reference implementations for `#![no_std]` RunuX research, testing, and open-source education. They are **not** FIPS 140-3 validated or audited for micro-architectural cache/timing side channels. For regulated production traffic, pair CryptoShield's policy/firewall layer with audited **OpenSSL 3.5+**, **BoringSSL**, **liboqs**, or **RustCrypto `ml-kem` + `aes-gcm-siv`**.

---

## 2. Continuous Free Loop Workflow

```mermaid
flowchart LR
  A["RunuX kcore + FIPS 202/203 Rust Crate"] --> B["cargo test + runux-pqc-probe (release)"]
  B --> C["Cross-Language KAT Gate (FIPS 202 hashlib + FIPS 203 ML-KEM-768/1024)"]
  B --> D["Quantum Resistance Battery (Shor N=35,77,143 + Grover + Toy LWE + QC@6feeb17)"]
  C --> E["Fail-Closed Report + Step Summary"]
  D --> E
  E --> F["HiveMind jepa-SecLM Sealed Shard Export (.jsonl + .sha256.json)"]
  F --> G["HiveMind ker(V_0) Next Training Run (SIGReg / DAPO)"]
```

- **Local command (CPU only, zero network):**
  ```bash
  python3 -W error::SyntaxWarning scripts/run_pqc_quantum_loop.py --build-rust --iterations 20
  ```
- **GitHub Actions:** `.github/workflows/pqc-quantum-resistance-loop.yml` runs automatically on:
  - Weekly cron (`Mon 08:15 UTC`)
  - Manual `workflow_dispatch`
  - PRs touching Rust PQC / RunuX / QC anchors / `jepa-SecLM` modules

---

## 3. Integration Contract with `HiveMind` (`jepa-SecLM`)

The exported artifact [`artifacts/jepa_seclm/pqc_rust_jepa_seclm_v1.jsonl`](../artifacts/jepa_seclm/pqc_rust_jepa_seclm_v1.jsonl) (sealed by `.sha256.json` and summarized in `.summary.json`) matches `HiveMind` directly:

- **Schema:** `hivemind.jepa_x2.honest_auroc/1` (`oracle_schema: hivemind.jepa_x.seclm_pqc_oracle/1`).
- **Dense Partial-Credit Oracle** (aligned with HiveMind's `seclm_cve_oracle_verifier.py`):
  - `+0.20`: parses cleanly (balanced braces, no `TODO`/stub)
  - `+0.30`: functional PQC invariant preserved
  - `+0.35`: security/quantum PoC neutralized (downgrade, modulus, timing, implicit rejection, replay, checksum, PPK, zero-secret, transcript binding, nonce, stack wipe)
  - `+0.15`: static safety (`zero unsafe`, `zero hardcoded secret`, `risk_score = 0`)
- **Anti-Confound Audits enforced fail-closed by the loop:**
  - `disjoint_splits`: `6 train` / `6 test` tasks (zero overlap).
  - `zero_leakage_dedup_ok`: character 5-gram Jaccard `< 0.85` vs every train reference (`max = 0.3046`).
  - `length_deconfounded`: `|AUROC(len) - 0.50| <= 0.08` (measured `0.5573`).
  - **Known limitation (addressed in Phase 4c):** Several failing variants currently carry short inline comments (`/* ... */`) explaining the bug; Phase 4c will strip explanatory comments and add real `rustc`/ASan-style compiled negative controls so `jepa-SecLM` cannot exploit comment cues during training.

---

## 4. Phased Next Steps (Remaining Free/OSS Loop)

1. **Phase 4c — Audited Production Feature Gate & Comment-Free Hard Shards:**
   - Add optional Cargo feature `audited-rustcrypto` (`ml-kem`, `aes-gcm-siv`, `ml-dsa`, `slh-dsa`) verified by `deny.toml` (`MIT OR Apache-2.0` only).
   - Add official **NIST ACVP `ML-KEM`** JSON vector fixture verification inside `pqc_acvp_verifier.py`.
   - Expand `jepa_seclm_dataset.py` from `48` → `200+` real **compiled `rustc` / `cargo test` oracle-graded** PQC Rust candidates (zero inline bug comments, strict symmetry pairs across `localrename` + `reflow`).
   - Add **ML-DSA (FIPS 204)** / **SLH-DSA (FIPS 205)** signature resistance checks and certificate/SBOM verification hooks.
2. **Phase 4d — `HiveMind` Training Hand-off (`jepa-SecLM` Next Run):**
   - Pin `pqc_rust_jepa_seclm_v1.jsonl` SHA-256 inside `HiveMind` pre-registration JSON before GPU training.
   - Evaluate `Arm A (GRPO)` vs `Arm C2 (P0 + LeJEPA/SIGReg)` on held-out `pqc_*_test` tasks (zero leakage, reporting both `Pass@1` and `honest AUROC`).
   - Feed newly discovered model blind spots back into `jepa_seclm_dataset.py` as hard negative fixtures (closing the CryptoShield ↔ QuantumComputing ↔ HiveMind scientific loop).
