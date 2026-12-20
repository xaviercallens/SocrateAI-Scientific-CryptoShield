# HiveMind `jepa-SecLM` Training Hand-Off (`v1` / `v2` / `v3`)

> **Epistemic Tags:** `VERIFIED_MATH` (bounded oracle & compilation checks) / `OFFICIAL_POLICY` (`FIPS 203`, `RFC 10024`, `RFC 8784`, `NSA PP-26-4956`, `Chrome 164`). All shards contain **exclusively synthetic defensive Rust patterns** (`zero_secret_risk_score = 0`, zero PII, zero live keys, zero third-party source copies).

This document hands off the SHA-256-sealed `jepa-SecLM` dataset shards exported by **SocrateAI-Scientific-CryptoShield** to **`xaviercallens/HiveMind`** (`ker(V_0)` `ThinProjectedLoRALinear`, `SIGReg` / `DAPO` training runs).

---

## 1. Versioned Shard Lineage (Immutably Sealed)

Earlier shards (`v1`, `v2`) are preserved bit-for-bit untouched so prior benchmarks remain reproducible. **Use `v3` as the primary training/evaluation shard.**

| Shard | Path | Rows (`pass/fail`) | Splits (`train/test`) | Zero Comments | Real `rustc` Compile | `AUROC(len)` | Max Test-Train 5-gram Jaccard | File SHA-256 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`v1`** | `artifacts/jepa_seclm/pqc_rust_jepa_seclm_v1.jsonl` | `48` (`24/24`) | `6 / 6` | — | n/a | `0.5573` | `0.3046` | `5c35cb92125e681a0912bb3ec19d53b9a2af9f1293bb8b6e6b10766919e842a4` |
| **`v2`** | `artifacts/jepa_seclm/pqc_rust_jepa_seclm_v2.jsonl` | `64` (`32/32`) | `8 / 8` | `true` (`0` hits) | n/a | `0.5654` | `0.3046` | `5cd1659056c543e5f88900e0a9823dffce855915e6fc9bb7762205d14cd8b2cd` |
| **`v3`** | `artifacts/jepa_seclm/pqc_rust_jepa_seclm_v3.jsonl` | **`208`** (`104/104`) | **`26 / 26`** | **`true` (`0` hits)** | **`208 / 208`** (`rustc 1.100.0`) | **`0.5458`** | **`0.3902`** | `250bee6f38693e0bba38206cfed418417058e47475350cfb5d905df3f8361fa5` |

`v3` `candidate_set_sha256`: `8129aed356257a81250a65314322539209c9e7ab2303c61c165d4981f5312135`

---

## 2. `v3` Security-Family Coverage (8 Families, 52 Disjoint Tasks)

| Family | Tasks (`train/test`) | Representative Standards / Invariants |
| :--- | :---: | :--- |
| `quantum_bounds` | `4 / 4` | `PqcQuantumResistanceBounds.lean`, Grover `key/2 >= 128`, Core-SVP `0.257*beta`, CNS collision, cat-qubit `nbar >= 4.0` |
| `fips203` | `4 / 4` | `q = 3329` canonicalization, `ML-KEM-768/1024` `ek`/`dk`/`ct` exact lengths, `rem_euclid`, branchless implicit rejection |
| `hybrid_kem` | `3 / 3` | RFC 10024 suite allowlist (`0x0201`/`0x0202`), RFC 8784 PPK length, envelope version pin, domain sep, MAC tag length |
| `runux_kcore` | `4 / 4` | Anti-replay window, ring modulo cap, `max_tracked_ips`, UDP/IPv4 IHL bounds, RFC 1071 fold, checked nonce increment |
| `ct_zeroize` | `3 / 3` | Constant-time XOR-OR equality, `ct_mux` mask, `black_box` wipe, `SeqCst` compiler fence, saturating arithmetic |
| `pki_tls` | `3 / 3` | TLS 1.3 (`0x0304`), P-384/P-521 allowlist, Chrome 164 P-256 CA block, SHA-384/512, 398-day lifetime, AEAD-256 suites |
| `oci_safety` | `3 / 3` | 2 MiB entry cap, 32 MiB budget, `.wh..wh..opq`, `..` traversal reject, regular-file tar typeflag, `PRIVATE KEY-----` header |
| `policy_custody` | `2 / 2` | EIP-712 `<= 86400s` deadline, non-zero 20-byte spender, salt `>= 16B`, PBKDF2 `>= 210_000` rounds |

---

## 3. Native `HiveMind` Schema & Reward Contract

- Schema: `hivemind.jepa_x2.honest_auroc/1`
- Oracle schema: `hivemind.jepa_x.seclm_pqc_oracle/3`
- Dense partial-credit reward (`[0.0, 1.0]`):
  - `+0.20` syntax/compilation gate (all `208/208` pass real `rustc --edition 2021 --crate-type lib` in `#![no_std]` mode)
  - `+0.30` functional invariant preserved
  - `+0.35` security / quantum-bound property neutralized
  - `+0.15` static safety (`zero unsafe`, `zero secret patterns`)
- Candidate balance: every task contributes exactly 2 passing (`reference`, `localrename`) and 2 failing (`mutant`, `wrong`) variants with **zero comments** so the encoder cannot exploit comment lexical cues or syntax errors.

---

## 4. Verification & Reproducibility Commands

```bash
# Verify v3 SHA-256 seal, balance, zero comments, Jaccard, length AUROC, and live rustc compilation
PYTHONPATH=src python3 -W error::SyntaxWarning -m unittest tests/test_jepa_seclm_v3.py -v

# Regenerate deterministically (preserves v1 and v2 untouched)
PYTHONPATH=src python3 -c "from pathlib import Path; from socrate_crypto.jepa_seclm_v3 import export_jepa_seclm_v3_artifacts; export_jepa_seclm_v3_artifacts(Path('artifacts/jepa_seclm'))"
```

### Recommended `HiveMind` Run Checklist
1. Verify `sha256sum artifacts/jepa_seclm/pqc_rust_jepa_seclm_v3.jsonl` matches `250bee6f38693e0bba38206cfed418417058e47475350cfb5d905df3f8361fa5`.
2. Train `ker(V_0)` `ThinProjectedLoRALinear` + `SIGReg` / `DAPO` strictly on `split == "train"` (`104` rows); hold out `split == "test"` (`104` rows) for honest AUROC evaluation.
3. Report both **overall test AUROC** and **per-family AUROC**, plus verify length-only baseline stays near `0.5458` (confirming real security-semantic separation rather than length shortcutting).
4. Pair with `reports/alice_bob_sdk_pqc_tests.json` (`EMU:40Q:LOGICAL_TARGET` & `EMU:6Q:PHYSICAL_CATS`) for physics-grounded prompt conditioning metadata if desired.
