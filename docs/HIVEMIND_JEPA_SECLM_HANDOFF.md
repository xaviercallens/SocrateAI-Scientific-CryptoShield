# HiveMind & AgoraSwarmHermes `jepa-SecLM` Training, T4 Dispatch & CPU Inference Hand-Off (`v1`–`v4` Unified)

> **Epistemic Tags:** `VERIFIED_MATH` (bounded deterministic oracle, `rustc` compilation, $P_0$ orthogonality & held-out bootstrap) / `OFFICIAL_POLICY` (`FIPS 203`, `RFC 10024`, `RFC 8784`, `NIST SP 800-227`, `NSA PP-26-4956`, `Chrome 164`). All shards contain **exclusively synthetic defensive Rust `#![no_std]` patterns** (`zero_secret_risk_score = 0`, zero PII, zero live keys, zero LLM-as-Judge labeling).

This document connects **SocrateAI-Scientific-CryptoShield** to **`xaviercallens/AgoraSwarmHermes`** (daytime Tesla T4 job `dream-job-6-jepa-seclm-p0-proxy-ker-v0`, a small proxy step and not a 7B training: see section 3) and **`xaviercallens/HiveMind`** (`ker(V_0)` `ThinProjectedLoRALinear` + `DPO v4` + `Q4_K_M` GGUF CPU deployment), while also providing an immediate **zero-GPU pure-CPU inference mode** directly inside CryptoShield (`socrate-crypto jepa-sec`).

---

## 1. Versioned Shard Lineage & Unified Split-Isolated Export (Immutably Sealed)

Earlier shards (`v1`, `v2`, `v3`, `v4`) remain preserved bit-for-bit untouched. **Use the Unified `v3 + v4` split-isolated files (`lora_sft_seclm.jsonl`, `rl_dpo_seclm_pairs.jsonl`, `heldout_seclm_eval.json`) for Tesla T4 training and honest held-out verification.**

| Artifact | Path | Rows (`pass/fail`) | Split Isolation | Zero Comments | Real `rustc` | `AUROC(len)` | Max Test-Train Jaccard | File SHA-256 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`v1`** | `artifacts/jepa_seclm/pqc_rust_jepa_seclm_v1.jsonl` | `48` (`24/24`) | `6 / 6` | — | n/a | `0.5573` | `0.3046` | `5c35cb92125e681a0912bb3ec19d53b9a2af9f1293bb8b6e6b10766919e842a4` |
| **`v2`** | `artifacts/jepa_seclm/pqc_rust_jepa_seclm_v2.jsonl` | `64` (`32/32`) | `8 / 8` | `true` (`0`) | n/a | `0.5654` | `0.3046` | `5cd1659056c543e5f88900e0a9823dffce855915e6fc9bb7762205d14cd8b2cd` |
| **`v3`** | `artifacts/jepa_seclm/pqc_rust_jepa_seclm_v3.jsonl` | `208` (`104/104`) | `26 / 26` | `true` (`0`) | `208 / 208` | `0.5458` | `0.3902` | `250bee6f38693e0bba38206cfed418417058e47475350cfb5d905df3f8361fa5` |
| **`v4`** | `artifacts/jepa_seclm/pqc_rust_jepa_seclm_v4.jsonl` | `64` (`32/32`) | `8 / 8` | `true` (`0`) | `64 / 64` | `0.4883` | `0.2850` | `pqc_rust_jepa_seclm_v4.sha256.json` |
| **Unified `v3+v4`** | `artifacts/jepa_seclm/jepa_seclm_unified_v4.jsonl` | **`272`** (`136/136`) | **`34 / 34`** (`15` fam.) | **`true` (`0`)** | **`272 / 272`** | **`0.5273`** | **`0.5726`** | `55030a6227401531a5b453c795c55bf9a3eed2a1f6d7c184c1fa26ac64153703` |
| **Train-only SFT** | `artifacts/jepa_seclm/lora_sft_seclm.jsonl` | `68` passing | `train` ONLY (`0` test) | `true` | `68 / 68` | n/a | n/a | `bec8d7fe6f2802da9e4ea35ec557931ee57c98385008d771a313bc9de7fc86b9` |
| **Train-only DPO** | `artifacts/jepa_seclm/rl_dpo_seclm_pairs.jsonl` | `136` pairs | `train` ONLY (`0` test) | `true` | `136 / 136` | n/a | n/a | `101eec03b291262d5b3669b3a22d11073fdbcdbecc152f1febc6965297195f53` |
| **Held-out Eval** | `artifacts/jepa_seclm/heldout_seclm_eval.json` | `136` (`68/68`) | `test` ONLY (`0` train) | `true` | `136 / 136` | `0.5497` | `0.5726` | `8fae92c726b24ab2357c1c184d3fdcd3ce3c4cede7292c63e711742089576f96` |

- Unified `candidate_set_sha256`: `29e32aa555a0c1d4ae04eb536376fe8a834c24c7ff45c2e8487e0259fcd012a1`
- Anti-contamination canaries (Note `000090` defense): `oracle_no_llm_judge = PASS`, `verdict_token_hits = 0`, `train_test_fn_name_overlap = []`, all `metadata_only_aurocs = 0.50`, `historical_scheme_name_auroc = 0.50`.
- Pre-registration: [`prereg/JEPA-SECLM-T4-01.json`](../prereg/JEPA-SECLM-T4-01.json) (`tier: "proposed tier B (awaiting human review)"`, no tier self-promoted).

---

## 2. Immediate Zero-GPU CPU Inference (Integrated in CryptoShield)

CryptoShield ships **two 0-MiB-VRAM CPU inference modes** in `src/socrate_crypto/jepa_seclm_infer.py` + CLI `socrate-crypto jepa-sec`:

1. **`cpu-native` (Zero Dependencies, < 20 MiB RAM, < 2 ms/function):**
   - Pure Python stdlib $P_0 = I - v_0 v_0^T$ null-space projected DPO-margin scorer trained strictly on `split == "train"` (`136` rows / `34` tasks) and sealed at `artifacts/jepa_seclm/jepa_seclm_cpu_model_v1.json` (`artifact_sha256: 4b20a93da3e06cef928e20872db61b891415148afa5a9d2441d8374343ecb579`).
   - **Honest Held-Out Results (`34` unseen tasks / `136` unseen candidates, zero test-set tuning):**
     - **Held-Out AUROC:** **`0.7026`** (95% cluster bootstrap CI `[0.6168, 0.7859]`) — **H1 MET** (`>= 0.68`, **`+0.1529`** over length baseline `0.5497`).
     - **NC2 Shuffled-Label Control:** `0.5495` (`<= 0.60`, **PASS**); **$P_0$ length orthogonality residual:** `9.32e-18`.
     - **Honest Per-Family Limitations:** Strong on `ct_zeroize` (`0.9444`), `dec2026_concrete_bounds` (`1.0000`), `dec2026_zeroize` (`1.0000`), `policy_custody` (`1.0000`), `dec2026_multifamily` (`0.8750`), `fips203` (`0.7812`), `dec2026_fips203_edges` (`0.7500`); **weak/inversion on `hybrid_kem` (`0.4444`), `dec2026_dual_kem` (`0.5000`), `dec2026_fault_guards` (`0.5000`), and `pki_tls` (`0.5556`)** — motivating the 7B Tesla T4 `ker(V_0)` DPO run below.
2. **`ollama-cpu` (Quantized 7B/1.5B `Q4_K_M` GGUF, `0 MiB` VRAM):**
   - Loopback-only (`127.0.0.1:11434`, SSRF fail-closed) client targeting `hivemind-jepa-seclm:v4` (post-T4 GGUF export) or `hivemind-jepa-seclm:v2` with explicit `options.num_gpu = 0`, `temperature = 0.0`, and `keep_alive = 0`.

```bash
# 1. Zero-dependency pure-CPU held-out verification (0 GPU, 0 downloads)
socrate-crypto jepa-sec --eval-heldout --backend cpu-native --format md

# 2. Scan RunuX or any Rust repository on CPU (auto -> local Ollama CPU if present, else cpu-native)
socrate-crypto jepa-sec --dir patches/wave3/runux_kernel/src --backend auto --format md

# 3. One-command local CPU launcher
#    (native mode by default, starts no daemon; `--mode auto` or `--mode ollama` may start `ollama serve`)
bash scripts/deploy_jepa_seclm_cpu.sh --dir patches/wave3/runux_kernel/src
```

---

## 3. Tesla T4 GPU Training Request via `AgoraSwarmHermes`

When the shared GCP NVIDIA Tesla T4 (`socreateai-agora-hermes-node1`, `15,360 MiB`, `SM 7.5`) is free during the daytime window (`07:00–16:59 UTC`, `>= 4,300 MiB` free VRAM preserved, `NF4 + FP16`, `bf16=False`, exclusive `gpu_lease.py`):

> **Correction, 27 December 2026.** The job that exists today does not train a 7B model. `agora-ctl t4-exec --mode execute --job seclm`
> (`dream-job-6-jepa-seclm-p0-proxy-ker-v0`) is a proxy step: it trains a 2,048-parameter adapter on hashed features, loads no base model and evaluates nothing.
> It needs CUDA by default, so there is no `--require-gpu` option. The 7B adapter of hypothesis H2 and its CPU export (H3) remain to be built and run.
> `jepa_seclm_unified.py` still gives the earlier job name `dream-job-6-jepa-seclm-7b-ker-v0`.

- **AgoraSwarmHermes Job:** `agora-ctl t4-exec --mode execute --job seclm` reads the first two files below; the held-out file is for a later evaluation:
  - SFT: `artifacts/jepa_seclm/lora_sft_seclm.jsonl` (`68` train-only rows)
  - RL/DPO: `artifacts/jepa_seclm/rl_dpo_seclm_pairs.jsonl` (`136` train-only pairs)
  - Held-out evaluation (post-train, once): `artifacts/jepa_seclm/heldout_seclm_eval.json` (`136` unseen candidates)
- **Demand Manifest:** `xaviercallens/AgoraSwarmHermes:workflows/seclm_t4_gpu_demand_manifest.yaml` (pins exact SHA-256 digests above + fail-closed `NC4` anti-silent-CPU-fallback receipt check per `LL-42-e` / `LL-43`).
- **Post-T4 CPU Export:** Once the T4 checkpoint passes `H2` + independent V2 verification (`Producer != Verifier`), export quantized `Q4_K_M` GGUF on CPU (`CUDA_VISIBLE_DEVICES=""`, `0 MiB` VRAM) via `HiveMind/scripts/deploy_jepa_x_hivemind_inference.py` and tag `hivemind-jepa-seclm:v4` for immediate `socrate-crypto jepa-sec --backend ollama-cpu` use!
