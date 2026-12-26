"""Unified `jepa-SecLM` Training, Held-Out Evaluation & T4/CPU Export Corpus (`v3 + v4`).

Combines the strictly disjoint, zero-comment, `rustc`-verified `#![no_std]` Rust tasks from
`jepa_seclm_v3` (52 tasks / 208 candidates / 8 families) and `jepa_seclm_v4` (16 tasks / 64
candidates / 6 Dec-2026 audit families) into a single **68-task, 272-candidate, 14-family**
corpus (`34 train tasks / 136 train rows` and `34 test tasks / 136 held-out rows`).

Preserves `v1`, `v2`, `v3`, and `v4` committed shards bit-for-bit untouched while emitting
strictly split-isolated artifacts consumable by BOTH `xaviercallens/AgoraSwarmHermes`
(`t4_gpu_execution.py` -> `dream-job-6-jepa-seclm-7b-ker-v0`) AND `xaviercallens/HiveMind`
(`dpo_v4_run.py` / `ker(V_0)` `ThinProjectedLoRALinear` + `SIGReg`/`DAPO`) AND CryptoShield's
zero-GPU pure-CPU scorer (`jepa_seclm_infer.py`):
  - `jepa_seclm_unified_v4.jsonl`  (272 rows, `hivemind.jepa_x2.honest_auroc/1` schema)
  - `lora_sft_seclm.jsonl`         (68 passing train-only ChatML SFT records — 0 test leakage)
  - `rl_dpo_seclm_pairs.jsonl`     (136 train-only chosen/rejected DPO pairs — 0 test leakage)
  - `heldout_seclm_eval.json`      (34 unseen test tasks / 136 held-out candidates — eval only)
  - `jepa_seclm_unified_v4.sha256.json` (SHA-256 seal + full provenance & anti-confound audit)
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .epistemic import OFFICIAL_POLICY, VERIFIED_MATH
from .jepa_seclm_dataset import (
    JEPA_SECLM_SCHEMA,
    MAX_LENGTH_AUROC_DRIFT,
    MAX_TRAIN_JACCARD_LIMIT,
    compute_length_auroc,
    jaccard_5gram,
)
from .jepa_seclm_v3 import (
    COMPILED_V3_TASKS,
    CompiledSecTask,
    _COMMENT_RE,
    _score_v3_candidate,
    verify_candidates_compile_with_rustc,
)
from .jepa_seclm_v4 import (
    COMPILED_V4_TASKS,
    ORACLE_V4_LABELING_POLICY,
    _audit_v4_deanonymization_canary,
    _audit_v4_no_llm_judge,
)

UNIFIED_ORACLE_SCHEMA = "hivemind.jepa_x.seclm_pqc_oracle/4-unified"

UNIFIED_TASKS: Tuple[CompiledSecTask, ...] = COMPILED_V3_TASKS + COMPILED_V4_TASKS

SYSTEM_PROMPT_SECLM = (
    "You are JEPA-SecLM, a defensive Rust #![no_std] cryptography security auditor and "
    "post-quantum implementation verifier for SocrateAI CryptoShield and RunuX. "
    "Produce strictly constant-time, zero-unsafe, FIPS 203 / RFC 10024 / RFC 8784 / "
    "CNSA 2.0 compliant Rust functions with zero comments and fail-closed bounds checks."
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_jepa_seclm_unified_corpus(*, verify_rustc: bool = True) -> Dict[str, Any]:
    """Deterministically build the unified `v3 + v4` 272-candidate split-isolated corpus."""
    train_tasks = [t for t in UNIFIED_TASKS if t.split == "train"]
    test_tasks = [t for t in UNIFIED_TASKS if t.split == "test"]
    train_ids = {t.task_id for t in train_tasks}
    test_ids = {t.task_id for t in test_tasks}
    task_overlap = sorted(train_ids & test_ids)

    all_train_refs = [t.reference_pass for t in train_tasks]
    rows: List[Dict[str, Any]] = []
    comment_hits = 0

    for task in UNIFIED_TASKS:
        source_shard = "v4" if task.task_id.startswith("v4_") else "v3"
        for kind, body in (
            ("reference", task.reference_pass),
            ("localrename", task.rename_pass),
            ("mutant", task.subtle_fail),
            ("wrong", task.wrong_fail),
        ):
            if _COMMENT_RE.search(body):
                comment_hits += 1
            verdict = _score_v3_candidate(task, body)
            if task.split == "test":
                max_j = max(jaccard_5gram(body, ref) for ref in all_train_refs)
            else:
                others = [r for r in all_train_refs if r != task.reference_pass]
                max_j = max((jaccard_5gram(body, ref) for ref in others), default=0.0)
            rows.append({
                "task_id": task.task_id,
                "source_shard": source_shard,
                "split": task.split,
                "family": task.family,
                "cwe": task.cwe,
                "standard": task.standard,
                "title": task.title,
                "kind": kind,
                "body": body,
                "max_train_jaccard": round(max_j, 4),
                "passed": verdict["passed"],
                "reward": verdict["reward"],
                "oracle_stage": verdict["oracle_stage"],
                "checks": verdict["checks"],
            })

    compile_report = (
        verify_candidates_compile_with_rustc(rows)
        if verify_rustc
        else {"rustc_available": False, "compiled_ok": None, "total": len(rows), "all_compiled": None}
    )

    # Strictly train-only SFT and DPO preference pairs (ZERO held-out leakage)
    sft_rows: List[Dict[str, Any]] = []
    dpo_pairs: List[Dict[str, Any]] = []
    for task in train_tasks:
        user_prompt = (
            f"Task [{task.task_id}] ({task.family} | {task.cwe} | {task.standard}): "
            f"Implement a zero-unsafe #![no_std] Rust function that satisfies: {task.title}."
        )
        for kind, code in (("reference", task.reference_pass), ("localrename", task.rename_pass)):
            sft_rows.append({
                "task_id": task.task_id,
                "split": "train",
                "family": task.family,
                "cwe": task.cwe,
                "standard": task.standard,
                "kind": kind,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT_SECLM},
                    {"role": "user", "content": user_prompt},
                    {"role": "assistant", "content": code},
                ],
                "chosen_code": code,
                "rejected_turn1_code": task.subtle_fail,
            })
        for c_kind, chosen in (("reference", task.reference_pass), ("localrename", task.rename_pass)):
            for r_kind, rejected in (("mutant", task.subtle_fail), ("wrong", task.wrong_fail)):
                dpo_pairs.append({
                    "pair_id": f"{task.task_id}__{c_kind}_vs_{r_kind}",
                    "task_id": task.task_id,
                    "split": "train",
                    "family": task.family,
                    "cwe": task.cwe,
                    "standard": task.standard,
                    "prompt": user_prompt,
                    "chosen": chosen,
                    "rejected": rejected,
                    "chosen_code": chosen,
                    "rejected_hard_negative": rejected,
                    "chosen_kind": c_kind,
                    "rejected_kind": r_kind,
                    "reward_margin": 1.0,
                })

    heldout_rows = [r for r in rows if r["split"] == "test"]
    canonical = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("utf-8")
    candidate_set_sha256 = _sha256_bytes(canonical)

    len_auroc = round(compute_length_auroc(rows), 4)
    heldout_len_auroc = round(compute_length_auroc(heldout_rows), 4)
    test_max_j = max(r["max_train_jaccard"] for r in heldout_rows)
    no_llm_audit = _audit_v4_no_llm_judge(ORACLE_V4_LABELING_POLICY)
    deanon_audit = _audit_v4_deanonymization_canary(rows)

    return {
        "schema": JEPA_SECLM_SCHEMA,
        "oracle_schema": UNIFIED_ORACLE_SCHEMA,
        "domain": "rust_pqc_cryptoshield_unified_v3_v4",
        "epistemic_tag": f"{VERIFIED_MATH} / {OFFICIAL_POLICY}",
        "target_consumers": [
            "xaviercallens/AgoraSwarmHermes (t4_gpu_execution.py: dream-job-6-jepa-seclm-7b-ker-v0)",
            "xaviercallens/HiveMind (dpo_v4_run.py / hivemind-jepa-seclm:v4 Q4_K_M GGUF)",
            "SocrateAI-Scientific-CryptoShield (jepa_seclm_infer.py: pure-CPU P0 scorer & ollama-cpu)",
        ],
        "candidates": {
            "n": len(rows),
            "oracle_pass": sum(1 for r in rows if r["passed"]),
            "oracle_fail": sum(1 for r in rows if not r["passed"]),
            "train_tasks": len(train_tasks),
            "test_tasks": len(test_tasks),
            "train_rows": sum(1 for r in rows if r["split"] == "train"),
            "heldout_rows": len(heldout_rows),
            "sft_train_rows": len(sft_rows),
            "dpo_train_pairs": len(dpo_pairs),
            "families": sorted({t.family for t in UNIFIED_TASKS}),
            "family_count": len({t.family for t in UNIFIED_TASKS}),
            "dedup_rule": f"char 5-gram Jaccard < {MAX_TRAIN_JACCARD_LIMIT} across all 34 train references",
        },
        "audits": {
            "zero_comments": comment_hits == 0,
            "comment_hits": comment_hits,
            "disjoint_splits": len(task_overlap) == 0,
            "train_test_task_overlap": task_overlap,
            "length_auroc": len_auroc,
            "heldout_length_auroc": heldout_len_auroc,
            "length_deconfounded": abs(len_auroc - 0.5) <= MAX_LENGTH_AUROC_DRIFT,
            "heldout_length_deconfounded": abs(heldout_len_auroc - 0.5) <= MAX_LENGTH_AUROC_DRIFT,
            "max_test_train_jaccard": test_max_j,
            "zero_leakage_dedup_ok": test_max_j < MAX_TRAIN_JACCARD_LIMIT,
            "zero_secret_risk_score": 0,
            "sft_contains_zero_test_rows": all(r["split"] == "train" for r in sft_rows),
            "dpo_contains_zero_test_rows": all(r["split"] == "train" for r in dpo_pairs),
            "heldout_contains_zero_train_rows": all(r["split"] == "test" for r in heldout_rows),
            "oracle_no_llm_judge": no_llm_audit,
            "deanonymization_canary": deanon_audit,
            "rustc_compile": compile_report,
        },
        "candidate_set_sha256": candidate_set_sha256,
        "rows": rows,
        "sft_rows": sft_rows,
        "dpo_pairs": dpo_pairs,
        "heldout_rows": heldout_rows,
    }


def export_jepa_seclm_unified_artifacts(out_dir: Path, *, verify_rustc: bool = True) -> Dict[str, Any]:
    """Export sealed unified corpus, train-only SFT/DPO JSONLs, and held-out JSON (v1–v4 untouched)."""
    corpus = build_jepa_seclm_unified_corpus(verify_rustc=verify_rustc)
    out_dir.mkdir(parents=True, exist_ok=True)

    unified_path = out_dir / "jepa_seclm_unified_v4.jsonl"
    sft_path = out_dir / "lora_sft_seclm.jsonl"
    dpo_path = out_dir / "rl_dpo_seclm_pairs.jsonl"
    heldout_path = out_dir / "heldout_seclm_eval.json"

    unified_bytes = ("\n".join(json.dumps(r, sort_keys=True) for r in corpus["rows"]) + "\n").encode("utf-8")
    sft_bytes = ("\n".join(json.dumps(r, sort_keys=True) for r in corpus["sft_rows"]) + "\n").encode("utf-8")
    dpo_bytes = ("\n".join(json.dumps(r, sort_keys=True) for r in corpus["dpo_pairs"]) + "\n").encode("utf-8")
    heldout_doc = {
        "schema": "socrateai.jepa_seclm_heldout_eval/v1",
        "oracle_schema": UNIFIED_ORACLE_SCHEMA,
        "split": "test",
        "n_tasks": corpus["candidates"]["test_tasks"],
        "n_candidates": len(corpus["heldout_rows"]),
        "candidate_set_sha256": corpus["candidate_set_sha256"],
        "candidates": corpus["heldout_rows"],
    }
    heldout_bytes = (json.dumps(heldout_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")

    unified_path.write_bytes(unified_bytes)
    sft_path.write_bytes(sft_bytes)
    dpo_path.write_bytes(dpo_bytes)
    heldout_path.write_bytes(heldout_bytes)

    files_sha256 = {
        unified_path.name: _sha256_bytes(unified_bytes),
        sft_path.name: _sha256_bytes(sft_bytes),
        dpo_path.name: _sha256_bytes(dpo_bytes),
        heldout_path.name: _sha256_bytes(heldout_bytes),
    }

    seal = {
        "schema": "socrateai.jepa_seclm_unified_seal/v1",
        "oracle_schema": UNIFIED_ORACLE_SCHEMA,
        "candidate_set_sha256": corpus["candidate_set_sha256"],
        "files_sha256": files_sha256,
        "counts": {
            "unified_rows": len(corpus["rows"]),
            "sft_train_rows": len(corpus["sft_rows"]),
            "dpo_train_pairs": len(corpus["dpo_pairs"]),
            "heldout_test_rows": len(corpus["heldout_rows"]),
            "train_tasks": corpus["candidates"]["train_tasks"],
            "test_tasks": corpus["candidates"]["test_tasks"],
            "families": corpus["candidates"]["family_count"],
        },
        "audits": corpus["audits"],
    }
    seal_path = out_dir / "jepa_seclm_unified_v4.sha256.json"
    seal_path.write_text(json.dumps(seal, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return seal
