"""Regression & seal-integrity tests for Phase 4d `jepa-SecLM` v3 dataset (`HiveMind` hand-off)."""

from __future__ import annotations

import hashlib
import json
import shutil
import unittest
from pathlib import Path

from socrate_crypto.jepa_seclm_v3 import build_jepa_seclm_pqc_dataset_v3

REPO_ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = REPO_ROOT / "artifacts" / "jepa_seclm"


class TestJepaSecLmV3(unittest.TestCase):
    def test_v3_dataset_structure_balance_and_audits(self) -> None:
        has_rustc = shutil.which("rustc") is not None
        ds = build_jepa_seclm_pqc_dataset_v3(verify_rustc=has_rustc)

        self.assertEqual(ds["schema"], "hivemind.jepa_x2.honest_auroc/1")
        self.assertEqual(ds["oracle_schema"], "hivemind.jepa_x.seclm_pqc_oracle/3")
        self.assertEqual(ds["candidates"]["n"], 208)
        self.assertEqual(ds["candidates"]["oracle_pass"], 104)
        self.assertEqual(ds["candidates"]["oracle_fail"], 104)
        self.assertEqual(ds["candidates"]["train_tasks"], 26)
        self.assertEqual(ds["candidates"]["test_tasks"], 26)
        self.assertEqual(len(ds["candidates"]["families"]), 8)

        # Splits must be strictly disjoint by task_id
        train_ids = {r["task_id"] for r in ds["rows"] if r["split"] == "train"}
        test_ids = {r["task_id"] for r in ds["rows"] if r["split"] == "test"}
        self.assertFalse(train_ids & test_ids)

        audits = ds["audits"]
        self.assertTrue(audits["zero_comments"])
        self.assertEqual(audits["comment_hits"], 0)
        self.assertTrue(audits["length_deconfounded"])
        self.assertLessEqual(abs(audits["length_auroc"] - 0.5), 0.08)
        self.assertTrue(audits["zero_leakage_dedup_ok"])
        self.assertLess(audits["max_test_train_jaccard"], 0.85)
        self.assertEqual(audits["zero_secret_risk_score"], 0)

        if has_rustc:
            rc = audits["rustc_compile"]
            self.assertTrue(rc["rustc_available"])
            self.assertTrue(rc["all_compiled"], rc.get("stderr", ""))
            self.assertEqual(rc["compiled_ok"], 208)
            self.assertEqual(rc["total"], 208)

        # Kind/label purity: reference & localrename always pass; mutant & wrong always fail
        expected_pairs = [
            ["localrename", True],
            ["mutant", False],
            ["reference", True],
            ["wrong", False],
        ]
        self.assertEqual(ds["candidates"]["by_kind_and_label"], expected_pairs)

    def test_v3_committed_artifacts_match_sha256_seal_and_preserve_v1_v2(self) -> None:
        v3_jsonl = ARTIFACTS_DIR / "pqc_rust_jepa_seclm_v3.jsonl"
        v3_seal_path = ARTIFACTS_DIR / "pqc_rust_jepa_seclm_v3.sha256.json"
        v3_summary_path = ARTIFACTS_DIR / "pqc_rust_jepa_seclm_v3.summary.json"
        self.assertTrue(v3_jsonl.is_file())
        self.assertTrue(v3_seal_path.is_file())
        self.assertTrue(v3_summary_path.is_file())

        seal = json.loads(v3_seal_path.read_text(encoding="utf-8"))
        actual_sha = hashlib.sha256(v3_jsonl.read_bytes()).hexdigest()
        self.assertEqual(actual_sha, seal["file_sha256"])

        ds = build_jepa_seclm_pqc_dataset_v3(verify_rustc=False)
        self.assertEqual(ds["candidate_set_sha256"], seal["candidate_set_sha256"])
        self.assertEqual(len(v3_jsonl.read_text(encoding="utf-8").splitlines()), 208)

        # Preserve v1 and v2 untouched
        self.assertTrue((ARTIFACTS_DIR / "pqc_rust_jepa_seclm_v1.jsonl").is_file())
        self.assertTrue((ARTIFACTS_DIR / "pqc_rust_jepa_seclm_v2.jsonl").is_file())


if __name__ == "__main__":
    unittest.main()
