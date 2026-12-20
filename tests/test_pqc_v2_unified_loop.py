"""Tests for unified Phase 4c PQC quantum loop, comment-free jepa-SecLM v2 shard, and audited Cargo template."""

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from socrate_crypto.jepa_seclm_dataset import JEPA_SECLM_SCHEMA
from socrate_crypto.jepa_seclm_v2 import (
    ORACLE_V2_SCHEMA,
    build_jepa_seclm_pqc_dataset_v2,
    get_v2_tasks,
)

ROOT = Path(__file__).resolve().parents[1]


class TestPqcV2UnifiedLoop(unittest.TestCase):
    def test_jepa_seclm_v2_is_comment_free_deconfounded_and_disjoint(self) -> None:
        ds = build_jepa_seclm_pqc_dataset_v2()
        self.assertEqual(ds["schema"], JEPA_SECLM_SCHEMA)
        self.assertEqual(ds["oracle_schema"], ORACLE_V2_SCHEMA)
        self.assertEqual(ds["candidates"]["n"], 64)
        self.assertEqual(ds["candidates"]["oracle_pass"], 32)
        self.assertEqual(ds["candidates"]["oracle_fail"], 32)
        self.assertTrue(ds["audits"]["zero_comments"], ds["audits"])
        self.assertEqual(ds["audits"]["comment_hits"], 0)
        self.assertTrue(ds["audits"]["length_deconfounded"], ds["audits"])
        self.assertTrue(ds["audits"]["zero_leakage_dedup_ok"], ds["audits"])
        self.assertEqual(ds["audits"]["zero_secret_risk_score"], 0)

        tasks = get_v2_tasks()
        train_ids = {t.task_id for t in tasks if t.split == "train"}
        test_ids = {t.task_id for t in tasks if t.split == "test"}
        self.assertEqual(len(train_ids), 8)
        self.assertEqual(len(test_ids), 8)
        self.assertFalse(train_ids & test_ids)

    def test_committed_v1_and_v2_jepa_seclm_seals_remain_valid(self) -> None:
        jdir = ROOT / "artifacts" / "jepa_seclm"
        for version, expected_rows in (("v1", 48), ("v2", 64)):
            with self.subTest(version=version):
                jsonl = jdir / f"pqc_rust_jepa_seclm_{version}.jsonl"
                seal = json.loads((jdir / f"pqc_rust_jepa_seclm_{version}.sha256.json").read_text(encoding="utf-8"))
                self.assertEqual(hashlib.sha256(jsonl.read_bytes()).hexdigest(), seal["file_sha256"])
                self.assertEqual(seal["n_rows"], expected_rows)

    def test_audited_rustcrypto_template_stays_permissive_and_offline_default_clean(self) -> None:
        tpl = (ROOT / "patches" / "wave3" / "runux_kernel" / "Cargo.audited.toml.example").read_text(encoding="utf-8")
        for crate in ("ml-kem", "ml-dsa", "aes-gcm-siv", "sha3", "zeroize"):
            self.assertIn(crate, tpl)
        self.assertIn("MIT OR Apache-2.0", tpl)

        default_cargo = (ROOT / "patches" / "wave3" / "runux_kernel" / "Cargo.toml").read_text(encoding="utf-8")
        self.assertNotIn("[dependencies]", default_cargo)

    def test_unified_loop_report_v2_present_and_passing(self) -> None:
        report = json.loads((ROOT / "reports" / "pqc_quantum_loop_latest.json").read_text(encoding="utf-8"))
        self.assertEqual(report["schema"], "socrateai.cryptoshield.oss_pqc_quantum_loop/v2")
        self.assertTrue(report["all_passed"])
        self.assertTrue(report["pqc_quantum_decryption_suite"]["all_gates_passed"])
        self.assertTrue(report["jepa_seclm_v2"]["audits"]["zero_comments"])


if __name__ == "__main__":
    unittest.main()
