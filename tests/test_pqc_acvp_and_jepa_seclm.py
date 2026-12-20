"""Tests for full FIPS 203 cross-language KATs, Toy LWE, HiveMind jepa-SecLM shard, and workflow hygiene."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from socrate_crypto.jepa_seclm_dataset import (
    JEPA_SECLM_SCHEMA,
    PQC_SECLM_TASKS,
    build_jepa_seclm_pqc_dataset,
    export_jepa_seclm_artifacts,
    score_candidate_oracle,
)
from socrate_crypto.pqc_acvp_verifier import (
    run_toy_lwe_structural_resistance_check,
    verify_mlkem_cross_language_kats,
)
from socrate_crypto.qc_resistance_bench import DEFAULT_PROBE_REL

ROOT = Path(__file__).resolve().parents[1]
RUNUX_KERNEL = ROOT / "patches" / "wave3" / "runux_kernel"


class TestPqcAcvpAndJepaSeclm(unittest.TestCase):
    def test_full_fips203_mlkem768_and_1024_cross_language_kats(self) -> None:
        cargo = shutil.which("cargo")
        if not cargo:
            self.skipTest("cargo toolchain unavailable")
        probe = ROOT / DEFAULT_PROBE_REL
        if not probe.is_file():
            subprocess.run(
                [cargo, "build", "--release", "--manifest-path", str(RUNUX_KERNEL / "Cargo.toml"), "--bin", "runux-pqc-probe"],
                cwd=str(ROOT),
                check=True,
                capture_output=True,
                text=True,
            )
        res = verify_mlkem_cross_language_kats(probe)
        self.assertTrue(res["all_matched"], res)
        self.assertEqual(res["vectors_checked"], 4)

    def test_toy_lwe_destroys_exact_abelian_subgroup(self) -> None:
        lwe = run_toy_lwe_structural_resistance_check()
        self.assertFalse(lwe["exact_subgroup_holds"])
        self.assertEqual(lwe["bounded_error_matches"], lwe["parameters"]["samples"])

    def test_jepa_seclm_dataset_schema_deconfound_dedup_and_seal(self) -> None:
        ds = build_jepa_seclm_pqc_dataset()
        self.assertEqual(ds["schema"], JEPA_SECLM_SCHEMA)
        self.assertEqual(ds["candidates"]["n"], 48)
        self.assertEqual(ds["candidates"]["oracle_pass"], 24)
        self.assertEqual(ds["candidates"]["oracle_fail"], 24)
        self.assertTrue(ds["audits"]["length_deconfounded"], ds["audits"])
        self.assertTrue(ds["audits"]["zero_leakage_dedup_ok"], ds["audits"])
        self.assertEqual(ds["audits"]["zero_secret_risk_score"], 0)

        train_ids = {t.task_id for t in PQC_SECLM_TASKS if t.split == "train"}
        test_ids = {t.task_id for t in PQC_SECLM_TASKS if t.split == "test"}
        self.assertFalse(train_ids & test_ids, "train and test tasks must be strictly disjoint")

        # Unsafe injection must drop static_safety reward
        unsafe_cand = PQC_SECLM_TASKS[0].reference_pass.replace(
            "match id {",
            "unsafe { /* bad */ }\n    match id {",
        )
        verdict = score_candidate_oracle(PQC_SECLM_TASKS[0], unsafe_cand)
        self.assertFalse(verdict["passed"])
        self.assertFalse(verdict["checks"]["static_safety"])
        self.assertLess(verdict["reward"], 1.0)

        # Export & verify SHA-256 seal
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            export_jepa_seclm_artifacts(out_dir)
            jsonl = out_dir / "pqc_rust_jepa_seclm_v1.jsonl"
            seal = json.loads((out_dir / "pqc_rust_jepa_seclm_v1.sha256.json").read_text(encoding="utf-8"))
            self.assertEqual(hashlib.sha256(jsonl.read_bytes()).hexdigest(), seal["file_sha256"])
            self.assertEqual(seal["candidate_set_sha256"], ds["candidate_set_sha256"])

    def test_committed_jepa_seclm_artifacts_match_seal(self) -> None:
        jdir = ROOT / "artifacts" / "jepa_seclm"
        jsonl = jdir / "pqc_rust_jepa_seclm_v1.jsonl"
        seal = json.loads((jdir / "pqc_rust_jepa_seclm_v1.sha256.json").read_text(encoding="utf-8"))
        self.assertEqual(hashlib.sha256(jsonl.read_bytes()).hexdigest(), seal["file_sha256"])
        self.assertEqual(seal["n_rows"], 48)

    def test_pqc_workflow_uses_sha_pins_and_read_only_permissions(self) -> None:
        wf = (ROOT / ".github" / "workflows" / "pqc-quantum-resistance-loop.yml").read_text(encoding="utf-8")
        self.assertIn("contents: read", wf)
        uses_refs = re.findall(r"uses:\s*([^\s#]+)", wf)
        self.assertGreaterEqual(len(uses_refs), 4)
        for ref in uses_refs:
            self.assertRegex(ref, r"@[0-9a-f]{40}$", f"Unpinned action reference: {ref}")


if __name__ == "__main__":
    unittest.main()
