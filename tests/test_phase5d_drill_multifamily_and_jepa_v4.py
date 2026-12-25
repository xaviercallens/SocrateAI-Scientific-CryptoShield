"""Phase 5D tests: Break-glass crypto-agility drill, v2 feed schema, multi-family PQC & jepa-SecLM v4."""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from socrate_crypto import cli  # noqa: E402
from socrate_crypto import crypto_agility_drill as DRILL  # noqa: E402
from socrate_crypto import jepa_seclm_v4 as J4  # noqa: E402
from socrate_crypto import threat_feed as TF  # noqa: E402

ARTIFACTS_DIR = ROOT / "artifacts" / "jepa_seclm"


class TestPhase5DDrillFeedV2AndJepaV4(unittest.TestCase):
    def test_break_glass_drill_scenarios_and_cli(self) -> None:
        synthetic_cbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {"type": "cryptographic-asset", "name": "NIST-P256", "bom-ref": "c1", "cryptoProperties": {"assetType": "algorithm"}},
                {"type": "cryptographic-asset", "name": "BN254", "bom-ref": "c2", "cryptoProperties": {"assetType": "algorithm"}},
                {"type": "cryptographic-asset", "name": "X25519MLKEM768", "bom-ref": "c3", "cryptoProperties": {"assetType": "protocol"}},
                {"type": "cryptographic-asset", "name": "SLH-DSA-256", "bom-ref": "c4", "cryptoProperties": {"assetType": "algorithm"}},
                {"type": "cryptographic-asset", "name": "AES-256-GCM-SIV", "bom-ref": "c5", "cryptoProperties": {"assetType": "algorithm"}},
            ],
        }
        rep_ecc = DRILL.run_crypto_agility_drill(synthetic_cbom, scenario="ecdlp-break")
        self.assertEqual(rep_ecc["total_crypto_assets"], 5)
        self.assertEqual(rep_ecc["blast_radius_count"], 2)  # P-256 + BN254
        self.assertEqual(rep_ecc["survived_count"], 3)  # X25519MLKEM768 + SLH-DSA-256 + AES-256
        self.assertEqual(rep_ecc["readiness_score_pct"], 60.0)
        self.assertIn("ML-KEM + HQC", rep_ecc["multi_family_target_profile"]["pillars"]["key_exchange_tls"]["high_assurance_diversity"])

        rep_bn = DRILL.run_crypto_agility_drill(synthetic_cbom, scenario="bn254-break")
        self.assertEqual(rep_bn["blast_radius_count"], 1)
        self.assertEqual(rep_bn["impacted_assets"][0]["name"], "BN254")

        rep_ca = DRILL.run_crypto_agility_drill(synthetic_cbom, scenario="p256-ca-distrust")
        self.assertEqual(rep_ca["blast_radius_count"], 1)
        self.assertEqual(rep_ca["impacted_assets"][0]["name"], "NIST-P256")

        with self.assertRaises(ValueError):
            DRILL.run_crypto_agility_drill(synthetic_cbom, scenario="bogus-scenario")

        # CLI drill with --cbom JSON & Markdown + --min-readiness fail-closed gate
        with tempfile.TemporaryDirectory() as td:
            cbom_file = Path(td) / "cbom.json"
            cbom_file.write_text(json.dumps(synthetic_cbom), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(["drill", "--cbom", str(cbom_file), "--scenario", "ecdlp-break", "--min-readiness", "50"])
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["blast_radius_count"], 2)

            buf_fail = io.StringIO()
            with redirect_stdout(buf_fail):
                rc_fail = cli.main(["drill", "--cbom", str(cbom_file), "--scenario", "ecdlp-break", "--min-readiness", "90"])
            self.assertEqual(rc_fail, 1)

            buf_md = io.StringIO()
            with redirect_stdout(buf_md):
                rc_md = cli.main(["drill", "--cbom", str(cbom_file), "--scenario", "bn254-break", "--format", "md"])
            self.assertEqual(rc_md, 0)
            self.assertIn("BN254", buf_md.getvalue())

    def test_threat_feed_v2_schema_and_sealed_v1_untouched(self) -> None:
        v2_path = ROOT / "feeds" / "proposals" / "cryptoshield_threat_feed_v2_schema.json"
        self.assertTrue(v2_path.is_file())
        schema = json.loads(v2_path.read_text(encoding="utf-8"))
        self.assertEqual(schema["status"], "UNSIGNED_DRAFT_SCHEMA_PROPOSAL")
        action_enum = schema["properties"]["entries"]["items"]["properties"]["action_required"]["enum"]
        self.assertIn("KEEP_PQC_SCHEDULE", action_enum)
        self.assertIn("EMERGENCY_ROTATE", action_enum)

        # Sealed v1 threat feed MUST remain intact and authenticated
        v1 = json.loads((ROOT / "feeds" / "cryptoshield_threat_feed_v1.json").read_text(encoding="utf-8"))
        res = TF.verify_threat_feed(v1)
        self.assertTrue(res["verified"])
        self.assertTrue(res["signature_authenticated"])

    def test_jepa_seclm_v4_dataset_rustc_canaries_and_v1_v2_v3_preserved(self) -> None:
        has_rustc = shutil.which("rustc") is not None
        ds = J4.build_jepa_seclm_pqc_dataset_v4(verify_rustc=has_rustc)
        self.assertEqual(ds["oracle_schema"], "hivemind.jepa_x.seclm_pqc_oracle/4")
        self.assertEqual(ds["candidates"]["n"], 64)
        self.assertEqual(ds["candidates"]["oracle_pass"], 32)
        self.assertEqual(ds["candidates"]["oracle_fail"], 32)
        self.assertEqual(ds["candidates"]["train_tasks"], 8)
        self.assertEqual(ds["candidates"]["test_tasks"], 8)

        audits = ds["audits"]
        self.assertTrue(audits["zero_comments"])
        self.assertTrue(audits["length_deconfounded"], audits["length_auroc"])
        self.assertTrue(audits["zero_leakage_dedup_ok"], audits["max_test_train_jaccard"])
        self.assertTrue(audits["oracle_no_llm_judge"]["passed"])
        self.assertTrue(audits["deanonymization_canary"]["passed"], audits["deanonymization_canary"])
        if has_rustc:
            self.assertTrue(audits["rustc_compile"]["all_compiled"], audits["rustc_compile"].get("stderr"))
            self.assertEqual(audits["rustc_compile"]["compiled_ok"], 64)

        # Verify committed v4 sealed artifact matches and v1/v2/v3 remain untouched
        v4_jsonl = ARTIFACTS_DIR / "pqc_rust_jepa_seclm_v4.jsonl"
        v4_seal = ARTIFACTS_DIR / "pqc_rust_jepa_seclm_v4.sha256.json"
        self.assertTrue(v4_jsonl.is_file())
        self.assertTrue(v4_seal.is_file())
        seal = json.loads(v4_seal.read_text(encoding="utf-8"))
        self.assertEqual(hashlib.sha256(v4_jsonl.read_bytes()).hexdigest(), seal["file_sha256"])
        self.assertEqual(ds["candidate_set_sha256"], seal["candidate_set_sha256"])

        for prev in ("v1", "v2", "v3"):
            self.assertTrue((ARTIFACTS_DIR / f"pqc_rust_jepa_seclm_{prev}.jsonl").is_file())


if __name__ == "__main__":
    unittest.main()
