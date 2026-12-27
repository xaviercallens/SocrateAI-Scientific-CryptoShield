"""Unit & integration tests for Unified JEPA-SecLM (v3+v4), Pure-CPU P0 Inference, Ollama CPU Guard & T4 Handoff."""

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
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from socrate_crypto import cli  # noqa: E402
from socrate_crypto import jepa_seclm_infer as JINF  # noqa: E402
from socrate_crypto import jepa_seclm_unified as JUNI  # noqa: E402

ARTIFACTS_DIR = ROOT / "artifacts" / "jepa_seclm"
PREREG_PATH = ROOT / "prereg" / "JEPA-SECLM-T4-01.json"


class TestJepaSecLmUnifiedCpuAndT4Handoff(unittest.TestCase):
    def test_unified_corpus_split_isolation_seals_and_rustc(self) -> None:
        has_rustc = shutil.which("rustc") is not None
        corpus = JUNI.build_jepa_seclm_unified_corpus(verify_rustc=has_rustc)
        self.assertEqual(corpus["candidates"]["n"], 272)
        self.assertEqual(corpus["candidates"]["oracle_pass"], 136)
        self.assertEqual(corpus["candidates"]["oracle_fail"], 136)
        self.assertEqual(corpus["candidates"]["train_tasks"], 34)
        self.assertEqual(corpus["candidates"]["test_tasks"], 34)
        self.assertEqual(corpus["candidates"]["sft_train_rows"], 68)
        self.assertEqual(corpus["candidates"]["dpo_train_pairs"], 136)
        self.assertEqual(corpus["candidates"]["heldout_rows"], 136)

        audits = corpus["audits"]
        self.assertTrue(audits["zero_comments"])
        self.assertTrue(audits["disjoint_splits"])
        self.assertEqual(audits["train_test_task_overlap"], [])
        self.assertTrue(audits["length_deconfounded"], audits["length_auroc"])
        self.assertTrue(audits["heldout_length_deconfounded"], audits["heldout_length_auroc"])
        self.assertTrue(audits["zero_leakage_dedup_ok"], audits["max_test_train_jaccard"])
        self.assertTrue(audits["sft_contains_zero_test_rows"])
        self.assertTrue(audits["dpo_contains_zero_test_rows"])
        self.assertTrue(audits["heldout_contains_zero_train_rows"])
        self.assertTrue(audits["oracle_no_llm_judge"]["passed"])
        self.assertTrue(audits["deanonymization_canary"]["passed"], audits["deanonymization_canary"])
        if has_rustc:
            self.assertTrue(audits["rustc_compile"]["all_compiled"])
            self.assertEqual(audits["rustc_compile"]["compiled_ok"], 272)

        # Verify committed SHA-256 seal & prereg digest parity
        seal = json.loads((ARTIFACTS_DIR / "jepa_seclm_unified_v4.sha256.json").read_text(encoding="utf-8"))
        self.assertEqual(seal["candidate_set_sha256"], corpus["candidate_set_sha256"])
        for fname, expected_sha in seal["files_sha256"].items():
            fpath = ARTIFACTS_DIR / fname
            self.assertTrue(fpath.is_file(), fname)
            self.assertEqual(hashlib.sha256(fpath.read_bytes()).hexdigest(), expected_sha, fname)

        # Verify prereg pins the exact same SHA-256 digests and proposes (never self-promotes) tier
        prereg = json.loads(PREREG_PATH.read_text(encoding="utf-8"))
        self.assertEqual(prereg["id"], "JEPA-SECLM-T4-01")
        self.assertIn("awaiting human review", prereg["tier"])
        for k, v in seal["files_sha256"].items():
            self.assertEqual(prereg["pinned_dataset_digests"][k], v)
        self.assertEqual(prereg["pinned_dataset_digests"]["candidate_set_sha256"], corpus["candidate_set_sha256"])

        # Prior v1..v4 sealed files remain untouched
        for ver in ("v1", "v2", "v3", "v4"):
            self.assertTrue((ARTIFACTS_DIR / f"pqc_rust_jepa_seclm_{ver}.jsonl").is_file())

    def test_cpu_native_model_p0_orthogonality_heldout_auroc_and_negative_controls(self) -> None:
        model = JINF.load_cpu_native_model(ARTIFACTS_DIR / "jepa_seclm_cpu_model_v1.json")
        self.assertEqual(model["schema"], JINF.CPU_MODEL_SCHEMA)
        self.assertTrue(model["training_split_only"])
        self.assertLess(model["p0_length_orthogonality_residual"], 1e-12)

        ev = model["heldout_evaluation"]
        self.assertEqual(ev["gpu_vram_mib"], 0)
        self.assertEqual(ev["heldout_tasks"], 34)
        self.assertEqual(ev["heldout_candidates"], 136)
        self.assertGreaterEqual(ev["heldout_auroc"], 0.68)
        self.assertGreaterEqual(ev["negative_controls"]["auroc_gain_over_length_baseline"], 0.13)
        self.assertTrue(ev["negative_controls"]["nc2_passed"])
        self.assertTrue(ev["h1_prereg_met"])

        # Split-isolation refusal on training with test rows
        corpus = JUNI.build_jepa_seclm_unified_corpus(verify_rustc=False)
        with self.assertRaises(ValueError):
            JINF.train_cpu_native_model(corpus["heldout_rows"])
        with self.assertRaises(ValueError):
            JINF.evaluate_cpu_model_heldout(model, [r for r in corpus["rows"] if r["split"] == "train"])

    def test_cpu_native_scoring_and_cli_on_runux_rust_and_heldout(self) -> None:
        # 1. Held-out CLI evaluation JSON & MD + fail-below gate
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["jepa-sec", "--eval-heldout", "--backend", "cpu-native", "--fail-below", "0.65"])
        self.assertEqual(rc, 0)
        rep = json.loads(buf.getvalue())
        self.assertGreaterEqual(rep["heldout_auroc"], 0.68)
        self.assertEqual(rep["gpu_vram_mib"], 0)

        buf_fail = io.StringIO()
        with redirect_stdout(buf_fail):
            rc_fail = cli.main(["jepa-sec", "--eval-heldout", "--backend", "cpu-native", "--fail-below", "0.99"])
        self.assertEqual(rc_fail, 1)

        # 2. Live CPU scan of real RunuX Rust module
        runux_fips = ROOT / "patches" / "wave3" / "runux_kernel" / "src" / "fips202.rs"
        buf_scan = io.StringIO()
        with redirect_stdout(buf_scan):
            rc_scan = cli.main(["jepa-sec", "--file", str(runux_fips), "--backend", "cpu-native", "--format", "json"])
        self.assertEqual(rc_scan, 0)
        scan_rep = json.loads(buf_scan.getvalue())
        self.assertEqual(scan_rep["backend_used"], "cpu_native")
        self.assertEqual(scan_rep["gpu_vram_mib"], 0)
        self.assertGreaterEqual(scan_rep["functions_scored"], 1)

    def test_ollama_cpu_ssrf_guard_and_strict_num_gpu_zero(self) -> None:
        # Non-loopback URL MUST be refused fail-closed
        with self.assertRaises(ValueError):
            JINF.probe_ollama_cpu_models("http://169.254.169.254:11434")
        with self.assertRaises(ValueError):
            JINF.score_snippet_ollama_cpu("pub fn f() -> bool { true }", base_url="https://evil.example.com")

        # Mocked loopback Ollama call verifies num_gpu=0 and keep_alive=0 in outgoing payload
        captured_payloads = []

        class _FakeResp:
            def __init__(self, data: bytes) -> None:
                self._data = data

            def read(self) -> bytes:
                return self._data

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        def _fake_urlopen(req, timeout=10.0):  # type: ignore[no-untyped-def]
            if req.data:
                captured_payloads.append(json.loads(req.data.decode("utf-8")))
            return _FakeResp(
                json.dumps({
                    "response": '{"verdict": "LIKELY_SECURE", "security_score": 0.91, "rationale": "constant-time XOR-OR fold"}'
                }).encode("utf-8")
            )

        with mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen):
            res = JINF.score_snippet_ollama_cpu(
                "pub fn ct(a: &[u8; 32], b: &[u8; 32]) -> bool { let mut d = 0u8; for i in 0..32 { d |= a[i] ^ b[i]; } d == 0 }",
                model_tag="hivemind-jepa-seclm:v4",
            )
        self.assertEqual(res["backend_used"], "ollama_cpu")
        self.assertEqual(res["gpu_vram_mib"], 0)
        self.assertEqual(res["ollama_num_gpu"], 0)
        self.assertEqual(res["keep_alive"], 0)
        self.assertEqual(res["verdict"], "LIKELY_SECURE")
        self.assertAlmostEqual(res["security_score"], 0.91, places=4)
        self.assertEqual(captured_payloads[0]["options"]["num_gpu"], 0)
        self.assertEqual(captured_payloads[0]["keep_alive"], 0)

        # Verify tampered CPU model JSON is rejected fail-closed by SHA-256 seal check
        with tempfile.TemporaryDirectory() as td:
            bad_model = Path(td) / "tampered.json"
            doc = json.loads((ARTIFACTS_DIR / "jepa_seclm_cpu_model_v1.json").read_text(encoding="utf-8"))
            doc["bias"] = 99.0
            bad_model.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaises(ValueError):
                JINF.load_cpu_native_model(bad_model)

    def test_deploy_cpu_script_exists_and_uses_zero_gpu(self) -> None:
        script = ROOT / "scripts" / "deploy_jepa_seclm_cpu.sh"
        self.assertTrue(script.is_file())
        txt = script.read_text(encoding="utf-8")
        self.assertIn('CUDA_VISIBLE_DEVICES=""', txt)
        self.assertIn('OLLAMA_NUM_GPU="0"', txt)
        self.assertIn("cpu-native", txt)


if __name__ == "__main__":
    unittest.main()
