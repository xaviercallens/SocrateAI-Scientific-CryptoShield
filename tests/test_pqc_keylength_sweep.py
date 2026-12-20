"""Tests for step-by-step 2-bit-to-PQC quantum key-length resistance sweep & Alice-Bob SDK report."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from socrate_crypto.cli import main as cli_main
from socrate_crypto.pqc_keylength_sweep import run_full_keylength_sweep

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestPqcKeylengthSweep(unittest.TestCase):
    def test_step_by_step_sweep_starts_at_2_bits_and_identifies_thresholds(self) -> None:
        rep = run_full_keylength_sweep(live_min_bits=2, live_max_bits=10)
        self.assertTrue(rep["all_gates_passed"])

        sym = rep["symmetric_grover_sweep"]
        bits_list = [s["key_bits"] for s in sym["live_steps"]]
        self.assertEqual(bits_list, list(range(2, 11)))
        self.assertTrue(sym["all_live_keys_broken"])
        self.assertEqual(sym["live_steps"][0]["grover_oracle_queries"], 1)
        self.assertAlmostEqual(sym["live_steps"][0]["target_key_probability"], 1.0, places=6)
        self.assertEqual(sym["minimum_quantum_resistant_key_bits_128_floor"], 256)

        rsa = rep["rsa_shor_sweep"]
        self.assertTrue(rsa["all_live_rsa_broken"])
        self.assertIsNone(rsa["minimum_quantum_resistant_key_bits"])

        lwe = rep["lattice_lwe_sweep"]
        self.assertEqual(lwe["weak_noise_broken_count"], 5)
        self.assertEqual(lwe["hard_noise_resisted_count"], 5)
        self.assertTrue(all(p["passes_quantum_floor"] for p in lwe["fips203_core_svp_thresholds"]))

    def test_keylength_sweep_cli_md_and_strict(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["keylength-sweep", "--min-bits", "2", "--max-bits", "8", "--format", "md", "--strict"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("Minimum Quantum-Resistant Length", out)
        self.assertIn("ML-KEM-1024", out)
        self.assertIn("BROKEN_LIVE_SIM", out)

    def test_committed_reports_exist_and_pass(self) -> None:
        stdlib_json = REPO_ROOT / "reports" / "pqc_keylength_sweep.json"
        anb_json = REPO_ROOT / "reports" / "alice_bob_keylength_sweep.json"
        self.assertTrue(stdlib_json.is_file())
        self.assertTrue(anb_json.is_file())

        s_doc = json.loads(stdlib_json.read_text(encoding="utf-8"))
        self.assertTrue(s_doc["all_gates_passed"])
        self.assertEqual(s_doc["symmetric_grover_sweep"]["live_bit_range"], [2, 12])

        a_doc = json.loads(anb_json.read_text(encoding="utf-8"))
        self.assertTrue(a_doc["all_gates_passed"])
        self.assertEqual(a_doc["remote_qpu_calls"], 0)
        self.assertEqual([r["key_bits"] for r in a_doc["sweeps"]], [2, 3, 4, 5, 6])
        for row in a_doc["sweeps"]:
            for bres in row["backends"].values():
                self.assertTrue(bres["passed"])
                self.assertTrue(bres["plaintext_match"])


if __name__ == "__main__":
    unittest.main()
