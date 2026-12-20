"""Tests for empirical Encrypt->Quantum-Decrypt->Complexity->Increase-Key loop & LWE phase diagram."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from socrate_crypto.cli import main as cli_main
from socrate_crypto.pqc_complexity_loop import run_full_complexity_loop

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestPqcComplexityLoop(unittest.TestCase):
    def test_empirical_complexity_fits_and_lwe_phase_diagram(self) -> None:
        rep = run_full_complexity_loop(sym_min_bits=2, sym_max_bits=11)
        self.assertTrue(rep["all_gates_passed"])

        kf = rep["key_findings"]
        # Empirical Grover asymptotic slope should track 0.50 closely
        self.assertGreaterEqual(kf["grover_empirical_exponent_k_ge_4"], 0.42)
        self.assertLessEqual(kf["grover_empirical_exponent_k_ge_4"], 0.58)
        self.assertAlmostEqual(kf["classical_bruteforce_exponent"], 1.0, places=4)
        self.assertAlmostEqual(kf["rsa_shor_qubit_linear_slope"], 2.0, places=4)

        lwe = rep["lwe_phase_diagram"]
        self.assertEqual(lwe["total_trials"], 35)
        self.assertGreaterEqual(lwe["total_broken_by_lll"], 5)
        self.assertGreaterEqual(lwe["total_resisted_honest_ok"], 10)
        # Increasing dimension lowers the noise bound needed to resist LLL
        b_n2 = lwe["phase_boundaries"][0]["max_broken_noise_bound"]
        b_n6 = lwe["phase_boundaries"][-1]["max_broken_noise_bound"]
        self.assertGreaterEqual(b_n2, b_n6)

    def test_keylength_loop_cli_md_and_strict(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["keylength-loop", "--min-bits", "2", "--max-bits", "10", "--format", "md", "--strict"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("Diagramme de Phase 2D Toy-LWE", out)
        self.assertIn("Grover", out)

    def test_committed_complexity_reports_exist_and_pass(self) -> None:
        s_path = REPO_ROOT / "reports" / "pqc_complexity_loop.json"
        a_path = REPO_ROOT / "reports" / "alice_bob_complexity_loop.json"
        self.assertTrue(s_path.is_file())
        self.assertTrue(a_path.is_file())

        s_doc = json.loads(s_path.read_text(encoding="utf-8"))
        self.assertTrue(s_doc["all_gates_passed"])
        self.assertEqual(s_doc["symmetric_loop"]["bit_range"], [2, 13])

        a_doc = json.loads(a_path.read_text(encoding="utf-8"))
        self.assertTrue(a_doc["all_gates_passed"])
        self.assertEqual(a_doc["remote_qpu_calls"], 0)
        self.assertTrue(a_doc["physical_cat_phase_noise_sweep"]["phase_flip_grows_with_nbar"])


if __name__ == "__main__":
    unittest.main()
