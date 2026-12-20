"""Tests for hardware-bounded Linux max Grover (2..22b), RAM wall, extended RSA Shor & SVG chart."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from socrate_crypto.pqc_linux_max_sweep import (
    build_classical_ram_ceiling_table,
    render_scaling_curves_svg,
    run_linux_max_sweep,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestPqcLinuxMaxSweep(unittest.TestCase):
    def test_fast_sweep_and_svg_rendering(self) -> None:
        rep = run_linux_max_sweep(min_bits=2, max_bits=14)
        self.assertTrue(rep["all_gates_passed"])
        self.assertTrue(rep["grover_sweep"]["all_broken"])
        self.assertTrue(rep["rsa_extended_sweep"]["all_broken"])
        self.assertEqual(len(rep["rsa_extended_sweep"]["rows"]), 13)
        self.assertEqual(rep["rsa_extended_sweep"]["rows"][-1]["modulus_n"], 3599)

        slope = rep["grover_sweep"]["asymptotic_grover_log2_fit_k_ge_4"]["slope"]
        self.assertGreaterEqual(slope, 0.45)
        self.assertLessEqual(slope, 0.55)

        svg = render_scaling_curves_svg(rep)
        self.assertTrue(svg.startswith("<svg"))
        self.assertIn("Grover", svg)
        self.assertIn("Plafond Linux 8 GB", svg)
        self.assertTrue(svg.rstrip().endswith("</svg>"))

    def test_ram_ceiling_exact_8gb_boundary(self) -> None:
        tbl = {r["key_bits"]: r for r in build_classical_ram_ceiling_table()}
        self.assertTrue(tbl[22]["fits_8gb_linux_complex128"])
        self.assertTrue(tbl[29]["fits_8gb_linux_complex128"])
        self.assertFalse(tbl[30]["fits_8gb_linux_complex128"])
        self.assertTrue(tbl[30]["fits_8gb_linux_float64"])
        self.assertFalse(tbl[32]["fits_8gb_linux_float64"])

    def test_committed_linux_max_artifacts(self) -> None:
        j_path = REPO_ROOT / "reports" / "pqc_linux_max_sweep.json"
        m_path = REPO_ROOT / "reports" / "pqc_linux_max_sweep.md"
        s_path = REPO_ROOT / "reports" / "pqc_keylength_qubits_curves.svg"
        self.assertTrue(j_path.is_file())
        self.assertTrue(m_path.is_file())
        self.assertTrue(s_path.is_file())
        doc = json.loads(j_path.read_text(encoding="utf-8"))
        self.assertTrue(doc["all_gates_passed"])
        self.assertEqual(doc["grover_sweep"]["bit_range"], [2, 22])


if __name__ == "__main__":
    unittest.main()
