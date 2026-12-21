"""Tests for Lean 4 static axiom discipline, S0..S4 AI-ECC+quantum extrapolation, and cat error opt."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from socrate_crypto.pqc_ai_quantum_extrapolation import (
    build_extrapolation_report,
    render_ai_quantum_scenarios_svg,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestAiQuantumExtrapolationAndLeanHygiene(unittest.TestCase):
    def test_scenario_matrix_matches_lean4_theorems(self) -> None:
        rep = build_extrapolation_report()
        sc = {s["scenario_id"]: s for s in rep["scenario_extrapolation"]["scenarios"]}
        self.assertTrue(rep["scenario_extrapolation"]["all_scenarios_runux_sxpq_ge_128"])

        # Mirrors Lean Theorem 11 (AI-ECC O(2^(n/3)) stress test)
        self.assertEqual(sc["S1_AI_ECC_CUBE_ROOT"]["security_bits"]["ECC-P256"], 85.0)
        self.assertEqual(sc["S1_AI_ECC_CUBE_ROOT"]["security_bits"]["ECC-P384"], 128.0)

        # Mirrors Lean Theorem 14 (S3: 0.220 * beta)
        s3 = sc["S3_OPT_Q_ERR_PLUS_QWALK"]["security_bits"]
        self.assertLess(s3["ML-KEM-512"], 128.0)
        self.assertGreaterEqual(s3["ML-KEM-768"], 128.0)
        self.assertGreaterEqual(s3["ML-KEM-1024"], 128.0)

        # Mirrors Lean Theorem 13 & 15 (S4: 0.200 * beta extreme stress test)
        s4 = sc["S4_EXTREME_STRESS_TEST"]["security_bits"]
        self.assertLess(s4["ML-KEM-512"], 128.0)
        self.assertLess(s4["ML-KEM-768"], 128.0)
        self.assertEqual(s4["ML-KEM-1024"], 174.6)
        self.assertEqual(s4["RunuX-SXPQ-Triple"], 174.6)
        self.assertEqual(sc["S4_EXTREME_STRESS_TEST"]["min_bkz_beta_for_128bit"], 640)

        # Cat-qubit error optimization strictly improves over unoptimized baseline
        opt = rep["cat_error_optimization"]["optimal_point"]
        self.assertLess(opt["total_error_opt"], opt["total_error_base"])

        svg = render_ai_quantum_scenarios_svg(rep)
        self.assertTrue(svg.startswith("<svg"))
        self.assertTrue(svg.rstrip().endswith("</svg>"))

    def test_new_lean_file_static_axiom_discipline(self) -> None:
        lf = REPO_ROOT / "lean" / "RunuxPqcEnvelopeAndAiThresholds.lean"
        self.assertTrue(lf.is_file())
        raw = lf.read_text(encoding="utf-8")
        # Strip block and line comments
        no_block = re.sub(r"/-.*?-/", "", raw, flags=re.S)
        no_comments = re.sub(r"--.*$", "", no_block, flags=re.M)
        for forbidden in (r"\bsorry\b", r"\badmit\b", r"\bnative_decide\b", r"^\s*axiom\s+"):
            self.assertIsNone(
                re.search(forbidden, no_comments, flags=re.M),
                f"Forbidden Lean token matched {forbidden}",
            )
        # Every theorem must have a matching #print axioms check
        thms = re.findall(r"^theorem\s+(\w+)", no_comments, flags=re.M)
        self.assertEqual(len(thms), 16)
        for t in thms:
            self.assertIn(f"#print axioms CryptoShield.RunuxSxpqAndAiThresholds.{t}", raw)

    def test_committed_extrapolation_artifacts_match_deterministic_sha256(self) -> None:
        j_path = REPO_ROOT / "reports" / "pqc_ai_quantum_extrapolation.json"
        m_path = REPO_ROOT / "reports" / "pqc_ai_quantum_extrapolation.md"
        s_path = REPO_ROOT / "reports" / "pqc_ai_quantum_scenarios.svg"
        self.assertTrue(j_path.is_file())
        self.assertTrue(m_path.is_file())
        self.assertTrue(s_path.is_file())
        saved = json.loads(j_path.read_text(encoding="utf-8"))
        fresh = build_extrapolation_report()
        self.assertEqual(saved["bundle_sha256"], fresh["bundle_sha256"])


if __name__ == "__main__":
    unittest.main()
