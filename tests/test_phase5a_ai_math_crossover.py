"""Phase 5A unit & isolation tests: AI-math claim taxonomy, BSD/ATG signals & L_q[alpha,c] crossover."""

from __future__ import annotations

import io
import json
import math
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from socrate_crypto import ai_math_risk as AMR  # noqa: E402
from socrate_crypto import ai_math_signals as AMS  # noqa: E402
from socrate_crypto import cli  # noqa: E402
from socrate_crypto import risk_engine as RE  # noqa: E402
from socrate_crypto.curves import CURVE_CATALOG  # noqa: E402


class TestPhase5AAiMathSignalsAndCrossover(unittest.TestCase):
    def test_signal_taxonomy_valid_and_zero_direct_break_for_bsd_rh_lattices(self) -> None:
        signals = AMS.list_ai_math_claim_signals()
        self.assertGreaterEqual(len(signals), 7)
        by_id = {s["signal_id"]: s for s in signals}

        for req_id in (
            "OPENAI-BSD-RANK-2026-12-19",
            "OPENAI-ATG-2026-12-11",
            "OPENAI-TATE-SHAFAREVICH-2026-12-19",
            "ZHANG-ECDLP-L-HALF-2026-12-16",
            "ANTHROPIC-LATTICES-2026-11-30",
            "ANTHROPIC-CRYPTO-NOTES-2026-12-22",
            "ALPOGE-CLAUDE-RH-GRH",
        ):
            self.assertIn(req_id, by_id, req_id)
            s = by_id[req_id]
            self.assertIn(s["verification_stage"], AMS.VALID_VERIFICATION_STAGES, req_id)
            self.assertIn(s["transferable_method_watch"], AMS.VALID_TRANSFERABLE_WATCH, req_id)
            self.assertEqual(s["direct_break_risk"], 0.0, req_id)

        bsd = AMS.get_ai_math_claim_signal("OPENAI-BSD-RANK-2026-12-19")
        self.assertEqual(bsd.epistemic_tag, "PREPRINT")
        self.assertEqual(bsd.verification_stage, "MACHINE_CHECKED_STATEMENT")
        self.assertEqual(bsd.transferable_method_watch, "HIGH")
        self.assertEqual(by_id["ALPOGE-CLAUDE-RH-GRH"]["epistemic_tag"], "EXTERNAL_CLAIM_UNVERIFIED")
        self.assertEqual(len(AMR.get_ai_math_claim_signals()), len(signals))

        with self.assertRaises(KeyError):
            AMS.get_ai_math_claim_signal("NONEXISTENT-SIGNAL")

    def test_asymptotic_crossover_math_and_m4_isolation(self) -> None:
        # Baseline scores before calling crossover engine
        p256_before = RE.assess_curve(CURVE_CATALOG["P-256"])
        p384_before = RE.assess_curve(CURVE_CATALOG["P-384"])
        bn254_before = RE.assess_curve(CURVE_CATALOG["BN254"])

        # Zhang Dec 16, 2026 stated leading bound: L_q[1/2, sqrt(12)]
        rep = AMS.compute_asymptotic_crossover(0.5, math.sqrt(12.0))
        self.assertEqual(rep["epistemic_tag"], "HYPOTHETICAL")
        self.assertTrue(rep["isolated_from_risk_engine"])
        self.assertEqual(rep["verdict"], "ASYMPTOTIC_ONLY_SLOWER_THAN_RHO_AT_256")
        by_b = {e["bits"]: e for e in rep["evaluations"]}
        self.assertAlmostEqual(by_b[256]["l_notation_leading_log2"], 151.5, delta=0.2)
        self.assertFalse(by_b[256]["beats_pollard_rho_leading_term"])
        # Crossover below Pollard-rho happens near ~388 bits
        self.assertIsNotNone(rep["crossover_below_pollard_rho_bits"])
        self.assertGreater(rep["crossover_below_pollard_rho_bits"], 380.0)
        self.assertLess(rep["crossover_below_pollard_rho_bits"], 400.0)

        # Aggressive c=2.0 stress model beats Pollard-rho at 256b and shows diminishing P-384 gain
        rep_c2 = AMS.compute_asymptotic_crossover(0.5, 2.0)
        self.assertEqual(rep_c2["verdict"], "BELOW_POLLARD_RHO_AT_256_HYPOTHETICAL")
        self.assertLess(rep_c2["p384_marginal_gain_over_256_bits"], 25.0)

        # Strict M4 isolation: risk_engine composite scores & 16-algorithm count unaffected
        self.assertEqual(RE.assess_curve(CURVE_CATALOG["P-256"]), p256_before)
        self.assertEqual(RE.assess_curve(CURVE_CATALOG["P-384"]), p384_before)
        self.assertEqual(RE.assess_curve(CURVE_CATALOG["BN254"]), bn254_before)
        self.assertEqual(len(AMR.evaluate_all_deployed_algorithms()), 16)

        # Lattice threshold gap (Anthropic formal-math/lattices n >= 2^29 vs deployed n = 256)
        lat = AMS.compute_lattice_threshold_gap(2**29, deployed_n=256)
        self.assertFalse(lat["practical_break_at_deployed_n"])
        self.assertAlmostEqual(lat["log2_factor_above_deployed"], 21.0, places=4)

        # Fail-closed parameter validation
        for bad_alpha, bad_c in [(0.0, 2.0), (1.0, 2.0), (0.5, 0.0), (0.5, -1.0), (True, 2.0)]:
            with self.assertRaises(ValueError):
                AMS.compute_asymptotic_crossover(bad_alpha, bad_c)  # type: ignore[arg-type]

    def test_cli_ai_math_crossover_json_and_md(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["ai-math-crossover", "--alpha", "0.5", "--c", "3.4641016", "--include-signals"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["verdict"], "ASYMPTOTIC_ONLY_SLOWER_THAN_RHO_AT_256")
        self.assertIn("claim_signals", payload)
        self.assertGreaterEqual(len(payload["claim_signals"]), 7)

        buf_md = io.StringIO()
        with redirect_stdout(buf_md):
            rc_md = cli.main(["ai-math-crossover", "--alpha", "0.5", "--c", "2.0", "--format", "md"])
        self.assertEqual(rc_md, 0)
        self.assertIn("BELOW_POLLARD_RHO_AT_256_HYPOTHETICAL", buf_md.getvalue())


if __name__ == "__main__":
    unittest.main()
