"""Independent validation: risk tiers exclude the HYPOTHETICAL r/3 term (finding M4)."""

from __future__ import annotations

import dataclasses
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto import classical_models, risk_engine  # noqa: E402
from socrate_crypto.ai_math_risk import AlgorithmAiMathAssessment, evaluate_all_deployed_algorithms  # noqa: E402
from socrate_crypto.epistemic import MODEL_OUTPUT_HAND_WEIGHTED  # noqa: E402
from socrate_crypto.risk_engine import CurveRiskAssessment, rank_all_curves, to_markdown_table  # noqa: E402

# Tiers after the validation fixes (no r/3 term, no BLS12 gap bonus, no BN254 override, exact log2 r).
EXPECTED_CURVE_TIERS = {
    "BN254": "HIGH",
    "K-233": "HIGH",
    "P-192": "HIGH",
    "BLS12-381": "ELEVATED",
    "B-233": "ELEVATED",
    "BLS12-461": "ELEVATED",
    "P-224": "ELEVATED",
    "secp256k1": "ELEVATED",
    "P-256": "ELEVATED",
    "Curve25519": "ELEVATED",
    "BrainpoolP256r1": "INTERIM_STOPGAP",
    "BrainpoolP384r1": "INTERIM_STOPGAP",
    "Curve448": "INTERIM_STOPGAP",
    "P-384": "INTERIM_STOPGAP",
    "P-521": "INTERIM_STOPGAP",
}

EXPECTED_ALGORITHM_TIERS = {
    "Finite-Field DH / DSA (<= 2048-bit & IKE Groups 22-24)": "CRITICAL",
    "BN254 (alt_bn128 Pairings)": "HIGH",
    "Deprecated / Binary ECC (P-192, P-224, K-233, B-233)": "HIGH",
    "RSA-2048 (PKCS#1 / PSS / OAEP)": "HIGH",
    "BLS12-381 (Pairing Signatures & ZK)": "HIGH",
    "NIST P-256 (secp256r1 / prime256v1)": "ELEVATED",
    "secp256k1 (ECDSA / Schnorr)": "ELEVATED",
    "Curve25519 (X25519 / Ed25519 Standalone)": "ELEVATED",
    "Imaginary Quadratic Class Groups & VDFs (Wesolowski / Pietrzak)": "ELEVATED",
    "RSA-3072 / RSA-4096": "MONITOR_STRUCTURAL",
    "NIST P-384 & P-521 (ECDSA / ECDH)": "MONITOR_STRUCTURAL",
    "AES-128": "MONITOR_STRUCTURAL",
}


def _without_hypothetical(curve):
    return dataclasses.replace(classical_models.evaluate_classical_security(curve), hypothetical_cube_root_bits=999.0)


def _with_extreme_hypothetical(curve):
    return dataclasses.replace(classical_models.evaluate_classical_security(curve), hypothetical_cube_root_bits=1.0)


class TestCurveTiersExcludeHypothetical(unittest.TestCase):
    def test_tiers_and_scores_are_invariant_to_the_r_over_3_term(self) -> None:
        base = {a.curve_name: (a.risk_tier, a.composite_risk_score) for a in rank_all_curves()}
        for patched in (_without_hypothetical, _with_extreme_hypothetical):
            with mock.patch.object(risk_engine, "evaluate_classical_security", patched):
                alt = {a.curve_name: (a.risk_tier, a.composite_risk_score) for a in rank_all_curves()}
            self.assertEqual(base, alt)

    def test_expected_tiers(self) -> None:
        got = {a.curve_name: a.risk_tier for a in rank_all_curves()}
        self.assertEqual(got, EXPECTED_CURVE_TIERS)

    def test_hypothetical_term_is_exposed_separately(self) -> None:
        names = {f.name for f in dataclasses.fields(CurveRiskAssessment)}
        self.assertIn("hypothetical_stress_score", names)
        self.assertIn("hypothetical_stress_composite_delta", names)
        self.assertIn("policy_score", names)
        self.assertNotIn("policy_and_stress_score", names)
        by = {a.curve_name: a for a in rank_all_curves()}
        self.assertEqual(by["BLS12-381"].hypothetical_stress_score, 38.0)
        self.assertEqual(by["BLS12-381"].hypothetical_stress_composite_delta, 9.5)
        self.assertEqual(by["P-384"].hypothetical_stress_score, 0.0)
        for a in by.values():
            self.assertEqual(a.composite_epistemic_tag, MODEL_OUTPUT_HAND_WEIGHTED)
            self.assertAlmostEqual(a.hypothetical_stress_composite_delta, 0.25 * a.hypothetical_stress_score)
            self.assertLessEqual(a.policy_score, 62.0)  # 10 base + 32 + 20: flags only
        md = to_markdown_table(rank_all_curves())
        self.assertIn("Hyp. stress Δ", md)
        self.assertIn("MODEL_OUTPUT (hand-weighted)", md)
        self.assertIn("never changes a tier", md)

    def test_no_bn254_override(self) -> None:
        bn = {a.curve_name: a for a in rank_all_curves()}["BN254"]
        # 95.4-bit STNFS figure (<= 96 bits) maps to 98, not a hand-set 100
        self.assertEqual(bn.classical_peer_score, 98.0)


class TestAlgorithmTiersExcludeHypothetical(unittest.TestCase):
    def test_policy_field_renamed_and_stress_exposed(self) -> None:
        names = {f.name for f in dataclasses.fields(AlgorithmAiMathAssessment)}
        self.assertNotIn("policy_deadline_score", names)
        self.assertIn("official_policy_score", names)
        self.assertIn("hypothetical_stress_score", names)

    def test_tiers_invariant_to_r_over_3_term(self) -> None:
        base = {a.algorithm: (a.risk_tier, a.composite_risk_score) for a in evaluate_all_deployed_algorithms()}
        for patched in (_without_hypothetical, _with_extreme_hypothetical):
            with mock.patch.object(risk_engine, "evaluate_classical_security", patched):
                alt = {a.algorithm: (a.risk_tier, a.composite_risk_score) for a in evaluate_all_deployed_algorithms()}
            self.assertEqual(base, alt)

    def test_expected_tiers(self) -> None:
        got = {a.algorithm: a.risk_tier for a in evaluate_all_deployed_algorithms()}
        for alg, tier in EXPECTED_ALGORITHM_TIERS.items():
            with self.subTest(algorithm=alg):
                self.assertEqual(got[alg], tier)

    def test_composite_formula_uses_policy_only(self) -> None:
        for a in evaluate_all_deployed_algorithms():
            with self.subTest(algorithm=a.algorithm):
                expected = round(
                    0.35 * a.ai_algebraic_surface_score
                    + 0.35 * a.peer_cryptanalysis_quantum_score
                    + 0.30 * a.official_policy_score,
                    1,
                )
                self.assertEqual(a.composite_risk_score, expected)
                self.assertEqual(a.composite_epistemic_tag, MODEL_OUTPUT_HAND_WEIGHTED)


if __name__ == "__main__":
    unittest.main()
