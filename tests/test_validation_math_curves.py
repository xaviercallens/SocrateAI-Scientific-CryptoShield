"""Independent validation: curve metadata (findings M1, M2, M3, M6).

Recomputes subgroup orders and cofactors from first principles (curve polynomials, OpenSSL
explicit parameters) instead of trusting the catalog.
"""

from __future__ import annotations

import math
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _validation_helpers import is_probable_prime, openssl_explicit_params  # noqa: E402
from socrate_crypto.classical_models import evaluate_classical_security  # noqa: E402
from socrate_crypto.curves import CURVE_CATALOG  # noqa: E402
from socrate_crypto.risk_engine import assess_curve  # noqa: E402

OPENSSL_NAMES = {
    "P-192": "prime192v1",
    "P-224": "secp224r1",
    "K-233": "sect233k1",
    "B-233": "sect233r1",
    "secp256k1": "secp256k1",
    "P-256": "prime256v1",
    "BrainpoolP256r1": "brainpoolP256r1",
    "P-384": "secp384r1",
    "BrainpoolP384r1": "brainpoolP384r1",
    "P-521": "secp521r1",
}


def _bls12(x: int):
    r = x**4 - x**2 + 1
    p = (x - 1) ** 2 * r // 3 + x
    t = x + 1
    return p, r, t


class TestPairingCurveCofactors(unittest.TestCase):
    """M1: the G1 cofactors of BLS12-381 and BLS12-461 are not 1."""

    def _check_bls12(self, name: str, x: int, expected_h: int, h_log2: float) -> None:
        p, r, t = _bls12(x)
        spec = CURVE_CATALOG[name]
        self.assertTrue(is_probable_prime(p))
        self.assertTrue(is_probable_prime(r))
        self.assertEqual(p.bit_length(), spec.field_bits)
        self.assertEqual(r, spec.subgroup_order)
        self.assertEqual(r.bit_length(), spec.subgroup_bits)
        n_e = p + 1 - t
        h, rem = divmod(n_e, r)
        self.assertEqual(rem, 0, "r must divide #E(F_p)")
        self.assertEqual(h, (x - 1) ** 2 // 3, "G1 cofactor is (x-1)^2/3 for BLS12")
        self.assertEqual(h, expected_h)
        self.assertEqual(spec.cofactor, h)
        self.assertAlmostEqual(math.log2(h), h_log2, places=2)
        self.assertLessEqual(t * t, 4 * p)  # Hasse bound
        # Embedding degree 12: r | p^12 - 1 and no smaller k
        k = next(k for k in range(1, 13) if pow(p, k, r) == 1)
        self.assertEqual(k, 12)
        self.assertEqual(spec.embedding_degree, 12)

    def test_bls12_381_cofactor(self) -> None:
        self._check_bls12("BLS12-381", -0xD201000000010000, 0x396C8C005555E1568C00AAAB0000AAAB, 125.84)

    def test_bls12_461_cofactor_from_x(self) -> None:
        x = -(1 << 77) + (1 << 50) + (1 << 33)
        self._check_bls12("BLS12-461", x, 0x1555554FFFFD55AAAB01556AAA7FFFEAAAAAAAB, 152.42)

    def test_bn254_prime_order(self) -> None:
        x = 4965661367192848881
        p = 36 * x**4 + 36 * x**3 + 24 * x**2 + 6 * x + 1
        r = 36 * x**4 + 36 * x**3 + 18 * x**2 + 6 * x + 1
        t = 6 * x * x + 1
        spec = CURVE_CATALOG["BN254"]
        self.assertEqual(p + 1 - t, r)  # prime order: cofactor 1
        self.assertEqual(spec.cofactor, 1)
        self.assertEqual(spec.subgroup_order, r)

    def test_montgomery_edwards_orders(self) -> None:
        l25519 = 2**252 + 27742317777372353535851937790883648493
        l448 = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
        self.assertEqual(CURVE_CATALOG["Curve25519"].subgroup_order, l25519)
        self.assertEqual(CURVE_CATALOG["Curve448"].subgroup_order, l448)
        self.assertEqual(CURVE_CATALOG["Curve25519"].cofactor, 8)
        self.assertEqual(CURVE_CATALOG["Curve448"].cofactor, 4)


class TestNamedCurveOrdersAgainstOpenSSL(unittest.TestCase):
    """M2: subgroup sizes match OpenSSL (B-233 has a 233-bit n with h = 2)."""

    def test_b233_subgroup_bits(self) -> None:
        spec = CURVE_CATALOG["B-233"]
        self.assertEqual(spec.subgroup_bits, 233)
        self.assertEqual(spec.subgroup_order.bit_length(), 233)
        self.assertEqual(spec.cofactor, 2)

    def test_orders_and_cofactors_match_openssl(self) -> None:
        checked = 0
        for name, osn in OPENSSL_NAMES.items():
            with self.subTest(curve=name):
                params = openssl_explicit_params(osn)
                if params is None:
                    continue
                spec = CURVE_CATALOG[name]
                self.assertEqual(spec.subgroup_order, params["Order"])
                self.assertEqual(spec.subgroup_bits, int(params["Order"]).bit_length())
                self.assertEqual(spec.cofactor, params["Cofactor"])
                self.assertTrue(is_probable_prime(int(params["Order"])))
                checked += 1
        if checked == 0:
            self.skipTest("openssl explicit parameters unavailable")

    def test_every_catalog_entry_is_consistent(self) -> None:
        for name, spec in CURVE_CATALOG.items():
            with self.subTest(curve=name):
                self.assertGreater(spec.subgroup_order, 1)
                self.assertTrue(is_probable_prime(spec.subgroup_order))
                self.assertEqual(spec.subgroup_order.bit_length(), spec.subgroup_bits)
                self.assertGreaterEqual(spec.cofactor, 1)


class TestNoSubgroupTrap(unittest.TestCase):
    """M3: a subgroup smaller than the base field (BLS12 rho ~ 1.5) earns no extra score."""

    def test_bls12_rho_is_by_design_and_not_scored(self) -> None:
        for name in ("BLS12-381", "BLS12-461"):
            with self.subTest(curve=name):
                spec = CURVE_CATALOG[name]
                rho = spec.field_bits / spec.subgroup_order_log2
                self.assertGreater(rho, 1.4)
                self.assertLess(rho, 1.55)
                self.assertNotIn("SUBGROUP TRAP", spec.notes.upper())
                a = assess_curve(spec)
                self.assertFalse(any("Subgroup-vs-field gap" in v for v in a.optimization_vectors))
        # BLS12-381 Pollard rho on the 255-bit r is ~127 bits before the GLV speedup
        bls = evaluate_classical_security(CURVE_CATALOG["BLS12-381"])
        self.assertAlmostEqual(bls.pollard_rho_bits + bls.automorphism_loss_bits, 127.75, delta=0.05)

    def test_algebraic_score_has_no_gap_bonus(self) -> None:
        # BLS12-381: 10 base + 38 pairing + 18 GLV + 10 small coefficients + 4 not twist-secure
        self.assertEqual(assess_curve(CURVE_CATALOG["BLS12-381"]).algebraic_optimization_score, 80.0)


class TestExactRhoLog2(unittest.TestCase):
    """M6: rho uses the exact log2(r), not ceil(log2 r)."""

    def test_rho_uses_exact_log2(self) -> None:
        for name, spec in CURVE_CATALOG.items():
            with self.subTest(curve=name):
                expected = round(
                    0.5 * math.log2(spec.subgroup_order)
                    + 0.5 * math.log2(math.pi / 2.0)
                    - math.log2(spec.endomorphism_speedup),
                    2,
                )
                self.assertEqual(evaluate_classical_security(spec).pollard_rho_bits, expected)

    def test_brainpool_and_bn254_differ_from_ceil(self) -> None:
        # These orders are far from a power of two, so ceil(log2 r) would overstate rho.
        for name in ("BN254", "BrainpoolP256r1", "BrainpoolP384r1"):
            spec = CURVE_CATALOG[name]
            self.assertLess(spec.subgroup_order_log2, spec.subgroup_bits - 0.3)


if __name__ == "__main__":
    unittest.main()
