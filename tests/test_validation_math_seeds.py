"""Independent validation: NIST / X9.62 seed provenance (finding M9).

Regenerates every published seed with a naive POSIX srand48/drand48 written from the
specification (no jump-ahead, float-based ``floor(drand48() * 256)`` as a C program would
compute it), takes the official seeds and curve coefficients from OpenSSL when available,
and re-derives the X9.62 SHA-1 seed -> c relation independently.
"""

from __future__ import annotations

import hashlib
import math
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _validation_helpers import openssl_explicit_params  # noqa: E402
from socrate_crypto import nist_seeds  # noqa: E402


def naive_drand48_bytes(seed_ts: int, count: int) -> bytes:
    """srand48(seed_ts) then `count` calls of floor(drand48() * 256), stepping the LCG one by one."""
    x = ((seed_ts & 0xFFFFFFFF) << 16) | 0x330E  # srand48: high 32 bits = seed, low 16 = 0x330E
    out = bytearray()
    for _ in range(count):
        x = (0x5DEECE66D * x + 0xB) % (1 << 48)
        out.append(int((x / float(1 << 48)) * 256))
    return bytes(out)


def x962_c(seed: bytes, p: int) -> int:
    """ANSI X9.62 / FIPS 186-4 D.1.2 seed -> c, written independently of nist_seeds."""
    t = p.bit_length()
    s = (t - 1) // 160
    v = t - 160 * s
    c0 = int.from_bytes(hashlib.sha1(seed).digest(), "big") & ((1 << v) - 1)
    w = c0 & ~(1 << (v - 1))
    z = int.from_bytes(seed, "big")
    g = 8 * len(seed)
    for i in range(1, s + 1):
        w = (w << 160) | int.from_bytes(hashlib.sha1(((z + i) % (1 << g)).to_bytes(len(seed), "big")).digest(), "big")
    return w


class TestNaiveDrand48Regeneration(unittest.TestCase):
    def test_all_seeds_regenerate_with_naive_drand48(self) -> None:
        self.assertEqual(len(nist_seeds.NIST_SEED_RECORDS), 10)
        for rec in nist_seeds.NIST_SEED_RECORDS:
            with self.subTest(curve=rec.curve_name):
                idx = rec.candidate_index_1based
                stream = naive_drand48_bytes(rec.unix_timestamp, 20 * idx)
                candidate = stream[20 * (idx - 1):]
                self.assertEqual(candidate.hex(), rec.expected_seed_hex)
                # The seed first appears exactly at the candidate boundary (no non-aligned earlier hit)
                self.assertEqual(stream.find(bytes.fromhex(rec.expected_seed_hex)), 20 * (idx - 1))
                # Same result as the module's jump-ahead implementation
                self.assertEqual(nist_seeds.generate_drand48_seed(rec.unix_timestamp, idx), candidate.hex())

    def test_official_seeds_and_x962_relation_from_openssl(self) -> None:
        checked = 0
        for rec in nist_seeds.NIST_SEED_RECORDS:
            params = openssl_explicit_params(rec.openssl_name)
            if params is None or not params.get("seed_hex"):
                continue
            with self.subTest(curve=rec.curve_name):
                official = bytes.fromhex(str(params["seed_hex"]))
                p, b = int(params["Prime"]), int(params["B"])
                self.assertEqual(official.hex(), rec.expected_seed_hex)
                self.assertEqual(p, int(rec.prime_hex, 16))
                self.assertEqual(b, int(rec.b_hex, 16))
                self.assertEqual((b * b * x962_c(official, p) + 27) % p, 0)
                idx = rec.candidate_index_1based
                self.assertEqual(naive_drand48_bytes(rec.unix_timestamp, 20 * idx)[20 * (idx - 1):], official)
                checked += 1
        if checked == 0:
            self.skipTest("openssl explicit parameters with seeds unavailable")

    def test_x962_relation_on_recorded_parameters(self) -> None:
        for rec in nist_seeds.NIST_SEED_RECORDS:
            with self.subTest(curve=rec.curve_name):
                p, b = int(rec.prime_hex, 16), int(rec.b_hex, 16)
                self.assertEqual((b * b * x962_c(bytes.fromhex(rec.expected_seed_hex), p) + 27) % p, 0)

    def test_naive_generator_is_not_trivially_matching(self) -> None:
        # Negative control: a neighbouring timestamp or index does not reproduce the seed.
        rec = nist_seeds.NIST_SEED_RECORDS[0]
        idx = rec.candidate_index_1based
        self.assertNotEqual(
            naive_drand48_bytes(rec.unix_timestamp + 1, 20 * idx)[20 * (idx - 1):].hex(), rec.expected_seed_hex
        )
        self.assertNotEqual(naive_drand48_bytes(rec.unix_timestamp, 20 * idx)[20 * (idx - 2):20 * (idx - 1)].hex(),
                            rec.expected_seed_hex)


class TestProvenanceWording(unittest.TestCase):
    def test_chance_bound_and_interpretation(self) -> None:
        s = nist_seeds.summary_dict()
        self.assertTrue(s["all_seeds_matched"])
        self.assertEqual(s["chance_match_log2_per_curve"], -115)
        self.assertTrue(s["max_candidate_index_within_bound"])
        self.assertLess(max(r.candidate_index_1based for r in nist_seeds.NIST_SEED_RECORDS), 2**13)
        self.assertLessEqual(math.log2((2**32) * (2**13)) - 160, -115)
        self.assertIn("does not by itself exclude choice of run or acceptance criteria", s["interpretation"])
        self.assertIn("unverifiable from public sources at time of review", s["discovery_attribution"])
        self.assertNotIn("backdoor", repr(s).lower())

    def test_module_docstring_marks_attribution_unverifiable(self) -> None:
        doc = nist_seeds.__doc__ or ""
        self.assertIn("unverifiable from public sources at time of review", doc)
        self.assertIn("no primary source", doc)


if __name__ == "__main__":
    unittest.main()
