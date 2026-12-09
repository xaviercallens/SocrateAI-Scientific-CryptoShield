"""Validation tests for D1-D3: exact-integer LLL / HNP recovery, RFC 6979 nonces, in-process AES.

All key material is generated at run time; nothing key-shaped is stored in this file.
"""

from __future__ import annotations

import hashlib
import os
import random
import secrets
import sys
import time
import unittest
from fractions import Fraction
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto import hnp_lattice as H  # noqa: E402
from socrate_crypto import leak_resilience_loop as L  # noqa: E402
from socrate_crypto._aes_ref import aes_encrypt_block  # noqa: E402

try:  # test-only cross-checks; `cryptography` is not a project dependency
    from cryptography.hazmat.primitives import hashes as _c_hashes
    from cryptography.hazmat.primitives.asymmetric import ec as _c_ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    HAVE_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover
    HAVE_CRYPTOGRAPHY = False


def _gram_schmidt_exact(rows):
    ortho, mu = [], []
    for i, b in enumerate(rows):
        v = [Fraction(x) for x in b]
        mu_i = []
        for j in range(i):
            nj = sum(x * x for x in ortho[j])
            m = sum(Fraction(x) * y for x, y in zip(b, ortho[j])) / nj
            mu_i.append(m)
            v = [x - m * y for x, y in zip(v, ortho[j])]
        ortho.append(v)
        mu.append(mu_i)
    return ortho, mu


def _det_abs(rows):
    m = [[Fraction(x) for x in r] for r in rows]
    n = len(m)
    det = Fraction(1)
    for c in range(n):
        p = next((r for r in range(c, n) if m[r][c] != 0), None)
        if p is None:
            return Fraction(0)
        if p != c:
            m[c], m[p] = m[p], m[c]
        det *= m[c][c]
        for r in range(c + 1, n):
            f = m[r][c] / m[c][c]
            m[r] = [a - f * b for a, b in zip(m[r], m[c])]
    return abs(det)


class TestExactLLL(unittest.TestCase):
    def test_output_is_lll_reduced_and_same_lattice(self) -> None:
        rng = random.Random(5)
        for dim in (3, 5, 7):
            basis = [[rng.randrange(-2**60, 2**60) for _ in range(dim)] for _ in range(dim)]
            red = H.lll_reduce_exact(basis)
            self.assertEqual(_det_abs(red), _det_abs(basis))  # unimodular transform
            ortho, mu = _gram_schmidt_exact(red)
            norms = [sum(x * x for x in v) for v in ortho]
            for i in range(dim):
                for j in range(i):
                    self.assertLessEqual(abs(mu[i][j]), Fraction(1, 2))
            for k in range(1, dim):
                self.assertGreaterEqual(norms[k], (Fraction(3, 4) - mu[k][k - 1] ** 2) * norms[k - 1])

    def test_rejects_dependent_basis(self) -> None:
        with self.assertRaises(ValueError):
            H.lll_reduce_exact([[1, 2], [2, 4]])

    def test_compat_wrapper_is_exact(self) -> None:
        big = 2**200 + 12345
        red = L._lll_reduce([[big, 0], [big - 1, 1]])
        self.assertTrue(all(isinstance(x, int) for row in red for x in row))
        self.assertEqual(_det_abs(red), big)

    @unittest.skipUnless(H.fpylll_available(), "fpylll not installed (optional backend)")
    def test_fpylll_backend_agrees(self) -> None:  # pragma: no cover
        r = H.simulate_msb_leak_recovery("secp256k1", 128, 3, seed=1, backend="fpylll")
        self.assertTrue(r["recovered"])


class TestHNPRealSize(unittest.TestCase):
    """Real-size recovery on secp256k1, confirmed by d*G == Q."""

    def _run(self, leaked_bits: int, sigs: int, budget_s: float) -> None:
        for seed in (11, 12):
            t0 = time.perf_counter()
            r = H.simulate_msb_leak_recovery("secp256k1", leaked_bits, sigs, seed=seed, backend="exact")
            self.assertTrue(r["recovered"], r)
            self.assertTrue(r["verified_by_public_key"], r)
            self.assertLess(time.perf_counter() - t0, budget_s)

    def test_128_bits_x_3_signatures(self) -> None:
        self._run(128, 3, 30.0)

    def test_64_bits_x_6_signatures(self) -> None:
        self._run(64, 6, 60.0)

    def test_p256_and_nonzero_known_msbs(self) -> None:
        r = H.simulate_msb_leak_recovery("P-256", 64, 6, seed=3, backend="exact")
        self.assertTrue(r["recovered"])

    def test_too_little_leak_returns_none_not_wrong_key(self) -> None:
        # 64 x 3 = 192 leaked bits < 256: information-theoretically insufficient.
        r = H.simulate_msb_leak_recovery("secp256k1", 64, 3, seed=4, backend="exact")
        self.assertFalse(r["recovered"])
        self.assertFalse(r["verified_by_public_key"])

    def test_wrong_public_key_rejects_candidate(self) -> None:
        c = H.CURVES["secp256k1"]
        rng = random.Random(9)
        d = rng.randrange(1, c.n)
        sigs, msbs = [], []
        for _ in range(3):
            k = rng.randrange(1, c.n)
            z = rng.randrange(c.n)
            r, s = H.ecdsa_sign_with_nonce(c, d, z, k)
            sigs.append((r, s, z))
            msbs.append(k >> 128)
        samples, bound = H.hnp_samples_from_ecdsa_msb_leak(c.n, sigs, 128, msbs)
        q_ok = H.ec_mul(c, d, c.g)
        q_bad = H.ec_mul(c, d + 1, c.g)
        self.assertEqual(H.recover_key_hnp(c.n, samples, bound, curve=c, public_point=q_ok), d)
        self.assertIsNone(H.recover_key_hnp(c.n, samples, bound, curve=c, public_point=q_bad))

    def test_parameter_validation(self) -> None:
        with self.assertRaises(ValueError):
            H.hnp_samples_from_ecdsa_msb_leak(97, [(1, 2, 3)], 0, [0])
        with self.assertRaises(ValueError):
            H.hnp_samples_from_ecdsa_msb_leak(97, [(1, 2, 3)], 3, [])

    def test_s3_no_longer_needs_numpy(self) -> None:
        with mock.patch.dict(sys.modules, {"numpy": None}):
            r = L.verify_s3_partial_nonce_hnp_and_fault_hedged_ecdsa()
        self.assertTrue(r["passed"], r)
        self.assertTrue(r["checks"]["secp256k1_hnp_128bit_x3_recovered_and_dG_eq_Q"])


class TestRFC6979(unittest.TestCase):
    @unittest.skipUnless(HAVE_CRYPTOGRAPHY, "cryptography not installed (test-only cross-check)")
    def test_matches_openssl_deterministic_ecdsa(self) -> None:
        c = H.CURVES["P-256"]
        key = _c_ec.generate_private_key(_c_ec.SECP256R1())
        x = key.private_numbers().private_value
        for msg in (b"sample", b"test", os.urandom(20)):
            try:
                sig = key.sign(msg, _c_ec.ECDSA(_c_hashes.SHA256(), deterministic_signing=True))
            except Exception as exc:  # older OpenSSL without RFC 6979 support
                self.skipTest(f"deterministic ECDSA unavailable: {exc}")
            r_ref, _ = decode_dss_signature(sig)
            k = H.rfc6979_nonce(x, c.n, hashlib.sha256(msg).digest(), "sha256")
            self.assertEqual(H.ec_mul(c, k, c.g)[0] % c.n, r_ref)

    def test_deterministic_and_hedged(self) -> None:
        q = H.CURVES["secp256k1"].n
        x = secrets.randbelow(q - 1) + 1
        h1 = hashlib.sha256(b"m").digest()
        self.assertEqual(H.rfc6979_nonce(x, q, h1), H.rfc6979_nonce(x, q, h1))
        self.assertNotEqual(
            H.rfc6979_nonce(x, q, h1, extra=secrets.token_bytes(32)),
            H.rfc6979_nonce(x, q, h1, extra=secrets.token_bytes(32)),
        )
        small_q = 65731
        k = H.rfc6979_nonce(41, small_q, h1)
        self.assertTrue(1 <= k < small_q)


class TestInProcessAES(unittest.TestCase):
    def test_fips197_vectors(self) -> None:
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(aes_encrypt_block(bytes(range(32)), pt).hex(), "8ea2b7ca516745bfeafc49904b496089")
        self.assertEqual(aes_encrypt_block(bytes(range(16)), pt).hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")

    def test_no_subprocess_and_key_never_in_argv(self) -> None:
        with mock.patch("subprocess.run", side_effect=AssertionError("subprocess used")), mock.patch(
            "subprocess.Popen", side_effect=AssertionError("subprocess used")
        ):
            out = L.aes256_gcm_siv_encrypt(bytes(range(32)), b"\x00" * 12, b"", b"x" * 20)
        self.assertEqual(len(out), 36)

    @unittest.skipUnless(HAVE_CRYPTOGRAPHY, "cryptography not installed (test-only cross-check)")
    def test_differential_against_cryptography(self) -> None:
        for _ in range(50):
            k = os.urandom(32)
            b = os.urandom(16)
            ref = Cipher(algorithms.AES(k), modes.ECB()).encryptor().update(b)
            self.assertEqual(aes_encrypt_block(k, b), ref)


class TestGCMForbiddenAttackScope(unittest.TestCase):
    @unittest.skipUnless(HAVE_CRYPTOGRAPHY, "cryptography not installed (test-only cross-check)")
    def test_real_aes_gcm_single_block_forgery(self) -> None:
        key = AESGCM.generate_key(256)
        nonce = os.urandom(12)
        g = AESGCM(key)
        o1 = g.encrypt(nonce, b"MSG_ONE_16BYTES!", None)
        o2 = g.encrypt(nonce, b"attack at dawn!!", None)
        b2i = lambda b: int.from_bytes(b, "big")  # noqa: E731
        h, ej0 = L.gcm_forbidden_attack_single_block(b2i(o1[:16]), b2i(o1[16:]), b2i(o2[:16]), b2i(o2[16:]))
        cf = os.urandom(16)
        tf = L._ghash_one_block(h, b2i(cf), 128) ^ ej0
        self.assertEqual(len(g.decrypt(nonce, cf + tf.to_bytes(16, "big"), None)), 16)

    def test_out_of_scope_inputs_rejected(self) -> None:
        with self.assertRaises(ValueError):
            L.gcm_forbidden_attack_single_block(1, 2, 3, 4, len_block=256)
        with self.assertRaises(ValueError):
            L.gcm_forbidden_attack_single_block(5, 2, 5, 4)


if __name__ == "__main__":
    unittest.main()
