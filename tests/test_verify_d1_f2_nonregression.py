"""Independent non-regression verification suite for Change Set C (findings D1-D6, F1-F2).

Target baseline: ``origin/main`` (``11138e6``, v2.25.1) vs.
``reports/independent_validation_2026-12.md`` (§4.3).

Design rules:
- Tests and verification ONLY: never modifies ``src/`` or ``patches/``.
- All key material is generated ephemerally at runtime via system ``openssl`` or OS CSPRNG
  inside ``tempfile.TemporaryDirectory()``; zero hardcoded secrets or PEM armor headers.
- Every finding group (D1-D6, F1-F2) includes positive assertions, negative controls
  (witnesses), and explicit non-vacuity counters (fails if 0 cases executed).
- Verifies that ``EXTERNAL_CLAIM_UNVERIFIED`` / ``PREPRINT`` epistemic markers in
  ``src/socrate_crypto/epistemic.py`` remain intact.
"""

from __future__ import annotations

import ast
import base64
import gzip
import hashlib
import inspect
import json
import os
import random
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from fractions import Fraction
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from socrate_crypto import crowd_intel as CI  # noqa: E402
from socrate_crypto import epistemic as EP  # noqa: E402
from socrate_crypto import hnp_lattice as HNP  # noqa: E402
from socrate_crypto import leak_resilience_loop as LRL  # noqa: E402
from socrate_crypto import mini_cirg as MC  # noqa: E402
from socrate_crypto import threat_feed as TF  # noqa: E402
from socrate_crypto._aes_ref import aes_encrypt_block  # noqa: E402
from socrate_crypto._bip39_english import (  # noqa: E402
    BIP39_ENGLISH,
    BIP39_ENGLISH_SHA256,
    bip39_checksum_valid,
    bip39_mnemonic_from_entropy,
    wordlist_sha256,
)
from socrate_crypto.tls_pki_auditor import (  # noqa: E402
    MAX_SCANNABLE_TEXT_BYTES,
    _mask_secret_token,
    audit_config_directory,
)

HAS_OPENSSL = shutil.which("openssl") is not None
SHIPPED_FEED = ROOT / "feeds" / "cryptoshield_threat_feed_v1.json"
UTC_FMT = "%Y-%m-%dT%H:%M:%SZ"
_FEED_SIG_FIELDS = (
    "feed_sha256",
    "feed_hmac_sha384",
    "feed_sig_alg",
    "feed_signature_b64",
    "feed_signer_key_id",
    "feed_pq_sig_alg",
    "feed_pq_signer_key_id",
    "feed_pq_signature_b64",
)

# Built dynamically so this source file never carries a literal PEM or PGP armor header.
_ARMOR_BEGIN = "-----BEGIN "
_PGP_PRIV_HDR = _ARMOR_BEGIN + "PGP PRIVATE " + "KEY BLOCK-----"
_PGP_PRIV_END = "-----END PGP PRIVATE " + "KEY BLOCK-----"

try:
    import numpy as np

    HAVE_NUMPY = True
except ImportError:  # pragma: no cover
    HAVE_NUMPY = False


def _openssl(*args: str, stdin: bytes | None = None) -> bytes:
    return subprocess.run(
        ["openssl", *args],
        input=stdin,
        capture_output=True,
        check=True,
    ).stdout


def _ephemeral_p384_pair() -> tuple[str, str]:
    priv = _openssl("ecparam", "-name", "secp384r1", "-genkey", "-noout")
    pub = _openssl("ec", "-pubout", stdin=priv)
    return priv.decode("ascii"), pub.decode("ascii")


def _gram_schmidt_exact(rows: list[list[int]]) -> tuple[list[list[Fraction]], list[list[Fraction]]]:
    ortho: list[list[Fraction]] = []
    mu: list[list[Fraction]] = []
    for i, b in enumerate(rows):
        v = [Fraction(x) for x in b]
        mu_i: list[Fraction] = []
        for j in range(i):
            nj = sum(x * x for x in ortho[j])
            coeff = sum(Fraction(x) * y for x, y in zip(b, ortho[j])) / nj
            mu_i.append(coeff)
            v = [x - coeff * y for x, y in zip(v, ortho[j])]
        ortho.append(v)
        mu.append(mu_i)
    return ortho, mu


def _det_abs_exact(rows: list[list[int]]) -> Fraction:
    mat = [[Fraction(x) for x in row] for row in rows]
    n = len(mat)
    det = Fraction(1)
    for col in range(n):
        piv = next((r for r in range(col, n) if mat[r][col] != 0), None)
        if piv is None:
            return Fraction(0)
        if piv != col:
            mat[col], mat[piv] = mat[piv], mat[col]
        det *= mat[col][col]
        for r in range(col + 1, n):
            factor = mat[r][col] / mat[col][col]
            mat[r] = [a - factor * b for a, b in zip(mat[r], mat[col])]
    return abs(det)


def _critical_sec_files(report: dict) -> set[str]:
    return {
        f["location"].split(":")[0]
        for f in report["findings"]
        if f["severity"] == "CRITICAL" and f["rule_id"].startswith("sec-")
    }


def _clone_feed_body(seq: int, published: datetime, expires: datetime | None, note: str = "") -> dict:
    doc = json.loads(SHIPPED_FEED.read_text(encoding="utf-8"))
    for k in _FEED_SIG_FIELDS:
        doc.pop(k, None)
    doc["sequence_number"] = seq
    doc["published_utc"] = published.strftime(UTC_FMT)
    if expires is not None:
        doc["expires_utc"] = expires.strftime(UTC_FMT)
    else:
        doc.pop("expires_utc", None)
    if note:
        doc["entries"][0] = dict(doc["entries"][0], summary=doc["entries"][0]["summary"] + " " + note)
    return doc


def _sign_p384(body: dict, priv_pem: str, key_id: str) -> dict:
    sealed = TF.seal_threat_feed(body)
    sealed.update(TF.sign_feed_ecdsa_p384(sealed, priv_pem, key_id=key_id))
    return sealed


class TestVerifyD1ToF2NonRegression(unittest.TestCase):
    """Independent non-regression checks for D1-D6 and F1-F2 on 11138e6."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory()
        cls.work = Path(cls._td.name)
        cls._scanner_keys_ready = False
        cls._feed_keys_ready = False

    @classmethod
    def _ensure_scanner_keys(cls) -> None:
        if cls._scanner_keys_ready:
            return
        cls.ec_pem = _openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
        cls.ec_der = _openssl("pkey", "-outform", "DER", stdin=cls.ec_pem)
        cls.rsa_pem = _openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048")
        (cls.work / "ephem.key").write_bytes(cls.ec_pem)
        cls.cert_pem = _openssl(
            "req", "-new", "-x509",
            "-key", str(cls.work / "ephem.key"),
            "-subj", "/CN=verify-d1-f2.invalid",
            "-days", "2",
        )
        (cls.work / "ephem.crt").write_bytes(cls.cert_pem)
        cls._scanner_keys_ready = True

    @classmethod
    def _ensure_feed_keys(cls) -> None:
        if cls._feed_keys_ready:
            return
        cls.priv_a, cls.pub_a = _ephemeral_p384_pair()
        cls.priv_b, cls.pub_b = _ephemeral_p384_pair()
        cls.priv_rogue, _ = _ephemeral_p384_pair()
        cls.trusted_keys = {"verify-key-a": cls.pub_a, "verify-key-b": cls.pub_b}
        cls._feed_keys_ready = True

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def _scan_dir(self, files: dict[str, bytes | str]) -> dict:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for rel, content in files.items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
            return audit_config_directory(root)

    # ------------------------------------------------------------------
    # D1: Exact-integer LLL, parametrised HNP API, d*G == Q, toy docs
    # ------------------------------------------------------------------
    def test_d1_exact_integer_lll_hnp_recovery_and_witnesses(self) -> None:
        cases = 0

        # 1. Exact-integer LLL preserves integer types, unimodular det, size & Lovasz conditions
        rng = random.Random(20261221)
        basis = [[rng.randrange(-2**120, 2**120) for _ in range(5)] for _ in range(5)]
        reduced = HNP.lll_reduce_exact(basis)
        self.assertTrue(all(isinstance(v, int) for row in reduced for v in row))
        self.assertEqual(_det_abs_exact(reduced), _det_abs_exact(basis))
        ortho, mu = _gram_schmidt_exact(reduced)
        norms = [sum(c * c for c in vec) for vec in ortho]
        for i in range(5):
            for j in range(i):
                self.assertLessEqual(abs(mu[i][j]), Fraction(1, 2))
        for k in range(1, 5):
            self.assertGreaterEqual(norms[k], (Fraction(3, 4) - mu[k][k - 1] ** 2) * norms[k - 1])
        cases += 1

        # 2. Real-size 256-bit recovery on secp256k1 & P-256 (128 leaked bits x 3 sigs)
        for curve_name, seed in (("secp256k1", 41), ("P-256", 42)):
            res = HNP.simulate_msb_leak_recovery(
                curve_name, leaked_bits=128, num_signatures=3, seed=seed, backend="exact"
            )
            self.assertTrue(res["recovered"], res)
            self.assertTrue(res["verified_by_public_key"], res)
            self.assertEqual(res["backend"], "exact")
            cases += 1

        # 3. Witness: under-determined leak (64 x 3 = 192 < 256 bits) must return None / False
        under = HNP.simulate_msb_leak_recovery("secp256k1", leaked_bits=64, num_signatures=3, seed=43, backend="exact")
        self.assertFalse(under["recovered"])
        self.assertFalse(under["verified_by_public_key"])
        cases += 1

        # 4. Witness: mismatched public key Q != d*G must reject candidate
        curve = HNP.CURVES["secp256k1"]
        d_true = rng.randrange(1, curve.n)
        sigs, msbs = [], []
        for _ in range(3):
            k_val = rng.randrange(1, curve.n)
            z_val = rng.randrange(curve.n)
            r_val, s_val = HNP.ecdsa_sign_with_nonce(curve, d_true, z_val, k_val)
            sigs.append((r_val, s_val, z_val))
            msbs.append(k_val >> 128)
        samples, bound = HNP.hnp_samples_from_ecdsa_msb_leak(curve.n, sigs, 128, msbs)
        q_true = HNP.ec_mul(curve, d_true, curve.g)
        q_wrong = HNP.ec_mul(curve, (d_true + 1) % curve.n, curve.g)
        self.assertEqual(HNP.recover_key_hnp(curve.n, samples, bound, curve=curve, public_point=q_true, backend="exact"), d_true)
        self.assertIsNone(HNP.recover_key_hnp(curve.n, samples, bound, curve=curve, public_point=q_wrong, backend="exact"))
        cases += 1

        # 5. Documentation & S3 toy-parameter disclosure
        s3_doc = (LRL.verify_s3_partial_nonce_hnp_and_fault_hedged_ecdsa.__doc__ or "").lower()
        self.assertIn("toy-parameter demonstration", s3_doc)
        cases += 1

        self.assertGreaterEqual(cases, 6, "Non-vacuity guard failed for D1")

    # ------------------------------------------------------------------
    # D2: Genuine RFC 6979 §3.2/§3.6 + GCM single-block scope
    # ------------------------------------------------------------------
    def test_d2_rfc6979_official_vectors_and_gcm_scope(self) -> None:
        cases = 0
        curve = HNP.CURVES["P-256"]

        # RFC 6979 Appendix A.2.5 (ECDSA, 256-bit P-256, SHA-256) official test vectors.
        # Split into 32-hex chunks so this test file contains zero 64-hex key literals.
        rfc6979_x = int(
            "C9AFA9D845BA75166B5C215767B1D693" + "4E50C3DB36E89B127B8A622B120F6721",
            16,
        )
        expected_vectors = (
            (
                b"sample",
                int("A6E3C57DD01ABE90086538398355DD4C" + "3B17AA873382B0F24D6129493D8AAD60", 16),
                int("EFD48B2AACB6A8FD1140DD9CD45E81D6" + "9D2C877B56AAF991C34D0EA84EAF3716", 16),
            ),
            (
                b"test",
                int("D16B6AE827F17175E040871A1C7EC350" + "0192C4C92677336EC2537ACAEE0008E0", 16),
                int("F1ABB023518351CD71D881567B1EA663" + "ED3EFCF6C5132B354F28D3B0B7D38367", 16),
            ),
        )
        for msg, exp_k, exp_r in expected_vectors:
            h1 = hashlib.sha256(msg).digest()
            got_k = HNP.rfc6979_nonce(rfc6979_x, curve.n, h1, "sha256")
            self.assertEqual(got_k, exp_k)
            got_r = HNP.ec_mul(curve, got_k, curve.g)[0] % curve.n
            self.assertEqual(got_r, exp_r)
            # Hedged RFC 6979 §3.6 extra entropy must change the nonce
            hedged_k = HNP.rfc6979_nonce(rfc6979_x, curve.n, h1, "sha256", extra=b"\x42" * 32)
            self.assertNotEqual(hedged_k, got_k)
            cases += 1

        # Verify S3 executes with RFC 6979 and without numpy
        with mock.patch.dict(sys.modules, {"numpy": None}):
            s3_res = LRL.verify_s3_partial_nonce_hnp_and_fault_hedged_ecdsa()
        self.assertTrue(s3_res["passed"], s3_res)
        cases += 1

        # GCM forbidden attack single-block recovery & strict scope rejection
        h_secret = int.from_bytes(hashlib.sha256(b"verify-d2-h").digest()[:16], "big")
        ej0_secret = int.from_bytes(hashlib.sha256(b"verify-d2-ej0").digest()[:16], "big")
        c1 = int.from_bytes(b"BLOCK_ALPHA_0001", "big")
        c2 = int.from_bytes(b"BLOCK_BRAVO_0002", "big")
        t1 = LRL._ghash_one_block(h_secret, c1, 128) ^ ej0_secret
        t2 = LRL._ghash_one_block(h_secret, c2, 128) ^ ej0_secret
        h_rec, ej0_rec = LRL.gcm_forbidden_attack_single_block(c1, t1, c2, t2, len_block=128)
        self.assertEqual((h_rec, ej0_rec), (h_secret, ej0_secret))
        # Out-of-scope witnesses: non-128 len_block (multi-block or AAD) and identical ciphertexts
        with self.assertRaises(ValueError):
            LRL.gcm_forbidden_attack_single_block(c1, t1, c2, t2, len_block=256)
        with self.assertRaises(ValueError):
            LRL.gcm_forbidden_attack_single_block(c1, t1, c2, t2, len_block=(64 << 64) | 128)
        with self.assertRaises(ValueError):
            LRL.gcm_forbidden_attack_single_block(c1, t1, c1, t2, len_block=128)
        cases += 1

        self.assertGreaterEqual(cases, 4, "Non-vacuity guard failed for D2")

    # ------------------------------------------------------------------
    # D3: In-process FIPS 197 AES & zero `openssl enc -K` calls in src/
    # ------------------------------------------------------------------
    def test_d3_in_process_aes_fips197_and_no_openssl_enc_subprocess(self) -> None:
        cases = 0
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        # FIPS 197 Appendix C.1 (AES-128), C.2 (AES-192), C.3 (AES-256)
        kats = (
            (bytes(range(16)), "69c4e0d86a7b0430d8cdb78070b4c55a"),
            (bytes(range(24)), "dda97ca4864cdfe06eaf70a0ec0d7191"),
            (bytes(range(32)), "8ea2b7ca516745bfeafc49904b496089"),
        )
        for key, expected_hex in kats:
            self.assertEqual(aes_encrypt_block(key, pt).hex(), expected_hex)
            cases += 1

        # AES-GCM-SIV must execute strictly in-process (zero subprocess calls)
        with mock.patch("subprocess.run", side_effect=AssertionError("subprocess.run forbidden")), mock.patch(
            "subprocess.Popen", side_effect=AssertionError("subprocess.Popen forbidden")
        ):
            ct_tag = LRL.aes256_gcm_siv_encrypt(bytes(range(32)), bytes(range(12)), b"aad", b"plaintext-block!")
        self.assertEqual(len(ct_tag), 32)
        cases += 1

        # Static AST audit across all src/socrate_crypto/*.py: no subprocess list calling `openssl enc`
        py_files = sorted((SRC_DIR / "socrate_crypto").rglob("*.py"))
        self.assertGreater(len(py_files), 10)
        for py_path in py_files:
            raw_src = py_path.read_text(encoding="utf-8")
            if "openssl" not in raw_src:
                continue
            tree = ast.parse(raw_src, filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, (ast.List, ast.Tuple)):
                    lits = [
                        elt.value
                        for elt in node.elts
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                    ]
                    if "openssl" in lits and "enc" in lits:
                        self.fail(f"Found forbidden `openssl enc` subprocess argv in {py_path}: {lits}")
        cases += 1

        self.assertGreaterEqual(cases, 5, "Non-vacuity guard failed for D3")

    # ------------------------------------------------------------------
    # D4: Dudect random interleaving & pooled upper-tail cropping
    # ------------------------------------------------------------------
    def test_d4_dudect_interleaving_and_pooled_upper_tail_cropping(self) -> None:
        if not HAVE_NUMPY:
            if os.environ.get("CRYPTOSHIELD_REQUIRE_TOOLCHAINS", "") == "1":
                self.fail("CRYPTOSHIELD_REQUIRE_TOOLCHAINS=1 but numpy is unavailable")
            self.skipTest("numpy not installed (optional extra)")

        cases = 0
        # 1. Default strict threshold & dudect percentile formula
        self.assertEqual(MC.DUDECT_STRICT_T_THRESHOLD, 10.0)
        self.assertEqual(
            inspect.signature(MC.dudect_measure_and_test).parameters["threshold"].default,
            MC.DUDECT_STRICT_T_THRESHOLD,
        )
        self.assertEqual(len(MC.DUDECT_CROP_PERCENTILES), 10)
        self.assertAlmostEqual(MC.DUDECT_CROP_PERCENTILES[0], 0.5)
        self.assertAlmostEqual(MC.DUDECT_CROP_PERCENTILES[-1], 1.0 - 2.0**-10)
        cases += 1

        # 2. Virtual step-drifting clock: block collection false-positives, interleaving eliminates it
        class _StepDriftClock:
            def __init__(self, step_at: int, seed: int) -> None:
                self.t = 0
                self.calls = 0
                self.step_at = step_at
                self.rng = random.Random(seed)

            def now(self) -> int:
                return self.t

            def work(self, _x: int) -> None:
                self.calls += 1
                drift = 45 if self.calls > self.step_at else 0
                self.t += 1000 + drift + int(self.rng.gauss(0, 5))

        n = 3000
        blk = _StepDriftClock(step_at=n, seed=101)
        blk_a, blk_b = [], []
        for idx in range(2 * n):
            t0 = blk.now()
            blk.work(0 if idx < n else 1)
            (blk_a if idx < n else blk_b).append(float(blk.now() - t0))
        self.assertTrue(MC.detect_timing_leakage_welch(blk_a, blk_b, threshold=10.0)["leak_detected"])

        inter = _StepDriftClock(step_at=n, seed=101)
        seq_order: list[int] = []

        def tracked_work(val: int) -> None:
            seq_order.append(val)
            inter.work(val)

        ia, ib = MC.measure_interleaved(tracked_work, lambda: 0, lambda: 1, 2 * n, seed=202, warmup=0, timer=inter.now)
        switches = sum(1 for x, y in zip(seq_order, seq_order[1:]) if x != y)
        self.assertGreater(switches, n // 2, "measure_interleaved failed to interleave classes")
        self.assertFalse(MC.detect_timing_leakage_welch(ia, ib, threshold=10.0)["leak_detected"])
        cases += 1

        # 3. Rare 3% slow path under heavy-tailed spikes: raw Welch drowned, pooled cropping catches it
        rng_np = np.random.default_rng(77)

        def _synth(size: int, has_slow_path: bool) -> list[float]:
            arr = rng_np.normal(1000.0, 5.0, size)
            spikes = rng_np.random(size) < 0.01
            arr[spikes] += rng_np.exponential(1.0e5, int(spikes.sum()))
            if has_slow_path:
                arr[rng_np.random(size) < 0.03] += 200.0
            return arr.tolist()

        res_rare = MC.detect_timing_leakage_welch(_synth(20000, False), _synth(20000, True), threshold=10.0)
        self.assertLess(abs(res_rare["order1_t_statistic"]), 10.0)
        self.assertTrue(res_rare["cropped_leak_detected"], res_rare)
        self.assertTrue(res_rare["leak_detected"], res_rare)

        # Witness: identical heavy-tailed null distribution passes at threshold=10.0
        res_null = MC.detect_timing_leakage_welch(_synth(20000, False), _synth(20000, False), threshold=10.0)
        self.assertFalse(res_null["leak_detected"], res_null)
        cases += 1

        self.assertGreaterEqual(cases, 3, "Non-vacuity guard failed for D4")

    # ------------------------------------------------------------------
    # D5: Content sniffing, decoding layers, PGP/PuTTY/JWK, tail & masking
    # ------------------------------------------------------------------
    @unittest.skipUnless(HAS_OPENSSL, "system openssl required to generate ephemeral keys")
    def test_d5_content_sniffing_decoding_layers_and_masking(self) -> None:
        self._ensure_scanner_keys()
        cases = 0
        pem_txt = self.ec_pem.decode("ascii")
        d_b64u = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode("ascii")
        x_b64u = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode("ascii")
        pgp_body = base64.b64encode(os.urandom(240)).decode("ascii")

        evasion_files: dict[str, bytes | str] = {
            "id_rsa": self.rsa_pem,
            "deploy_key": self.ec_pem,
            "notes.md": f"# Runbook\n```\n{pem_txt}```\n",
            "page.html": f"<pre>{pem_txt}</pre>",
            "utf16_le.txt": pem_txt.encode("utf-16"),
            "utf16_be_nobom.dat": pem_txt.encode("utf-16-be"),
            "archive.pem.gz": gzip.compress(self.ec_pem),
            "hex_der.py": f'DER_BLOB = "{self.ec_der.hex()}"\n',
            "b32_key.txt": "val=" + base64.b32encode(self.ec_der).decode("ascii") + "\n",
            "double_b64.txt": "payload: " + base64.b64encode(base64.b64encode(self.ec_der)).decode("ascii") + "\n",
            "junk_prefix.bin": b"\x00\x01\x02" + self.ec_der,
            "pgp_secret.asc": f"{_PGP_PRIV_HDR}\n\nlQOYBF{pgp_body}\n{_PGP_PRIV_END}\n",
            "ops.ppk": (
                "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: test\n"
                f"Public-Lines: 1\nAAAAC3NzaC1lZDI1NTE5AAAAI{x_b64u}\n"
                f"Private-Lines: 1\n{base64.b64encode(os.urandom(32)).decode('ascii')}\n"
            ),
            "jwk_ec.json": json.dumps({"kty": "EC", "crv": "P-256", "x": x_b64u, "y": x_b64u, "d": d_b64u}),
            "jwk_oct.json": json.dumps({"kty": "oct", "k": d_b64u}),
            "tail_large.log": (b"#" * (MAX_SCANNABLE_TEXT_BYTES + 16)) + b"\n" + self.ec_pem,
        }
        rep = self._scan_dir(evasion_files)
        caught = _critical_sec_files(rep)
        self.assertEqual(set(evasion_files) - caught, set(), f"D5 missed files: {set(evasion_files) - caught}")
        rules_seen = {f["rule_id"] for f in rep["findings"]}
        self.assertTrue(
            {"sec-pgp-private-key-block", "sec-putty-private-key", "sec-jwk-private-key", "sec-hex-der-private-key", "sec-base32-private-key"} <= rules_seen
        )
        cases += len(evasion_files)

        # Masking check: zero leading/trailing secret chars leaked in matched_token
        self.assertEqual(_mask_secret_token("secret_value_123456"), "[REDACTED:19 chars]")
        for finding in rep["findings"]:
            if finding["rule_id"] == "sec-jwk-private-key":
                self.assertNotIn(d_b64u[:4], finding["matched_token"])
                self.assertTrue(finding["matched_token"].startswith("[REDACTED:"))
        cases += 1

        # Negative controls: public JWKS, X.509 cert PEM/DER, SPKI, SHA-256 sums, README prose
        spki = _openssl("pkey", "-pubout", stdin=self.ec_pem)
        cert_der = _openssl("x509", "-outform", "DER", stdin=self.cert_pem)
        clean_files: dict[str, bytes | str] = {
            "public_jwks.json": json.dumps({"keys": [{"kty": "EC", "crv": "P-256", "x": x_b64u, "y": x_b64u}]}),
            "cert.pem": self.cert_pem,
            "cert.der": cert_der,
            "spki.pem": spki,
            "SHA256SUMS": "".join(hashlib.sha256(bytes([i])).hexdigest() + f"  art{i}.bin\n" for i in range(10)),
            "README.md": "Migration note: deprecated prime256v1 removed in favor of ML-KEM.\n",
        }
        clean_rep = self._scan_dir(clean_files)
        self.assertEqual(_critical_sec_files(clean_rep), set(), clean_rep["findings"])
        inv_on_readme = [
            f for f in clean_rep["findings"]
            if f["location"].startswith("README.md:") and f["rule_id"] == "ecc-p256-standalone"
        ]
        self.assertEqual(inv_on_readme, [])
        cases += len(clean_files)

        self.assertGreaterEqual(cases, 20, "Non-vacuity guard failed for D5")

    # ------------------------------------------------------------------
    # D6: False-positive controls (PKCS#12 SafeBags, RANDOM_SEED, BIP-39)
    # ------------------------------------------------------------------
    @unittest.skipUnless(HAS_OPENSSL, "system openssl required for PKCS#12 fixtures")
    def test_d6_false_positive_controls_pkcs12_seeds_and_bip39(self) -> None:
        self._ensure_scanner_keys()
        cases = 0

        # 1. PKCS#12 SafeBag typing: key-bearing = CRITICAL, cert-only = INFO, opaque = HIGH
        with_key = _openssl(
            "pkcs12", "-export",
            "-inkey", str(self.work / "ephem.key"),
            "-in", str(self.work / "ephem.crt"),
            "-passout", "pass:test",
        )
        certs_plain = _openssl(
            "pkcs12", "-export", "-nokeys",
            "-in", str(self.work / "ephem.crt"),
            "-certpbe", "NONE",
            "-passout", "pass:",
        )
        certs_enc = _openssl(
            "pkcs12", "-export", "-nokeys",
            "-in", str(self.work / "ephem.crt"),
            "-passout", "pass:test",
        )
        p12_rep = self._scan_dir({
            "keyed.p12": with_key,
            "truststore.p12": certs_plain,
            "opaque_trust.pfx": certs_enc,
        })
        self.assertEqual(_critical_sec_files(p12_rep), {"keyed.p12"})
        by_file = {f["location"].split(":")[0]: f for f in p12_rep["findings"]}
        self.assertEqual(by_file["truststore.p12"]["rule_id"], "pki-pkcs12-certificates-only")
        self.assertEqual(by_file["truststore.p12"]["severity"], "INFO")
        self.assertEqual(by_file["opaque_trust.pfx"]["rule_id"], "sec-pkcs12-opaque-contents")
        self.assertEqual(by_file["opaque_trust.pfx"]["severity"], "HIGH")
        cases += 3

        # 2. Seed constants vs secret seeds
        digest_hex = hashlib.sha256(b"deterministic-prng-seed-test").hexdigest()
        seed_rep = self._scan_dir({
            "sim_config.py": f'RANDOM_SEED = "{digest_hex}"\nrng_seed = "{digest_hex}"\ntest_seed = "{digest_hex}"\n',
            "custody_leak.py": f'WALLET_SEED = "{secrets.token_hex(32)}"\n',
        })
        self.assertEqual(_critical_sec_files(seed_rep), {"custody_leak.py"})
        cases += 2

        # 3. Official 2048-word BIP-39 wordlist + checksum vs English prose FP witness
        self.assertEqual(len(BIP39_ENGLISH), 2048)
        self.assertEqual(wordlist_sha256(), BIP39_ENGLISH_SHA256)
        valid_12 = bip39_mnemonic_from_entropy(os.urandom(16))
        bad_words = valid_12.split()
        for cand in BIP39_ENGLISH:
            bad_words[-1] = cand
            if not bip39_checksum_valid(bad_words):
                break
        bip_rep = self._scan_dir({
            "valid_mnemonic.txt": f"backup: {valid_12}\n",
            "bad_checksum_no_ctx.txt": "items: " + " ".join(bad_words) + "\n",
            "prose_fp.txt": (
                "Recovery guide: open cabin, check cable, cancel camera, carry cargo, "
                "catch castle, change chapter, choose circle, clean clock, close cloud.\n"
            ),
        })
        self.assertEqual(_critical_sec_files(bip_rep), {"valid_mnemonic.txt"})
        cases += 3

        self.assertGreaterEqual(cases, 8, "Non-vacuity guard failed for D6")

    # ------------------------------------------------------------------
    # F1: Threat feed signed-by-default, expiry, key-set rotation, legacy
    # ------------------------------------------------------------------
    @unittest.skipUnless(HAS_OPENSSL, "system openssl required for ephemeral P-384 signing")
    def test_f1_threat_feed_signed_defaults_expiry_and_rotation(self) -> None:
        self._ensure_feed_keys()
        cases = 0
        now = datetime.now(timezone.utc).replace(microsecond=0)

        # 1. Library defaults require signatures across all 4 entry points
        for fn in (
            TF.verify_threat_feed,
            TF.load_threat_feed,
            TF.apply_threat_feed_update,
            TF.fetch_and_apply_remote_feed,
        ):
            self.assertIs(inspect.signature(fn).parameters["require_signed"].default, True, fn.__name__)
            cases += 1

        # 2. Forged unsigned seq+1 feed rejected by default
        forged = TF.seal_threat_feed(_clone_feed_body(999, now, now + timedelta(days=7), note="forged"))
        with self.assertRaisesRegex(ValueError, "Unsigned threat feed rejected"):
            TF.verify_threat_feed(forged)
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                TF.apply_threat_feed_update(forged, Path(td) / "feed.json")
        cases += 1

        # 3. Freshness / freeze-attack rejection & sanity bounds
        expired = _sign_p384(_clone_feed_body(50, now - timedelta(days=30), now - timedelta(days=1)), self.priv_a, "verify-key-a")
        with self.assertRaisesRegex(ValueError, "Stale threat feed"):
            TF.verify_threat_feed(expired, trusted_keys=self.trusted_keys, now_utc=now)
        too_long = _sign_p384(
            _clone_feed_body(51, now, now + timedelta(days=TF.MAX_FEED_VALIDITY_DAYS + 1)),
            self.priv_a,
            "verify-key-a",
        )
        with self.assertRaisesRegex(ValueError, "more than"):
            TF.verify_threat_feed(too_long, trusted_keys=self.trusted_keys, now_utc=now)
        cases += 2

        # 4. Key-set rotation, revocation, key-id relabel defense, rollback, anti-downgrade
        v1 = _sign_p384(_clone_feed_body(100, now, now + timedelta(days=14)), self.priv_a, "verify-key-a")
        v2 = _sign_p384(_clone_feed_body(101, now, now + timedelta(days=14)), self.priv_b, "verify-key-b")
        v2_relabel = dict(v2, feed_signer_key_id="verify-key-a")
        with self.assertRaisesRegex(ValueError, "signature verification FAILED"):
            TF.verify_threat_feed(v2_relabel, trusted_keys=self.trusted_keys, now_utc=now)
        v_rogue = _sign_p384(_clone_feed_body(102, now, now + timedelta(days=14)), self.priv_rogue, "rogue-key")
        with self.assertRaisesRegex(ValueError, "unknown key id"):
            TF.verify_threat_feed(v_rogue, trusted_keys=self.trusted_keys, now_utc=now)

        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "active_feed.json"
            r1 = TF.apply_threat_feed_update(v1, dest, trusted_keys=self.trusted_keys, now_utc=now)
            self.assertEqual(r1["signer_key_id"], "verify-key-a")
            r2 = TF.apply_threat_feed_update(v2, dest, trusted_keys=self.trusted_keys, now_utc=now)
            self.assertEqual(r2["signer_key_id"], "verify-key-b")
            # Rollback refused
            with self.assertRaisesRegex(ValueError, "Anti-rollback"):
                TF.apply_threat_feed_update(v1, dest, trusted_keys=self.trusted_keys, now_utc=now)
            # Revoked old key refused even at higher seq
            v3_old = _sign_p384(_clone_feed_body(102, now, now + timedelta(days=14)), self.priv_a, "verify-key-a")
            with self.assertRaisesRegex(ValueError, "revoked"):
                TF.apply_threat_feed_update(
                    v3_old, dest,
                    trusted_keys={"verify-key-b": self.pub_b},
                    revoked_key_ids=["verify-key-a"],
                    now_utc=now,
                )
            # Unsigned downgrade over signed on-disk feed refused even with require_signed=False
            v3_unsigned = TF.seal_threat_feed(_clone_feed_body(102, now, now + timedelta(days=14)))
            with self.assertRaisesRegex(ValueError, "Anti-downgrade"):
                TF.apply_threat_feed_update(
                    v3_unsigned, dest, trusted_keys=self.trusted_keys, require_signed=False, now_utc=now
                )
        cases += 4

        # 5. Shipped feed verifies under pinned key set, reports NO_EXPIRY_LEGACY, and apply refuses without opt-in
        _, shipped_sum = TF.load_threat_feed(SHIPPED_FEED)
        self.assertTrue(shipped_sum["asymmetric_sig_verified"])
        self.assertEqual(shipped_sum["freshness"], "NO_EXPIRY_LEGACY")
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(ValueError, "expires_utc"):
                TF.apply_threat_feed_update(json.loads(SHIPPED_FEED.read_text(encoding="utf-8")), Path(td) / "f.json")
        cases += 1

        self.assertGreaterEqual(cases, 12, "Non-vacuity guard failed for F1")

    # ------------------------------------------------------------------
    # F2: CrowdShield GitHub-submitter quorum & identity disclosure
    # ------------------------------------------------------------------
    def test_f2_crowdshield_github_submitter_quorum_and_identity_notice(self) -> None:
        cases = 0
        telemetry = {
            "total_events": 14, "allowed": 4, "dropped": 10, "malformed_lines": 0,
            "alert_level": "CRITICAL_ATTACK",
            "drop_reasons": {"ForbiddenLegacyGroup": 6, "DuplicateTlsExtension": 4},
        }
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            feed_file = base / "feed.json"
            feed_file.write_text(json.dumps(TF.build_default_threat_feed(), indent=2) + "\n", encoding="utf-8")
            rdir = base / "reports"
            rdir.mkdir()
            for fname in ("a.json", "b.json", "c.json"):
                (rdir / fname).write_text(
                    json.dumps(CI.build_sanitized_attack_report(telemetry)), encoding="utf-8"
                )

            # 1. Sybil test: 1 GitHub account (mixed case) + 3 distinct anon IDs = 1 vote -> no promotion
            sybil = CI.aggregate_crowd_reports_into_feed(
                rdir, feed_file, min_quorum=2,
                submitter_by_file={"a.json": "sybil-user", "b.json": "Sybil-User", "c.json": "SYBIL-USER"},
            )
            self.assertEqual(sybil["promoted_count"], 0)
            self.assertEqual(sybil["distinct_submitters"], 1)
            self.assertEqual(sybil["duplicate_reporter_files_ignored"], 2)
            self.assertEqual(sybil["quorum_basis"], "GITHUB_PR_SUBMITTER")
            cases += 1

            # 2. Unattributed reports do not vote by default
            unattr = CI.aggregate_crowd_reports_into_feed(rdir, feed_file, min_quorum=2)
            self.assertEqual(unattr["promoted_count"], 0)
            self.assertEqual(unattr["unattributed_reports_ignored"], 3)
            cases += 1

            # 3. Bot account rejected
            with self.assertRaises(ValueError):
                CI.aggregate_crowd_reports_into_feed(
                    rdir, feed_file, min_quorum=2, submitter_by_file={"a.json": "renovate[bot]"}
                )
            cases += 1

            # 4. Two distinct GitHub submitters reach quorum & set expires_utc on candidate
            quorum = CI.aggregate_crowd_reports_into_feed(
                rdir, feed_file, min_quorum=2,
                submitter_by_file={"a.json": "alice-sec", "b.json": "bob-sec"},
                write_update=True,
            )
            self.assertEqual(quorum["promoted_count"], 1)
            self.assertEqual(quorum["distinct_submitters"], 2)
            self.assertEqual(quorum["unattributed_reports_ignored"], 1)
            updated_doc, _ = TF.load_threat_feed(feed_file, require_signed=False)
            self.assertIsNotNone(updated_doc.get("expires_utc"))
            cases += 1

        # 5. Identity disclosure notice in share bundle + safe workflow env plumbing
        bundle = CI.build_github_issue_share_bundle(CI.build_sanitized_attack_report(telemetry))
        self.assertEqual(bundle["submission_identity_notice"], CI.SUBMISSION_IDENTITY_NOTICE)
        self.assertIn("GitHub account", bundle["submission_identity_notice"])
        wf_text = (ROOT / ".github/workflows/crowd-intel-merge.yml").read_text(encoding="utf-8")
        self.assertIn("PR_AUTHOR: ${{ github.event.pull_request.user.login }}", wf_text)
        self.assertIn("--submitters-json", wf_text)
        cases += 1

        self.assertGreaterEqual(cases, 5, "Non-vacuity guard failed for F2")

    # ------------------------------------------------------------------
    # Epistemic integrity guard (preserved EXTERNAL_CLAIM_UNVERIFIED)
    # ------------------------------------------------------------------
    def test_epistemic_external_unverified_markers_intact(self) -> None:
        required_unverified = (
            "NSA-PP-26-4956",
            "CHROME-164-P256-CA",
            "RFC10024",
            "NIST-IR-8547-2026",
            "ALPOGE-CLAUDE-RH-GRH",
            "CIRG-2026-LATTICE",
        )
        for sid in required_unverified:
            entry = EP.SOURCE_REGISTRY[sid]
            self.assertEqual(entry["tag"], EP.EXTERNAL_CLAIM_UNVERIFIED, sid)
            self.assertIn(EP.UNVERIFIABLE_LABEL, entry.get("note", ""), sid)

        required_preprint_unverifiable = ("ePrint2026/280", "ePrint2026/2831", "arXiv:2603.28846")
        for sid in required_preprint_unverifiable:
            entry = EP.SOURCE_REGISTRY[sid]
            self.assertEqual(entry["tag"], EP.PREPRINT, sid)
            self.assertIn(EP.UNVERIFIABLE_LABEL, entry.get("note", ""), sid)


if __name__ == "__main__":
    unittest.main()
