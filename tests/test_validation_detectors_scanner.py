"""Validation tests for the content-sniffing secret scanner (findings D5 and D6).

All key material is generated at run time in temporary directories (system `openssl`, or random
bytes for structural fixtures). No key, PEM block or key-shaped constant is stored in this file.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from socrate_crypto._bip39_english import (  # noqa: E402
    BIP39_ENGLISH,
    BIP39_ENGLISH_SHA256,
    bip39_checksum_valid,
    bip39_mnemonic_from_entropy,
    wordlist_sha256,
)
from socrate_crypto.tls_pki_auditor import (  # noqa: E402
    MAX_SCANNABLE_TEXT_BYTES,
    _TAIL_SCAN_BYTES,
    _mask_secret_token,
    _pkcs12_bag_summary,
    audit_config_directory,
)

HAS_OPENSSL = shutil.which("openssl") is not None
# Built by concatenation so this source file never contains a private-key armor header.
_BEGIN = "-----BEGIN "
_PGP_PRIV_HDR = _BEGIN + "PGP PRIVATE " + "KEY BLOCK-----"
_PGP_PRIV_END = "-----END PGP PRIVATE " + "KEY BLOCK-----"


def _openssl(*args: str, stdin: bytes | None = None) -> bytes:
    return subprocess.run(["openssl", *args], input=stdin, capture_output=True, check=True).stdout


def _critical_secret_files(report: dict) -> set:
    return {
        f["location"].split(":")[0]
        for f in report["findings"]
        if f["severity"] == "CRITICAL" and f["rule_id"].startswith("sec-")
    }


@unittest.skipUnless(HAS_OPENSSL, "system openssl required to generate ephemeral keys")
class TestContentSniffingSecretScanner(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory()
        work = Path(cls._td.name)
        cls.ec_pem = _openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
        cls.ec_der = _openssl("pkey", "-outform", "DER", stdin=cls.ec_pem)
        cls.rsa_pem = _openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048")
        cls.rsa_der = _openssl("pkey", "-outform", "DER", stdin=cls.rsa_pem)
        (work / "k.pem").write_bytes(cls.ec_pem)
        cls.cert_pem = _openssl(
            "req", "-new", "-x509", "-key", str(work / "k.pem"), "-subj", "/CN=scanner-test.example", "-days", "2",
        )
        (work / "c.pem").write_bytes(cls.cert_pem)
        cls.work = work

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def _scan(self, files: dict) -> dict:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            for name, data in files.items():
                p = d / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
            return audit_config_directory(d)

    # ---- D5: content sniffing instead of an extension allowlist ----
    def test_extensionless_and_unlisted_extensions_are_sniffed(self) -> None:
        pem = self.ec_pem.decode()
        files = {
            "id_rsa": self.rsa_pem,
            "server_key": self.ec_pem,
            "notes.md": "# notes\n```\n" + pem + "```\n",
            "page.html": "<pre>" + pem + "</pre>",
            "vars.tfvars": "key = <<EOF\n" + pem + "EOF\n",
            "nb.ipynb": json.dumps({"cells": [{"source": [pem]}]}),
            "Keys.cs": pem,
            "keys.rb": pem,
            "keys.php": pem,
            "Keys.kt": pem,
            "crlf_lower.txt": pem.replace("\n", "\r\n").replace("PRIVATE KEY", "private key"),
        }
        caught = _critical_secret_files(self._scan(files))
        self.assertEqual(set(files) - caught, set(), "content sniffing missed files")

    def test_decoding_layers_utf16_gzip_hex_base32_double_base64_and_junk_prefix(self) -> None:
        pem = self.ec_pem.decode()
        files = {
            "utf16_bom.pem": pem.encode("utf-16"),
            "utf16le_nobom.txt": pem.encode("utf-16-le"),
            "utf16be_nobom.txt": pem.encode("utf-16-be"),
            "key.pem.gz": gzip.compress(self.ec_pem),
            "hex_der.py": 'KEY_DER = "' + self.ec_der.hex() + '"\n',
            "hex_der_rsa.py": 'KEY = bytes.fromhex("' + self.rsa_der.hex() + '")\n',
            "b32.txt": "key=" + base64.b32encode(self.ec_der).decode() + "\n",
            "double_b64.txt": "blob: " + base64.b64encode(base64.b64encode(self.ec_der)).decode() + "\n",
            "junk_prefixed.der": b"\x00" + self.ec_der,
            "newline_prefixed.key": b"\n" + self.ec_der,
        }
        caught = _critical_secret_files(self._scan(files))
        self.assertEqual(set(files) - caught, set(), "decoding layer missed files")

    def test_pgp_putty_and_jwk_private_keys(self) -> None:
        body = base64.b64encode(os.urandom(300)).decode()
        d_member = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()
        x_member = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()
        files = {
            "secret.asc": f"{_PGP_PRIV_HDR}\n\nlQOYBF{body}\n{_PGP_PRIV_END}\n",
            "user.ppk": (
                "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: test\nPublic-Lines: 1\n"
                f"AAAAC3NzaC1lZDI1NTE5AAAAI{x_member}\nPrivate-Lines: 1\n{base64.b64encode(os.urandom(32)).decode()}\n"
            ),
            "jwk_ec.json": json.dumps({"kty": "EC", "crv": "P-256", "x": x_member, "y": x_member, "d": d_member}),
            "jwks_okp.json": json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": x_member, "d": d_member}]}, indent=2),
            "jwk_oct.json": json.dumps({"kty": "oct", "k": d_member}),
        }
        rep = self._scan(files)
        self.assertEqual(set(files) - _critical_secret_files(rep), set())
        rules = {f["rule_id"] for f in rep["findings"]}
        self.assertTrue({"sec-pgp-private-key-block", "sec-putty-private-key", "sec-jwk-private-key"} <= rules)

    def test_public_jwks_and_public_material_are_not_secrets(self) -> None:
        x_member = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()
        spki = _openssl("pkey", "-pubout", stdin=self.ec_pem)
        files = {
            "jwks.json": json.dumps({"keys": [{"kty": "EC", "crv": "P-256", "x": x_member, "y": x_member, "kid": "k1"}]}),
            "cert.pem": self.cert_pem,
            "cert.der": _openssl("x509", "-outform", "DER", stdin=self.cert_pem),
            "spki.pem": spki,
            "putty_public.pub": "---- BEGIN SSH2 PUBLIC KEY ----\nComment: x\nAAAAC3NzaC1lZDI1NTE5\n---- END SSH2 PUBLIC KEY ----\n",
            "sha256sums.txt": "".join(hashlib.sha256(bytes([i])).hexdigest() + f"  f{i}.tgz\n" for i in range(20)),
            "paths.py": 'src = (root / "patches/wave3/runux_kernel/src/esp_rfc8784_ppk.rs")\nPSK_TOOL: /home/user/project/tools/psk_rotate_secret_store\n',
        }
        self.assertEqual(_critical_secret_files(self._scan(files)), set())

    def test_large_file_tail_window_and_bounds(self) -> None:
        pem = self.ec_pem
        filler = b"#" * (MAX_SCANNABLE_TEXT_BYTES + 10) + b"\n"
        middle = b"x" * (MAX_SCANNABLE_TEXT_BYTES + _TAIL_SCAN_BYTES)
        rep = self._scan({
            "tail.txt": filler + pem,
            # Documented limit: a key strictly between the head and tail windows is not read.
            "middle.txt": b"#" * MAX_SCANNABLE_TEXT_BYTES + b"\n" + pem + b"\n" + middle + b"\n",
        })
        caught = _critical_secret_files(rep)
        self.assertIn("tail.txt", caught)
        self.assertNotIn("middle.txt", caught)
        tail_hits = [f for f in rep["findings"] if f["location"].startswith("tail.txt:")]
        self.assertTrue(all(int(f["location"].split(":")[1]) >= 2 for f in tail_hits), tail_hits)

    def test_gzip_bomb_is_bounded(self) -> None:
        bomb = gzip.compress(b"\0" * (64 * 1024 * 1024))
        t0 = time.monotonic()
        rep = self._scan({"bomb.gz": bomb})
        self.assertLess(time.monotonic() - t0, 20.0)
        self.assertEqual(_critical_secret_files(rep), set())

    def test_random_binary_is_not_scanned_as_text(self) -> None:
        rep = self._scan({"blob.txt": os.urandom(200_000), "blob.bin": os.urandom(4096)})
        self.assertEqual(_critical_secret_files(rep), set())

    def test_inventory_rules_keep_code_config_scope(self) -> None:
        rep = self._scan({"README.md": "We moved off prime256v1 last year.\n", "nginx.conf": "ssl_ecdh_curve prime256v1;\n"})
        inv = {f["location"].split(":")[0] for f in rep["findings"] if f["rule_id"] == "ecc-p256-standalone"}
        self.assertEqual(inv, {"nginx.conf"})

    # ---- D6: PKCS#12 SafeBag types ----
    def test_pkcs12_safebag_types(self) -> None:
        w = self.work
        try:
            with_key = _openssl("pkcs12", "-export", "-inkey", str(w / "k.pem"), "-in", str(w / "c.pem"), "-passout", "pass:test")
            certs_plain = _openssl("pkcs12", "-export", "-nokeys", "-in", str(w / "c.pem"), "-certpbe", "NONE", "-passout", "pass:")
            certs_encrypted = _openssl("pkcs12", "-export", "-nokeys", "-in", str(w / "c.pem"), "-passout", "pass:test")
        except subprocess.CalledProcessError as exc:  # pragma: no cover - depends on the local OpenSSL build
            self.skipTest(f"openssl pkcs12 options unavailable: {exc.stderr!r}")
        self.assertGreaterEqual(_pkcs12_bag_summary(with_key).get("pkcs8ShroudedKeyBag", 0), 1)
        self.assertEqual(_pkcs12_bag_summary(certs_plain), {"certBag": 1})
        rep = self._scan({"bundle.p12": with_key, "bundle_noext": with_key, "trust.p12": certs_plain, "trust_enc.pfx": certs_encrypted})
        crit = _critical_secret_files(rep)
        self.assertEqual(crit, {"bundle.p12", "bundle_noext"})
        by_file = {f["location"].split(":")[0]: f for f in rep["findings"]}
        self.assertEqual(by_file["trust.p12"]["rule_id"], "pki-pkcs12-certificates-only")
        self.assertEqual(by_file["trust.p12"]["severity"], "INFO")
        self.assertEqual(by_file["trust_enc.pfx"]["rule_id"], "sec-pkcs12-opaque-contents")
        self.assertEqual(by_file["trust_enc.pfx"]["severity"], "HIGH")

    # ---- D6: hex false positives and masking ----
    def test_seed_constants_are_not_secrets_but_secret_seeds_are(self) -> None:
        digest = hashlib.sha256(os.urandom(8)).hexdigest()
        rep = self._scan({
            "seed_hex.py": f'RANDOM_SEED = "{digest}"\nrng_seed = "{digest}"\nTEST_SEED: "{digest}"\n',
            "wallet.py": f'WALLET_SEED = "{os.urandom(32).hex()}"\n',
            "master.py": f'master_seed = "{os.urandom(32).hex()}"\n',
        })
        self.assertEqual(_critical_secret_files(rep), {"wallet.py", "master.py"})

    def test_masking_keeps_no_leading_characters(self) -> None:
        hex_secret = os.urandom(32).hex()
        b64_secret = base64.b64encode(os.urandom(32)).decode()
        phrase = bip39_mnemonic_from_entropy(os.urandom(16))
        rep = self._scan({
            "a.env": f"PRIVATE_KEY={hex_secret}\nWG_PRIVATE_KEY={b64_secret}\nMNEMONIC={phrase}\n",
            "b.yaml": "tls_key: " + base64.b64encode(self.ec_der).decode() + "\n",
        })
        secret_findings = [f for f in rep["findings"] if f["rule_id"].startswith("sec-")]
        self.assertGreaterEqual(len(secret_findings), 4)
        for f in secret_findings:
            tok = f["matched_token"]
            for secret in (hex_secret, b64_secret, base64.b64encode(self.ec_der).decode()):
                self.assertNotIn(secret[:4], tok, f)
            self.assertNotIn(phrase.split()[0] + " ", tok)
        self.assertEqual(_mask_secret_token("abcdefghijklmnopqrstuvwxyz"), "[REDACTED:26 chars]")


class TestBip39WordlistAndChecksum(unittest.TestCase):
    def test_wordlist_matches_official_english_txt(self) -> None:
        self.assertEqual(len(BIP39_ENGLISH), 2048)
        self.assertEqual(len(set(BIP39_ENGLISH)), 2048)
        self.assertEqual(list(BIP39_ENGLISH), sorted(BIP39_ENGLISH))
        self.assertEqual(wordlist_sha256(), BIP39_ENGLISH_SHA256)

    def test_checksum_against_entropy_round_trip(self) -> None:
        for n in (16, 20, 24, 28, 32):
            ent = os.urandom(n)
            words = bip39_mnemonic_from_entropy(ent).split()
            self.assertEqual(len(words), n * 3 // 4)
            self.assertTrue(bip39_checksum_valid(words))
            # Replacing the last word with a different one breaks the checksum in all but 2^-cs cases.
            bad = list(words)
            invalid = 0
            for cand in BIP39_ENGLISH[:64]:
                bad[-1] = cand
                invalid += not bip39_checksum_valid(bad) if cand != words[-1] else 0
            self.assertGreaterEqual(invalid, 50)
        # All-zero 128-bit entropy is the first BIP-39 reference vector (eleven "abandon" + "about").
        self.assertEqual(bip39_mnemonic_from_entropy(bytes(16)), " ".join(["abandon"] * 11 + ["about"]))

    def _scan_text(self, files: dict) -> set:
        with tempfile.TemporaryDirectory() as td:
            for name, text in files.items():
                (Path(td) / name).write_text(text, encoding="utf-8")
            return _critical_secret_files(audit_config_directory(Path(td)))

    def test_bip39_detection_requires_checksum_without_field_context(self) -> None:
        phrase12 = bip39_mnemonic_from_entropy(os.urandom(16))
        phrase24 = bip39_mnemonic_from_entropy(os.urandom(32))
        # A wordlist-only run with an invalid checksum and no seed-phrase field name.
        words = phrase12.split()
        bad = list(words)
        for cand in BIP39_ENGLISH:
            bad[-1] = cand
            if not bip39_checksum_valid(bad):
                break
        caught = self._scan_text({
            "valid12.txt": f"words: {phrase12}\n",
            "valid24.yaml": f"backup:\n  - {phrase24}\n",
            "valid_json_array.json": json.dumps(phrase12.split(), indent=2) + "\n",
            "invalid_noctx.txt": "list: " + " ".join(bad) + "\n",
            "ctx_typo.env": "SEED_PHRASE=" + " ".join(bad) + "\n",
        })
        self.assertEqual(caught, {"valid12.txt", "valid24.yaml", "valid_json_array.json", "ctx_typo.env"})

    def test_bip39_false_positive_controls(self) -> None:
        caught = self._scan_text({
            "package.json": json.dumps({"keywords": ["wallet", "crypto", "secure", "vault", "agent", "shield", "bridge", "cloud", "audit", "alpha", "delta", "engine"]}, indent=2),
            "prose.txt": "Recovery steps: open cabin, check cable, cancel camera, carry cargo, catch castle, change chapter, choose circle, clean clock, close cloud.\n",
            "colors.yaml": "palette: red green blue yellow orange purple black white silver gold brown violet\n",
        })
        self.assertEqual(caught, set())


if __name__ == "__main__":
    unittest.main()
