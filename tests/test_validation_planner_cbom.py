"""Validation finding P6: CycloneDX CBOM fields and `--dir` certificate decoding.

Certificates are generated at run time with the system `openssl` (RSA, P-256, P-384, a bundle and DER).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto.cbom import (  # noqa: E402
    _package_version,
    _x509_der_details,
    build_cyclonedx_cbom,
)
from socrate_crypto.standard_matcher import match_cbom_to_plan_b  # noqa: E402

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    tomllib = None


def _run(*args: str) -> None:
    subprocess.run(list(args), check=True, capture_output=True)


def _self_signed(d: Path, name: str, key_args: list, digest: str = "-sha256", days: int = 30) -> Path:
    key = d / f"{name}.key"
    pem = d / f"{name}.pem"
    _run("openssl", "req", "-x509", "-newkey", *key_args, digest, "-nodes", "-keyout", str(key), "-out", str(pem),
         "-days", str(days), "-subj", f"/CN={name}", "-addext", "basicConstraints=critical,CA:TRUE")
    key.unlink()  # never leave private keys in the scanned tree
    return pem


_MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


def _not_after(pem: Path) -> str:
    """notAfter as YYYY-MM-DDTHH:MM:SSZ, read through openssl as an oracle independent of `cbom`.

    `-dateopt iso_8601` would be shorter, but that *value* only exists in newer OpenSSL. 3.0.x,
    which Ubuntu 22.04 LTS still ships, accepts the flag and rejects the value ("Invalid date
    format: iso_8601"), so openssl exited 1 and the two tests below failed rather than skipped:
    `skipUnless(shutil.which("openssl"))` asks whether openssl exists, not whether it is new
    enough. Parsing the default output needs no version at all. The month table avoids strptime's
    `%b`, which depends on the runner's locale.
    """
    out = subprocess.run(["openssl", "x509", "-in", str(pem), "-noout", "-enddate"],
                         check=True, capture_output=True, text=True).stdout.strip()
    # notAfter=Jan  8 12:00:00 2027 GMT
    mon, day, clock, year, tz = out.split("=", 1)[1].split()
    assert tz == "GMT", f"openssl printed a non-GMT notAfter ({tz}); the DER parser assumes UTC"
    return f"{int(year):04d}-{_MONTHS[mon]:02d}-{int(day):02d}T{clock}Z"


@unittest.skipUnless(shutil.which("openssl"), "system openssl required")
class TestCbomCertificates(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td = tempfile.TemporaryDirectory()
        cls.gen = Path(cls._td.name) / "gen"
        cls.gen.mkdir()
        cls.rsa = _self_signed(cls.gen, "rsa3072", ["rsa:3072"])
        cls.p256 = _self_signed(cls.gen, "p256", ["ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"])
        cls.p384 = _self_signed(cls.gen, "p384", ["ec", "-pkeyopt", "ec_paramgen_curve:secp384r1"], digest="-sha384")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def _components(self, bom: dict, asset_type: str) -> list:
        return [c for c in bom["components"] if c["cryptoProperties"]["assetType"] == asset_type]

    def test_der_details_parser(self) -> None:
        der = subprocess.run(["openssl", "x509", "-in", str(self.rsa), "-outform", "DER"], check=True, capture_output=True).stdout
        det = _x509_der_details(der)
        self.assertEqual(det["public_key_algorithm_oid"], "1.2.840.113549.1.1.1")
        self.assertEqual(det["signature_algorithm_oid"], "1.2.840.113549.1.1.11")
        self.assertEqual(det["rsa_modulus_bits"], 3072)
        self.assertEqual(det["not_valid_after"], _not_after(self.rsa))
        der384 = subprocess.run(["openssl", "x509", "-in", str(self.p384), "-outform", "DER"], check=True, capture_output=True).stdout
        det384 = _x509_der_details(der384)
        self.assertEqual(det384["public_key_algorithm_oid"], "1.2.840.10045.2.1")
        self.assertEqual(det384["named_curve_oid"], "1.3.132.0.34")
        self.assertEqual(det384["signature_algorithm_oid"], "1.2.840.10045.4.3.3")
        with self.assertRaises(ValueError):
            _x509_der_details(b"\x30\x03\x02\x01\x01")

    def test_pem_fields_oid_parameter_set_not_valid_after(self) -> None:
        bom = build_cyclonedx_cbom(pem_path=self.p384)
        algos = {c["name"]: c for c in self._components(bom, "algorithm")}
        pk = algos["P-384"]["cryptoProperties"]
        self.assertEqual(pk["oid"], "1.3.132.0.34")
        self.assertEqual(pk["algorithmProperties"]["parameterSetIdentifier"], "384")
        sig = algos["ecdsa-with-SHA384"]["cryptoProperties"]
        self.assertEqual(sig["oid"], "1.2.840.10045.4.3.3")
        cert = self._components(bom, "certificate")[0]["cryptoProperties"]["certificateProperties"]
        self.assertEqual(cert["notValidAfter"], _not_after(self.p384))
        self.assertIn("notValidBefore", cert)
        self.assertEqual(cert["certificateFormat"], "X.509")

        rsa_bom = build_cyclonedx_cbom(pem_path=self.rsa)
        rsa_pk = {c["name"]: c for c in self._components(rsa_bom, "algorithm")}["RSA-3072"]["cryptoProperties"]
        self.assertEqual(rsa_pk["oid"], "1.2.840.113549.1.1.1")
        self.assertEqual(rsa_pk["algorithmProperties"]["parameterSetIdentifier"], "3072")

    def test_p384_is_not_reported_hndl_safe(self) -> None:
        bom = build_cyclonedx_cbom(pem_path=self.p384)
        for comp in self._components(bom, "certificate") + [c for c in self._components(bom, "algorithm") if c["name"] == "P-384"]:
            props = {p["name"]: p["value"] for p in comp.get("properties", [])}
            self.assertEqual(props["socrate:quantum_safe"], "false")
            self.assertIn("structural ECDLP advance", props["socrate:ecdlp_note"])
        res = match_cbom_to_plan_b(bom)
        p384 = [m for m in res["matches"] if m["cbom_component"] == "P-384"][0]
        self.assertFalse(p384["quantum_resistant_or_hndl_safe"])
        self.assertIn("does NOT mitigate a structural ECDLP advance", p384["plan_b_quick_match"])
        self.assertGreater(res["hndl_exposed_count"], 0)
        # The signature component resolves through the signer's real curve, not the hash in the OID
        sig = [m for m in res["matches"] if m["cbom_component"] == "ecdsa-with-SHA384"][0]
        self.assertEqual(sig["matched_standard"], "NIST-P384")

    def test_dir_walk_decodes_pem_bundle_and_der(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "certifi").mkdir()
            bundle = "".join(
                f"# Issuer: CN={p.stem}\n" + p.read_text(encoding="utf-8") + "\n" for p in (self.rsa, self.p256, self.p384)
            )
            (d / "certifi/cacert.pem").write_text(bundle, encoding="utf-8")
            _run("openssl", "x509", "-in", str(self.p256), "-outform", "DER", "-out", str(d / "root.der"))
            (d / "notes.txt").write_text("no certificates here\n", encoding="utf-8")
            (d / ".git").mkdir()
            shutil.copy(self.rsa, d / ".git/ignored.pem")

            bom = build_cyclonedx_cbom(target_dir=d)
            certs = self._components(bom, "certificate")
            self.assertEqual(len(certs), 4)
            locations = sorted(
                next(p["value"] for p in c["properties"] if p["name"] == "socrate:location") for c in certs
            )
            self.assertEqual(
                locations,
                ["certifi/cacert.pem[cert#0]", "certifi/cacert.pem[cert#1]", "certifi/cacert.pem[cert#2]", "root.der[cert#0]"],
            )
            refs = [c["bom-ref"] for c in bom["components"]]
            self.assertEqual(len(refs), len(set(refs)), "bom-refs must stay unique across files")
            for c in certs:
                self.assertIn("notValidAfter", c["cryptoProperties"]["certificateProperties"])
            key_algos = {c["name"] for c in self._components(bom, "algorithm") if "oid" in c["cryptoProperties"]}
            self.assertTrue({"RSA-3072", "P-256", "P-384"}.issubset(key_algos))
            res = match_cbom_to_plan_b(bom)
            self.assertEqual(res["unmapped_count"], 0)
            self.assertEqual({m["matched_standard"] for m in res["matches"] if m["cbom_component"] == "RSA-3072"}, {"RSA-3072-4096"})

    def test_dir_walk_with_no_certificates_adds_none(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "app.conf").write_text("ssl_ecdh_curve prime256v1;\n", encoding="utf-8")
            bom = build_cyclonedx_cbom(target_dir=Path(td))
            self.assertEqual(self._components(bom, "certificate"), [])
            p256 = [c for c in self._components(bom, "algorithm") if c["name"] == "P-256"][0]["cryptoProperties"]
            self.assertEqual(p256["oid"], "1.2.840.10045.3.1.7")
            self.assertEqual(p256["algorithmProperties"]["parameterSetIdentifier"], "256")


class TestCbomVersion(unittest.TestCase):
    def test_tool_version_comes_from_package_metadata(self) -> None:
        expected = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
        self.assertEqual(_package_version(), expected)
        with tempfile.TemporaryDirectory() as td:
            bom = build_cyclonedx_cbom(target_dir=Path(td))
        self.assertEqual(bom["metadata"]["tools"]["components"][0]["version"], expected)
        self.assertNotEqual(expected, "0.2.0-wave2")
        json.dumps(bom)  # serialisable


if __name__ == "__main__":
    unittest.main()
