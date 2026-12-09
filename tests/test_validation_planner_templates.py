"""Validation findings P2/P3/P4: Plan B patch templates ("add first, keep fallbacks, version-gate").

Covers the B1 proxy templates, the Libreswan PPK staging, the step-ssh script and the staged JWT guards.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto import industry_plan_b as planb  # noqa: E402

KIT = ROOT / "patches/industry_plan_b"
B1 = KIT / "b1_webpki_proxies"

# (file, group-list regex, separator) — the hybrid must be FIRST and all three classical fallbacks present.
GROUP_LISTS = (
    ("haproxy_p384_tls13.cfg", r"ssl-default-bind-curves\s+(\S+)", ":"),
    ("haproxy_p384_tls13.cfg", r"ssl-default-server-curves\s+(\S+)", ":"),
    ("apache_p384_tls13.conf", r"SSLOpenSSLConfCmd Curves\s+(\S+)", ":"),
    ("k8s_ingress_p384_tls13.yaml", r'ssl-ecdh-curve:\s+"([^"]+)"', ":"),
    ("openssl35_rfc10024_hybrid.cnf", r"Groups\s+=\s+(\S+)", ":"),
    ("Caddyfile.p384_tls13", r"curves\s+([^\n]+)", " "),
)
YAML_LISTS = (
    ("envoy_p384_tls13.yaml", "ecdh_curves", ["X25519MLKEM768", "X25519", "P-384", "P-256"]),
    ("traefik_p384_tls13.yaml", "curvePreferences", ["X25519MLKEM768", "X25519", "CurveP384", "CurveP256"]),
)
FALLBACK_ALIASES = {
    "x25519": "x25519",
    "secp384r1": "p384", "p-384": "p384", "curvep384": "p384",
    "prime256v1": "p256", "secp256r1": "p256", "p-256": "p256", "curvep256": "p256",
}


def _yaml_list(text: str, key: str) -> list:
    m = re.search(rf"^(\s*){key}:\n((?:\1\s+- .+\n)+)", text, re.M)
    assert m, key
    return [line.split("- ", 1)[1].strip() for line in m.group(2).splitlines()]


class TestB1Templates(unittest.TestCase):
    def test_kit_files_match_generator(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            planb.generate_industry_plan_b_kit(Path(td))
            for p in Path(td).rglob("*"):
                if p.is_file():
                    rel = p.relative_to(td)
                    self.assertEqual(p.read_text(encoding="utf-8"), (KIT / rel).read_text(encoding="utf-8"), str(rel))

    def test_hybrid_first_and_fallbacks_kept(self) -> None:
        for fname, rx, sep in GROUP_LISTS:
            text = (B1 / fname).read_text(encoding="utf-8")
            m = re.search(rx, text)
            self.assertIsNotNone(m, fname)
            groups = [g.lstrip("?").lower() for g in m.group(1).strip().split(sep) if g]
            self.assertEqual(groups[0], "x25519mlkem768", fname)
            kinds = {FALLBACK_ALIASES.get(g) for g in groups}
            self.assertTrue({"x25519", "p384", "p256"}.issubset(kinds), f"{fname}: {groups}")
            self.assertNotIn("secp521r1:", m.group(1).lower(), fname)
        for fname, key, expected in YAML_LISTS:
            self.assertEqual(_yaml_list((B1 / fname).read_text(encoding="utf-8"), key), expected, fname)

    def test_version_gate_documented(self) -> None:
        for fname in ("haproxy_p384_tls13.cfg", "apache_p384_tls13.conf", "k8s_ingress_p384_tls13.yaml",
                      "openssl35_rfc10024_hybrid.cnf", "Caddyfile.p384_tls13", "envoy_p384_tls13.yaml",
                      "traefik_p384_tls13.yaml"):
            text = (B1 / fname).read_text(encoding="utf-8")
            self.assertIn("Version gate", text, fname)
        self.assertIn("haproxy -vv", (B1 / "haproxy_p384_tls13.cfg").read_text(encoding="utf-8"))
        self.assertIn("OpenSSL >= 3.5", (B1 / "apache_p384_tls13.conf").read_text(encoding="utf-8"))

    def test_tls12_fallback_kept_except_strict_template(self) -> None:
        compat = {
            "haproxy_p384_tls13.cfg": "ssl-default-bind-options ssl-min-ver TLSv1.2",
            "apache_p384_tls13.conf": "SSLProtocol -all +TLSv1.2 +TLSv1.3",
            "k8s_ingress_p384_tls13.yaml": 'ssl-protocols: "TLSv1.2 TLSv1.3"',
            "envoy_p384_tls13.yaml": "tls_minimum_protocol_version: TLSv1_2",
            "traefik_p384_tls13.yaml": "minVersion: VersionTLS12",
            "Caddyfile.p384_tls13": "protocols tls1.2 tls1.3",
        }
        for fname, needle in compat.items():
            text = (B1 / fname).read_text(encoding="utf-8")
            self.assertIn(needle, text, fname)
            self.assertIn("Strict TLS 1.3-only variant", text, fname)
            # TLS 1.2 suites are forward-secret AEAD only (no static RSA, no CBC)
            for bad in ("AES256-SHA:", "CBC", "TLS_RSA_WITH", "RC4", "3DES"):
                self.assertNotIn(bad, re.sub(r"(?m)^\s*#.*$", "", text), f"{fname}: {bad}")
        cnf = (B1 / "openssl35_rfc10024_hybrid.cnf").read_text(encoding="utf-8")
        self.assertIn("STRICT", cnf)
        self.assertIn("MinProtocol  = TLSv1.3", cnf)
        self.assertIn("Compatible variant: `MinProtocol = TLSv1.2`", cnf)

    def test_p3_certificate_hedge_comments(self) -> None:
        caddy = (B1 / "Caddyfile.p384_tls13").read_text(encoding="utf-8")
        self.assertIn("rsa4096", caddy)
        self.assertIn("does NOT mitigate a structural ECDLP advance", caddy)
        self.assertIn("algorithm RSA, size 4096", (B1 / "k8s_ingress_p384_tls13.yaml").read_text(encoding="utf-8"))
        self.assertIn("RSA4096", (B1 / "traefik_p384_tls13.yaml").read_text(encoding="utf-8"))

    @unittest.skipUnless(shutil.which("openssl"), "system openssl required")
    def test_openssl_cnf_still_loads(self) -> None:
        env = dict(os.environ, OPENSSL_CONF=str(B1 / "openssl35_rfc10024_hybrid.cnf"))
        proc = subprocess.run(
            [sys.executable, "-c", "import ssl; c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); print(bool(c.options & ssl.OP_NO_TICKET))"],
            env=env, capture_output=True, text=True, check=True,
        )
        # The edited Groups list (hybrids first + classical fallbacks) still loads as a system config.
        self.assertEqual(proc.stdout.strip(), "True")


class TestB3B4Templates(unittest.TestCase):
    def test_libreswan_ppk_staged(self) -> None:
        text = (KIT / "b3_vpn_ipsec/libreswan_rfc8784_ppk.conf").read_text(encoding="utf-8")
        settings = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
        self.assertIn("ppk=permit", settings)
        self.assertNotIn("ppk=insist", settings)
        self.assertIn("ppk=insist", text)  # documented promotion step
        self.assertIn("only after BOTH peers are confirmed", text)
        self.assertIn("ike=aes_gcm_c256-sha2_384;dh20,aes_gcm_c256-sha2_384;modp3072", settings)
        self.assertIn("esp=aes_gcm_c256-null;dh20,aes_gcm_c256-null;modp3072", settings)
        self.assertIn("RFC 9370", text)

    def test_step_ssh_script(self) -> None:
        sh = KIT / "b4_ssh_jwt_supplychain/step_ssh_p384_ca.sh"
        subprocess.run(["bash", "-n", str(sh)], check=True)
        out = subprocess.run(["bash", str(sh)], check=True, capture_output=True, text=True).stdout
        self.assertIn("KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com", out)
        self.assertIn("--kty RSA --size 4096", sh.read_text(encoding="utf-8"))


class TestJwtGuardStages(unittest.TestCase):
    NOW = int(time.time())

    @classmethod
    def setUpClass(cls) -> None:
        spec = importlib.util.spec_from_file_location("planb_jwt_guard", KIT / "b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py")
        cls.mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(cls.mod)

    def tok(self, alg: str) -> str:
        enc = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
        claims = {"iss": "auth.example", "aud": "api", "iat": self.NOW - 5, "exp": self.NOW + 300}
        return f"{enc({'alg': alg, 'typ': 'JWT'})}.{enc(claims)}.{base64.urlsafe_b64encode(b'x' * 64).rstrip(b'=').decode()}"

    def pre(self, alg: str, **kw):
        return self.mod.validate_asymmetric_jwt_policy_precheck(self.tok(alg), "auth.example", "api", now_ts=self.NOW, **kw)

    def test_default_stage_accepts_legacy_during_migration_and_reports_it(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PLANB_JWT_STAGE", None)
            for alg in ("ES256", "RS256", "PS256", "EdDSA"):
                res = self.pre(alg)
                self.assertEqual(res["stage"], "migrate")
                self.assertTrue(res["legacy_alg"], alg)
            for alg in ("ES384", "PS384", "ES512", "PS512", "ML-DSA-65"):
                self.assertFalse(self.pre(alg)["legacy_alg"], alg)
        self.assertEqual(self.mod.DEFAULT_STAGE, "migrate")

    def test_target_and_pqc_only_stages(self) -> None:
        self.assertEqual(self.pre("ES384", stage="target")["alg"], "ES384")
        self.assertEqual(self.pre("ML-DSA-87", stage="target")["alg"], "ML-DSA-87")
        for alg in ("ES256", "RS256", "PS256", "EdDSA"):
            with self.assertRaises(ValueError):
                self.pre(alg, stage="target")
        self.assertEqual(self.pre("ML-DSA-65", stage="pqc-only")["alg"], "ML-DSA-65")
        with self.assertRaises(ValueError):
            self.pre("ES384", stage="pqc-only")
        with self.assertRaises(ValueError):
            self.pre("ES384", stage="bogus")

    def test_env_var_and_explicit_allowlist(self) -> None:
        with mock.patch.dict(os.environ, {"PLANB_JWT_STAGE": "target"}):
            with self.assertRaises(ValueError):
                self.pre("ES256")
        res = self.pre("PS384", allowed_algs={"PS384"})
        self.assertEqual(res["stage"], "custom")
        with self.assertRaises(ValueError):
            self.pre("ES384", allowed_algs={"PS384"})
        for bad in ({"HS384"}, {"none"}, set(), {"ES384", "HS256"}):
            with self.assertRaises(ValueError):
                self.pre("ES384", allowed_algs=bad)

    def test_never_accepts_none_or_hmac_in_asymmetric_path(self) -> None:
        for stage in ("migrate", "target", "pqc-only"):
            for alg in ("none", "HS256", "HS384", "HS512"):
                with self.assertRaises(ValueError):
                    self.pre(alg, stage=stage)

    def test_hmac_doc_restricts_to_single_verifier(self) -> None:
        self.assertIn("single issuer is\n    also the single verifier", self.mod.__doc__)
        self.assertIn("ES384 -> PS384 (RSA >= 3072) -> ML-DSA", self.mod.__doc__)

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_node_guard_stages(self) -> None:
        mjs = (KIT / "b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.mjs").as_posix()
        toks = {a: self.tok(a) for a in ("ES256", "ES384", "ML-DSA-87", "HS384")}
        script = (
            f"import {{ validateAsymmetricJwtPolicyPrecheck as pre }} from 'file://{mjs}';\n"
            f"const t = {json.dumps(toks)}; const o = {{ expectedIss: 'auth.example', expectedAud: 'api', nowSec: {self.NOW} }};\n"
            "const r = pre(t.ES256, o); if (r.stage !== 'migrate' || !r.legacyAlg) process.exit(1);\n"
            "const throws = (f) => { try { f(); return false; } catch { return true; } };\n"
            "if (!throws(() => pre(t.ES256, { ...o, stage: 'target' }))) process.exit(2);\n"
            "if (pre(t['ML-DSA-87'], { ...o, stage: 'pqc-only' }).alg !== 'ML-DSA-87') process.exit(3);\n"
            "if (!throws(() => pre(t.HS384, o))) process.exit(4);\n"
            "if (!throws(() => pre(t.ES384, { ...o, allowedAlgs: ['HS384'] }))) process.exit(5);\n"
            "console.log('NODE_STAGES_OK');\n"
        )
        env = {k: v for k, v in os.environ.items() if k != "PLANB_JWT_STAGE"}
        out = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True, env=env)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("NODE_STAGES_OK", out.stdout)


if __name__ == "__main__":
    unittest.main()
