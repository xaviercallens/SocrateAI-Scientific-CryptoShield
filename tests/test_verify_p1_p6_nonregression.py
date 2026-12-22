"""Independent non-regression verification suite for Change Set D (findings P1-P6).

Target baseline: ``origin/main`` (``11138e6``, v2.25.1) vs.
``reports/independent_validation_2026-12.md`` (§4.4).

Design rules:
- Tests and verification ONLY: never modifies ``src/``, ``patches/``, ``docs/``, or ``reports/``.
- All X.509 certificate fixtures are generated ephemerally at runtime via system ``openssl``
  inside ``tempfile.TemporaryDirectory()``; zero hardcoded secrets or private keys.
- Covers P1-P6 with positive assertions, negative controls (witnesses), explicit non-vacuity
  counters, and preservation of ``EXTERNAL_CLAIM_UNVERIFIED`` markers in ``epistemic.py``.
"""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from socrate_crypto import ai_math_risk as AMR  # noqa: E402
from socrate_crypto import cbom as CBOM  # noqa: E402
from socrate_crypto import epistemic as EP  # noqa: E402
from socrate_crypto import industry_plan_b as IPB  # noqa: E402
from socrate_crypto import standard_matcher as SM  # noqa: E402
from socrate_crypto.rules.binary_secrets import _mask_secret_token  # noqa: E402

HAS_OPENSSL = shutil.which("openssl") is not None


def _openssl(*args: str, stdin: bytes | None = None) -> bytes:
    return subprocess.run(
        ["openssl", *args],
        input=stdin,
        capture_output=True,
        check=True,
    ).stdout


def _make_self_signed_cert(work: Path, name: str, key_args: list[str], cn: str, is_ca: bool = False) -> tuple[Path, Path]:
    key_path = work / f"{name}.key"
    pem_path = work / f"{name}.pem"
    der_path = work / f"{name}.der"
    key_bytes = _openssl("genpkey", *key_args)
    key_path.write_bytes(key_bytes)
    req_args = [
        "req", "-new", "-x509",
        "-key", str(key_path),
        "-subj", f"/CN={cn}",
        "-days", "2",
    ]
    if is_ca:
        req_args.extend(["-addext", "basicConstraints=critical,CA:TRUE"])
    pem_bytes = _openssl(*req_args)
    pem_path.write_bytes(pem_bytes)
    der_bytes = _openssl("x509", "-outform", "DER", stdin=pem_bytes)
    der_path.write_bytes(der_bytes)
    key_path.unlink()
    return pem_path, der_path


class TestVerifyP1ToP6NonRegression(unittest.TestCase):
    """Independent non-regression verification for Change Set D (P1-P6)."""

    # ------------------------------------------------------------------
    # P1: Non-lockout SSH rewrite & hybrid KexAlgorithms prepending
    # ------------------------------------------------------------------
    def test_p1_ssh_non_lockout_rewrite_and_hybrid_kex(self) -> None:
        cases = 0

        # 1. ssh-rsa -> rsa-sha2-512,rsa-sha2-256 (never ecdsa-sha2-nistp384), deduplicated
        line1, notes1 = IPB._rewrite_config_line_safely(
            "HostKeyAlgorithms ssh-rsa,rsa-sha2-256,ssh-ed25519\n", is_ssh_file=True
        )
        self.assertEqual(line1, "HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256,ssh-ed25519\n")
        self.assertNotIn("ecdsa-sha2-nistp384", line1)
        self.assertTrue(notes1)
        cases += 1

        # 2. ssh-rsa-cert-v01@openssh.com & ssh-dss removal (with safe fallback when list empties)
        line2, _ = IPB._rewrite_config_line_safely(
            "PubkeyAcceptedAlgorithms ssh-rsa-cert-v01@openssh.com,ssh-dss\n", is_ssh_file=True
        )
        self.assertEqual(
            line2,
            "PubkeyAcceptedAlgorithms rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com\n",
        )
        line3, _ = IPB._rewrite_config_line_safely("HostKeyAlgorithms ssh-dss\n", is_ssh_file=True)
        self.assertEqual(line3, "HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256\n")
        cases += 2

        # Witness: negation form `-ssh-rsa` must NOT be touched
        neg_line, neg_notes = IPB._rewrite_config_line_safely("PubkeyAcceptedAlgorithms -ssh-rsa\n", is_ssh_file=True)
        self.assertEqual(neg_line, "PubkeyAcceptedAlgorithms -ssh-rsa\n")
        self.assertEqual(neg_notes, [])
        cases += 1

        # 3. KexAlgorithms prepends ML-KEM + sntrup hybrids, keeps classical fallback, drops SHA-1 when safe
        kex1, kex_notes = IPB._rewrite_config_line_safely(
            "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1\n", is_ssh_file=True
        )
        self.assertEqual(
            kex1,
            "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n",
        )
        self.assertTrue(kex_notes)
        # Witness: `+` append and `-` remove forms untouched; SHA-1-only kept as classical fallback
        kex_plus, _ = IPB._rewrite_config_line_safely("KexAlgorithms +curve25519-sha256\n", is_ssh_file=True)
        self.assertEqual(kex_plus, "KexAlgorithms +curve25519-sha256\n")
        kex_sha1_only, _ = IPB._rewrite_config_line_safely(
            "KexAlgorithms diffie-hellman-group14-sha1\n", is_ssh_file=True
        )
        self.assertIn("mlkem768x25519-sha256", kex_sha1_only)
        self.assertIn("diffie-hellman-group14-sha1", kex_sha1_only)
        cases += 3

        self.assertGreaterEqual(cases, 7, "Non-vacuity guard failed for P1")

    # ------------------------------------------------------------------
    # P2: Nginx hybrid-first with classical fallbacks, IKE MODP-3072 (not
    #     ECP-384), and strongSwan Option B 5.9/6.0 template selection
    # ------------------------------------------------------------------
    def test_p2_nginx_hybrid_fallbacks_ike_modp3072_and_strongswan_option_b(self) -> None:
        cases = 0

        # 1. Nginx ssl_ecdh_curve adds X25519MLKEM768 first, keeps fallbacks & extra groups, drops ffdhe2048
        ng1, ng_notes = IPB._rewrite_config_line_safely(
            "    ssl_ecdh_curve prime256v1:secp521r1:ffdhe2048;\n"
        )
        self.assertEqual(
            ng1,
            "    ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1:prime256v1:secp521r1;\n",
        )
        self.assertTrue(any("OpenSSL >= 3.5" in n for n in ng_notes), ng_notes)
        # Witness: already-hybrid or P-384-only lists are untouched
        ng_ok, ng_ok_notes = IPB._rewrite_config_line_safely(
            "ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1:prime256v1;\n"
        )
        self.assertEqual(ng_ok_notes, [])
        self.assertEqual(ng_ok, "ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1:prime256v1;\n")
        ng_384, ng_384_notes = IPB._rewrite_config_line_safely("ssl_ecdh_curve secp384r1;\n")
        self.assertEqual(ng_384_notes, [])
        self.assertEqual(ng_384, "ssl_ecdh_curve secp384r1;\n")
        cases += 3

        # 2. IKE/ESP rewrites move MODP<=2048 / dh14 -> modp3072 / dh15 (NEVER ecp384!)
        ls_ike, ls_notes = IPB._rewrite_config_line_safely("    ike=aes256-sha2_384;modp2048\n")
        self.assertEqual(ls_ike, "    ike=aes256-sha2_384;modp3072\n")
        self.assertNotIn("ecp384", ls_ike.lower())
        self.assertTrue(any("RFC 9370" in n and "RFC 8784" in n for n in ls_notes), ls_notes)

        ss_prop, _ = IPB._rewrite_config_line_safely(
            "        proposals = aes256gcm16-prfsha384-modp2048,aes256gcm16-prfsha384-dh14\n",
            is_swanctl_file=True,
        )
        self.assertIn("modp3072", ss_prop)
        self.assertNotIn("ecp384", ss_prop.lower())
        self.assertNotIn("dh15", ss_prop.lower())

        # Libreswan ppk=no -> ppk=permit (staged, NEVER ppk=insist!)
        ppk_rw, _ = IPB._rewrite_config_line_safely("    ppk=no\n")
        self.assertEqual(ppk_rw, "    ppk=permit\n")
        ppk_keep, ppk_keep_notes = IPB._rewrite_config_line_safely("    ppk=permit\n")
        self.assertEqual(ppk_keep, "    ppk=permit\n")
        self.assertEqual(ppk_keep_notes, [])

        # Witness: prose line must NOT be rewritten
        prose, prose_notes = IPB._rewrite_config_line_safely("description: esp = modp2048 legacy tunnel\n")
        self.assertEqual(prose, "description: esp = modp2048 legacy tunnel\n")
        self.assertEqual(prose_notes, [])
        cases += 5

        # 3. strongSwan Option B dual template selector + actual shipped files
        sel_default = IPB.select_strongswan_template()
        sel_59 = IPB.select_strongswan_template(ike_version_hint="5.9.13")
        sel_60 = IPB.select_strongswan_template(ike_version_hint="6.0.0")
        self.assertEqual(sel_default["template"], IPB.STRONGSWAN_59_TEMPLATE)
        self.assertFalse(sel_default["mlkem_active"])
        self.assertEqual(sel_59["template"], IPB.STRONGSWAN_59_TEMPLATE)
        self.assertEqual(sel_60["template"], IPB.STRONGSWAN_60_TEMPLATE)
        self.assertTrue(sel_60["mlkem_active"])

        t59 = (ROOT / IPB.STRONGSWAN_59_TEMPLATE).read_text(encoding="utf-8")
        t60 = (ROOT / IPB.STRONGSWAN_60_TEMPLATE).read_text(encoding="utf-8")
        active_t59 = "\n".join(ln for ln in t59.splitlines() if not ln.lstrip().startswith("#"))
        active_t60 = "\n".join(ln for ln in t60.splitlines() if not ln.lstrip().startswith("#"))
        self.assertNotIn("ke1_", active_t59)
        self.assertIn("ke1_mlkem1024", active_t60)
        self.assertIn("ppk_required = yes", active_t59)
        self.assertIn("ppk_required = yes", active_t60)
        cases += 3

        self.assertGreaterEqual(cases, 11, "Non-vacuity guard failed for P2")

    # ------------------------------------------------------------------
    # P3: P-384 explicitly marked compliance-only, NOT an ECDLP hedge
    # ------------------------------------------------------------------
    def test_p3_p384_not_ecdlp_hedge_in_matcher_and_docs(self) -> None:
        cases = 0

        p384 = SM.match_standard_algorithm("P-384")
        self.assertIsNotNone(p384)
        self.assertFalse(p384["quantum_resistant_or_hndl_safe"])
        self.assertIn("does not mitigate a structural ecdlp advance", p384["plan_b_quick_match"].lower())
        cases += 1

        p256 = SM.match_standard_algorithm("P-256")
        self.assertIsNotNone(p256)
        self.assertIn("x25519mlkem768", p256["plan_b_quick_match"].lower())
        self.assertIn("rsa-3072", p256["plan_b_quick_match"].lower())
        self.assertIn("does not mitigate a structural ecdlp advance", p256["plan_b_quick_match"].lower())
        cases += 1

        for rel in ("docs/planner-and-matcher.md", "README.md"):
            txt = (ROOT / rel).read_text(encoding="utf-8").lower()
            self.assertIn("p-384", txt)
            self.assertRegex(txt, re.compile(r"not a (?:mitigation|hedge)|compliance choice, not a hedge"))
            cases += 1

        self.assertGreaterEqual(cases, 4, "Non-vacuity guard failed for P3")

    # ------------------------------------------------------------------
    # P4: HS384/HS512 strictly single-issuer = single-verifier; staged JWT guard
    # ------------------------------------------------------------------
    def test_p4_hs384_single_verifier_and_staged_jwt_guard(self) -> None:
        import base64

        def _fake_jwt(alg: str, now_ts: int = 1_750_000_000) -> str:
            def _b64(obj: object) -> str:
                return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode("utf-8")).rstrip(b"=").decode("ascii")
            return f"{_b64({'alg': alg, 'typ': 'JWT'})}.{_b64({'iss': 'auth.local', 'aud': 'api.local', 'iat': now_ts, 'exp': now_ts + 300})}.AAAA"

        cases = 0

        for q in ("HS384", "ES256"):
            m = SM.match_standard_algorithm(q)
            self.assertIsNotNone(m, q)
            self.assertIn("single issuer", m["plan_b_quick_match"].lower())
            self.assertIn("single verifier", m["plan_b_quick_match"].lower())
            cases += 1

        w1_jwt = json.loads(
            (ROOT / "patches/wave1/p1_ssh_jwt_signing/jwt_es384_hs384_policy.json").read_text(encoding="utf-8")
        )
        self.assertIn("single issuer is also the single verifier", w1_jwt["internal_service_hmac_restriction"].lower())
        self.assertEqual(w1_jwt["cross_service_jws_algorithms_preference"], ["ES384", "PS384", "ML-DSA"])
        cases += 1

        # Load the shipped Python JWT guard and verify staged allowlists + fail-closed rejection of `none` & `HS384`
        guard_path = ROOT / "patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py"
        spec = importlib.util.spec_from_file_location("planb_jwt_guard_verify", guard_path)
        assert spec is not None and spec.loader is not None
        guard_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guard_mod)

        _, migrate_set = guard_mod.resolve_asymmetric_allowlist(stage="migrate")
        _, target_set = guard_mod.resolve_asymmetric_allowlist(stage="target")
        _, pqc_set = guard_mod.resolve_asymmetric_allowlist(stage="pqc-only")
        self.assertIn("ES256", migrate_set)
        self.assertNotIn("ES256", target_set)
        self.assertIn("ES384", target_set)
        self.assertTrue(all(a.startswith("ML-DSA-") for a in pqc_set))
        for stage_set in (migrate_set, target_set, pqc_set):
            self.assertNotIn("none", stage_set)
            self.assertNotIn("HS384", stage_set)
            self.assertNotIn("HS512", stage_set)
        # Witness: attempting to allow HS384 or none in asymmetric path must fail closed
        for bad_alg in ("none", "HS384", "HS256"):
            with self.assertRaises(ValueError):
                guard_mod.resolve_asymmetric_allowlist(allowed_algs=[bad_alg])
            with self.assertRaises(ValueError):
                guard_mod.validate_asymmetric_jwt_policy_precheck(
                    _fake_jwt(bad_alg), "auth.local", "api.local", now_ts=1_750_000_010, stage="migrate"
                )
        # Staged migration behavior: ES256 accepted as legacy in migrate, rejected in target
        res_mig = guard_mod.validate_asymmetric_jwt_policy_precheck(
            _fake_jwt("ES256"), "auth.local", "api.local", now_ts=1_750_000_010, stage="migrate"
        )
        self.assertTrue(res_mig["legacy_alg"])
        with self.assertRaises(ValueError):
            guard_mod.validate_asymmetric_jwt_policy_precheck(
                _fake_jwt("ES256"), "auth.local", "api.local", now_ts=1_750_000_010, stage="target"
            )
        cases += 3

        self.assertGreaterEqual(cases, 6, "Non-vacuity guard failed for P4")

    # ------------------------------------------------------------------
    # P5: NIST IR 8547 ipd (Nov 2024), CNSA 2.0 LMS/XMSS (not SLH-DSA),
    #     and no "secp384r1:X448 hardened classical" claim
    # ------------------------------------------------------------------
    def test_p5_nist_ir8547_draft_cnsa2_and_no_secp384r1_x448_hardened(self) -> None:
        cases = 0

        self.assertIn("Nov 2024", SM.IR8547_IPD)
        self.assertIn("initial public draft", SM.IR8547_IPD.lower())
        cases += 1

        slh = SM.match_standard_algorithm("SLH-DSA")
        self.assertIsNotNone(slh)
        slh_blob = (slh["plan_b_quick_match"] + " " + slh["rationale"] + " " + slh["standard_ids"].get("policy", "")).lower()
        self.assertIn("lms", slh_blob)
        self.assertIn("xmss", slh_blob)
        self.assertIn("not", slh_blob)
        cases += 1

        # Verify ai_math_risk SLH-DSA entry matches CNSA 2.0 wording
        ai_slh = next(a for a in AMR.evaluate_all_deployed_algorithms() if "SLH-DSA" in a.algorithm)
        self.assertIn("does not list slh-dsa", ai_slh.key_evidence_and_epistemic_tier.lower())
        cases += 1

        # No src/ or patches/ file recommends secp384r1:X448 as "hardened classical"
        for root_dir in (SRC_DIR / "socrate_crypto", ROOT / "patches"):
            for p in sorted(root_dir.rglob("*")):
                if not p.is_file() or p.suffix in (".png", ".pdf", ".pyc"):
                    continue
                if "target" in p.parts or "__pycache__" in p.parts:
                    continue
                txt = p.read_text(encoding="utf-8", errors="ignore")
                self.assertNotIn("secp384r1:X448", txt, str(p))
                self.assertNotIn("hardened classical", txt.lower(), str(p))
        cases += 1

        self.assertGreaterEqual(cases, 4, "Non-vacuity guard failed for P5")

    # ------------------------------------------------------------------
    # P6: CBOM OIDs, package version, --dir cert decoding, HNDL posture,
    #     matcher OID/name coverage + generic identifiers, and secret masking
    # ------------------------------------------------------------------
    @unittest.skipUnless(HAS_OPENSSL, "system openssl required for ephemeral X.509 CBOM fixtures")
    def test_p6_cbom_oids_version_dir_certs_hndl_matcher_and_masking(self) -> None:
        cases = 0

        expected_ver = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            p256_pem, _ = _make_self_signed_cert(
                work, "ca_p256", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], "Verify-P256-CA", is_ca=True
            )
            _, p384_der = _make_self_signed_cert(
                work, "leaf_p384", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], "verify-p384.invalid"
            )
            rsa_pem, _ = _make_self_signed_cert(
                work, "leaf_rsa2048", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "verify-rsa.invalid"
            )
            # Keep only PEM + DER fixtures to test both decoders via --dir
            (work / "leaf_p384.pem").unlink()
            (work / "ca_p256.der").unlink()
            (work / "leaf_rsa2048.der").unlink()
            self.assertTrue(p256_pem.is_file() and p384_der.is_file() and rsa_pem.is_file())

            doc = CBOM.build_cyclonedx_cbom(target_dir=work)
            self.assertEqual(doc["bomFormat"], "CycloneDX")
            self.assertEqual(doc["specVersion"], "1.6")
            self.assertEqual(doc["metadata"]["tools"]["components"][0]["version"], expected_ver)
            cases += 1

            certs = [c for c in doc["components"] if c["cryptoProperties"]["assetType"] == "certificate"]
            algos = [c for c in doc["components"] if c["cryptoProperties"]["assetType"] == "algorithm"]
            self.assertEqual(len(certs), 3, f"Expected 3 decoded certs (2 PEM + 1 DER), got {len(certs)}")
            for cert in certs:
                cp = cert["cryptoProperties"]["certificateProperties"]
                self.assertEqual(cp["certificateFormat"], "X.509")
                self.assertIn("notValidBefore", cp)
                self.assertIn("notValidAfter", cp)
                props = {p["name"]: p["value"] for p in cert.get("properties", [])}
                self.assertEqual(props.get("socrate:quantum_safe"), "false")
            cases += 3

            # Verify OIDs & parameterSetIdentifier decoded from DER
            oids_seen = {a["cryptoProperties"].get("oid") for a in algos}
            self.assertIn("1.2.840.10045.3.1.7", oids_seen)    # P-256
            self.assertIn("1.3.132.0.34", oids_seen)           # P-384
            self.assertIn("1.2.840.113549.1.1.1", oids_seen)   # rsaEncryption
            param_by_oid = {
                a["cryptoProperties"].get("oid"): a["cryptoProperties"]["algorithmProperties"].get("parameterSetIdentifier")
                for a in algos
                if a["cryptoProperties"].get("oid")
            }
            self.assertEqual(param_by_oid.get("1.2.840.10045.3.1.7"), "256")
            self.assertEqual(param_by_oid.get("1.3.132.0.34"), "384")
            self.assertEqual(param_by_oid.get("1.2.840.113549.1.1.1"), "2048")
            cases += 3

            # P-384-only CBOM MUST still report hndl_exposed_count > 0 in match_cbom_to_plan_b
            p384_dir = work / "only_p384"
            p384_dir.mkdir()
            shutil.copy2(p384_der, p384_dir / "leaf_p384.der")
            p384_cbom = CBOM.build_cyclonedx_cbom(target_dir=p384_dir)
            p384_match = SM.match_cbom_to_plan_b(p384_cbom)
            self.assertGreater(p384_match["hndl_exposed_count"], 0)
            p384_cert_props = {
                p["name"]: p["value"]
                for c in p384_cbom["components"]
                if c["cryptoProperties"]["assetType"] == "certificate"
                for p in c.get("properties", [])
            }
            self.assertEqual(p384_cert_props.get("socrate:quantum_safe"), "false")
            self.assertIn("ecdlp", p384_cert_props.get("socrate:ecdlp_note", "").lower())
            cases += 1

        # Matcher OID/name coverage & family-only generic identifier semantics
        for suffix in range(20, 32):
            m_slh = SM.match_standard_algorithm(f"2.16.840.1.101.3.4.3.{suffix}")
            self.assertIsNotNone(m_slh, f"Missing SLH-DSA OID .{suffix}")
            self.assertEqual(m_slh["canonical_name"], "SLH-DSA-FIPS205")
        self.assertEqual(SM.match_standard_algorithm("2.16.840.1.101.3.4.4.1")["canonical_name"], "NIST-PQC-CAT1-CAT3")
        self.assertEqual(SM.match_standard_algorithm("2.16.840.1.101.3.4.4.2")["canonical_name"], "RFC10024-X25519MLKEM768")
        self.assertEqual(SM.match_standard_algorithm("2.16.840.1.101.3.4.4.3")["canonical_name"], "CNSA2-MLKEM1024-MLDSA87")
        self.assertEqual(SM.match_standard_algorithm("2.16.840.1.101.3.4.3.17")["canonical_name"], "NIST-PQC-CAT1-CAT3")
        self.assertEqual(SM.match_standard_algorithm("2.16.840.1.101.3.4.3.19")["canonical_name"], "CNSA2-MLKEM1024-MLDSA87")
        self.assertEqual(SM.match_standard_algorithm("modp3072")["canonical_name"], "RSA-3072-4096")
        self.assertEqual(SM.match_standard_algorithm("mlkem768x25519-sha256")["canonical_name"], "OPENSSH-HYBRID-PQC-KEX")

        # Family-only ecdsa-with-SHA384 / rsaEncryption alone -> fail-closed generic; with specific param -> resolves cleanly
        alone = SM.match_standard_algorithm("ecdsa-with-SHA384")
        self.assertTrue(alone["generic_identifier"])
        self.assertEqual(alone["canonical_name"], "NIST-P256")
        worst_with_p384, _ = SM.match_worst_case_standards(["ecdsa-with-SHA384", "P-384"])
        self.assertEqual(worst_with_p384["canonical_name"], "NIST-P384")
        rsa_generic = SM.match_standard_algorithm("rsaEncryption")
        self.assertTrue(rsa_generic["generic_identifier"])
        worst_rsa4096, _ = SM.match_worst_case_standards(["rsaEncryption", "RSA-4096"])
        self.assertEqual(worst_rsa4096["canonical_name"], "RSA-3072-4096")
        cases += 3

        # Secret masking keeps zero leading/trailing characters
        tok = "AKIA_FAKE_SECRET_PREFIX_9876543210"
        masked = _mask_secret_token(tok)
        self.assertEqual(masked, f"[REDACTED:{len(tok)} chars]")
        self.assertNotIn(tok[:4], masked)
        cases += 1

        self.assertGreaterEqual(cases, 12, "Non-vacuity guard failed for P6")

    # ------------------------------------------------------------------
    # Epistemic integrity guard (preserved EXTERNAL_CLAIM_UNVERIFIED)
    # ------------------------------------------------------------------
    def test_epistemic_external_unverified_markers_intact(self) -> None:
        for sid in ("NSA-PP-26-4956", "CHROME-164-P256-CA", "RFC10024", "NIST-IR-8547-2026"):
            self.assertEqual(EP.SOURCE_REGISTRY[sid]["tag"], EP.EXTERNAL_CLAIM_UNVERIFIED, sid)
            self.assertIn(EP.UNVERIFIABLE_LABEL, EP.SOURCE_REGISTRY[sid].get("note", ""), sid)
        for sid in ("ePrint2026/280", "ePrint2026/2831", "arXiv:2603.28846"):
            self.assertEqual(EP.SOURCE_REGISTRY[sid]["tag"], EP.PREPRINT, sid)
            self.assertIn(EP.UNVERIFIABLE_LABEL, EP.SOURCE_REGISTRY[sid].get("note", ""), sid)


if __name__ == "__main__":
    unittest.main()
