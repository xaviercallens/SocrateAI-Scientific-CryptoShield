"""Tests for modular post-v2.25.0 capabilities:
- Service-Mesh mTLS (Istio PeerAuthentication/DestinationRule, Linkerd policies)
- Database Server TLS (PostgreSQL & MySQL/MariaDB configs + Terraform param groups)
- Cloud KMS / HSM policies in Terraform & Pulumi
- Declarative rule catalog & `explain` / `quick-protect --explain`
- `--changed-since <ref>`, per-file SHA-256 `--cache-dir`, and `--drift-out`
- Release train metadata (`v2.25.1`, CHANGELOG, ROADMAP, THREAT_MODEL, CODEOWNERS, release.yml, scorecard.yml)
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import socrate_crypto  # noqa: E402
from socrate_crypto.estate_mesh_db_rules import MESH_DB_KMS_RULE_WORKSTREAMS  # noqa: E402
from socrate_crypto.industry_plan_b import _RULE_TO_WORKSTREAM  # noqa: E402
from socrate_crypto.quick_protect import run_quick_protect  # noqa: E402
from socrate_crypto.rule_catalog import get_rule_record, list_rule_ids, render_rule_explanation  # noqa: E402
from socrate_crypto.tls_pki_auditor import audit_config_directory  # noqa: E402


WEAK_ESTATE = [
    (
        "mesh/istio_perm.yaml",
        "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nspec:\n  mtls:\n    mode: PERMISSIVE\n",
        "mesh-mtls-permissive-or-weak",
        "istio-mtls-permissive-or-disabled",
        "HIGH",
    ),
    (
        "mesh/istio_disable.yaml",
        "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nspec:\n  mtls:\n    mode: DISABLE\n",
        "mesh-mtls-permissive-or-weak",
        "istio-mtls-permissive-or-disabled",
        "CRITICAL",
    ),
    (
        "mesh/istio_dr.yaml",
        "apiVersion: networking.istio.io/v1beta1\nkind: DestinationRule\nspec:\n  trafficPolicy:\n    tls:\n      mode: DISABLE\n",
        "mesh-mtls-permissive-or-weak",
        "istio-destination-tls-disabled",
        "HIGH",
    ),
    (
        "mesh/linkerd_srv.yaml",
        "apiVersion: policy.linkerd.io/v1beta1\nkind: Server\nspec:\n  accessPolicy: all-unauthenticated\n",
        "ztna-or-linkerd-policy-weak",
        "linkerd-unauthenticated-inbound",
        "HIGH",
    ),
    (
        "mesh/linkerd_authz.yaml",
        "apiVersion: policy.linkerd.io/v1beta1\nkind: ServerAuthorization\nspec:\n  client:\n    unauthenticated: {}\n",
        "service-mesh-mtls-weak",
        "linkerd-unauthenticated-allow",
        "HIGH",
    ),
    (
        "db/postgresql.conf",
        "ssl = on\nssl_min_protocol_version = 'TLSv1.1'\n",
        "database-server-tls-weak",
        "postgres-tls-min-tlsv1.1",
        "HIGH",
    ),
    (
        "db/pg_tls12.conf",
        "ssl = on\nssl_min_protocol_version = 'TLSv1.2'\n",
        "database-server-tls-weak",
        "postgres-tls-min-tlsv1.2",
        "MEDIUM",
    ),
    (
        "db/mysql_values.yaml",
        "mysql:\n  require_secure_transport: off\n",
        "database-server-tls-weak",
        "mysql-require-secure-transport-off",
        "HIGH",
    ),
    (
        "db/my.cnf",
        "[mysqld]\nrequire_secure_transport = ON\ntls_version = TLSv1.1,TLSv1.2\n",
        "database-server-tls-weak",
        "mysql-tls-version-tlsv1.1",
        "HIGH",
    ),
    (
        "db/rds.tf",
        'resource "aws_db_parameter_group" "pg" {\n  parameter {\n    name = "rds.force_ssl"\n    value = "0"\n  }\n}\n',
        "database-server-tls-weak",
        "postgres-ssl-disabled",
        "CRITICAL",
    ),
    (
        "kms/aws.tf",
        'resource "aws_kms_key" "k" {\n  enable_key_rotation = false\n}\n',
        "cloud-kms-hsm-policy-weak",
        "tf-kms-rotation-disabled",
        "MEDIUM",
    ),
    (
        "kms/gcp_missing_rotation.tf",
        'resource "google_kms_crypto_key" "k" {\n  name = "app-key"\n  key_ring = "projects/p/locations/global/keyRings/r"\n}\n',
        "cloud-kms-hsm-policy-weak",
        "tf-gcp-kms-rotation-missing",
        "MEDIUM",
    ),
    (
        "kms/gcp_long_rotation.tf",
        'resource "google_kms_crypto_key" "k" {\n  name = "app-key"\n  key_ring = "projects/p/locations/global/keyRings/r"\n  rotation_period = "63072000s"\n}\n',
        "cloud-kms-hsm-policy-weak",
        "tf-gcp-kms-rotation-too-long",
        "MEDIUM",
    ),
    (
        "kms/policy.json",
        '{"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "kms:*", "Resource": "*"}]}\n',
        "cloud-kms-hsm-policy-weak",
        "kms-policy-wildcard-principal",
        "CRITICAL",
    ),
    (
        "kms/pulumi_index.ts",
        'import * as aws from "@pulumi/aws";\nconst k = new aws.kms.Key("k", {\n  enableKeyRotation: false,\n  customerMasterKeySpec: "RSA_2048",\n});\n',
        "cloud-kms-hsm-policy-weak",
        "pulumi-kms-rotation-disabled",
        "MEDIUM",
    ),
    (
        "kms/pulumi_kv.py",
        'import pulumi_azure_native as azure\nk = azure.keyvault.Key("k", key_size=2048, curve_name="P-256")\n',
        "cloud-kms-hsm-policy-weak",
        "pulumi-keyvault-rsa-2048",
        "MEDIUM",
    ),
]

HARDENED_ESTATE = [
    (
        "mesh/istio_strict.yaml",
        "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nspec:\n  mtls:\n    mode: STRICT\n---\n"
        "apiVersion: networking.istio.io/v1beta1\nkind: DestinationRule\nspec:\n  trafficPolicy:\n    tls:\n      mode: ISTIO_MUTUAL\n",
    ),
    (
        "mesh/linkerd_ok.yaml",
        "apiVersion: policy.linkerd.io/v1beta1\nkind: Server\nspec:\n  accessPolicy: all-authenticated\n",
    ),
    (
        "db/postgresql_ok.conf",
        "ssl = on\nssl_min_protocol_version = 'TLSv1.3'\n",
    ),
    (
        "db/my_ok.cnf",
        "[mysqld]\nrequire_secure_transport = ON\ntls_version = TLSv1.3\n",
    ),
    (
        "kms/aws_ok.tf",
        'resource "aws_kms_key" "ok" {\n  enable_key_rotation = true\n  customer_master_key_spec = "ECC_NIST_P384"\n}\n',
    ),
    (
        "kms/gcp_ok.tf",
        'resource "google_kms_crypto_key" "ok" {\n  name = "app-key"\n  key_ring = "projects/p/locations/global/keyRings/r"\n  rotation_period = "7776000s"\n}\n',
    ),
    (
        "kms/gcp_asymmetric_ok.tf",
        'resource "google_kms_crypto_key" "sign" {\n  name = "sign-key"\n  key_ring = "projects/p/locations/global/keyRings/r"\n  purpose = "ASYMMETRIC_SIGN"\n  version_template {\n    algorithm = "EC_SIGN_P384_SHA384"\n  }\n}\n',
    ),
    (
        "kms/policy_ok.json",
        '{"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": "kms:*", "Resource": "*"}]}\n',
    ),
    (
        "kms/pulumi_ok.ts",
        'import * as aws from "@pulumi/aws";\nconst k = new aws.kms.Key("ok", {\n  enableKeyRotation: true,\n  customerMasterKeySpec: "ECC_NIST_P384",\n});\n',
    ),
]


def _scan(files) -> list:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        for rel, body, *_ in files:
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        return audit_config_directory(root)["findings"]


class TestMeshDbKmsAndAdoptionRoadmap(unittest.TestCase):
    def test_each_weak_mesh_db_kms_fixture_triggers_expected_rule_and_severity(self) -> None:
        for rel, body, rule, tok, sev in WEAK_ESTATE:
            with self.subTest(rel=rel):
                hits = [f for f in _scan([(rel, body)]) if f["rule_id"] == rule]
                self.assertTrue(hits, f"{rel}: expected {rule}")
                matched = [f for f in hits if f["matched_token"] == tok]
                self.assertTrue(matched, f"{rel}: expected token {tok}, got {[f['matched_token'] for f in hits]}")
                self.assertEqual(matched[0]["severity"], sev)
        for rid, val in MESH_DB_KMS_RULE_WORKSTREAMS.items():
            self.assertEqual(_RULE_TO_WORKSTREAM[rid], val)

    def test_hardened_mesh_db_kms_twins_produce_zero_findings(self) -> None:
        hits = [
            f for f in _scan(HARDENED_ESTATE)
            if f["rule_id"] in MESH_DB_KMS_RULE_WORKSTREAMS
        ]
        self.assertEqual(hits, [])

    def test_rule_catalog_and_explain_cli(self) -> None:
        all_ids = list_rule_ids()
        self.assertGreaterEqual(len(all_ids), 20)
        for rid in ("crypto-weak-hash", "service-mesh-mtls-weak", "database-server-tls-weak", "cloud-kms-hsm-policy-weak", "sec-hardcoded-private-key"):
            rec = get_rule_record(rid)
            self.assertIsNotNone(rec, rid)
            md = render_rule_explanation(rid, fmt="text")
            self.assertIn(rid, md)
        sec_json = json.loads(render_rule_explanation("sec-hardcoded-private-key", fmt="json"))
        self.assertFalse(sec_json["suppressible"])

        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        p_sub = subprocess.run(
            [sys.executable, "-m", "socrate_crypto.cli", "explain", "service-mesh-mtls-weak"],
            capture_output=True, text=True, env=env, check=True,
        )
        self.assertIn("PeerAuthentication", p_sub.stdout)
        p_qp = subprocess.run(
            [sys.executable, "-m", "socrate_crypto.cli", "quick-protect", "--explain", "crypto-weak-hash", "--format", "md"],
            capture_output=True, text=True, env=env, check=True,
        )
        self.assertIn("crypto-weak-hash", p_qp.stdout)
        p_bad = subprocess.run(
            [sys.executable, "-m", "socrate_crypto.cli", "explain", "no-such-rule-xyz"],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(p_bad.returncode, 2)

    def test_sha256_cache_hits_and_invalidates_on_edit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            t = Path(td).resolve()
            repo = t / "repo"
            cache = t / "cache"
            repo.mkdir()
            (repo / "postgresql.conf").write_text("ssl = on\nssl_min_protocol_version = 'TLSv1.3'\n", encoding="utf-8")
            (repo / "mesh.yaml").write_text(
                "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nspec:\n  mtls:\n    mode: PERMISSIVE\n",
                encoding="utf-8",
            )
            r1 = run_quick_protect(repo, profile="enterprise", skip_doctor=True, skip_feed=True, cache_dir=cache)
            self.assertEqual(r1["cache_stats"]["hits"], 0)
            self.assertGreaterEqual(r1["cache_stats"]["misses"], 2)

            r2 = run_quick_protect(repo, profile="enterprise", skip_doctor=True, skip_feed=True, cache_dir=cache)
            self.assertGreaterEqual(r2["cache_stats"]["hits"], 2)
            self.assertEqual(r2["cache_stats"]["misses"], 0)
            self.assertEqual(r1["config_findings"], r2["config_findings"])

            # Mutating one file invalidates ONLY that file in the cache
            (repo / "postgresql.conf").write_text("ssl = on\nssl_min_protocol_version = 'TLSv1.1'\n", encoding="utf-8")
            r3 = run_quick_protect(repo, profile="enterprise", skip_doctor=True, skip_feed=True, cache_dir=cache)
            self.assertEqual(r3["cache_stats"]["hits"], 1)
            self.assertEqual(r3["cache_stats"]["misses"], 1)
            self.assertTrue(any(f["rule_id"] == "database-server-tls-weak" for f in r3["config_findings"]))

            # Fail closed if cache_dir is inside target_dir
            with self.assertRaises(ValueError):
                run_quick_protect(repo, skip_doctor=True, skip_feed=True, cache_dir=repo / ".cache")

    def test_changed_since_and_drift_out_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            t = Path(td).resolve()
            repo = t / "gitrepo"
            repo.mkdir()
            subprocess.run(["git", "-C", str(repo), "init", "-q", "-b", "main"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@local"], check=True)

            # Base commit has an older weak file
            (repo / "legacy_mesh.yaml").write_text(
                "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nspec:\n  mtls:\n    mode: PERMISSIVE\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "--no-gpg-sign", "-q", "-m", "base"], check=True)

            # Record baseline on base commit
            bl = t / "baseline.json"
            run_quick_protect(repo, profile="enterprise", skip_doctor=True, skip_feed=True, write_baseline=bl)

            # Add a clean file -> --changed-since HEAD scans only the new clean file and passes
            (repo / "clean_postgresql.conf").write_text("ssl = on\nssl_min_protocol_version = 'TLSv1.3'\n", encoding="utf-8")
            rep_clean = run_quick_protect(
                repo, profile="enterprise", skip_doctor=True, skip_feed=True, changed_since="HEAD",
            )
            self.assertEqual(rep_clean["verdict"], "PASS")
            self.assertEqual(rep_clean["files_scanned"], 1)
            self.assertEqual(rep_clean["changed_since"]["files_considered"], 1)

            # Introduce a newly weak endpoint -> drift_out writes exactly 1 drift issue (zero duplicate findings!)
            (repo / "new_postgresql.conf").write_text("ssl = on\nssl_min_protocol_version = 'TLSv1.1'\n", encoding="utf-8")
            drift_file = t / "drift.json"
            rep_drift = run_quick_protect(
                repo, profile="enterprise", skip_doctor=True, skip_feed=True,
                baseline=bl, drift_out=drift_file,
            )
            self.assertEqual(rep_drift["verdict"], "ACTION_REQUIRED")
            drift_doc = json.loads(drift_file.read_text(encoding="utf-8"))
            self.assertEqual(drift_doc["new_drift_issues_count"], 1)
            self.assertEqual(drift_doc["issues"][0]["rule_id"], "database-server-tls-weak")
            self.assertEqual(drift_doc["issues"][0]["explain_command"], "socrate-crypto explain database-server-tls-weak")

            # Fail closed on invalid git ref or flag injection
            with self.assertRaises(ValueError):
                run_quick_protect(repo, skip_doctor=True, skip_feed=True, changed_since="--all")
            with self.assertRaises(ValueError):
                run_quick_protect(repo, skip_doctor=True, skip_feed=True, changed_since="nonexistent-ref-xyz")

    def test_release_governance_artifacts_and_version_parity(self) -> None:
        import tomllib

        pyproject_ver = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
        self.assertEqual(socrate_crypto.__version__, pyproject_ver)
        self.assertTrue((ROOT / "ROADMAP.md").is_file())
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn(f"[{pyproject_ver}]", changelog)
        self.assertIn("[2.25.1]", changelog)
        self.assertIn("Baseline Regeneration Notice", changelog)
        self.assertTrue((ROOT / "docs" / "THREAT_MODEL.md").is_file())
        self.assertTrue((ROOT / ".github" / "CODEOWNERS").is_file())
        rel_wf = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("gh-action-pypi-publish@", rel_wf)
        self.assertIn("attest-build-provenance@", rel_wf)
        self.assertIn("cyclonedx-sbom.cdx.json", rel_wf)
        sc_wf = (ROOT / ".github" / "workflows" / "scorecard.yml").read_text(encoding="utf-8")
        self.assertIn("ossf/scorecard-action@", sc_wf)
        self.assertIn("docs/THREAT_MODEL.md", (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("docs/THREAT_MODEL.md", (ROOT / "SECURITY.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
