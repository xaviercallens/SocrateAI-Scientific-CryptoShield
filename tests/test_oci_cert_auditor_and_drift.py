"""Tests for offline OCI/Docker cert-store auditor and idempotent drift issue planner (Phase 3)."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Dict, List, Tuple

from socrate_crypto.cli import main as cli_main
from socrate_crypto.drift_issues import plan_drift_issues, plan_drift_issues_from_files
from socrate_crypto.oci_cert_auditor import audit_oci_image_cert_store


def _make_self_signed_ca(curve: str, cn: str, tmp: Path) -> Tuple[bytes, bytes]:
    """Generate an ephemeral self-signed CA cert (PEM) + private key (PEM) with openssl."""
    key_path = tmp / f"{cn}.key"
    cert_path = tmp / f"{cn}.pem"
    subprocess.run(
        ["openssl", "ecparam", "-name", curve, "-genkey", "-noout", "-out", str(key_path)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-new",
            "-x509",
            "-days",
            "30",
            "-key",
            str(key_path),
            "-out",
            str(cert_path),
            "-subj",
            f"/CN={cn}",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
        ],
        check=True,
        capture_output=True,
    )
    return cert_path.read_bytes(), key_path.read_bytes()


def _pem_to_der(pem_bytes: bytes) -> bytes:
    proc = subprocess.run(
        ["openssl", "x509", "-inform", "PEM", "-outform", "DER"],
        input=pem_bytes,
        check=True,
        capture_output=True,
    )
    return proc.stdout


def _build_tar_bytes(entries: List[Tuple[str, bytes, str]]) -> bytes:
    """Build an in-memory tar archive. Kind is 'file', 'symlink', or 'hardlink'."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data, kind in entries:
            info = tarfile.TarInfo(name=name)
            if kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = data.decode("utf-8")
                tf.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = data.decode("utf-8")
                tf.addfile(info)
            else:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _write_docker_save_tar(out_tar: Path, layers: List[bytes]) -> None:
    manifest_layers = []
    outer_entries: List[Tuple[str, bytes, str]] = []
    for idx, layer_bytes in enumerate(layers):
        rel = f"layer{idx}/layer.tar"
        manifest_layers.append(rel)
        outer_entries.append((rel, layer_bytes, "file"))
    manifest = [{"Config": "config.json", "RepoTags": ["test:local"], "Layers": manifest_layers}]
    outer_entries.append(("manifest.json", json.dumps(manifest).encode("utf-8"), "file"))
    out_tar.write_bytes(_build_tar_bytes(outer_entries))


def _write_oci_dir_and_tar(out_dir: Path, out_tar: Path, layers: List[bytes]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    blobs_dir = out_dir / "blobs" / "sha256"
    blobs_dir.mkdir(parents=True, exist_ok=True)

    outer_entries: List[Tuple[str, bytes, str]] = []

    def _put_blob(payload: bytes) -> str:
        digest = hashlib.sha256(payload).hexdigest()
        (blobs_dir / digest).write_bytes(payload)
        outer_entries.append((f"blobs/sha256/{digest}", payload, "file"))
        return f"sha256:{digest}"

    layer_descs = []
    for layer_bytes in layers:
        d = _put_blob(layer_bytes)
        layer_descs.append({
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": d,
            "size": len(layer_bytes),
        })

    manifest_bytes = json.dumps({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "layers": layer_descs,
    }).encode("utf-8")
    manifest_digest = _put_blob(manifest_bytes)

    index_bytes = json.dumps({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": manifest_digest,
            "size": len(manifest_bytes),
        }],
    }).encode("utf-8")
    oci_layout_bytes = json.dumps({"imageLayoutVersion": "1.0.0"}).encode("utf-8")

    (out_dir / "index.json").write_bytes(index_bytes)
    (out_dir / "oci-layout").write_bytes(oci_layout_bytes)
    outer_entries.append(("index.json", index_bytes, "file"))
    outer_entries.append(("oci-layout", oci_layout_bytes, "file"))
    out_tar.write_bytes(_build_tar_bytes(outer_entries))


class TestOciCertAuditorAndDrift(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.p256_ca_pem, self.p256_ca_key = _make_self_signed_ca("prime256v1", "weak-p256-ca", self.tmp)
        self.p384_ca_pem, _ = _make_self_signed_ca("secp384r1", "interim-p384-ca", self.tmp)
        self.p256_ca_der = _pem_to_der(self.p256_ca_pem)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_docker_save_detects_p256_ca_der_private_key_and_keystores(self) -> None:
        layer0 = _build_tar_bytes([
            ("etc/ssl/certs/weak-ca.pem", self.p256_ca_pem, "file"),
            ("etc/ssl/certs/weak-der.der", self.p256_ca_der, "file"),
            ("etc/ssl/certs/good-p384.pem", self.p384_ca_pem, "file"),
            ("etc/ssl/private/server.key", self.p256_ca_key, "file"),
            ("opt/app/truststore.p12", b"fake-pkcs12", "file"),
            ("usr/lib/jvm/security/cacerts", b"fake-cacerts", "file"),
            ("etc/ssl/certs/link.pem", b"/etc/passwd", "symlink"),
            ("../../etc/shadow", b"evil", "file"),
        ])
        tar_path = self.tmp / "docker_image.tar"
        _write_docker_save_tar(tar_path, [layer0])

        rep = audit_oci_image_cert_store(tar_path, fail_on="critical")
        self.assertEqual(rep["verdict"], "FAIL")
        self.assertEqual(rep["exit_code"], 1)
        self.assertEqual(rep["certificates_audited"], 3)
        rule_ids = [f["rule_id"] for f in rep["findings"]]
        self.assertIn("sec-oci-private-key-in-layer", rule_ids)
        self.assertEqual(rule_ids.count("chrome164-p256-ca-distrust"), 2)
        self.assertIn("nist-ir8547-classical-stopgap", rule_ids)
        self.assertGreaterEqual(rep["counts"]["INFO"], 1)
        self.assertEqual(len(rep["keystores_inventoried"]), 2)
        self.assertEqual(rep["stats"]["skipped_unsafe_members"], 1)
        self.assertEqual(rep["stats"]["rejected_traversal_members"], 1)

    def test_oci_layout_whiteouts_remove_weak_cert_and_key(self) -> None:
        layer0 = _build_tar_bytes([
            ("etc/ssl/certs/weak-ca.pem", self.p256_ca_pem, "file"),
            ("etc/ssl/certs/good-p384.pem", self.p384_ca_pem, "file"),
            ("opt/old/leaked.key", self.p256_ca_key, "file"),
        ])
        layer1 = _build_tar_bytes([
            ("etc/ssl/certs/.wh.weak-ca.pem", b"", "file"),
            ("opt/old/.wh..wh..opq", b"", "file"),
        ])
        oci_dir = self.tmp / "oci_dir"
        oci_tar = self.tmp / "oci_image.tar"
        _write_oci_dir_and_tar(oci_dir, oci_tar, [layer0, layer1])

        for target, expected_fmt in ((oci_dir, "oci_or_docker_dir"), (oci_tar, "oci_or_docker_tar")):
            rep = audit_oci_image_cert_store(target, fail_on="high")
            self.assertEqual(rep["archive_format"], expected_fmt)
            self.assertEqual(rep["stats"]["whiteouts_applied"], 2)
            self.assertEqual(rep["certificates_audited"], 1)
            self.assertEqual(rep["verdict"], "PASS")
            self.assertEqual(rep["exit_code"], 0)
            rule_ids = [f["rule_id"] for f in rep["findings"]]
            self.assertNotIn("chrome164-p256-ca-distrust", rule_ids)
            self.assertNotIn("sec-oci-private-key-in-layer", rule_ids)

    def test_oci_audit_cli_exit_codes_and_symlink_rejection(self) -> None:
        layer0 = _build_tar_bytes([
            ("etc/ssl/certs/weak-ca.pem", self.p256_ca_pem, "file"),
        ])
        tar_path = self.tmp / "cli_image.tar"
        _write_docker_save_tar(tar_path, [layer0])

        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc_fail = cli_main(["oci-audit", "--image", str(tar_path), "--fail-on", "critical"])
        self.assertEqual(rc_fail, 1)
        payload = json.loads(out_buf.getvalue())
        self.assertEqual(payload["verdict"], "FAIL")

        out_json = self.tmp / "report.json"
        out_buf2 = io.StringIO()
        with redirect_stdout(out_buf2):
            rc_pass = cli_main(["oci-audit", "--image", str(tar_path), "--fail-on", "none", "--out", str(out_json)])
        self.assertEqual(rc_pass, 0)
        self.assertTrue(out_json.is_file())

        sym = self.tmp / "sym.tar"
        sym.symlink_to(tar_path)
        rc_sym = cli_main(["oci-audit", "--image", str(sym)])
        self.assertEqual(rc_sym, 2)

    def test_drift_plan_create_skip_and_close(self) -> None:
        drift_doc = {
            "issues": [
                {
                    "fingerprint": "fp-new-1",
                    "rule_id": "sec-oci-private-key-in-layer",
                    "severity": "CRITICAL",
                    "location": "layer[0]:/etc/ssl/server.key",
                    "summary": "Private key baked into layer.",
                },
                {
                    "fingerprint": "fp-new-1",  # duplicate must be deduplicated
                    "rule_id": "sec-oci-private-key-in-layer",
                    "severity": "CRITICAL",
                    "location": "layer[0]:/etc/ssl/server.key",
                    "summary": "Private key baked into layer.",
                },
                {
                    "fingerprint": "fp-existing-2",
                    "rule_id": "crypto-weak-hash",
                    "severity": "MEDIUM",
                    "location": "app.py:12",
                    "summary": "SHA-1 digest used.",
                },
            ]
        }
        existing_open = [
            {
                "number": 101,
                "title": "[CryptoShield Drift] MEDIUM: crypto-weak-hash at app.py:12",
                "body": "<!-- cryptoshield-fp:fp-existing-2 -->\nExisting drift issue",
            },
            {
                "number": 102,
                "title": "[CryptoShield Drift] HIGH: tls-legacy-protocol at nginx.conf:4",
                "body": "<!-- cryptoshield-fp:fp-resolved-3 -->\nResolved drift issue",
            },
        ]

        plan = plan_drift_issues(drift_doc, existing_open)
        self.assertEqual(plan["create_count"], 1)
        self.assertEqual(plan["skip_existing_count"], 1)
        self.assertEqual(plan["close_resolved_count"], 1)
        self.assertEqual(plan["to_create"][0]["fingerprint"], "fp-new-1")
        self.assertIn("<!-- cryptoshield-fp:fp-new-1 -->", plan["to_create"][0]["body"])
        self.assertIn("How To Fix", plan["to_create"][0]["body"])
        self.assertEqual(plan["skipped_existing"][0]["existing_number"], 101)
        self.assertEqual(plan["to_close"][0]["existing_number"], 102)

    def test_quick_protect_drift_out_into_drift_plan_cli(self) -> None:
        repo = self.tmp / "repo"
        repo.mkdir()
        baseline = self.tmp / "baseline.json"
        drift_json = self.tmp / "drift.json"
        plan_json = self.tmp / "drift-plan.json"
        # Write baseline on clean state, then introduce weak config
        with redirect_stdout(io.StringIO()):
            cli_main([
                "quick-protect",
                "--dir", str(repo),
                "--write-baseline", str(baseline),
                "--fail-on", "none",
                "--skip-doctor",
                "--skip-feed",
            ])
        (repo / "nginx.conf").write_text("ssl_protocols TLSv1 TLSv1.1;\n", encoding="utf-8")
        with redirect_stdout(io.StringIO()):
            cli_main([
                "quick-protect",
                "--dir", str(repo),
                "--baseline", str(baseline),
                "--drift-out", str(drift_json),
                "--fail-on", "none",
                "--skip-doctor",
                "--skip-feed",
            ])
        self.assertTrue(drift_json.is_file())
        drift_doc = json.loads(drift_json.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(drift_doc.get("issues", [])), 1)

        with redirect_stdout(io.StringIO()):
            rc = cli_main(["drift-plan", "--drift", str(drift_json), "--out", str(plan_json)])
        self.assertEqual(rc, 0)
        plan_loaded = json.loads(plan_json.read_text(encoding="utf-8"))
        self.assertEqual(plan_loaded["create_count"], len(drift_doc["issues"]))
        plan_direct = plan_drift_issues_from_files(drift_json)
        self.assertEqual(plan_direct["create_count"], plan_loaded["create_count"])


if __name__ == "__main__":
    unittest.main()
