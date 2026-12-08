#!/usr/bin/env python3
"""Executable compliance helper for the updated `cybersecurity` Antigravity skill.

Supports:
  --selftest       Runs built-in verification (P-256 CA fail vs P-384 CA pass + NIST seeds).
  --pem <file>     Audits an X.509 PEM chain vs Chrome 164 (Mar 15, 2027) & NSA PP-26-4956.
  --dir <dir>      Scans a directory for ECC/PQC configuration sharp edges.
  --verify-seeds   Verifies all 10 1997-1998 NIST/X9.62 drand48 seeds bit-for-bit.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def _bootstrap_src() -> None:
    """Locate repository `src/` relative to this script without hardcoded host paths."""
    script_dir = Path(__file__).resolve().parent
    for parent in [script_dir] + list(script_dir.parents):
        candidate = parent / "src"
        if (candidate / "socrate_crypto").is_dir():
            sys.path.insert(0, str(candidate))
            return
    raise RuntimeError("Could not locate src/socrate_crypto package from skill script")


def _make_self_signed_ca(tmpdir: Path, curve_name: str, filename: str) -> Path:
    key_path = tmpdir / f"{filename}.key"
    crt_path = tmpdir / f"{filename}.pem"
    subprocess.run(
        ["openssl", "ecparam", "-name", curve_name, "-genkey", "-noout", "-out", str(key_path)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-new",
            "-x509",
            "-key",
            str(key_path),
            "-out",
            str(crt_path),
            "-days",
            "30",
            "-subj",
            f"/CN=Test-{curve_name}-CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
        ],
        check=True,
        capture_output=True,
    )
    return crt_path


def run_selftest() -> int:
    _bootstrap_src()
    from socrate_crypto.nist_seeds import summary_dict as seeds_summary
    from socrate_crypto.tls_pki_auditor import audit_config_directory, audit_pem_chain

    seeds = seeds_summary()
    assert seeds["all_seeds_matched"] and seeds["all_fips_sha1_verified"], "NIST seed verification failed"

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        p256_ca = _make_self_signed_ca(tmp, "prime256v1", "p256_ca")
        p384_ca = _make_self_signed_ca(tmp, "secp384r1", "p384_ca")

        res_p256 = audit_pem_chain(p256_ca)
        res_p384 = audit_pem_chain(p384_ca)
        assert not res_p256["chrome_164_mar2027_compliant"], "P-256 CA must fail Chrome 164 check"
        assert res_p384["chrome_164_mar2027_compliant"], "P-384 CA must pass Chrome 164 interim check"
        assert res_p384["nsa_pp26_4956_interim_compliant"], "P-384 CA must pass PP-26-4956 interim check"

        cfg = tmp / "sample_tls.conf"
        cfg.write_text("ssl_protocols TLSv1.2;\nssl_ecdh_curve prime256v1;\n", encoding="utf-8")
        dir_res = audit_config_directory(tmp)
        rule_ids = {f["rule_id"] for f in dir_res["findings"]}
        assert "ecc-p256-standalone" in rule_ids and "tls-legacy-protocol" in rule_ids

    print(
        json.dumps(
            {
                "skill": "cybersecurity",
                "selftest": "PASS",
                "nist_seeds_verified": seeds["total_curves"],
                "chrome164_p256_ca_detected": True,
                "pp26_4956_p384_ca_interim_ok": True,
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Cybersecurity skill ECC/PKI compliance auditor.")
    parser.add_argument("--selftest", action="store_true", help="Run built-in self-test.")
    parser.add_argument("--pem", type=Path, help="Audit PEM certificate chain.")
    parser.add_argument("--dir", type=Path, help="Audit config/source directory.")
    parser.add_argument("--verify-seeds", action="store_true", help="Verify 1997-1998 NIST drand48 seeds.")
    args = parser.parse_args()

    if args.selftest:
        return run_selftest()

    _bootstrap_src()
    from socrate_crypto.nist_seeds import summary_dict as seeds_summary
    from socrate_crypto.tls_pki_auditor import audit_config_directory, audit_pem_chain

    out = {}
    if args.verify_seeds:
        out["nist_seeds"] = seeds_summary()
    if args.pem:
        out["pem_audit"] = audit_pem_chain(args.pem)
    if args.dir:
        out["config_audit"] = audit_config_directory(args.dir)
    if not out:
        parser.print_help()
        return 2
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
