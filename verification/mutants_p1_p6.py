#!/usr/bin/env python3
"""Isolated mutation-testing harness for Change Set D (findings P1-P6).

Safety invariant:
- Copies ONLY lightweight project files into a fresh ``tempfile.TemporaryDirectory()``
  (excluding ``.git``, ``__pycache__``, and Rust ``target/`` build artifacts).
- NEVER modifies any file in the repository working tree.
- Verifies that the unmutated baseline passes 100% of ``test_verify_p1_p6_nonregression.py``,
  then injects 15 surgical regressions spanning P1-P6 and verifies that every mutant is killed.
"""

from __future__ import annotations

import concurrent.futures
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
TEST_REL = Path("tests/test_verify_p1_p6_nonregression.py")


@dataclass(frozen=True)
class Mutant:
    mutant_id: str
    finding: str
    rel_path: str
    target: str
    replacement: str
    test_filter: str
    rationale: str


MUTANTS: List[Mutant] = [
    Mutant(
        mutant_id="M01",
        finding="P1",
        rel_path="src/socrate_crypto/industry_plan_b.py",
        target="for repl in _SSH_RSA_SHA2_REPLACEMENTS[low_tok]:",
        replacement='for repl in ("ecdsa-sha2-nistp384",):',
        test_filter="test_p1_ssh_non_lockout_rewrite_and_hybrid_kex",
        rationale="Reintroduce P1 SSH lockout rewriting ssh-rsa onto ecdsa-sha2-nistp384.",
    ),
    Mutant(
        mutant_id="M02",
        finding="P1",
        rel_path="src/socrate_crypto/industry_plan_b.py",
        target="for hk in SSH_HYBRID_KEX_PREPEND:",
        replacement="for hk in ():",
        test_filter="test_p1_ssh_non_lockout_rewrite_and_hybrid_kex",
        rationale="Disable prepending hybrid PQ KEX to OpenSSH KexAlgorithms.",
    ),
    Mutant(
        mutant_id="M03",
        finding="P2",
        rel_path="src/socrate_crypto/industry_plan_b.py",
        target="new_groups: List[str] = list(NGINX_HYBRID_GROUPS)",
        replacement='new_groups: List[str] = ["secp384r1"]',
        test_filter="test_p2_nginx_hybrid_fallbacks_ike_modp3072_and_strongswan_option_b",
        rationale="Drop X25519MLKEM768 + classical fallbacks in Nginx ssl_ecdh_curve rewrite.",
    ),
    Mutant(
        mutant_id="M04",
        finding="P2",
        rel_path="src/socrate_crypto/industry_plan_b.py",
        target='val2 = _IKE_WEAK_MODP_RE.sub("modp3072", val)',
        replacement='val2 = _IKE_WEAK_MODP_RE.sub("ecp384", val)',
        test_filter="test_p2_nginx_hybrid_fallbacks_ike_modp3072_and_strongswan_option_b",
        rationale="Reintroduce IKE MODP<=2048 -> ecp384 rewrite into ECDLP family.",
    ),
    Mutant(
        mutant_id="M05",
        finding="P2",
        rel_path="src/socrate_crypto/industry_plan_b.py",
        target="if ver is not None and ver[0] >= 6:",
        replacement="if ver is None or ver[0] >= 6:",
        test_filter="test_p2_nginx_hybrid_fallbacks_ike_modp3072_and_strongswan_option_b",
        rationale="Default strongSwan Option B selector to 6.0 ke1_ template on unknown/5.9 hosts.",
    ),
    Mutant(
        mutant_id="M06",
        finding="P3",
        rel_path="src/socrate_crypto/standard_matcher.py",
        target=(
            "        classical_security_bits=191.8,\n"
            "        quantum_resistant_or_hndl_safe=False,\n"
            '        plan_b_quick_match="Compliance-only interim (CNSA 1.0 / Chrome 164): P-384'
        ),
        replacement=(
            "        classical_security_bits=191.8,\n"
            "        quantum_resistant_or_hndl_safe=True,\n"
            '        plan_b_quick_match="Compliance-only interim (CNSA 1.0 / Chrome 164): P-384'
        ),
        test_filter="test_p3_p384_not_ecdlp_hedge_in_matcher_and_docs",
        rationale="Misclassify NIST-P384 as quantum/HNDL-safe in standard matcher.",
    ),
    Mutant(
        mutant_id="M07",
        finding="P4",
        rel_path="patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py",
        target="KNOWN_ASYMMETRIC_ALGS: FrozenSet[str] = TARGET_ASYMMETRIC_ALGS | PQC_ASYMMETRIC_ALGS | LEGACY_ASYMMETRIC_ALGS",
        replacement="KNOWN_ASYMMETRIC_ALGS: FrozenSet[str] = TARGET_ASYMMETRIC_ALGS | PQC_ASYMMETRIC_ALGS | LEGACY_ASYMMETRIC_ALGS | ALLOWED_HMAC_ALGS",
        test_filter="test_p4_hs384_single_verifier_and_staged_jwt_guard",
        rationale="Allow HS384/HS512 in asymmetric JWT allowlist (algorithm confusion regression).",
    ),
    Mutant(
        mutant_id="M08",
        finding="P4",
        rel_path="src/socrate_crypto/standard_matcher.py",
        target='plan_b_quick_match="Only where a single issuer is also the single verifier (>=48B/64B secret, never shared with another service); every cross-service token uses asymmetric ES384 -> PS384 -> ML-DSA",',
        replacement='plan_b_quick_match="Replace ES256 with HS384/HS512 across internal microservices",',
        test_filter="test_p4_hs384_single_verifier_and_staged_jwt_guard",
        rationale="Drop single-issuer = single-verifier restriction on JWS-HS384-HS512.",
    ),
    Mutant(
        mutant_id="M09",
        finding="P5",
        rel_path="src/socrate_crypto/standard_matcher.py",
        target='IR8547_IPD = "NIST IR 8547 ipd (initial public draft, Nov 2024)"',
        replacement='IR8547_IPD = "NIST IR 8547 (Oct 27, 2026)"',
        test_filter="test_p5_nist_ir8547_draft_cnsa2_and_no_secp384r1_x448_hardened",
        rationale="Revert IR8547_IPD citation from Nov 2024 draft to unverifiable Oct 27, 2026 date.",
    ),
    Mutant(
        mutant_id="M10",
        finding="P5",
        rel_path="src/socrate_crypto/ai_math_risk.py",
        target='"software/firmware signing and ML-DSA-87 for general signatures; it does not list SLH-DSA."',
        replacement='"software/firmware signing and ML-DSA-87 for general signatures; it lists SLH-DSA."',
        test_filter="test_p5_nist_ir8547_draft_cnsa2_and_no_secp384r1_x448_hardened",
        rationale="Falsely claim CNSA 2.0 lists SLH-DSA for software/firmware signing.",
    ),
    Mutant(
        mutant_id="M11",
        finding="P6",
        rel_path="src/socrate_crypto/cbom.py",
        target='    if oid:\n        crypto_props["oid"] = oid',
        replacement='    if False and oid:\n        crypto_props["oid"] = oid',
        test_filter="test_p6_cbom_oids_version_dir_certs_hndl_matcher_and_masking",
        rationale="Drop cryptoProperties.oid emission from CycloneDX CBOM.",
    ),
    Mutant(
        mutant_id="M12",
        finding="P6",
        rel_path="src/socrate_crypto/cbom.py",
        target="    dist_version: Optional[str] = None",
        replacement='    return "2.0.0"',
        test_filter="test_p6_cbom_oids_version_dir_certs_hndl_matcher_and_masking",
        rationale="Revert CBOM tool version to stale hard-coded 2.0.0.",
    ),
    Mutant(
        mutant_id="M13",
        finding="P6",
        rel_path="src/socrate_crypto/cbom.py",
        target="for rel_path, pem_text in _iter_certificate_sources(target_dir):",
        replacement="for rel_path, pem_text in ():",
        test_filter="test_p6_cbom_oids_version_dir_certs_hndl_matcher_and_masking",
        rationale="Skip decoding X.509 certificates discovered under --dir in CBOM.",
    ),
    Mutant(
        mutant_id="M14",
        finding="P6",
        rel_path="src/socrate_crypto/standard_matcher.py",
        target="        if any(name in members for name in by_name):\n            continue",
        replacement="        if False and any(name in members for name in by_name):\n            continue",
        test_filter="test_p6_cbom_oids_version_dir_certs_hndl_matcher_and_masking",
        rationale="Prevent family-only ecdsa-with-SHA384/rsaEncryption identifiers from yielding to specific parameters.",
    ),
    Mutant(
        mutant_id="M15",
        finding="P6",
        rel_path="src/socrate_crypto/rules/binary_secrets.py",
        target='    return f"[REDACTED:{len(token)} chars]"',
        replacement='    return f"{token[:4]}...[REDACTED:{len(token)} chars]"',
        test_filter="test_p6_cbom_oids_version_dir_certs_hndl_matcher_and_masking",
        rationale="Leak leading 4 characters of masked secret tokens.",
    ),
]


def _copy_isolated_tree(dest: Path) -> None:
    def _ignore(_dir: str, names: List[str]) -> List[str]:
        return [n for n in names if n in ("__pycache__", "target", ".pytest_cache", ".mypy_cache")]

    shutil.copytree(REPO_ROOT / "src" / "socrate_crypto", dest / "src" / "socrate_crypto", ignore=_ignore)
    shutil.copytree(REPO_ROOT / "patches", dest / "patches", ignore=_ignore)
    (dest / "docs").mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / "docs" / "planner-and-matcher.md", dest / "docs" / "planner-and-matcher.md")
    shutil.copy2(REPO_ROOT / "pyproject.toml", dest / "pyproject.toml")
    shutil.copy2(REPO_ROOT / "README.md", dest / "README.md")
    (dest / "tests").mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / TEST_REL, dest / TEST_REL)


def _run_tests(sandbox: Path, test_filter: str | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(sandbox / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    cmd = [sys.executable, "-W", "error::SyntaxWarning", "-m", "unittest"]
    if test_filter:
        cmd.append(f"tests.test_verify_p1_p6_nonregression.TestVerifyP1ToP6NonRegression.{test_filter}")
    else:
        cmd.append(str(sandbox / TEST_REL))
    return subprocess.run(cmd, cwd=sandbox, env=env, capture_output=True, text=True, timeout=30)


def _run_one_mutant(base_dir: Path, mut: Mutant) -> Tuple[Mutant, str]:
    sandbox = base_dir / f"mut_{mut.mutant_id}"
    _copy_isolated_tree(sandbox)
    target_file = sandbox / mut.rel_path
    original = target_file.read_text(encoding="utf-8")
    count = original.count(mut.target)
    if count != 1:
        return mut, f"APPLY_ERROR:expected 1 occurrence in {mut.rel_path}, found {count}"
    target_file.write_text(original.replace(mut.target, mut.replacement, 1), encoding="utf-8")
    res = _run_tests(sandbox, test_filter=mut.test_filter)
    return mut, "KILLED" if res.returncode != 0 else "SURVIVED"


def main() -> int:
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="cryptoshield_mutants_p1_p6_") as td:
        work_root = Path(td)
        base_sandbox = work_root / "baseline"
        _copy_isolated_tree(base_sandbox)

        base = _run_tests(base_sandbox)
        if base.returncode != 0:
            print("ERROR: unmutated baseline failed in isolated sandbox!", file=sys.stderr)
            print(base.stdout, file=sys.stderr)
            print(base.stderr, file=sys.stderr)
            return 2
        print(f"[BASELINE] PASS ({time.monotonic() - t0:.2f}s)")

        workers = min(4, os.cpu_count() or 2)
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(lambda m: _run_one_mutant(work_root, m), MUTANTS))

        killed = 0
        survivors: List[str] = []
        for mut, status in results:
            if status.startswith("APPLY_ERROR:"):
                print(f"[{mut.mutant_id}] {status} ({mut.finding})", file=sys.stderr)
                return 3
            if status == "KILLED":
                killed += 1
                print(f"[{mut.mutant_id}] KILLED   ({mut.finding}) — {mut.rationale}")
            else:
                survivors.append(mut.mutant_id)
                print(f"[{mut.mutant_id}] SURVIVED ({mut.finding}) — {mut.rationale}", file=sys.stderr)

    elapsed = time.monotonic() - t0
    print(f"\nSUMMARY: {killed} mutants / {len(MUTANTS)} tués ({elapsed:.2f}s)")
    if survivors:
        print(f"SURVIVORS: {', '.join(survivors)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
