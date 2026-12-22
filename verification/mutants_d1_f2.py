#!/usr/bin/env python3
"""Isolated mutation-testing harness for Change Set C (D1-D6, F1-F2) non-regression tests.

Strictly operates on temporary copies inside ``tempfile.TemporaryDirectory()`` and NEVER
modifies files in the repository. For each finding (D1-D6, F1-F2), injects a surgical
mutation that reintroduces the original defect and verifies that
``tests/test_verify_d1_f2_nonregression.py`` fails (kills the mutant).

Usage:
    python3 verification/mutants_d1_f2.py [--json]
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
TEST_REL = "tests/test_verify_d1_f2_nonregression.py"


@dataclass(frozen=True)
class Mutant:
    mutant_id: str
    finding: str
    test_method: str
    target_rel: str
    description: str
    apply: Callable[[str], str]


def _replace_once(src: str, old: str, new: str) -> str:
    count = src.count(old)
    if count != 1:
        raise RuntimeError(f"Expected exact 1 occurrence of anchor, found {count}: {old!r}")
    return src.replace(old, new, 1)


MUTANTS: Tuple[Mutant, ...] = (
    Mutant(
        mutant_id="M01_D1_SKIP_PUBKEY_VERIFICATION",
        finding="D1",
        test_method="test_d1_exact_integer_lll_hnp_recovery_and_witnesses",
        target_rel="src/socrate_crypto/hnp_lattice.py",
        description="Reintroduce D1: skip d*G == Q candidate verification in recover_key_hnp",
        apply=lambda s: _replace_once(
            s,
            "            if curve is not None and public_point is not None:\n"
            "                if ec_mul(curve, c_d, curve.g) != public_point:\n"
            "                    continue",
            "            if False and curve is not None and public_point is not None:\n"
            "                if ec_mul(curve, c_d, curve.g) != public_point:\n"
            "                    continue",
        ),
    ),
    Mutant(
        mutant_id="M02_D1_SKIP_LLL_LOVASZ_SWAP",
        finding="D1",
        test_method="test_d1_exact_integer_lll_hnp_recovery_and_witnesses",
        target_rel="src/socrate_crypto/hnp_lattice.py",
        description="Reintroduce D1: disable Lovasz swap in lll_reduce_exact so 256-bit HNP fails",
        apply=lambda s: _replace_once(
            s,
            "        if dd * d[k + 1] * d[k - 1] < dn * d[k] * d[k] - dd * lam[k][k - 1] ** 2:\n"
            "            swap(k)",
            "        if False and dd * d[k + 1] * d[k - 1] < dn * d[k] * d[k] - dd * lam[k][k - 1] ** 2:\n"
            "            swap(k)",
        ),
    ),
    Mutant(
        mutant_id="M03_D2_LEGACY_HMAC_MOD_NONCE",
        finding="D2",
        test_method="test_d2_rfc6979_official_vectors_and_gcm_scope",
        target_rel="src/socrate_crypto/hnp_lattice.py",
        description="Reintroduce D2: replace RFC 6979 §3.2 loop with naive HMAC(x, h1) mod (q-1) + 1",
        apply=lambda s: _replace_once(
            s,
            "    if not 0 < x < q:\n"
            "        raise ValueError(\"private key out of range\")\n"
            "    v = b\"\\x01\" * hlen",
            "    if not 0 < x < q:\n"
            "        raise ValueError(\"private key out of range\")\n"
            "    return (int.from_bytes(hmac.new(int2octets(x), h1, hash_name).digest(), 'big') % (q - 1)) + 1\n"
            "    v = b\"\\x01\" * hlen",
        ),
    ),
    Mutant(
        mutant_id="M04_D2_GCM_IGNORE_SINGLE_BLOCK_SCOPE",
        finding="D2",
        test_method="test_d2_rfc6979_official_vectors_and_gcm_scope",
        target_rel="src/socrate_crypto/leak_resilience_loop.py",
        description="Reintroduce D2: accept len_block != 128 in gcm_forbidden_attack_single_block",
        apply=lambda s: _replace_once(
            s,
            "    if len_block != 128:\n"
            "        raise ValueError(\"single-block scope: len(A)=0 and len(C)=128 bits only\")",
            "    if False and len_block != 128:\n"
            "        raise ValueError(\"single-block scope: len(A)=0 and len(C)=128 bits only\")",
        ),
    ),
    Mutant(
        mutant_id="M05_D3_CORRUPT_INPROCESS_AES_SBOX",
        finding="D3",
        test_method="test_d3_in_process_aes_fips197_and_no_openssl_enc_subprocess",
        target_rel="src/socrate_crypto/_aes_ref.py",
        description="Reintroduce D3: corrupt FIPS 197 AES S-box constant in in-process _aes_ref",
        apply=lambda s: _replace_once(
            s,
            "    sbox[0] = 0x63\n"
            "    return sbox",
            "    sbox[0] = 0x00\n"
            "    return sbox",
        ),
    ),
    Mutant(
        mutant_id="M06_D4_BLOCK_COLLECTION_NO_INTERLEAVING",
        finding="D4",
        test_method="test_d4_dudect_interleaving_and_pooled_upper_tail_cropping",
        target_rel="src/socrate_crypto/mini_cirg.py",
        description="Reintroduce D4: collect class A then class B in blocks instead of random interleaving",
        apply=lambda s: _replace_once(
            s,
            "    classes = [rng.getrandbits(1) for _ in range(n_measurements)]",
            "    classes = [0] * (n_measurements // 2) + [1] * (n_measurements - n_measurements // 2)",
        ),
    ),
    Mutant(
        mutant_id="M07_D4_DISABLE_POOLED_CROPPING",
        finding="D4",
        test_method="test_d4_dudect_interleaving_and_pooled_upper_tail_cropping",
        target_rel="src/socrate_crypto/mini_cirg.py",
        description="Reintroduce D4: disable dudect pooled upper-tail cropping so rare slow path is missed",
        apply=lambda s: _replace_once(
            s,
            "            cropped_leak = cropped_leak or leak_k",
            "            cropped_leak = False",
        ),
    ),
    Mutant(
        mutant_id="M08_D5_RESTORE_EXTENSION_ALLOWLIST_BLINDSPOT",
        finding="D5",
        test_method="test_d5_content_sniffing_decoding_layers_and_masking",
        target_rel="src/socrate_crypto/tls_pki_auditor.py",
        description="Reintroduce D5: skip content-sniffing pass for non-allowlisted files (id_rsa, .md, UTF-16, gzip)",
        apply=lambda s: _replace_once(
            s,
            "            scanned = bool(head) and _analyze_blob(\n"
            "                pr4_ctx, head, rel, ext=ext, total_len=size, inventory_rules=False, is_sol=False,\n"
            "            )",
            "            scanned = False",
        ),
    ),
    Mutant(
        mutant_id="M09_D5_LEAK_SECRET_PREFIX_IN_MASK",
        finding="D5",
        test_method="test_d5_content_sniffing_decoding_layers_and_masking",
        target_rel="src/socrate_crypto/rules/binary_secrets.py",
        description="Reintroduce D5/D6: leak first 6 characters of secret in _mask_secret_token",
        apply=lambda s: _replace_once(
            s,
            '    return f"[REDACTED:{len(token)} chars]"',
            '    return f"{token[:6]}...[REDACTED:{len(token)} chars]"',
        ),
    ),
    Mutant(
        mutant_id="M10_D6_FLAG_CERT_ONLY_PKCS12_CRITICAL",
        finding="D6",
        test_method="test_d6_false_positive_controls_pkcs12_seeds_and_bip39",
        target_rel="src/socrate_crypto/tls_pki_auditor.py",
        description="Reintroduce D6: flag certificates-only PKCS#12 truststore as CRITICAL private-key leak",
        apply=lambda s: _replace_once(
            s,
            '                    rule_id="pki-pkcs12-certificates-only",\n'
            '                    severity="INFO",',
            '                    rule_id="sec-binary-private-key-container",\n'
            '                    severity="CRITICAL",',
        ),
    ),
    Mutant(
        mutant_id="M11_D6_FLAG_RANDOM_SEED_HEX",
        finding="D6",
        test_method="test_d6_false_positive_controls_pkcs12_seeds_and_bip39",
        target_rel="src/socrate_crypto/tls_pki_auditor.py",
        description="Reintroduce D6: drop RANDOM_SEED/rng_seed exclusion in inventory raw-hex scanner",
        apply=lambda s: _replace_once(
            s,
            '                    # D6: `RANDOM_SEED = "<sha256 hex>"`, `rng_seed`, `test_seed`... are not secrets.\n'
            '                    secret_ctx = _NONSECRET_SEED_CTX_RE.sub(" ", local_ctx)',
            '                    # MUTANT: D6 exclusion removed\n'
            '                    secret_ctx = local_ctx',
        ),
    ),
    Mutant(
        mutant_id="M12_D6_SKIP_BIP39_CHECKSUM",
        finding="D6",
        test_method="test_d6_false_positive_controls_pkcs12_seeds_and_bip39",
        target_rel="src/socrate_crypto/rules/binary_secrets.py",
        description="Reintroduce D6: skip BIP-39 checksum validation on wordlist runs without field context",
        apply=lambda s: _replace_once(
            s,
            "    checksum_ok = in_list == len(words) and bip39_checksum_valid(words)",
            "    checksum_ok = in_list == len(words)",
        ),
    ),
    Mutant(
        mutant_id="M13_F1_DEFAULT_REQUIRE_SIGNED_FALSE",
        finding="F1",
        test_method="test_f1_threat_feed_signed_defaults_expiry_and_rotation",
        target_rel="src/socrate_crypto/threat_feed.py",
        description="Reintroduce F1: set verify_threat_feed default require_signed=False",
        apply=lambda s: _replace_once(
            s,
            "    pinned_pubkey_pem: Optional[str] = None,\n"
            "    require_signed: bool = True,\n"
            "    trusted_keys: Optional[Mapping[str, str]] = None,\n"
            "    revoked_key_ids: Optional[Iterable[str]] = None,\n"
            "    trusted_pq_keys: Optional[Mapping[str, str]] = None,",
            "    pinned_pubkey_pem: Optional[str] = None,\n"
            "    require_signed: bool = False,\n"
            "    trusted_keys: Optional[Mapping[str, str]] = None,\n"
            "    revoked_key_ids: Optional[Iterable[str]] = None,\n"
            "    trusted_pq_keys: Optional[Mapping[str, str]] = None,",
        ),
    ),
    Mutant(
        mutant_id="M14_F1_SKIP_EXPIRY_CHECK",
        finding="F1",
        test_method="test_f1_threat_feed_signed_defaults_expiry_and_rotation",
        target_rel="src/socrate_crypto/threat_feed.py",
        description="Reintroduce F1: ignore expires_utc staleness check (allows freeze/replay forever)",
        apply=lambda s: _replace_once(
            s,
            "        if now >= exp_dt:\n"
            "            raise ValueError(",
            "        if False and now >= exp_dt:\n"
            "            raise ValueError(",
        ),
    ),
    Mutant(
        mutant_id="M15_F2_QUORUM_COUNTS_SELF_CHOSEN_ANON_ID",
        finding="F2",
        test_method="test_f2_crowdshield_github_submitter_quorum_and_identity_notice",
        target_rel="src/socrate_crypto/crowd_intel.py",
        description="Reintroduce F2: count self-chosen reporter_anon_id instead of GitHub PR submitter",
        apply=lambda s: _replace_once(
            s,
            '        if login is not None:\n'
            '            voter = f"github:{login}"',
            '        if login is not None:\n'
            '            voter = f"anon:{ver[\'reporter_anon_id\']}"',
        ),
    ),
)


def _stage_minimal_workspace(dst: Path) -> None:
    """Copy only the minimal files needed to run the D1-F2 verification suite."""
    shutil.copytree(
        ROOT / "src" / "socrate_crypto",
        dst / "src" / "socrate_crypto",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    for rel in (
        "feeds/cryptoshield_threat_feed_v1.json",
        ".github/workflows/crowd-intel-merge.yml",
        TEST_REL,
    ):
        src_p = ROOT / rel
        dst_p = dst / rel
        dst_p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_p, dst_p)


def _run_suite_in_copy(copy_root: Path, test_method: str | None = None) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "PYTHONPATH": str(copy_root / "src"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    cmd = [sys.executable, "-m", "unittest"]
    if test_method:
        cmd.extend(["-k", test_method])
    cmd.append(str(copy_root / TEST_REL))
    return subprocess.run(
        cmd,
        cwd=str(copy_root),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _eval_one_mutant(m: Mutant, full_suite: bool = False) -> Dict[str, object]:
    with tempfile.TemporaryDirectory(prefix=f"mutant_{m.mutant_id}_") as td:
        work = Path(td)
        _stage_minimal_workspace(work)
        target = work / m.target_rel
        original = target.read_text(encoding="utf-8")
        mutated = m.apply(original)
        if mutated == original:
            raise RuntimeError(f"Mutant {m.mutant_id} produced no change on {m.target_rel}")
        target.write_text(mutated, encoding="utf-8")
        proc = _run_suite_in_copy(work, None if full_suite else m.test_method)
        killed = proc.returncode != 0
        summary_line = ""
        for line in (proc.stderr + "\n" + proc.stdout).splitlines():
            if line.startswith(("FAIL:", "ERROR:")):
                summary_line = line
                break
        return {
            "mutant_id": m.mutant_id,
            "finding": m.finding,
            "test_method": m.test_method,
            "target": m.target_rel,
            "description": m.description,
            "killed": killed,
            "returncode": proc.returncode,
            "killed_by": summary_line,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Isolated mutation harness for D1-D6, F1-F2 tests")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    parser.add_argument("--full-suite", action="store_true", help="Run all 9 tests per mutant instead of targeted method")
    parser.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 2), help="Parallel workers")
    args = parser.parse_args()

    t0 = time.perf_counter()

    # 1. Verify clean baseline passes FULL suite in an isolated copy
    with tempfile.TemporaryDirectory(prefix="mutant_baseline_") as td:
        base_work = Path(td)
        _stage_minimal_workspace(base_work)
        base_proc = _run_suite_in_copy(base_work)
        if base_proc.returncode != 0:
            sys.stderr.write("ERROR: Baseline test suite failed in clean copy!\n")
            sys.stderr.write(base_proc.stderr + "\n" + base_proc.stdout + "\n")
            return 2

    # 2. Evaluate all mutants in parallel on independent temporary directories
    results: List[Dict[str, object]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        future_map = {pool.submit(_eval_one_mutant, m, args.full_suite): idx for idx, m in enumerate(MUTANTS)}
        ordered: Dict[int, Dict[str, object]] = {}
        for fut in concurrent.futures.as_completed(future_map):
            idx = future_map[fut]
            ordered[idx] = fut.result()
        results = [ordered[i] for i in range(len(MUTANTS))]

    elapsed = round(time.perf_counter() - t0, 3)
    killed_count = sum(1 for r in results if r["killed"])
    total = len(results)
    payload = {
        "suite": TEST_REL,
        "baseline_passed": True,
        "mutants_total": total,
        "mutants_killed": killed_count,
        "kill_ratio": f"{killed_count} mutants / {total} tués",
        "elapsed_seconds": elapsed,
        "results": results,
    }

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"Baseline: PASS ({TEST_REL})")
        for r in results:
            status = "KILLED" if r["killed"] else "SURVIVED"
            print(f"  [{status:8s}] {r['mutant_id']} ({r['finding']}): {r['description']}")
        print(f"\nResultat: {killed_count} mutants / {total} tués ({elapsed:.2f}s)")

    return 0 if killed_count == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
