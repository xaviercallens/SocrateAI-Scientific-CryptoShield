#!/usr/bin/env python3
"""Isolated mutation-testing harness for Change Set B (M1-M9, C1-C3) non-regression tests.

Strictly operates on temporary copies inside ``tempfile.TemporaryDirectory()`` and NEVER
modifies files in the repository. Injects 16 surgical mutations covering every finding
from M1 through M9 and C1 through C3, and verifies that
``tests/test_verify_m1_c3_nonregression.py`` fails (kills every mutant).

Usage:
    python3 verification/mutants_m1_c3.py [--json]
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
TEST_REL = "tests/test_verify_m1_c3_nonregression.py"


@dataclass(frozen=True)
class Mutant:
    mutant_id: str
    finding: str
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
        mutant_id="M01_M1_BLS12_381_COFACTOR_ONE",
        finding="M1",
        target_rel="src/socrate_crypto/curves.py",
        description="Reintroduce M1: revert BLS12-381 G1 cofactor to 1",
        apply=lambda s: _replace_once(
            s,
            "        cofactor=0x396C8C005555E1568C00AAAB0000AAAB,  # G1 cofactor h1 = (x-1)^2/3, ~2^125.84",
            "        cofactor=1,  # MUTANT M1",
        ),
    ),
    Mutant(
        mutant_id="M02_M1_BLS12_461_COFACTOR_ONE",
        finding="M1",
        target_rel="src/socrate_crypto/curves.py",
        description="Reintroduce M1: revert BLS12-461 G1 cofactor to 1",
        apply=lambda s: _replace_once(
            s,
            "        cofactor=0x1555554FFFFD55AAAB01556AAA7FFFEAAAAAAAB,  # G1 cofactor (x-1)^2/3 for x = -2^77+2^50+2^33, ~2^152.4",
            "        cofactor=1,  # MUTANT M1",
        ),
    ),
    Mutant(
        mutant_id="M03_M2_B233_SUBGROUP_BITS_232",
        finding="M2",
        target_rel="src/socrate_crypto/curves.py",
        description="Reintroduce M2: revert B-233 subgroup_bits from 233 to 232",
        apply=lambda s: _replace_once(
            s,
            "        subgroup_bits=233,  # n = 0x1000...3cfe0d7 has 233 bits (h = 2)",
            "        subgroup_bits=232,  # MUTANT M2",
        ),
    ),
    Mutant(
        mutant_id="M04_M3_BLS12_SUBGROUP_TRAP_BONUS",
        finding="M3",
        target_rel="src/socrate_crypto/risk_engine.py",
        description="Reintroduce M3: attach a +15 subgroup-gap trap bonus to BLS12 curves",
        apply=lambda s: _replace_once(
            s,
            "    if not curve.twist_secure:\n        alg_score += 4.0",
            "    if curve.field_bits - curve.subgroup_bits > 64:\n        alg_score += 15.0\n    if not curve.twist_secure:\n        alg_score += 4.0",
        ),
    ),
    Mutant(
        mutant_id="M05_M4_R_OVER_3_IN_CURVE_POLICY",
        finding="M4",
        target_rel="src/socrate_crypto/risk_engine.py",
        description="Reintroduce M4: add hypothetical r/3 stress back into curve policy_score",
        apply=lambda s: _replace_once(
            s,
            "    stress_delta = round(0.25 * stress, 2)",
            "    policy_score = _clamp(policy_score + stress)\n    stress_delta = round(0.25 * stress, 2)",
        ),
    ),
    Mutant(
        mutant_id="M06_M4_R_OVER_3_IN_ALGO_COMPOSITE",
        finding="M4",
        target_rel="src/socrate_crypto/ai_math_risk.py",
        description="Reintroduce M4: feed hypothetical_stress_score into algorithm composite_risk_score",
        apply=lambda s: _replace_once(
            s,
            '            + 0.30 * item["official_policy_score"],',
            '            + 0.30 * (item["official_policy_score"] + item["hypothetical_stress_score"]),',
        ),
    ),
    Mutant(
        mutant_id="M07_M5_SKIP_GROBNER_DIVISIBILITY",
        finding="M5",
        target_rel="src/socrate_crypto/classical_models.py",
        description="Reintroduce M5: accept extension_degree_d=8 for degree 233 (skip d | m check)",
        apply=lambda s: _replace_once(
            s,
            "    if extension_degree_d > 1 and field_bits % extension_degree_d != 0:",
            "    if False and extension_degree_d > 1 and field_bits % extension_degree_d != 0:",
        ),
    ),
    Mutant(
        mutant_id="M08_M5_BN254_CLASSICAL_100_OVERRIDE",
        finding="M5",
        target_rel="src/socrate_crypto/risk_engine.py",
        description="Reintroduce M5: hard-code BN254 classical_score to 100.0",
        apply=lambda s: _replace_once(
            s,
            "    # 2. Algebraic & Structural Optimization Surface (0..100)",
            '    if curve.name == "BN254":\n        classical_score = 100.0\n    # 2. Algebraic & Structural Optimization Surface (0..100)',
        ),
    ),
    Mutant(
        mutant_id="M09_M5_BINARY_FACTOR_TAGGED_PUBLISHED",
        finding="M5",
        target_rel="src/socrate_crypto/quantum_models.py",
        description="Reintroduce M5: mis-tag unanchored binary_factor as PUBLISHED_VALUE",
        apply=lambda s: _replace_once(
            s,
            '            tags["binary_factor"] = HYPOTHETICAL',
            '            tags["binary_factor"] = PUBLISHED_VALUE',
        ),
    ),
    Mutant(
        mutant_id="M10_M6_POLLARD_RHO_CEIL_LOG2",
        finding="M6",
        target_rel="src/socrate_crypto/classical_models.py",
        description="Reintroduce M6: compute Pollard rho from ceil(log2 r) subgroup_bits instead of exact log2(r)",
        apply=lambda s: _replace_once(
            s,
            "    rho_base = 0.5 * curve.subgroup_order_log2 + 0.5 * math.log2(math.pi / 2.0)",
            "    rho_base = 0.5 * float(curve.subgroup_bits) + 0.5 * math.log2(math.pi / 2.0)",
        ),
    ),
    Mutant(
        mutant_id="M11_M7_HARDCODE_ZERO_JACOBIAN_INVERSIONS",
        finding="M7",
        target_rel="src/socrate_crypto/quantum_models.py",
        description="Reintroduce M7: hard-code inversions_used_in_jacobian_walk to 0 instead of walk_inv.count",
        apply=lambda s: _replace_once(
            s,
            '        "inversions_used_in_jacobian_walk": walk_inv.count,',
            '        "inversions_used_in_jacobian_walk": 0,',
        ),
    ),
    Mutant(
        mutant_id="M12_M8_REMOVE_LEAN_HARDNESS_DISCLAIMER",
        finding="M8",
        target_rel="README.md",
        description="Reintroduce M8: remove hardness-bound disclaimer from README Lean section",
        apply=lambda s: _replace_once(
            s,
            "They do not establish or bound the hardness of any cryptographic problem.",
            "They establish full cryptographic hardness.",
        ),
    ),
    Mutant(
        mutant_id="M13_M9_SHIFT_DRAND48_OFFSET",
        finding="M9",
        target_rel="src/socrate_crypto/nist_seeds.py",
        description="Reintroduce M9: break NIST drand48 seed regeneration stream offset",
        apply=lambda s: _replace_once(
            s,
            "    state = _lcg_jump(state, (candidate_index_1based - 1) * 20)",
            "    state = _lcg_jump(state, candidate_index_1based * 20)",
        ),
    ),
    Mutant(
        mutant_id="M14_C1_RESTORE_INDEPENDENT_REDTEAM_APPROVED",
        finding="C1",
        target_rel="README.md",
        description="Reintroduce C1: claim Independent Red-Team APPROVED in README",
        apply=lambda s: _replace_once(
            s,
            "Until December 2026 every",
            "Independent Red-Team APPROVED! Until December 2026 every",
        ),
    ),
    Mutant(
        mutant_id="M15_C2_PROMOTE_CHROME164_TO_OFFICIAL_POLICY",
        finding="C2",
        target_rel="src/socrate_crypto/epistemic.py",
        description="Reintroduce C2: mis-tag CHROME-164-P256-CA as OFFICIAL_POLICY instead of EXTERNAL_CLAIM_UNVERIFIED",
        apply=lambda s: _replace_once(
            s,
            '    "CHROME-164-P256-CA": {\n        "tag": EXTERNAL_CLAIM_UNVERIFIED,',
            '    "CHROME-164-P256-CA": {\n        "tag": OFFICIAL_POLICY,',
        ),
    ),
    Mutant(
        mutant_id="M16_C3_REMOVE_GCP_CONFIG_CAVEAT",
        finding="C3",
        target_rel="reports/gcp_live_validation_report.md",
        description="Reintroduce C3: remove require_hybrid_pqc=false caveat from GCP Markdown report",
        apply=lambda s: s.replace("require_hybrid_pqc=false", "require_hybrid_pqc=true"),
    ),
)


def _stage_minimal_workspace(dst: Path) -> None:
    """Copy only the minimal files needed to run the M1-C3 verification suite."""
    shutil.copytree(
        ROOT / "src" / "socrate_crypto",
        dst / "src" / "socrate_crypto",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    shutil.copytree(ROOT / "lean", dst / "lean")
    for rel in (
        "README.md",
        "SECURITY.md",
        "RELEASE_NOTES_v2.0.0.md",
        "reports/gcp_live_validation_report.md",
        "reports/ecc_risk_matrix.json",
        "reports/ai_math_algorithm_risk.json",
        TEST_REL,
    ):
        src_p = ROOT / rel
        dst_p = dst / rel
        dst_p.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_p, dst_p)


def _run_suite_in_copy(copy_root: Path) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "PYTHONPATH": str(copy_root / "src"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    return subprocess.run(
        [sys.executable, "-m", "unittest", str(copy_root / TEST_REL)],
        cwd=str(copy_root),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _eval_one_mutant(m: Mutant) -> Dict[str, object]:
    with tempfile.TemporaryDirectory(prefix=f"mutant_{m.mutant_id}_") as td:
        work = Path(td)
        _stage_minimal_workspace(work)
        target = work / m.target_rel
        original = target.read_text(encoding="utf-8")
        mutated = m.apply(original)
        if mutated == original:
            raise RuntimeError(f"Mutant {m.mutant_id} produced no change on {m.target_rel}")
        target.write_text(mutated, encoding="utf-8")
        proc = _run_suite_in_copy(work)
        killed = proc.returncode != 0
        summary_line = ""
        for line in (proc.stderr + "\n" + proc.stdout).splitlines():
            if line.startswith(("FAIL:", "ERROR:")):
                summary_line = line
                break
        return {
            "mutant_id": m.mutant_id,
            "finding": m.finding,
            "target": m.target_rel,
            "description": m.description,
            "killed": killed,
            "returncode": proc.returncode,
            "killed_by": summary_line,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Isolated mutation harness for M1-M9, C1-C3 tests")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    parser.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 2), help="Parallel workers")
    args = parser.parse_args()

    t0 = time.perf_counter()

    # 1. Verify clean baseline passes full suite in an isolated copy
    with tempfile.TemporaryDirectory(prefix="mutant_baseline_") as td:
        base_work = Path(td)
        _stage_minimal_workspace(base_work)
        base_proc = _run_suite_in_copy(base_work)
        if base_proc.returncode != 0:
            sys.stderr.write("ERROR: Baseline test suite failed in clean copy!\n")
            sys.stderr.write(base_proc.stderr + "\n" + base_proc.stdout + "\n")
            return 2

    # 2. Evaluate all mutants in parallel on independent temporary directories
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        future_map = {pool.submit(_eval_one_mutant, m): idx for idx, m in enumerate(MUTANTS)}
        ordered: Dict[int, Dict[str, object]] = {}
        for fut in concurrent.futures.as_completed(future_map):
            ordered[future_map[fut]] = fut.result()
        results: List[Dict[str, object]] = [ordered[i] for i in range(len(MUTANTS))]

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
