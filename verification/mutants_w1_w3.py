#!/usr/bin/env python3
"""Isolated mutation-testing harness for W1-W3 non-regression tests.

Strictly operates on temporary copies in `tempfile.TemporaryDirectory()` and NEVER modifies
files inside the repository. For each finding (W1, W2, W3, and weak-traffic witnesses), injects
a targeted mutation that reintroduces the original defect and verifies that
`tests/test_verify_w1_w3_nonregression.py` fails (kills the mutant).

Usage:
    python3 verification/mutants_w1_w3.py [--json]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Tuple

ROOT = Path(__file__).resolve().parents[1]
TEST_REL = "tests/test_verify_w1_w3_nonregression.py"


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
        mutant_id="M1_W1_DROP_FFDHE2048_OFFER",
        finding="W1",
        target_rel="src/socrate_crypto/runux_policy.py",
        description="Reintroduce W1: drop ClientHello whenever legacy group (e.g. ffdhe2048) is merely offered",
        apply=lambda s: _replace_once(
            s,
            '    if legacy_groups:\n        observations["legacy_groups_offered"] = [_tls_group_name(g) for g in legacy_groups]',
            '    if legacy_groups:\n        return drop("PP26_4956_FORBIDDEN_LEGACY_GROUP_OFFERED", legacy_groups=[_tls_group_name(g) for g in legacy_groups])',
        ),
    ),
    Mutant(
        mutant_id="M2_W1_DROP_DHE_LEGACY_CIPHER_OFFER",
        finding="W1",
        target_rel="src/socrate_crypto/runux_policy.py",
        description="Reintroduce W1: drop ClientHello whenever legacy/DHE cipher suite (< 0x0100) is merely offered",
        apply=lambda s: _replace_once(
            s,
            "    if strict_client_ciphers and legacy_ciphers:",
            "    if legacy_ciphers:",
        ),
    ),
    Mutant(
        mutant_id="M3_W1_ALLOW_WEAK_SERVER_GROUP",
        finding="W1",
        target_rel="src/socrate_crypto/runux_policy.py",
        description="Break W1 server-selection guard: accept disallowed ServerHello group (e.g. secp256r1/ffdhe2048)",
        apply=lambda s: _replace_once(
            s,
            '        if is_tls_grease(selected) or selected not in allowed_set:\n            return drop(\n                "PP26_4956_DISALLOWED_SERVER_GROUP",',
            '        if False and (is_tls_grease(selected) or selected not in allowed_set):\n            return drop(\n                "PP26_4956_DISALLOWED_SERVER_GROUP",',
        ),
    ),
    Mutant(
        mutant_id="M4_W2_PYTHON_ECH_DEFAULT_FALSE",
        finding="W2",
        target_rel="src/socrate_crypto/runux_policy.py",
        description="Reintroduce W2 in Python: flip default `allow_ech: bool = True` to `False`",
        apply=lambda s: _replace_once(
            s,
            "    strict_client_groups: bool = False,\n    allow_ech: bool = True,",
            "    strict_client_groups: bool = False,\n    allow_ech: bool = False,",
        ),
    ),
    Mutant(
        mutant_id="M5_W2_RUST_GUARD_ECH_DEFAULT_FALSE",
        finding="W2",
        target_rel="patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs",
        description="Reintroduce W2 in Rust TlsPolicy::new: flip `allow_ech: true` to `allow_ech: false`",
        apply=lambda s: _replace_once(
            s,
            "Self { require_hybrid_pqc, strict_client_groups: false, strict_client_ciphers: false, allow_ech: true }",
            "Self { require_hybrid_pqc, strict_client_groups: false, strict_client_ciphers: false, allow_ech: false }",
        ),
    ),
    Mutant(
        mutant_id="M6_W3_DOCKER_COMPOSE_STRICT_GROUPS",
        finding="W3",
        target_rel="sdk/docker/docker-compose.quickstart.yml",
        description="Reintroduce W3 in Docker quickstart compose: activate `--strict-client-groups`",
        apply=lambda s: _replace_once(
            s,
            '      - "--require-hybrid-pqc"\n',
            '      - "--require-hybrid-pqc"\n      - "--strict-client-groups"\n',
        ),
    ),
    Mutant(
        mutant_id="M7_W3_SYSTEMD_STRICT_GROUPS",
        finding="W3",
        target_rel="deploy/systemd/runux-crypto-fw.service",
        description="Reintroduce W3 in systemd unit: append `--strict-client-groups` to ExecStart",
        apply=lambda s: _replace_once(
            s,
            "ExecStart=/usr/local/bin/runux-crypto-fw --require-hybrid-pqc --mode monitor \\",
            "ExecStart=/usr/local/bin/runux-crypto-fw --require-hybrid-pqc --strict-client-groups --mode monitor \\",
        ),
    ),
    Mutant(
        mutant_id="M8_W3_DOCKERFILE_STRICT_GROUPS",
        finding="W3",
        target_rel="sdk/docker/Dockerfile.runux-crypto-fw",
        description="Reintroduce W3 in Dockerfile CMD: add `--strict-client-groups`",
        apply=lambda s: _replace_once(
            s,
            '"--require-hybrid-pqc", "--mode", "monitor"]',
            '"--require-hybrid-pqc", "--strict-client-groups", "--mode", "monitor"]',
        ),
    ),
    Mutant(
        mutant_id="M9_WITNESS_ENFORCE_FORWARDS_WEAK",
        finding="WITNESS",
        target_rel="src/socrate_crypto/runux_policy.py",
        description="Break enforce witness: make `apply_firewall_mode(..., 'enforce')` forward DROP verdicts",
        apply=lambda s: _replace_once(
            s,
            '    elif mode == "enforce":\n        out["firewall_action"] = "DROP"\n        out["log_verdict"] = "DROP"',
            '    elif mode == "enforce":\n        out["firewall_action"] = "FORWARD"\n        out["log_verdict"] = "DROP"',
        ),
    ),
    Mutant(
        mutant_id="M10_WITNESS_ALLOW_TLS12_NO_HYBRID",
        finding="WITNESS",
        target_rel="src/socrate_crypto/runux_policy.py",
        description="Break TLS 1.2 witness: allow TLS 1.2-only ClientHello without supported_versions/hybrid under require_hybrid_pqc",
        apply=lambda s: _replace_once(
            s,
            '    else:\n        if require_hybrid_pqc or legacy_ver != 0x0303:\n            return drop("FORBIDDEN_LEGACY_TLS_VERSION", legacy_version=hex(legacy_ver))\n        client_offers_tls12 = True',
            '    else:\n        return {"action": "ALLOW", "protocol": "tls", "handshake_type": "ClientHello", "observations": {}}',
        ),
    ),
)


def _stage_isolated_copy(dst: Path) -> None:
    """Copy only the minimal repository tree needed by `test_verify_w1_w3_nonregression.py`."""
    shutil.copytree(ROOT / "src", dst / "src", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (dst / "tests").mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / TEST_REL, dst / TEST_REL)
    shutil.copytree(ROOT / "sdk" / "docker", dst / "sdk" / "docker")
    shutil.copytree(ROOT / "deploy", dst / "deploy", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    (dst / "patches" / "wave3" / "runux_kernel" / "src" / "bin").mkdir(parents=True, exist_ok=True)
    shutil.copy2(
        ROOT / "patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs",
        dst / "patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs",
    )
    shutil.copy2(
        ROOT / "patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs",
        dst / "patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs",
    )


def _run_suite_in_copy(copy_root: Path) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(copy_root / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-W", "error::SyntaxWarning", "-m", "unittest", str(copy_root / TEST_REL)],
        cwd=str(copy_root),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="Run isolated W1-W3 mutant verification on temp copies.")
    ap.add_argument("--json", action="store_true", help="Print JSON summary.")
    args = ap.parse_args()

    results: List[dict] = []

    # Step 1: Verify baseline passes on unmodified isolated copy (non-vacuity check)
    with tempfile.TemporaryDirectory(prefix="cryptoshield_baseline_") as td:
        base_root = Path(td)
        _stage_isolated_copy(base_root)
        base_proc = _run_suite_in_copy(base_root)
        baseline_passed = base_proc.returncode == 0
        if not baseline_passed:
            print("ERROR: Baseline test suite failed on unmodified isolated copy!", file=sys.stderr)
            print(base_proc.stdout, file=sys.stderr)
            print(base_proc.stderr, file=sys.stderr)
            return 2

    # Step 2: Apply each mutant on a fresh temp copy and verify the test suite FAILS (kills mutant)
    killed = 0
    for m in MUTANTS:
        with tempfile.TemporaryDirectory(prefix=f"cryptoshield_{m.mutant_id}_") as td:
            copy_root = Path(td)
            _stage_isolated_copy(copy_root)
            target = copy_root / m.target_rel
            original = target.read_text(encoding="utf-8")
            mutated = m.apply(original)
            if mutated == original:
                raise RuntimeError(f"Mutant {m.mutant_id} produced a no-op mutation")
            target.write_text(mutated, encoding="utf-8")

            proc = _run_suite_in_copy(copy_root)
            is_killed = proc.returncode != 0
            if is_killed:
                killed += 1
            last_fail = ""
            for line in (proc.stderr + "\n" + proc.stdout).splitlines():
                if line.startswith(("FAIL:", "ERROR:", "AssertionError")):
                    last_fail = line
                    break
            results.append(
                {
                    "mutant_id": m.mutant_id,
                    "finding": m.finding,
                    "target": m.target_rel,
                    "description": m.description,
                    "status": "KILLED" if is_killed else "SURVIVED",
                    "evidence": last_fail,
                }
            )

    summary = {
        "baseline_passed": baseline_passed,
        "mutants_total": len(MUTANTS),
        "mutants_killed": killed,
        "mutants_survived": len(MUTANTS) - killed,
        "score_label": f"{len(MUTANTS)} mutants / {killed} tués",
        "results": results,
    }

    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(f"Baseline (unmodified copy): PASS")
        print(f"Mutation score: {summary['score_label']}")
        for r in results:
            print(f"  [{r['status']}] {r['mutant_id']} ({r['finding']}): {r['description']}")
            if r["evidence"]:
                print(f"      -> {r['evidence']}")

    return 0 if (baseline_passed and killed == len(MUTANTS)) else 1


if __name__ == "__main__":
    raise SystemExit(main())
