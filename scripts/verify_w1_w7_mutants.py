#!/usr/bin/env python3
"""Mutation harness for findings W1-W7 (`reports/independent_validation_2026-12.md`, section 4.1).

A passing test suite only shows that the code and the tests agree. This harness removes each W1-W7
fix in turn and checks that the suite then fails: a mutant that survives marks a finding whose
regression test does not bite. Nothing is left modified; every mutant is reverted.

    PYTHONPATH=src python3 scripts/verify_w1_w7_mutants.py [--json out.json]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import dataclass, asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POLICY = "src/socrate_crypto/runux_policy.py"
QUICKSTART = "sdk/docker/docker-compose.quickstart.yml"
FW_RS = "patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs"
SUITE = ("tests/test_validation_wire_policy.py", "tests/test_validation_wire_vectors.py")


@dataclass(frozen=True)
class Mutant:
    """One removed fix: `old` must occur exactly `count` times in `path` and becomes `new`."""

    finding: str
    what: str
    path: str
    old: str
    new: str
    count: int = 1


MUTANTS = (
    Mutant("W1", "offered legacy groups drop the ClientHello again (strict by default)",
           POLICY, "    strict_client_groups: bool = False,", "    strict_client_groups: bool = True,"),
    Mutant("W1", "offered legacy suites drop the ClientHello again",
           POLICY, "    strict_client_ciphers: bool = False,", "    strict_client_ciphers: bool = True,"),
    Mutant("W2", "ECH blocked by default again (drops Chrome)",
           POLICY, "    allow_ech: bool = True,", "    allow_ech: bool = False,"),
    Mutant("W3", "a shipped config enables the lab-only strict flag again",
           QUICKSTART, '      - "--require-hybrid-pqc"',
           '      - "--require-hybrid-pqc"\n      - "--strict-client-groups"'),
    Mutant("W4", "monitor mode drops instead of forwarding",
           POLICY, '        out["firewall_action"] = "FORWARD"\n        out["log_verdict"] = "WOULD_DROP"',
           '        out["firewall_action"] = "DROP"\n        out["log_verdict"] = "WOULD_DROP"'),
    Mutant("W5", "classical ADDKE transforms accepted again",
           POLICY, "IKE_ADDKE_ALLOWED_IDS = {0, IKE_MLKEM_768, IKE_MLKEM_1024}",
           "IKE_ADDKE_ALLOWED_IDS = {0, 14, IKE_MLKEM_768, IKE_MLKEM_1024}"),
    Mutant("W6", "a per-group key-share length is wrong",
           POLICY, "0x11EC: (1216, 1120)", "0x11EC: (1216, 1216)"),
    Mutant("W7", "the 30 s idle timeout that cut long-lived connections is back",
           FW_RS, "const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);",
           "const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);"),
)


def run_suite() -> tuple[bool, str]:
    """Return (passed, last output line) for the wire-policy suite."""
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", *SUITE, "-q", "-x"],
        cwd=ROOT, capture_output=True, text=True,
    )
    tail = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    return proc.returncode == 0, (tail[-1] if tail else "")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", type=Path, help="write the results as JSON")
    args = ap.parse_args()

    baseline_ok, baseline_tail = run_suite()
    print(f"baseline: {'PASS' if baseline_ok else 'FAIL'}  ({baseline_tail})")
    if not baseline_ok:
        print("the suite fails before any mutation; fix that first", file=sys.stderr)
        return 2

    results, survivors = [], []
    for m in MUTANTS:
        target = ROOT / m.path
        original = target.read_text(encoding="utf-8")
        found = original.count(m.old)
        if found != m.count:
            # The anchor moved: report it rather than silently skipping the mutant (E5).
            results.append({**asdict(m), "caught": False, "note": f"anchor found {found}x, expected {m.count}"})
            survivors.append(m)
            print(f"  {m.finding}: ANCHOR NOT FOUND ({found}x) - {m.what}")
            continue
        target.write_text(original.replace(m.old, m.new), encoding="utf-8")
        try:
            caught = not run_suite()[0]
        finally:
            target.write_text(original, encoding="utf-8")
        results.append({**asdict(m), "caught": caught, "note": ""})
        print(f"  {m.finding}: {'caught' if caught else 'SURVIVED'} - {m.what}")
        if not caught:
            survivors.append(m)

    after_ok, _ = run_suite()
    print(f"after revert: {'PASS' if after_ok else 'FAIL'}")
    summary = {
        "mutants": len(MUTANTS),
        "caught": sum(1 for r in results if r["caught"]),
        "survivors": [m.finding for m in survivors],
        "baseline_passed": baseline_ok,
        "tree_restored": after_ok,
        "results": results,
    }
    if args.json:
        args.json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"{summary['caught']}/{summary['mutants']} mutants caught")
    return 0 if (summary["caught"] == len(MUTANTS) and after_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())
