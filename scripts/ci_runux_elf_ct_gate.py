#!/usr/bin/env python3
"""Fail-closed binary ELF constant-time gate for RunuX PQC (`patches/wave3/runux_kernel`).

Runs the vendored MIT/CC0 analyzers from ``anthropics/crypto-notes`` (commit ``a9d52cd``):
  1. Planted-leak self-tests on ``float_plants.S`` (18 plants) and ``cmov_plants.S`` (8 plants).
  2. Release build of ``patches/wave3/runux_kernel`` (``cargo build --release --lib``).
  3. Extraction of every ELF ``.o`` object from ``librunux_pp26_4956_crypto_guard.rlib``.
  4. Strict ``0`` floating-point functions (``float.py``) and strict ``0`` memory-operand
     ``cmov`` instructions (``cmov.py``) across the entire compiled RunuX PQC crate.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = ROOT / "tools" / "anthropic_ct"
RUNUX_DIR = ROOT / "patches" / "wave3" / "runux_kernel"


def _run(cmd: List[str], *, cwd: Path, check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, check=check)


def _selftest_float() -> Dict[str, Any]:
    plants = TOOLS_DIR / "float_plants.S"
    proc = _run(
        [sys.executable, str(TOOLS_DIR / "float.py"), str(plants), "--data", "ok_data|bad_reached|bad_below"],
        cwd=TOOLS_DIR,
    )
    out = proc.stdout + proc.stderr
    got = sorted(
        re.sub(r"^imported$", "bad_imported", m.group(1))
        for ln in out.splitlines()
        if (m := re.match(r"^FAIL\s+([a-z0-9_]+):", ln))
    )
    cc = os.environ.get("CC", "cc")
    pre = _run([cc, "-E", "-C", str(plants)], cwd=TOOLS_DIR, check=True)
    want = sorted(set(re.findall(r"\bbad_[a-z0-9_]+\b", pre.stdout)))
    passed = got == want and len(want) >= 15
    return {"passed": passed, "plants_expected": len(want), "plants_detected": len(got), "missing": sorted(set(want) - set(got))}


def _selftest_cmov() -> Dict[str, Any]:
    plants = TOOLS_DIR / "cmov_plants.S"
    proc = _run(
        [sys.executable, str(TOOLS_DIR / "cmov.py"), str(plants), "--data", "ok_data|bad_reached"],
        cwd=TOOLS_DIR,
    )
    out = proc.stdout + proc.stderr
    got = sorted(
        m.group(1)
        for ln in out.splitlines()
        if (m := re.match(r"^FAIL\s+([a-z0-9_]+):", ln))
    )
    want = sorted(set(re.findall(r"\bbad_[a-z0-9_]+\b", plants.read_text(encoding="utf-8"))))
    passed = got == want and len(want) >= 8
    return {"passed": passed, "plants_expected": len(want), "plants_detected": len(got), "missing": sorted(set(want) - set(got))}


def _locate_runux_rlib(runux_dir: Path) -> Path:
    direct = runux_dir / "target" / "release" / "librunux_pp26_4956_crypto_guard.rlib"
    if direct.is_file():
        return direct
    matches = sorted((runux_dir / "target" / "release").rglob("librunux_pp26_4956_crypto_guard*.rlib"))
    if not matches:
        raise FileNotFoundError(f"Could not find librunux_pp26_4956_crypto_guard*.rlib under {runux_dir / 'target' / 'release'}")
    return max(matches, key=lambda p: p.stat().st_mtime)


def _parse_summary(output: str, pattern: str) -> Dict[str, int]:
    m = re.search(pattern, output)
    if not m:
        return {"instructions": -1, "violations": -1}
    return {"instructions": int(m.group(1)), "violations": int(m.group(2))}


def run_elf_ct_gate(*, skip_build: bool = False, skip_selftest: bool = False) -> Dict[str, Any]:
    machine = platform.machine()
    system = platform.system()
    if system != "Linux" or machine != "x86_64":
        raise RuntimeError(f"RunuX ELF CT gate requires Linux x86_64 (got {system} {machine})")

    selftests: Dict[str, Any] = {}
    if not skip_selftest:
        selftests["float"] = _selftest_float()
        selftests["cmov"] = _selftest_cmov()
        if not (selftests["float"]["passed"] and selftests["cmov"]["passed"]):
            return {"passed": False, "reason": "Planted-leak analyzer selftest failed", "selftests": selftests}

    if not skip_build:
        cargo = shutil.which("cargo") or "cargo"
        build = _run([cargo, "build", "--release", "--lib"], cwd=RUNUX_DIR)
        if build.returncode != 0:
            return {"passed": False, "reason": "cargo build --release --lib failed", "stderr": build.stderr[-2000:]}

    rlib = _locate_runux_rlib(RUNUX_DIR)
    rlib_sha256 = hashlib.sha256(rlib.read_bytes()).hexdigest()
    rustc_ver = _run([shutil.which("rustc") or "rustc", "--version"], cwd=RUNUX_DIR).stdout.strip()

    with tempfile.TemporaryDirectory(prefix="runux_elf_ct_") as tmp:
        tmp_path = Path(tmp)
        ar = _run(["ar", "x", str(rlib)], cwd=tmp_path)
        if ar.returncode != 0:
            return {"passed": False, "reason": f"ar x failed: {ar.stderr}"}
        objs = sorted(str(p) for p in tmp_path.glob("*.o"))
        if not objs:
            return {"passed": False, "reason": f"No .o ELF members extracted from {rlib}"}

        float_proc = _run([sys.executable, str(TOOLS_DIR / "float.py"), *objs], cwd=TOOLS_DIR)
        cmov_proc = _run([sys.executable, str(TOOLS_DIR / "cmov.py"), *objs], cwd=TOOLS_DIR)

    float_out = (float_proc.stdout + float_proc.stderr).strip()
    cmov_out = (cmov_proc.stdout + cmov_proc.stderr).strip()
    float_stats = _parse_summary(float_out, r"(\d+)\s+instructions,\s+(\d+)\s+functions with floating point")
    cmov_stats = _parse_summary(cmov_out, r"(\d+)\s+instructions,\s+(\d+)\s+conditional moves from memory")

    passed = (
        float_proc.returncode == 0
        and cmov_proc.returncode == 0
        and float_stats["instructions"] > 0
        and float_stats["violations"] == 0
        and cmov_stats["instructions"] > 0
        and cmov_stats["violations"] == 0
    )

    return {
        "gate": "runux-elf-ct-gate",
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "passed": passed,
        "platform": f"{system}-{machine}",
        "rustc_version": rustc_ver,
        "rlib_path": str(rlib.relative_to(ROOT)),
        "rlib_sha256": rlib_sha256,
        "elf_object_count": len(objs),
        "selftests": selftests,
        "float": {
            "returncode": float_proc.returncode,
            **float_stats,
            "summary": float_out.splitlines()[-1] if float_out else "",
        },
        "cmov": {
            "returncode": cmov_proc.returncode,
            **cmov_stats,
            "summary": cmov_out.splitlines()[-1] if cmov_out else "",
        },
        "silicon_scope_caveat": (
            "Static ELF verification guarantees 0 variable-time FP instructions and 0 memory-operand cmov "
            "for this compiler/target build; Apple M2 GoFetch DMP and AMD Zen 5 DVFS (Hertzbleed) require "
            "empirical target-silicon testing beyond static ISA checks."
        ),
    }


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--skip-build", action="store_true", help="Reuse existing target/release rlib without rebuilding")
    ap.add_argument("--skip-selftest", action="store_true", help="Skip float/cmov planted-leak self-tests")
    ap.add_argument("--receipt-out", type=Path, help="Optional JSON receipt output path")
    args = ap.parse_args(argv)

    result = run_elf_ct_gate(skip_build=args.skip_build, skip_selftest=args.skip_selftest)
    if args.receipt_out:
        args.receipt_out.parent.mkdir(parents=True, exist_ok=True)
        args.receipt_out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
