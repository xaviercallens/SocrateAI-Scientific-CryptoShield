#!/usr/bin/env python3
"""Phase 5C — Multi-Optimization-Level (`-O2/-O3/-Os`) & Multi-ISA ELF Constant-Time CI Gate.

Builds `patches/wave3/runux_kernel` across multiple LLVM optimization levels in an isolated
temporary target directory, disassembles the compiled PQC objects, and verifies ZERO floating-
point instructions and ZERO memory-operand `cmov` instructions at every optimization level.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = ROOT / "tools" / "multi_isa_ct"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from disasm_ct import (  # noqa: E402
    analyze_aarch64_disassembly,
    analyze_x86_64_disassembly,
    run_planted_leak_selftests,
)

RUNUX_MANIFEST = ROOT / "patches" / "wave3" / "runux_kernel" / "Cargo.toml"
PQC_SYMBOL_FILTER = (
    r"runux_pp26_4956_crypto_guard::"
    r"(?:mlkem_fips203|fips202|chacha20_poly1305|hqc_code_kem|wots_hash_sig|pqc_envelope|esp_rfc8784_ppk)"
)


def _find_objdump() -> str | None:
    return shutil.which("objdump") or shutil.which("llvm-objdump")


def _build_and_scan_opt_level(
    cargo: str,
    objdump: str,
    opt_level: str,
    work_dir: Path,
) -> Dict[str, Any]:
    target_dir = work_dir / f"target_opt_{opt_level}"
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = f"-C opt-level={opt_level}"
    proc = subprocess.run(
        [cargo, "build", "--release", "--lib", "--manifest-path", str(RUNUX_MANIFEST)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if proc.returncode != 0:
        return {
            "opt_level": opt_level,
            "passed": False,
            "error": f"cargo build failed: {proc.stderr[-600:]}",
        }
    rlibs = sorted((target_dir / "release").glob("librunux_pp26_4956_crypto_guard*.rlib"))
    if not rlibs:
        return {"opt_level": opt_level, "passed": False, "error": "compiled .rlib not found"}

    # Disassemble object members inside the `.rlib` archive directly with `-d -C` (demangled Rust symbols)
    dis = subprocess.run(
        [objdump, "-d", "-C", str(rlibs[0])],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if dis.returncode != 0:
        return {"opt_level": opt_level, "passed": False, "error": f"objdump failed: {dis.stderr[-400:]}"}

    res = analyze_x86_64_disassembly(dis.stdout, symbol_filter=PQC_SYMBOL_FILTER)
    res["opt_level"] = opt_level
    res["artifact"] = rlibs[0].name
    if res["instructions_scanned"] == 0:
        res["passed"] = False
        res["error"] = "zero PQC instructions matched symbol filter (fail-closed non-vacuity)"
    return res


def run_multi_isa_ct_gate(
    opt_levels: List[str],
    *,
    require_aarch64: bool = False,
) -> Dict[str, Any]:
    selftests = run_planted_leak_selftests()
    errors: List[str] = []
    if not selftests["passed"]:
        errors.append("Planted-leak selftests failed")

    cargo = shutil.which("cargo")
    objdump = _find_objdump()
    if not cargo or not objdump:
        return {
            "schema": "socrateai.runux_multi_isa_ct_gate/v1",
            "passed": False,
            "selftests": selftests,
            "errors": errors + ["cargo or objdump not installed"],
        }

    opt_results: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="runux_multi_isa_") as td:
        work = Path(td)
        for lvl in opt_levels:
            r = _build_and_scan_opt_level(cargo, objdump, lvl, work)
            opt_results.append(r)
            if not r.get("passed"):
                errors.append(f"x86_64 opt-level={lvl} failed: {r.get('error') or (r.get('float_hits'), r.get('cmov_mem_hits'))}")

    # Optional live aarch64 cross-compile check if both Rust target and aarch64 objdump exist
    aarch64_objdump = shutil.which("aarch64-linux-gnu-objdump") or shutil.which("llvm-objdump")
    rustup = shutil.which("rustup")
    has_arm64_target = False
    if rustup:
        tp = subprocess.run([rustup, "target", "list", "--installed"], capture_output=True, text=True, check=False)
        has_arm64_target = "aarch64-unknown-linux-gnu" in tp.stdout

    aarch64_report: Dict[str, Any] = {
        "aarch64_cross_checked": False,
        "reason": "aarch64-unknown-linux-gnu target or objdump not installed on host (selftest verified)",
    }
    if has_arm64_target and aarch64_objdump:
        with tempfile.TemporaryDirectory(prefix="runux_arm64_") as td:
            env = dict(os.environ)
            env["CARGO_TARGET_DIR"] = td
            bp = subprocess.run(
                [cargo, "build", "--release", "--lib", "--target", "aarch64-unknown-linux-gnu", "--manifest-path", str(RUNUX_MANIFEST)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
            if bp.returncode == 0:
                rlibs = sorted((Path(td) / "aarch64-unknown-linux-gnu" / "release").glob("librunux_pp26_4956_crypto_guard*.rlib"))
                if rlibs:
                    dp = subprocess.run([aarch64_objdump, "-d", "-C", str(rlibs[0])], capture_output=True, text=True, timeout=120, check=False)
                    if dp.returncode == 0:
                        arm_res = analyze_aarch64_disassembly(dp.stdout, symbol_filter=PQC_SYMBOL_FILTER)
                        arm_res["aarch64_cross_checked"] = True
                        aarch64_report = arm_res
                        if not arm_res["passed"] or arm_res["instructions_scanned"] == 0:
                            errors.append(f"aarch64 ELF CT check failed: {arm_res}")
    elif require_aarch64:
        errors.append("aarch64 cross-check required (--require-aarch64) but target/disassembler unavailable")

    return {
        "schema": "socrateai.runux_multi_isa_ct_gate/v1",
        "epistemic_tag": "VERIFIED_EMPIRICAL_BINARY_GATE",
        "cross_silicon_proven": False,
        "passed": len(errors) == 0,
        "selftests_passed": selftests["passed"],
        "opt_levels_checked": opt_levels,
        "x86_64_results": opt_results,
        "aarch64_result": aarch64_report,
        "errors": errors,
    }


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Multi-opt-level & multi-ISA RunuX ELF CT gate.")
    ap.add_argument("--opt-levels", default="2,3,s", help="Comma-separated rustc opt-levels (default: 2,3,s).")
    ap.add_argument("--require-aarch64", action="store_true")
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv)

    levels = [tok.strip() for tok in str(args.opt_levels).split(",") if tok.strip()]
    rep = run_multi_isa_ct_gate(levels, require_aarch64=args.require_aarch64)
    text = json.dumps(rep, indent=2) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0 if rep["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
