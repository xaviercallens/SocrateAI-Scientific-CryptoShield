#!/usr/bin/env python3
"""Fail-closed Lean 4 strict constructive axiom gate for all files under ``lean/``.

Enforces on EVERY ``.lean`` file in ``lean/``:
  1. Compiles with exit code 0 on the active Lean 4 kernel (supports both ``v4.34.1`` and ``v4.36.0``).
  2. Zero warnings, zero ``sorryAx``, zero ``Classical.choice``, zero custom ``axiom`` declarations.
  3. At least one explicit ``#print axioms`` directive emitted and audited per file (closing the
     silent-axiom gap where a file compiles without printing its axiom footprint).
  4. Only ``propext`` and ``Quot.sound`` are allowed in ``depends on axioms: [...]``.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
LEAN_DIR = ROOT / "lean"
ALLOWED_AXIOMS = {"propext", "Quot.sound"}
CUSTOM_AXIOM_RE = re.compile(r"^\s*(?:private\s+|protected\s+)?axiom\b", re.MULTILINE)
AXIOMS_USED_RE = re.compile(r"'([^']+)'\s+depends on axioms:\s*\[([^\]]*)\]")
AXIOMS_NONE_RE = re.compile(r"'([^']+)'\s+does not depend on any axioms")


def _strip_comments(src: str) -> str:
    # Remove nested /- ... -/ block comments and -- line comments.
    out: List[str] = []
    i = 0
    n = len(src)
    depth = 0
    while i < n:
        if depth == 0 and src[i : i + 2] == "--":
            j = src.find("\n", i)
            i = n if j == -1 else j
            continue
        if src[i : i + 2] == "/-":
            depth += 1
            i += 2
            continue
        if depth > 0 and src[i : i + 2] == "-/":
            depth -= 1
            i += 2
            continue
        if depth == 0:
            out.append(src[i])
        i += 1
    return "".join(out)


def _resolve_lean(toolchain: str | None) -> List[str]:
    elan = shutil.which("elan") or str(Path.home() / ".elan/bin/elan")
    if toolchain and Path(elan).exists():
        return [elan, "run", toolchain, "lean"]
    lean = shutil.which("lean") or str(Path.home() / ".elan/bin/lean")
    if not Path(lean).exists():
        raise FileNotFoundError("lean binary not found on PATH or ~/.elan/bin/lean")
    return [lean]


def run_lean_axiom_gate(
    *,
    lean_dir: Path = LEAN_DIR,
    toolchain: str | None = None,
    min_files: int = 9,
) -> Dict[str, Any]:
    lean_cmd = _resolve_lean(toolchain)
    # Run from /tmp when explicit toolchain is requested so ./lean-toolchain does not override it.
    run_cwd = Path("/tmp") if toolchain else lean_dir.resolve()
    ver = subprocess.run([*lean_cmd, "--version"], cwd=str(run_cwd), capture_output=True, text=True, check=False)
    if ver.returncode != 0:
        return {"passed": False, "reason": "lean --version failed", "stderr": (ver.stdout + ver.stderr)[-1000:]}
    lean_version = ver.stdout.strip().splitlines()[0] if ver.stdout.strip() else "unknown"

    files = sorted(p for p in lean_dir.rglob("*.lean") if p.is_file() and not p.is_symlink())
    if len(files) < min_files:
        return {
            "passed": False,
            "reason": f"Expected at least {min_files} .lean files under {lean_dir}, found {len(files)}",
            "lean_version": lean_version,
        }

    file_reports: List[Dict[str, Any]] = []
    all_passed = True
    total_theorems_audited = 0

    for lf in files:
        raw = lf.read_text(encoding="utf-8")
        no_comments = _strip_comments(raw)
        if CUSTOM_AXIOM_RE.search(no_comments):
            all_passed = False
            file_reports.append({"file": lf.name, "passed": False, "reason": "Forbidden custom axiom declaration"})
            continue

        proc = subprocess.run([*lean_cmd, str(lf.resolve())], cwd=str(run_cwd), capture_output=True, text=True, check=False)
        out = proc.stdout + proc.stderr
        theorems: Dict[str, List[str]] = {}
        disallowed: Dict[str, List[str]] = {}

        for m in AXIOMS_NONE_RE.finditer(out):
            theorems[m.group(1)] = []
        for m in AXIOMS_USED_RE.finditer(out):
            name = m.group(1)
            used = sorted({tok.strip() for tok in m.group(2).split(",") if tok.strip()})
            theorems[name] = used
            bad = sorted(set(used) - ALLOWED_AXIOMS)
            if bad:
                disallowed[name] = bad

        has_forbidden_text = ("sorryAx" in out) or ("Classical.choice" in out) or ("warning:" in out)
        file_ok = (
            proc.returncode == 0
            and not has_forbidden_text
            and not disallowed
            and len(theorems) > 0
        )
        if not file_ok:
            all_passed = False
        total_theorems_audited += len(theorems)
        file_reports.append(
            {
                "file": lf.name,
                "passed": file_ok,
                "returncode": proc.returncode,
                "theorems_audited": len(theorems),
                "axioms_union": sorted({a for axs in theorems.values() for a in axs}),
                "disallowed_axioms": disallowed,
                "missing_print_axioms": len(theorems) == 0,
                "diagnostics": "" if file_ok else out[-1500:],
            }
        )

    return {
        "gate": "lean4-strict-axiom-gate",
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "passed": all_passed,
        "requested_toolchain": toolchain or "repo-default",
        "lean_version": lean_version,
        "files_checked": len(files),
        "total_theorems_audited": total_theorems_audited,
        "allowed_axioms": sorted(ALLOWED_AXIOMS),
        "files": file_reports,
    }


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--toolchain", default=None, help="Optional elan toolchain pin (e.g. leanprover/lean4:v4.34.1)")
    ap.add_argument("--min-files", type=int, default=9, help="Minimum number of .lean files required")
    ap.add_argument("--receipt-out", type=Path, help="Optional JSON receipt output path")
    args = ap.parse_args(argv)

    env_path = os.environ.get("PATH", "")
    elan_bin = str(Path.home() / ".elan/bin")
    if elan_bin not in env_path.split(os.pathsep):
        os.environ["PATH"] = f"{elan_bin}{os.pathsep}{env_path}"

    result = run_lean_axiom_gate(toolchain=args.toolchain, min_files=args.min_files)
    if args.receipt_out:
        args.receipt_out.parent.mkdir(parents=True, exist_ok=True)
        args.receipt_out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
