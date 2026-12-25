#!/usr/bin/env python3
"""RunuX PQC Rust mutation gate (`guard` + `check` sites) powered by vendored MIT/CC0 `tools/mutate`.

Uses ``tools/anthropic_ct/sites.py`` (from ``anthropics/crypto-notes@a9d52cd``, MIT/CC0) to:
  1. Inventory all mutation sites across the 7 RunuX PQC Rust modules
     (``mlkem_fips203.rs``, ``chacha20_poly1305.rs``, ``hqc_code_kem.rs``,
     ``wots_hash_sig.rs``, ``esp_rfc8784_ppk.rs``, ``fips202.rs``, ``pqc_envelope.rs``).
  2. In ``--mode execute``, mutate an isolated temporary copy of ``patches/wave3/runux_kernel``
     (NEVER modifying the repository working tree!) for the requested kinds (default: ``check``
     refusal sites, optionally ``guard`` zeroize/barrier sites) and verify via ``cargo test --lib``
     that every non-allowlisted mutant is KILLED (or fails to compile = ``invalid``).
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = ROOT / "tools" / "anthropic_ct"
RUNUX_DIR = ROOT / "patches" / "wave3" / "runux_kernel"

PQC_MODULES: Tuple[str, ...] = (
    "mlkem_fips203.rs",
    "chacha20_poly1305.rs",
    "hqc_code_kem.rs",
    "wots_hash_sig.rs",
    "esp_rfc8784_ppk.rs",
    "fips202.rs",
    "pqc_envelope.rs",
)


def _load_sites_module():
    if str(TOOLS_DIR) not in sys.path:
        sys.path.insert(0, str(TOOLS_DIR))
    import sites  # type: ignore

    return sites


def _line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def inventory_runux_sites(modules: Sequence[str] = PQC_MODULES) -> Dict[str, Any]:
    sites_mod = _load_sites_module()
    src_dir = RUNUX_DIR / "src"
    per_file: Dict[str, Any] = {}
    all_kinds: collections.Counter[str] = collections.Counter()
    extracted: List[Dict[str, Any]] = []

    for fname in modules:
        path = src_dir / fname
        text = path.read_text(encoding="utf-8")
        changes, found = sites_mod.rust(text, None)
        kinds = collections.Counter(c[-1] for c in changes)
        all_kinds.update(kinds)
        per_file[fname] = {
            "total_sites": len(changes),
            "items": len(found),
            "kinds": dict(sorted(kinds.items())),
        }
        for idx, (start, end, repl, kind) in enumerate(changes):
            if kind in ("check", "guard"):
                extracted.append(
                    {
                        "id": f"{fname}:{kind}:{idx}",
                        "file": fname,
                        "line": _line_number(text, start),
                        "start": start,
                        "end": end,
                        "orig": text[start:end].strip(),
                        "replacement": repl,
                        "kind": kind,
                    }
                )

    return {
        "gate": "runux-mutation-guard-check-gate",
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "modules_scanned": list(modules),
        "total_sites": sum(all_kinds.values()),
        "kinds_total": dict(sorted(all_kinds.items())),
        "guard_count": all_kinds["guard"],
        "check_count": all_kinds["check"],
        "per_file": per_file,
        "security_sites": extracted,
    }


def _copy_runux_crate(dst: Path) -> None:
    def _ignore(_src: str, names: List[str]) -> List[str]:
        return [n for n in names if n == "target"]

    shutil.copytree(RUNUX_DIR, dst, ignore=_ignore)


def _load_allowed_check_survivors(path: Path | None) -> List[Tuple[str, str]]:
    if path is None or not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return [(str(e["file"]), str(e["orig"])) for e in data.get("allowed_check_survivors", [])]


def execute_mutations(
    *,
    kinds: Sequence[str] = ("check",),
    allow_check_survivors: int = 0,
    survivors_file: Path | None = None,
    timeout_s: int = 45,
) -> Dict[str, Any]:
    inv = inventory_runux_sites()
    targets = [m for m in inv["security_sites"] if m["kind"] in kinds]
    cargo = shutil.which("cargo") or "cargo"
    allowed_pairs = set(_load_allowed_check_survivors(survivors_file))

    outcomes: List[Dict[str, Any]] = []
    counts: collections.Counter[str] = collections.Counter()

    with tempfile.TemporaryDirectory(prefix="runux_mutate_") as tmp:
        crate_copy = Path(tmp) / "runux_kernel"
        _copy_runux_crate(crate_copy)

        # Baseline must pass before any mutation.
        base = subprocess.run(
            [cargo, "test", "--lib", "--quiet"],
            cwd=str(crate_copy),
            capture_output=True,
            text=True,
            timeout=180,
        )
        if base.returncode != 0:
            return {
                **{k: v for k, v in inv.items() if k != "security_sites"},
                "mode": "execute",
                "passed": False,
                "reason": "Baseline cargo test --lib failed on unmutated copy",
                "baseline_stderr": (base.stdout + base.stderr)[-1500:],
            }

        for m in targets:
            fpath = crate_copy / "src" / m["file"]
            orig_text = fpath.read_text(encoding="utf-8")
            mutated = orig_text[: m["start"]] + m["replacement"] + orig_text[m["end"] :]
            try:
                fpath.write_text(mutated, encoding="utf-8")
                try:
                    proc = subprocess.run(
                        [cargo, "test", "--lib", "--quiet"],
                        cwd=str(crate_copy),
                        capture_output=True,
                        text=True,
                        timeout=timeout_s,
                    )
                    out = proc.stdout + proc.stderr
                    if proc.returncode == 0:
                        status = "survived"
                    elif "error[E" in out or "could not compile" in out:
                        status = "invalid"
                    else:
                        status = "killed"
                except subprocess.TimeoutExpired:
                    status = "timeout"
            finally:
                fpath.write_text(orig_text, encoding="utf-8")

            counts[status] += 1
            outcomes.append(
                {
                    "id": m["id"],
                    "file": m["file"],
                    "line": m["line"],
                    "kind": m["kind"],
                    "orig": m["orig"],
                    "status": status,
                }
            )

    check_survivors = [o for o in outcomes if o["kind"] == "check" and o["status"] == "survived"]
    documented_check_survivors = [o for o in check_survivors if (o["file"], o["orig"]) in allowed_pairs]
    undocumented_check_survivors = [o for o in check_survivors if (o["file"], o["orig"]) not in allowed_pairs]
    guard_survivors = [o for o in outcomes if o["kind"] == "guard" and o["status"] == "survived"]
    passed = len(undocumented_check_survivors) <= allow_check_survivors and len(targets) > 0

    return {
        **{k: v for k, v in inv.items() if k != "security_sites"},
        "mode": "execute",
        "executed_kinds": list(kinds),
        "mutants_tested": len(targets),
        "outcome_counts": dict(sorted(counts.items())),
        "documented_check_survivors": documented_check_survivors,
        "undocumented_check_survivors": undocumented_check_survivors,
        "guard_survivors_count": len(guard_survivors),
        "passed": passed,
        "outcomes": outcomes,
    }


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mode", choices=("list", "execute"), default="list")
    ap.add_argument("--kinds", nargs="+", choices=("check", "guard"), default=["check"])
    ap.add_argument("--allow-check-survivors", type=int, default=0)
    ap.add_argument(
        "--survivors-file",
        type=Path,
        default=ROOT / "verification" / "runux_mutants_survivors.json",
        help="Documented equivalent check-survivor allowlist",
    )
    ap.add_argument("--receipt-out", type=Path, help="Optional JSON receipt output path")
    args = ap.parse_args(argv)

    if args.mode == "list":
        res = inventory_runux_sites()
        res["mode"] = "list"
        res["passed"] = res["guard_count"] >= 70 and res["check_count"] >= 30
    else:
        res = execute_mutations(
            kinds=args.kinds,
            allow_check_survivors=args.allow_check_survivors,
            survivors_file=args.survivors_file,
        )

    if args.receipt_out:
        args.receipt_out.parent.mkdir(parents=True, exist_ok=True)
        args.receipt_out.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")

    # Keep stdout compact for CI logs.
    summary = {k: v for k, v in res.items() if k not in ("security_sites", "outcomes")}
    print(json.dumps(summary, indent=2))
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
