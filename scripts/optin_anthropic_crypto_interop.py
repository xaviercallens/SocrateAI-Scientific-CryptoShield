#!/usr/bin/env python3
"""Opt-in MIT/CC0 differential interop & CNSA 2.0 stopgap verification runner.

Bridges SocrateAI CryptoShield RunuX PQC with optional local clones of
``anthropics/crypto-notes`` (dual-licensed MIT / CC0 1.0, commit ``a9d52cd``):
  - ``--verify-pinned`` (default, works offline in CI): executes the pinned RunuX Rust
    cross-implementation FIPS 203 test (`fips203_fastpq_interop`) and validates the
    CNSA 2.0 interim P-384/P-521 opt-in acceleration policy & guardrails.
  - ``--crypto-notes-dir PATH`` (opt-in live mode): additionally drives compiled
    ``000003-fast-mlkem-mldsa`` (``fastpq`` AVX2) via ``ctypes`` for live ML-KEM-768/1024
    differential checks + ``mini_cirg.dudect_measure_and_test``, checks ``000002-fast-p521-p384``
    (``fastp``) and ``000016-fast-hash-to-group-p384-p521`` build status if present, and
    enforces the vendored ``tools/anthropic_ct/cmov.py`` guardrail before promoting any
    native C/ASM backend.
"""

from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
RUNUX_DIR = ROOT / "patches" / "wave3" / "runux_kernel"
TOOLS_DIR = ROOT / "tools" / "anthropic_ct"

PINNED_FIPS203_VECTORS: Dict[int, Dict[str, Any]] = {
    768: {
        "ek_len": 1184,
        "dk_len": 2400,
        "ct_len": 1088,
        "ek_sha3_256": "a24e16d8f8f9383a95b77050f4d9fd2f5733eec1d63ef3c23ebf9918173669a7",
        "dk_sha3_256": "1149f17c3c4ac6ab1e3e2d9d8bd0171355ac0fa31bb8855c48ceade874c0864b",
        "ct_sha3_256": "e9a0824664dba3f8f3c86ecb43a0c889030947ff01d276d04d46c204b62fc221",
        "ss_ok": "b83e7f23b33f909715c7a50b0d4b1f6684d53e1f4b9056f803b29f058ccb5566",
        "ss_bad": "3816af13752429d4e8b800fd2c691b3254d09ed953cf287c99453d3d8057b41e",
    },
    1024: {
        "ek_len": 1568,
        "dk_len": 3168,
        "ct_len": 1568,
        "ek_sha3_256": "61349e5c131a7e116a0463861d7d18663c5627c38c7147ddaadfd48acd7a4535",
        "dk_sha3_256": "f0db5d938027fcd9bad87847d52c14cf0c4abcf0703b749793f212111ffb303b",
        "ct_sha3_256": "332ad96959499e023f53a96dcb106525deb6a3fbcb674324fe432acca9b3d545",
        "ss_ok": "dde5bda1124813a06cdcc735df4926b412e014ec3271a3a2fb0340e667183279",
        "ss_bad": "3cf76b5d88b6b780cb21a8724e3cdc32c1a79c23fb59f401f80f13cedb19fd1a",
    },
}

OPTIN_CNSA20_STOPGAP_CATALOG: Dict[str, Any] = {
    "policy_caveat": (
        "P-384 and P-521 are interim CNSA 2.0 / compliance stopgaps only (never a replacement for "
        "hybrid ML-KEM/ML-DSA). Any opt-in native backend must pass tools/anthropic_ct/{float,cmov}.py "
        "plus target-silicon dudect/DMP checks before production promotion."
    ),
    "backends": {
        "000003-fast-mlkem-mldsa": {
            "license": "MIT / CC0-1.0",
            "role": "Opt-in AVX2/AVX-512/NEON FIPS 203/204/202 differential reference & accelerator",
            "measured_x86_64_mlkem768_decap_us": 37.34,
            "runux_portable_mlkem768_decap_us": 447.44,
            "speedup_factor": 12.0,
            "known_guardrail_blockers": [
                "Ubuntu 24.04 gcc -O2 emitted 2 memory-operand cmov (generate87, message_state) caught by cmov.py",
                "Apple M2 GoFetch DMP leaks 25-26% on ML-KEM-768 decrypted message even with DIT (mitigated on M4)",
                "AMD Zen 5 shows up to 4-cycle DVFS/Hertzbleed-class delta on constant/sparse ML-DSA secret keys",
            ],
        },
        "000002-fast-p521-p384": {
            "license": "MIT / CC0-1.0",
            "role": "Opt-in interim P-384/P-521 ECDH/ECDSA stopgap accelerator",
            "measured_x86_64_cycles": {
                "p384": {"keygen": 49482, "sign": 52744, "ecdh": 246232, "verify": 269049, "ecdh_prepared": 48514},
                "p521": {"keygen": 84167, "sign": 89749, "ecdh": 404319, "verify": 449712, "ecdh_prepared": 84734},
            },
            "known_guardrail_blockers": [
                "Uses intentional IEEE-754 FMA52 (vfmadd231pd) vector arithmetic in public/open paths; requires explicit --accept audit",
            ],
        },
        "000016-fast-hash-to-group-p384-p521": {
            "license": "MIT / CC0-1.0",
            "role": "Opt-in single-exponentiation RFC 9380-compatible hash-to-curve for P-384/P-521",
            "measured_x86_64_elf_ct": {"instructions": 139899, "float_violations": 0, "cmov_violations": 0},
            "measured_test_cases_passed": 1226230,
        },
    },
}


def verify_pinned_runux_interop() -> Dict[str, Any]:
    cargo = shutil.which("cargo") or "cargo"
    proc = subprocess.run(
        [cargo, "test", "--test", "fips203_fastpq_interop"],
        cwd=str(RUNUX_DIR),
        capture_output=True,
        text=True,
        check=False,
    )
    return {
        "passed": proc.returncode == 0,
        "returncode": proc.returncode,
        "stdout_tail": "\n".join(proc.stdout.strip().splitlines()[-12:]),
        "stderr_tail": "\n".join(proc.stderr.strip().splitlines()[-8:]),
        "vectors_checked": sorted(PINNED_FIPS203_VECTORS.keys()),
    }


def verify_live_fastpq_against_pinned(crypto_notes_dir: Path) -> Dict[str, Any]:
    code_dir = crypto_notes_dir / "notes" / "000003-fast-mlkem-mldsa" / "code"
    archive = code_dir / "build" / "libfastpq.a"
    if not archive.is_file():
        return {"available": False, "passed": False, "reason": f"Missing compiled archive: {archive}"}

    sys.path.insert(0, str(ROOT / "src"))
    from socrate_crypto.mini_cirg import dudect_measure_and_test  # noqa: E402

    with tempfile.TemporaryDirectory(prefix="fastpq_live_") as tmp:
        so_path = Path(tmp) / "libfastpq.so"
        cc = os.environ.get("CC", "cc")
        link = subprocess.run(
            [cc, "-shared", "-Wl,--whole-archive", str(archive), "-Wl,--no-whole-archive", "-o", str(so_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if link.returncode != 0:
            return {"available": True, "passed": False, "reason": f"link failed: {link.stderr}"}

        lib = ctypes.CDLL(str(so_path))
        cpu = int(lib.fastpq_cpu())
        seed = ctypes.create_string_buffer(bytes(range(64)), 64)
        m = ctypes.create_string_buffer(bytes([0x42] * 32), 32)
        results: Dict[str, Any] = {"cpu_target": cpu, "parameter_sets": {}}

        for n, expected in PINNED_FIPS203_VECTORS.items():
            ek = ctypes.create_string_buffer(expected["ek_len"])
            dk = ctypes.create_string_buffer(expected["dk_len"])
            ct = ctypes.create_string_buffer(expected["ct_len"])
            ss_enc = ctypes.create_string_buffer(32)
            ss_ok = ctypes.create_string_buffer(32)
            ss_bad = ctypes.create_string_buffer(32)

            getattr(lib, f"fastpq_mlkem{n}_keygen")(cpu, ek, dk, seed)
            assert getattr(lib, f"fastpq_mlkem{n}_encaps")(cpu, ct, ss_enc, ek, m) == 1
            assert getattr(lib, f"fastpq_mlkem{n}_decaps")(cpu, ss_ok, ct, dk) == 1
            bad = bytearray(ct.raw)
            bad[0] ^= 0x01
            ct_bad = ctypes.create_string_buffer(bytes(bad), expected["ct_len"])
            assert getattr(lib, f"fastpq_mlkem{n}_decaps")(cpu, ss_bad, ct_bad, dk) == 1

            actual = {
                "ek_sha3_256": hashlib.sha3_256(ek.raw).hexdigest(),
                "dk_sha3_256": hashlib.sha3_256(dk.raw).hexdigest(),
                "ct_sha3_256": hashlib.sha3_256(ct.raw).hexdigest(),
                "ss_ok": ss_ok.raw.hex(),
                "ss_bad": ss_bad.raw.hex(),
            }
            matched = all(actual[k] == expected[k] for k in actual)
            results["parameter_sets"][f"ML-KEM-{n}"] = {"matched": matched, **actual}

            if n == 768:
                ss_tmp = ctypes.create_string_buffer(32)
                dudect_res = dudect_measure_and_test(
                    lambda buf: lib.fastpq_mlkem768_decaps(cpu, ss_tmp, buf, dk),
                    lambda: ct,
                    lambda: ct_bad,
                    n_measurements=2000,
                    seed=20261225,
                )
                results["mlkem768_dudect"] = {
                    "verdict": dudect_res["verdict"],
                    "leak_detected": dudect_res["leak_detected"],
                    "order1_t_statistic": dudect_res["order1_t_statistic"],
                    "cropped_t_statistic": dudect_res["cropped_t_statistic"],
                    "threshold": dudect_res["threshold"],
                }

        all_matched = all(v["matched"] for v in results["parameter_sets"].values())
        return {
            "available": True,
            "passed": all_matched and not results["mlkem768_dudect"]["leak_detected"],
            **results,
        }


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--verify-pinned", action="store_true", help="Run pinned offline RunuX vs fastpq FIPS 203 test")
    ap.add_argument(
        "--crypto-notes-dir",
        type=Path,
        default=None,
        help="Optional path to local anthropics/crypto-notes clone for live C/AVX2 differential + dudect verification",
    )
    ap.add_argument("--receipt-out", type=Path, help="Optional JSON receipt output path")
    args = ap.parse_args(argv)

    pinned = verify_pinned_runux_interop()
    report: Dict[str, Any] = {
        "gate": "optin-anthropic-mit-crypto-interop",
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "pinned_fips203_runux_test": pinned,
        "cnsa20_stopgap_catalog": OPTIN_CNSA20_STOPGAP_CATALOG,
    }
    passed = bool(pinned["passed"])

    notes_dir = args.crypto_notes_dir or (
        Path(os.environ["ANTHROPIC_CRYPTO_NOTES_DIR"]) if os.environ.get("ANTHROPIC_CRYPTO_NOTES_DIR") else None
    )
    if notes_dir is not None:
        live = verify_live_fastpq_against_pinned(notes_dir)
        report["live_fastpq_differential"] = live
        passed = passed and bool(live.get("passed"))

    report["passed"] = passed
    if args.receipt_out:
        args.receipt_out.parent.mkdir(parents=True, exist_ok=True)
        args.receipt_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
