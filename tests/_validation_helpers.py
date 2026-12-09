"""Shared helpers for the independent-validation tests (tests/test_validation_math_*.py).

Written from scratch: nothing here imports the code under test.
"""

from __future__ import annotations

import random
import re
import shutil
import subprocess
from typing import Dict, Optional


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Deterministically seeded Miller-Rabin test."""
    if n < 2:
        return False
    for sp in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % sp == 0:
            return n == sp
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    rng = random.Random(12345)
    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def openssl_explicit_params(name: str) -> Optional[Dict[str, object]]:
    """Parse `openssl ecparam -param_enc explicit -text` (None if openssl or the curve is absent)."""
    if shutil.which("openssl") is None:
        return None
    proc = subprocess.run(
        ["openssl", "ecparam", "-name", name, "-param_enc", "explicit", "-text", "-noout"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    fields: Dict[str, str] = {}
    cur: Optional[str] = None
    for raw in proc.stdout.splitlines():
        line = raw.strip()
        m = re.match(r"^(Prime|A|B|Order|Seed|Polynomial):\s*(.*)$", line)
        mc = re.match(r"^Cofactor:\s+(\d+)", line)
        if mc:
            fields["Cofactor"] = mc.group(1)
            cur = None
            continue
        if m:
            cur = m.group(1)
            fields[cur] = m.group(2).strip()
        elif cur and re.match(r"^[0-9a-f:]+$", line):
            fields[cur] += line
        else:
            cur = None

    def to_int(v: str) -> int:
        if "(" in v:
            return int(v.split("(")[0].strip())
        return int(v.replace(":", "").replace(" ", ""), 16) if v else 0

    out: Dict[str, object] = {k: to_int(v) for k, v in fields.items() if k not in ("Cofactor", "Seed")}
    out["Cofactor"] = int(fields["Cofactor"]) if "Cofactor" in fields else None
    out["seed_hex"] = fields.get("Seed", "").replace(":", "")
    return out
