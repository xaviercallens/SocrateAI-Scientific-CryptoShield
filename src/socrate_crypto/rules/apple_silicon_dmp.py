"""Modular rule family (Phase 5C): Apple Silicon GoFetch DMP Advisory for ML-KEM Deployments.

Motivated by GoFetch (2024) and Symbolic Software's Dec 23, 2026 audit (`000003/bench/dmp`) showing
that Apple M1/M2/M3 Data Memory-Dependent Prefetchers (DMP) can leak ML-KEM-768 decrypted message
buffers even when Apple's Data-Independent Timing (DIT) mode is enabled.

Fires ONLY when a single deployment manifest/config explicitly pairs an Apple Silicon / macOS ARM64
target with ML-KEM / Kyber usage and contains no explicit DMP mitigation/blinding note. Stays
100% silent on Linux x86-64 / server deployments.
"""

from __future__ import annotations

import re
from typing import Callable, Dict, Sequence, Tuple

APPLE_SILICON_DMP_RULE_ID = "pqc-mlkem-apple-silicon-dmp-advisory"

APPLE_SILICON_DMP_WORKSTREAMS: Dict[str, Tuple[str, str, str]] = {
    APPLE_SILICON_DMP_RULE_ID: (
        "B1",
        "P2",
        (
            "When deploying ML-KEM on Apple Silicon (M1/M2/M3/M4 macOS arm64), note that GoFetch DMP "
            "persists even under DIT; pair with audited OpenSSL 3.5+ / BoringSSL / Apple CryptoKit "
            "hardened against DMP and avoid exposing long-lived shared-process ML-KEM decapsulation keys."
        ),
    ),
}

_APPLE_SILICON_RE = re.compile(
    r"\b(?:apple[_-]?silicon|aarch64-apple-darwin|darwin[-_/]arm64|macos-(?:14|15|arm64)|apple[-_ ]m[1234])\b",
    re.IGNORECASE,
)
_MLKEM_USAGE_RE = re.compile(
    r"\b(?:ml[-_]?kem(?:512|768|1024)?|x25519mlkem768|secp384r1mlkem1024|kyber(?:512|768|1024)?)\b",
    re.IGNORECASE,
)
_DMP_MITIGATION_RE = re.compile(r"\b(?:dmp[_-]?mitigat|gofetch|cryptokit|dmp[_-]?blind)\b", re.IGNORECASE)
_CONFIG_EXTS = frozenset({".yml", ".yaml", ".toml", ".conf", ".json", ".env", ".ini", ".cfg"})
_COMMENT_PREFIX_RE = re.compile(r"^\s*(?:#|//|/\*|\*|--|<!--)")


def scan_apple_silicon_dmp_advisory(
    rel: str,
    name_lower: str,
    suffix_lower: str,
    active_lines: Sequence[Tuple[int, str]],
    emit: Callable[..., None],
) -> None:
    """Emit a targeted MEDIUM advisory when a config explicitly pairs Apple Silicon ARM64 with ML-KEM."""
    if suffix_lower not in _CONFIG_EXTS and not name_lower.startswith("dockerfile"):
        return

    apple_line: int | None = None
    mlkem_line: int | None = None
    mlkem_tok = ""
    has_mitigation = False

    for ln, raw_line in active_lines:
        if _DMP_MITIGATION_RE.search(raw_line):
            has_mitigation = True
        if _COMMENT_PREFIX_RE.match(raw_line):
            continue
        if apple_line is None and _APPLE_SILICON_RE.search(raw_line):
            apple_line = ln
        if mlkem_line is None:
            m = _MLKEM_USAGE_RE.search(raw_line)
            if m:
                mlkem_line = ln
                mlkem_tok = m.group(0)

    if apple_line is not None and mlkem_line is not None and not has_mitigation:
        emit(
            rule_id=APPLE_SILICON_DMP_RULE_ID,
            severity="MEDIUM",
            standard="GoFetch DMP / Symbolic Software Dec 2026 Audit / FIPS 203",
            location=f"{rel}:{mlkem_line}",
            summary=(
                f"Apple Silicon (macOS arm64) target paired with ML-KEM (`{mlkem_tok}`) without an explicit "
                "GoFetch DMP mitigation or Apple CryptoKit/audited-provider note."
            ),
            remediation=APPLE_SILICON_DMP_WORKSTREAMS[APPLE_SILICON_DMP_RULE_ID][2],
            matched_token=mlkem_tok,
        )
