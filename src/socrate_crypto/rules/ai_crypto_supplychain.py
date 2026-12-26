"""Modular rule family (Phase 5B): AI-Generated / Unverified Cryptographic Supply-Chain Guard.

Motivated by Symbolic Software's Dec 23, 2026 audit of `anthropics/crypto-notes` (Verification
Facade): flags dependency manifests that import experimental or AI-generated cryptographic crates
or research dumps lacking independent FIPS 140-3 / ACVP / hardware side-channel validation, while
staying strictly silent on audited production libraries (OpenSSL, BoringSSL, AWS-LC, liboqs,
RustCrypto `ml-kem`, `ring`, `rustls`, `cryptography`, `libsodium`, `wolfssl`, `botan`).
"""

from __future__ import annotations

import re
from typing import Callable, Dict, Sequence, Tuple

AI_CRYPTO_SUPPLYCHAIN_RULE_ID = "supplychain-unverified-ai-crypto-dep"

AI_CRYPTO_SUPPLYCHAIN_WORKSTREAMS: Dict[str, Tuple[str, str, str]] = {
    AI_CRYPTO_SUPPLYCHAIN_RULE_ID: (
        "B4",
        "P1",
        (
            "Replace unverified AI-generated or research-dump cryptographic dependencies with audited "
            "production libraries (OpenSSL 3.5+, BoringSSL, AWS-LC, liboqs, or RustCrypto `ml-kem` + "
            "`aes-gcm-siv`) and verify target-CPU constant-time properties empirically."
        ),
    ),
}

_MANIFEST_FILENAMES = frozenset({
    "cargo.toml",
    "pyproject.toml",
    "package.json",
    "go.mod",
    "cmakelists.txt",
    "makefile",
    "pipfile",
    "poetry.lock",
    "build.gradle",
    "build.gradle.kts",
    "pom.xml",
})

_MANIFEST_EXTS = frozenset({".toml", ".json", ".txt", ".mod", ".cmake", ".gradle", ".xml", ".yml", ".yaml"})

_UNVERIFIED_AI_CRYPTO_DEP_RE = re.compile(
    r"(?:anthropics/crypto-notes|crypto-notes/notes/00\d{4}|"
    r"\b(?:fastpq|shannonkem|sylvanite[_-]oprf|faest[_-]prime|ekem[_-]000028|"
    r"unverified[_-]pqc[_-]lean|ai[_-]generated[_-]crypto|llm[_-]crypto[_-]dump)\b)",
    re.IGNORECASE,
)

# Never flag comments, markdown prose, or CryptoShield's own doc/test references.
_COMMENT_OR_PROSE_PREFIX_RE = re.compile(r"^\s*(?:#|//|/\*|\*|--|<!--)")


def _is_manifest_file(name_lower: str, suffix_lower: str) -> bool:
    if name_lower in _MANIFEST_FILENAMES:
        return True
    if name_lower.startswith("requirements") and suffix_lower == ".txt":
        return True
    if name_lower.startswith("dockerfile"):
        return True
    return False


def scan_ai_crypto_supplychain(
    rel: str,
    name_lower: str,
    suffix_lower: str,
    active_lines: Sequence[Tuple[int, str]],
    emit: Callable[..., None],
) -> None:
    """Flag unverified AI-generated or research-dump crypto dependencies in build manifests."""
    if not _is_manifest_file(name_lower, suffix_lower):
        return
    for ln, raw_line in active_lines:
        if _COMMENT_OR_PROSE_PREFIX_RE.match(raw_line):
            continue
        m = _UNVERIFIED_AI_CRYPTO_DEP_RE.search(raw_line)
        if not m:
            continue
        emit(
            rule_id=AI_CRYPTO_SUPPLYCHAIN_RULE_ID,
            severity="HIGH",
            standard="CWE-327 / Symbolic Software Dec 2026 Audit / FIPS 140-3",
            location=f"{rel}:{ln}",
            summary=(
                f"Unverified experimental/AI-generated cryptographic dependency `{m.group(0)}` referenced "
                "in build manifest (a 'proved in Lean' badge does not guarantee hardware CT or FIPS validation)."
            ),
            remediation=AI_CRYPTO_SUPPLYCHAIN_WORKSTREAMS[AI_CRYPTO_SUPPLYCHAIN_RULE_ID][2],
            matched_token=m.group(0),
        )
