"""User Return-of-Experience (REX) Feedback Collector, Zero-PII Validator & Hourly Loop Triage Engine.

Enables open-source adopters and enterprise operators to submit structured operational
feedback (false positives, deployment friction, compatibility breaks, latency regressions,
missing stack templates, detection gaps, or doc clarity) with strict zero-PII/secret
scrubbing, deterministic priority triage, and SHA-256 sealed backlog persistence for
SocrateAI CryptoShield's hourly continuous-improvement loop.

Epistemic Tier: Every user REX submission is strictly tagged `COMMUNITY_TELEMETRY`
and kept separate from `VERIFIED_MATH`, `PEER_REVIEWED`, and `OFFICIAL_POLICY`.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from .threat_feed import read_regular_file_bounded, strict_json_loads

REX_SCHEMA_VERSION = "1.0.0"
REX_EPISTEMIC_TAG = "COMMUNITY_TELEMETRY"
DEFAULT_REX_BACKLOG_PATH = Path("reports/user_rex_backlog.json")
MAX_BACKLOG_ITEMS = 200
MAX_BACKLOG_BYTES = 2 * 1024 * 1024  # 2 MiB hard read cap

ALLOWED_REX_CATEGORIES: Tuple[str, ...] = (
    "FALSE_POSITIVE",
    "DEPLOYMENT_FRICTION",
    "COMPATIBILITY_BREAK",
    "LATENCY_REGRESSION",
    "MISSING_STACK_TEMPLATE",
    "DETECTION_GAP",
    "DOC_CLARITY",
)

ALLOWED_REX_SEVERITIES: Tuple[str, ...] = (
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
)

ALLOWED_REX_STATUSES: Tuple[str, ...] = (
    "OPEN",
    "IN_PROGRESS",
    "RESOLVED",
    "WONT_FIX",
)

ALLOWED_CADENCES: FrozenSet[str] = frozenset({
    "HOURLY_CONTINUOUS_IMPROVEMENT_LOOP",
})

_ALLOWED_ROOT_KEYS: FrozenSet[str] = frozenset({
    "schema_version",
    "epistemic_tag",
    "cadence",
    "updated_utc",
    "items",
    "integrity_sha256",
})

_ALLOWED_ITEM_KEYS: FrozenSet[str] = frozenset({
    "rex_id",
    "epistemic_tag",
    "category",
    "severity",
    "status",
    "title",
    "summary",
    "environment",
    "target_workstream",
    "reports_count",
    "priority_score",
    "created_utc",
    "updated_utc",
    "resolved_in_tag",
    "resolution_note",
})

_SEVERITY_WEIGHT: Dict[str, int] = {
    "CRITICAL": 40,
    "HIGH": 30,
    "MEDIUM": 18,
    "LOW": 8,
}

_CATEGORY_WEIGHT: Dict[str, int] = {
    "FALSE_POSITIVE": 20,
    "DEPLOYMENT_FRICTION": 20,
    "COMPATIBILITY_BREAK": 18,
    "DETECTION_GAP": 18,
    "LATENCY_REGRESSION": 15,
    "MISSING_STACK_TEMPLATE": 12,
    "DOC_CLARITY": 8,
}

# Strict Zero-PII & Secret-Leak rejection patterns (fail-closed, hardened Loop 1 H3)
_PII_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE)),
    ("headerless_b64_key", re.compile(r"(?<![A-Za-z0-9+/_-])(?:LS0tLS1CRUdJTi|MII[A-Za-z0-9+/_-]{3})[A-Za-z0-9+/_-]{24,}={0,2}")),
    ("ssh_key_blob", re.compile(r"\b(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp(?:256|384|521))\s+[A-Za-z0-9+/=]{16,}", re.IGNORECASE)),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ipv4_address", re.compile(r"(?<![0-9.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![0-9.])")),
    ("host_home_path", re.compile(r"(?:/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)", re.IGNORECASE)),
    (
        "api_or_bearer_token",
        re.compile(
            r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9]{20,}|bearer\s+[A-Za-z0-9._+/=-]{16,})(?![A-Za-z0-9._+/=-])",
            re.IGNORECASE,
        ),
    ),
    ("raw_hex_secret_64", re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64,}(?![0-9A-Fa-f])")),
)

_IPV6_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:\[)?([0-9A-Fa-f:.]{2,45})(?:\])?(?![0-9A-Fa-f:])")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_REX_ID_RE = re.compile(r"^REX-\d{3,6}$")
_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def reject_symlink_components(path: Path) -> None:
    """Walk `path` and every ancestor directory, refusing any symlink component fail-closed (M2)."""
    for candidate in (path, *path.parents):
        if candidate.is_symlink():
            raise ValueError(f"Refusing symlink path or symlinked ancestor directory: {path.name}")


def _validate_iso_utc(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not _ISO_UTC_RE.match(value):
        raise ValueError(f"{field_name} must be a valid ISO-8601 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)")
    try:
        dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(f"{field_name} has out-of-range calendar fields") from exc
    return value


def validate_rex_text_zero_pii(value: Any, field_name: str, max_len: int) -> str:
    """Validate and sanitize a single REX text field, rejecting PII, secrets, host paths, and control chars."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must be non-empty")
    if len(cleaned) > max_len:
        raise ValueError(f"{field_name} exceeds maximum length of {max_len} characters")
    if _CONTROL_CHAR_RE.search(cleaned):
        raise ValueError(f"{field_name} contains disallowed control characters")
    for label, rx in _PII_SECRET_PATTERNS:
        if rx.search(cleaned):
            raise ValueError(
                f"{field_name} rejected fail-closed by Zero-PII/Secret hygiene gate ({label}); "
                "strip emails, IPs, host paths, and secrets before submitting REX."
            )
    for m in _IPV6_CANDIDATE_RE.finditer(cleaned):
        cand = m.group(1).strip(".")
        # Trim single adjacent punctuation ':' while preserving genuine '::' compression
        if cand.startswith(":") and not cand.startswith("::"):
            cand = cand[1:]
        if cand.endswith(":") and not cand.endswith("::"):
            cand = cand[:-1]
        cand = cand.strip(".")
        if cand.count(":") < 2:
            continue
        try:
            if ipaddress.ip_address(cand).version == 6:
                raise ValueError(
                    f"{field_name} rejected fail-closed by Zero-PII/Secret hygiene gate (ipv6_address); "
                    "strip emails, IPs, host paths, and secrets before submitting REX."
                )
        except ValueError as exc:
            if "Zero-PII/Secret hygiene gate" in str(exc):
                raise
    return cleaned


def compute_rex_priority_score(category: str, severity: str, reports_count: int = 1) -> int:
    """Deterministically rank REX items on a 0..100 priority scale (severity + leverage + report frequency)."""
    sev_w = _SEVERITY_WEIGHT.get(severity, 8)
    cat_w = _CATEGORY_WEIGHT.get(category, 8)
    freq_bonus = min(30, max(0, int(reports_count) - 1) * 5)
    return min(100, sev_w + cat_w + freq_bonus)


def _canonical_backlog_sha256(payload: Dict[str, Any]) -> str:
    body = {k: v for k, v in payload.items() if k != "integrity_sha256"}
    blob = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def build_default_rex_backlog() -> Dict[str, Any]:
    """Build the canonical seeded operational Return-of-Experience backlog (Waves B1-B4 & v2.0.0 learnings)."""
    seed_iso = "2026-12-09T16:55:00Z"
    items: List[Dict[str, Any]] = [
        {
            "rex_id": "REX-001",
            "epistemic_tag": REX_EPISTEMIC_TAG,
            "category": "DEPLOYMENT_FRICTION",
            "severity": "HIGH",
            "status": "RESOLVED",
            "title": "Spot VM cold-boot healthz transient timeout during benchmark startup",
            "summary": "Live GCP e2-micro Spot VM healthz and metrics probes can transiently time out right after boot; add bounded retry with short backoff in live_attack_suite.fetch_json and benchmark_wave_spot_vm._fetch_metrics.",
            "environment": "GCP e2-micro Spot VM / Debian / systemd",
            "target_workstream": "B1-B6",
            "reports_count": 2,
            "priority_score": compute_rex_priority_score("DEPLOYMENT_FRICTION", "HIGH", 2),
            "created_utc": seed_iso,
            "updated_utc": seed_iso,
            "resolved_in_tag": "v2.3.0-rex-hourly-loop",
            "resolution_note": "Added bounded 3-attempt retry with short backoff on transient socket timeouts/resets in live_attack_suite.fetch_json and benchmark_wave_spot_vm._fetch_metrics while preserving strict HTTP no-redirect and 64 KiB fail-closed bounds.",
        },
        {
            "rex_id": "REX-002",
            "epistemic_tag": REX_EPISTEMIC_TAG,
            "category": "FALSE_POSITIVE",
            "severity": "HIGH",
            "status": "RESOLVED",
            "title": "Need audited .cryptoshieldignore and per-line inline suppression for CI adoption",
            "summary": "SME and OSS CI pipelines need an auditable way to suppress intentional legacy test fixtures without disabling the scanner or ever allowing private-key/secret rules to be suppressed.",
            "environment": "GitHub Actions / Docker / CLI audit-dir",
            "target_workstream": "B1-B4",
            "reports_count": 3,
            "priority_score": compute_rex_priority_score("FALSE_POSITIVE", "HIGH", 3),
            "created_utc": seed_iso,
            "updated_utc": seed_iso,
            "resolved_in_tag": "v2.3.0-rex-hourly-loop",
            "resolution_note": "Implemented audited .cryptoshieldignore (literal non-wildcard prefix required) and inline '# cryptoshield: ignore <rule_id> -- <reason>' with full suppressed_findings audit trail and strict non-suppressible enforcement on all secret/key-leak rules.",
        },
        {
            "rex_id": "REX-003",
            "epistemic_tag": REX_EPISTEMIC_TAG,
            "category": "COMPATIBILITY_BREAK",
            "severity": "HIGH",
            "status": "RESOLVED",
            "title": "Plan B Wave B5 secp256k1 custody zero-hardfork runbook and Safe/BIP-360 ergonomics",
            "summary": "Custody operators need turnkey Gnosis Safe / hardware-wallet migration checklists, BIP-360 P2MR / EIP-7702 readiness checks, and expanded secp256k1 custody templates under patches/industry_plan_b/b5_secp256k1_custody/.",
            "environment": "Bitcoin / Ethereum Custody / Hardware Signers",
            "target_workstream": "B5",
            "reports_count": 2,
            "priority_score": compute_rex_priority_score("COMPATIBILITY_BREAK", "HIGH", 2),
            "created_utc": seed_iso,
            "updated_utc": seed_iso,
            "resolved_in_tag": "v2.4.0-planb-wave-b5",
            "resolution_note": "Shipped Plan B Wave B5 templates under patches/industry_plan_b/b5_secp256k1_custody/ (BIP-360 P2MR checklist, Safe Commit-Reveal policy, offline dry-run sweep planner), added BIP-173/350/360 Bech32/Bech32m checksum validation + fail-closed Eth address checks + readiness_summary.",
        },
        {
            "rex_id": "REX-004",
            "epistemic_tag": REX_EPISTEMIC_TAG,
            "category": "MISSING_STACK_TEMPLATE",
            "severity": "HIGH",
            "status": "RESOLVED",
            "title": "PostgreSQL, Redis, and Kafka TLS 1.3 P-384 + RFC 10024 hybrid config templates",
            "summary": "Enterprise backend teams deploying Plan B beyond reverse proxies request drop-in TLS 1.3 P-384 hardened configs for PostgreSQL, Redis, and Kafka brokers.",
            "environment": "Linux / Kubernetes / Data-Tier Services",
            "target_workstream": "B1",
            "reports_count": 3,
            "priority_score": compute_rex_priority_score("MISSING_STACK_TEMPLATE", "HIGH", 3),
            "created_utc": seed_iso,
            "updated_utc": seed_iso,
            "resolved_in_tag": "v2.5.0-rex004-data-tier-tls13",
            "resolution_note": "Shipped drop-in TLS 1.3 P-384 + RFC 10024 hybrid templates for PostgreSQL, Redis/Valkey, and Apache Kafka under patches/industry_plan_b/b1_webpki_proxies/ (28 templates total), plus context-gated data-tier auditor rules, safe dry-run diffs, and Standard Matcher catalog links.",
        },
        {
            "rex_id": "REX-005",
            "epistemic_tag": REX_EPISTEMIC_TAG,
            "category": "DOC_CLARITY",
            "severity": "HIGH",
            "status": "RESOLVED",
            "title": "One-command socrate-crypto doctor environment preflight for first-time OSS adopters",
            "summary": "First-time open-source users want a single 'socrate-crypto doctor' command checking Python version, OpenSSL ML-KEM support, Docker, Rust, and local port availability with actionable remediation hints.",
            "environment": "Linux / macOS / WSL2 / Docker",
            "target_workstream": "B6",
            "reports_count": 2,
            "priority_score": compute_rex_priority_score("DOC_CLARITY", "HIGH", 2),
            "created_utc": seed_iso,
            "updated_utc": seed_iso,
            "resolved_in_tag": "v2.6.0-rex005-doctor-preflight",
            "resolution_note": "Shipped zero-dependency, read-only, zero-PII `socrate-crypto doctor` CLI preflight (src/socrate_crypto/doctor.py) and cached `GET /api/doctor` Shield GUI endpoint checking Python >=3.11, SSL TLS 1.3, OpenSSL ML-KEM/RFC 10024, Docker/Compose, Rust, local TCP/UDP ports, pinned ECDSA-P384 threat feed, Plan B kit/REX backlog, and optional Lean 4.",
        },
        {
            "rex_id": "REX-006",
            "epistemic_tag": REX_EPISTEMIC_TAG,
            "category": "MISSING_STACK_TEMPLATE",
            "severity": "HIGH",
            "status": "RESOLVED",
            "title": "Top OSS web and runtime TLS 1.3 P-384 templates (PHP, MySQL/MariaDB, MongoDB, RabbitMQ, Node.js, Gunicorn)",
            "summary": "User REX request: ship turnkey drop-in TLS 1.3 P-384 + RFC 10024 hybrid hardened configs and auditor rules for the most widely deployed SME/OSS stacks (PHP streams/cURL/FPM, MySQL/MariaDB, MongoDB, RabbitMQ, Node.js TLS, Python Gunicorn/Uvicorn).",
            "environment": "SME / OSS Web & Data-Tier Stacks",
            "target_workstream": "B1",
            "reports_count": 1,
            "priority_score": compute_rex_priority_score("MISSING_STACK_TEMPLATE", "HIGH", 1),
            "created_utc": seed_iso,
            "updated_utc": seed_iso,
            "resolved_in_tag": "v2.7.0-rex006-oss-stacks-tls13",
            "resolution_note": "Shipped 6 TLS 1.3 P-384 templates (PHP, MySQL/MariaDB, MongoDB, RabbitMQ, Node.js, Gunicorn/Uvicorn; 34 Plan B templates total, 0 B1 self-audit findings), expanded SCANNABLE_EXTENSIONS (.php/.mjs/.cjs), added oss-runtime-tls-weak auditor checks, Rule 12 dry-run diffs, and B1 Standard Matcher links.",
        },
    ]
    payload: Dict[str, Any] = {
        "schema_version": REX_SCHEMA_VERSION,
        "epistemic_tag": REX_EPISTEMIC_TAG,
        "cadence": "HOURLY_CONTINUOUS_IMPROVEMENT_LOOP",
        "updated_utc": seed_iso,
        "items": items,
    }
    payload["integrity_sha256"] = _canonical_backlog_sha256(payload)
    return payload


def verify_rex_backlog(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Fail-closed validation of a REX backlog dict (strict schema allowlist, SHA-256, types & zero-PII on every field)."""
    if not isinstance(payload, dict):
        raise ValueError("REX backlog must be a JSON object")
    extra_root = set(payload.keys()) - _ALLOWED_ROOT_KEYS
    if extra_root:
        raise ValueError(f"REX backlog contains disallowed root keys: {sorted(extra_root)}")
    if payload.get("schema_version") != REX_SCHEMA_VERSION:
        raise ValueError(f"Unsupported REX backlog schema_version: {payload.get('schema_version')!r}")
    if payload.get("epistemic_tag") != REX_EPISTEMIC_TAG:
        raise ValueError("REX backlog epistemic_tag must be COMMUNITY_TELEMETRY")
    if payload.get("cadence") not in ALLOWED_CADENCES:
        raise ValueError(f"Invalid REX backlog cadence: {payload.get('cadence')!r}")
    _validate_iso_utc(payload.get("updated_utc"), "updated_utc")

    expected_sha = _canonical_backlog_sha256(payload)
    provided_sha = payload.get("integrity_sha256")
    if not isinstance(provided_sha, str) or provided_sha != expected_sha:
        raise ValueError("REX backlog integrity_sha256 verification failed")

    items = payload.get("items")
    if not isinstance(items, list) or len(items) > MAX_BACKLOG_ITEMS:
        raise ValueError(f"REX backlog items must be a list of <= {MAX_BACKLOG_ITEMS} entries")

    seen_ids: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("Every REX item must be an object")
        extra_item = set(item.keys()) - _ALLOWED_ITEM_KEYS
        if extra_item:
            raise ValueError(f"REX item contains disallowed keys: {sorted(extra_item)}")
        missing_item = _ALLOWED_ITEM_KEYS - set(item.keys())
        if missing_item:
            raise ValueError(f"REX item missing required keys: {sorted(missing_item)}")

        rid = item["rex_id"]
        if not isinstance(rid, str) or not _REX_ID_RE.match(rid):
            raise ValueError(f"Invalid rex_id: {rid!r}")
        if rid in seen_ids:
            raise ValueError(f"Duplicate rex_id: {rid}")
        seen_ids.add(rid)
        if item["epistemic_tag"] != REX_EPISTEMIC_TAG:
            raise ValueError(f"Item {rid} epistemic_tag must be COMMUNITY_TELEMETRY")
        cat = item["category"]
        sev = item["severity"]
        status = item["status"]
        if not isinstance(cat, str) or cat not in ALLOWED_REX_CATEGORIES:
            raise ValueError(f"Item {rid} has invalid category: {cat!r}")
        if not isinstance(sev, str) or sev not in ALLOWED_REX_SEVERITIES:
            raise ValueError(f"Item {rid} has invalid severity: {sev!r}")
        if not isinstance(status, str) or status not in ALLOWED_REX_STATUSES:
            raise ValueError(f"Item {rid} has invalid status: {status!r}")

        validate_rex_text_zero_pii(item["title"], f"{rid}.title", 140)
        validate_rex_text_zero_pii(item["summary"], f"{rid}.summary", 600)
        validate_rex_text_zero_pii(item["environment"], f"{rid}.environment", 120)
        validate_rex_text_zero_pii(item["target_workstream"], f"{rid}.target_workstream", 32)
        _validate_iso_utc(item["created_utc"], f"{rid}.created_utc")
        _validate_iso_utc(item["updated_utc"], f"{rid}.updated_utc")

        rep_cnt = item["reports_count"]
        if isinstance(rep_cnt, bool) or not isinstance(rep_cnt, int) or not (1 <= rep_cnt <= 999):
            raise ValueError(f"Item {rid}.reports_count must be an integer in 1..999")
        prio = item["priority_score"]
        expected_prio = compute_rex_priority_score(cat, sev, rep_cnt)
        if isinstance(prio, bool) or not isinstance(prio, int) or prio != expected_prio:
            raise ValueError(f"Item {rid}.priority_score ({prio!r}) does not match deterministic score ({expected_prio})")

        res_tag = item["resolved_in_tag"]
        if not isinstance(res_tag, str):
            raise ValueError(f"{rid}.resolved_in_tag must be a string")
        if res_tag:
            validate_rex_text_zero_pii(res_tag, f"{rid}.resolved_in_tag", 64)

        res_note = item["resolution_note"]
        if not isinstance(res_note, str):
            raise ValueError(f"{rid}.resolution_note must be a string")
        if res_note:
            validate_rex_text_zero_pii(res_note, f"{rid}.resolution_note", 400)

    return payload


def load_rex_backlog(path: Optional[Path] = None) -> Dict[str, Any]:
    """Load and verify a REX backlog JSON file (bounded read + strict JSON + ancestor symlink guard)."""
    if path is None:
        return build_default_rex_backlog()
    reject_symlink_components(path)
    if not path.is_file():
        return build_default_rex_backlog()
    raw_bytes = read_regular_file_bounded(path, MAX_BACKLOG_BYTES)
    raw = strict_json_loads(raw_bytes.decode("utf-8"))
    return verify_rex_backlog(raw)


def save_rex_backlog(payload: Dict[str, Any], path: Path) -> Dict[str, Any]:
    """Re-seal SHA-256, validate fail-closed, and atomically write a REX backlog JSON file (ancestor symlink guard)."""
    reject_symlink_components(path)
    sealed = dict(payload)
    sealed["schema_version"] = REX_SCHEMA_VERSION
    sealed["epistemic_tag"] = REX_EPISTEMIC_TAG
    sealed["cadence"] = "HOURLY_CONTINUOUS_IMPROVEMENT_LOOP"
    sealed["updated_utc"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sealed["integrity_sha256"] = _canonical_backlog_sha256(sealed)
    verify_rex_backlog(sealed)

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".rex_backlog_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(sealed, indent=2, allow_nan=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return sealed


def submit_rex_item(
    backlog: Dict[str, Any],
    *,
    category: str,
    severity: str,
    title: str,
    summary: str,
    environment: str = "general-linux-docker",
    target_workstream: str = "B1-B6",
) -> Tuple[Dict[str, Any], Dict[str, Any], bool]:
    """Add or deduplicate-increment a zero-PII user REX item in `backlog`. Returns `(updated_backlog, item, deduplicated)`."""
    if not isinstance(category, str):
        raise ValueError("category must be a string")
    if not isinstance(severity, str):
        raise ValueError("severity must be a string")
    cat_u = category.strip().upper()
    sev_u = severity.strip().upper()
    if cat_u not in ALLOWED_REX_CATEGORIES:
        raise ValueError(f"Invalid REX category '{category}'; allowed: {', '.join(ALLOWED_REX_CATEGORIES)}")
    if sev_u not in ALLOWED_REX_SEVERITIES:
        raise ValueError(f"Invalid REX severity '{severity}'; allowed: {', '.join(ALLOWED_REX_SEVERITIES)}")

    clean_title = validate_rex_text_zero_pii(title, "title", 140)
    clean_summary = validate_rex_text_zero_pii(summary, "summary", 600)
    clean_env = validate_rex_text_zero_pii(environment, "environment", 120)
    clean_ws = validate_rex_text_zero_pii(target_workstream, "target_workstream", 32)

    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    items = [dict(it) for it in backlog.get("items", [])]

    norm_title = re.sub(r"\s+", " ", clean_title.lower())
    for existing in items:
        if (
            existing.get("status") in ("OPEN", "IN_PROGRESS")
            and existing.get("category") == cat_u
            and re.sub(r"\s+", " ", str(existing.get("title", "")).lower()) == norm_title
        ):
            existing["reports_count"] = min(999, int(existing.get("reports_count", 1)) + 1)
            if _SEVERITY_WEIGHT[sev_u] > _SEVERITY_WEIGHT.get(str(existing.get("severity", "LOW")), 8):
                existing["severity"] = sev_u
            existing["priority_score"] = compute_rex_priority_score(
                cat_u, str(existing["severity"]), int(existing["reports_count"])
            )
            existing["updated_utc"] = now_iso
            updated = dict(backlog, items=items, updated_utc=now_iso)
            updated["integrity_sha256"] = _canonical_backlog_sha256(updated)
            return updated, existing, True

    if len(items) >= MAX_BACKLOG_ITEMS:
        raise ValueError(f"REX backlog reached hard cap of {MAX_BACKLOG_ITEMS} items")

    max_num = 0
    for it in items:
        m = re.match(r"^REX-(\d+)$", str(it.get("rex_id", "")))
        if m:
            max_num = max(max_num, int(m.group(1)))
    new_id = f"REX-{max_num + 1:03d}"

    new_item: Dict[str, Any] = {
        "rex_id": new_id,
        "epistemic_tag": REX_EPISTEMIC_TAG,
        "category": cat_u,
        "severity": sev_u,
        "status": "OPEN",
        "title": clean_title,
        "summary": clean_summary,
        "environment": clean_env,
        "target_workstream": clean_ws,
        "reports_count": 1,
        "priority_score": compute_rex_priority_score(cat_u, sev_u, 1),
        "created_utc": now_iso,
        "updated_utc": now_iso,
        "resolved_in_tag": "",
        "resolution_note": "",
    }
    items.append(new_item)
    updated = dict(backlog, items=items, updated_utc=now_iso)
    updated["integrity_sha256"] = _canonical_backlog_sha256(updated)
    return updated, new_item, False


def resolve_rex_item(
    backlog: Dict[str, Any],
    *,
    rex_id: str,
    resolution_note: str,
    resolved_in_tag: str = "",
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Mark an existing REX item as RESOLVED with a zero-PII audit resolution note."""
    if not isinstance(rex_id, str):
        raise ValueError("rex_id must be a string")
    if not isinstance(resolved_in_tag, str):
        raise ValueError("resolved_in_tag must be a string")
    rid = rex_id.strip().upper()
    if not _REX_ID_RE.match(rid):
        raise ValueError(f"Invalid rex_id: {rex_id!r}")
    clean_note = validate_rex_text_zero_pii(resolution_note, "resolution_note", 400)
    clean_tag = validate_rex_text_zero_pii(resolved_in_tag, "resolved_in_tag", 64) if resolved_in_tag.strip() else ""
    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    items = [dict(it) for it in backlog.get("items", [])]
    target: Optional[Dict[str, Any]] = None
    for it in items:
        if it.get("rex_id") == rid:
            it["status"] = "RESOLVED"
            it["resolution_note"] = clean_note
            it["resolved_in_tag"] = clean_tag
            it["updated_utc"] = now_iso
            target = it
            break
    if target is None:
        raise ValueError(f"REX item not found: {rid}")

    updated = dict(backlog, items=items, updated_utc=now_iso)
    updated["integrity_sha256"] = _canonical_backlog_sha256(updated)
    return updated, target


def triage_rex_backlog(backlog: Dict[str, Any]) -> Dict[str, Any]:
    """Return deterministic priority-ranked OPEN REX items + summary counts for the hourly improvement loop."""
    verified = verify_rex_backlog(backlog)
    items = list(verified.get("items", []))
    open_items = sorted(
        [it for it in items if it.get("status") in ("OPEN", "IN_PROGRESS")],
        key=lambda x: (-int(x["priority_score"]), -int(x["reports_count"]), str(x["rex_id"])),
    )
    resolved_items = [it for it in items if it.get("status") == "RESOLVED"]
    by_category: Dict[str, int] = {}
    for it in open_items:
        c = str(it["category"])
        by_category[c] = by_category.get(c, 0) + 1

    return {
        "epistemic_tag": REX_EPISTEMIC_TAG,
        "cadence": verified["cadence"],
        "integrity_sha256": verified["integrity_sha256"],
        "total_items": len(items),
        "open_count": len(open_items),
        "resolved_count": len(resolved_items),
        "open_by_category": by_category,
        "next_recommended_item": open_items[0] if open_items else None,
        "ranked_open_items": open_items,
        "recently_resolved": resolved_items[-5:],
    }
