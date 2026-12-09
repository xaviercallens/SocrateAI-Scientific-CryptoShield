"""Open-Source Collective Defense ("CrowdShield") — GitHub-Backed Threat Sharing & Quorum Aggregator (`v1.4.0`).

Implements a privacy-preserving, CrowdStrike / CrowdSec-inspired decentralized threat-sharing
loop built purely on GitHub and verified cryptographic telemetry:
  1. **Zero-PII Local Attack Report Builder (`build_sanitized_attack_report`)**:
     - Summarizes observed `runux-crypto-fw` drops + advisory `JEPA-Sec` latent score into a
       strictly closed-schema, SHA-256-sealed `AttackReport v1.0` JSON (`epistemic_tier: COMMUNITY_TELEMETRY`).
     - **Zero-Secret / Zero-PII Guarantee:** Strips all raw IPv4/IPv6 addresses, emails,
       hostnames, file paths, PEM keys, tokens, and payloads. Optional subnet hashing uses
       HMAC-SHA256 with a mandatory high-entropy secret salt (never a public `YYYY-MM-DD` date!)
       and normalizes IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) before hashing.
     - Per-node anonymous identity uses a high-entropy random/operator seed (never a global
       hardcoded placeholder across all shields).
  2. **Opt-In GitHub Sharing (`build_github_issue_share_bundle`, `submit_report_to_github_issue`)**:
     - **NEVER phones home automatically!** Generates a locally reviewable JSON + length-capped
       (`<= 7500` chars) pre-filled GitHub Issue URL for human review, or optional authenticated
       submission via `_PinnedHTTPSConnection` (TLS 1.3, strict GitHub owner/repo validation).
  3. **Byzantine / Poisoning-Resistant Community Quorum Aggregator (`aggregate_crowd_reports_into_feed`)**:
     - Quorum counts distinct *submitters*: the GitHub account that authored the pull request which
       added each report, supplied by `.github/workflows/crowd-intel-merge.yml` from PR provenance
       (`submitter_by_file`). The self-chosen `reporter_anon_id` is recorded but never counts towards
       quorum, because anyone can mint any number of anonymous ids. One vote per
       `(attack_fingerprint, submitter)`; `>= min_quorum` (`>= 2`) distinct submitters are required.
     - Sybil resistance is therefore only as strong as GitHub account creation plus maintainer
       review; it is not a proof of independent observation.
     - Privacy: the report body is zero-PII, but submitting it (issue or pull request) publishes it
       under your GitHub identity. Anyone can link your account to the attack fingerprint you shared.
     - Computes quorum `severity`, `workstream`, and `jepa_sec_prediction_energy` via majority /
       median across distinct reporters (a single rogue node cannot hijack severity or workstream).
     - Enforces a case/alias-normalized immutable protected allowlist (`PROTECTED_COMPLIANT_STANDARDS`
       + cross-check against `match_standard_algorithm`) so compliant `P-384`/`TLS-1.3`/`RFC 10024`/
       `CNSA 2.0` standards can NEVER be flagged, and ALWAYS runs `verify_threat_feed()` even in dry-run.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import re
import secrets
import ssl
import statistics
import urllib.parse
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

from .jepa_sec_gwaya import JepaSecTinyEngine
from .standard_matcher import match_standard_algorithm
from .threat_feed import (
    DEFAULT_FEED_VALIDITY_DAYS,
    _PinnedHTTPSConnection,
    _assert_no_lone_surrogates,
    _format_http_host_header,
    _validate_public_https_url,
    apply_threat_feed_update,
    load_threat_feed,
    read_regular_file_bounded,
    seal_threat_feed,
    strict_json_loads,
    verify_threat_feed,
)

DEFAULT_COMMUNITY_REPO = "xaviercallens/SocrateAI-Scientific-CryptoShield"
MAX_REPORT_BYTES = 256 * 1024  # 256 KiB cap per community attack report
MAX_GITHUB_ISSUE_URL_CHARS = 7500  # Stay safely below GitHub ~8 KiB HTTP 414 limit

# Exact allowlist of real `runux-crypto-fw` drop reasons that may be shared in crowd reports
KNOWN_FIREWALL_DROP_REASONS = frozenset({
    "MalformedPacket",
    "DuplicateTlsExtension",
    "LegacyTlsVersion",
    "ForbiddenCipherSuite",
    "ForbiddenLegacyGroup",
    "DisallowedGroupOrMissingAllowlist",
    "ForbiddenIkeDhGroup",
    "MissingRfc8784Ppk",
    "Rfc8784NoPpkDowngrade",
    "READ_CLIENT_HELLO_FAILED",
    "EXPECTED_CLIENT_HELLO",
    "UNEXPECTED_PIPELINED_CLIENT_BYTES",
    "READ_SERVER_HELLO_FAILED",
    "EXPECTED_SERVER_HELLO",
    "READ_HRR_CLIENT_HELLO_FAILED",
    "EXPECTED_HRR_CLIENT_HELLO",
    "READ_HRR_SERVER_HELLO_FAILED",
    "UNEXPECTED_DOUBLE_HRR_OR_TYPE",
    "MAX_CONCURRENT_CONNS",
    "MAX_IKE_INFLIGHT",
})

# Immutable allowlist (normalized uppercase): crowd reports can NEVER flag compliant standards
PROTECTED_COMPLIANT_STANDARDS = frozenset({
    "NIST-P384",
    "NIST-P521",
    "TLS-1.3",
    "BLS12-381",
    "RSA-3072-4096",
    "SHA-256",
    "SHA-384-512",
    "SHA3-384-512",
    "AES-256-GCM",
    "CHACHA20-POLY1305",
    "JWS-HS384-HS512",
    "ROSENPASS-HYBRID-PSK",
    "OPENSSH-HYBRID-PQC-KEX",
    "RFC8784-PPK-AND-WG-PSK-256",
    "RFC10024-X25519MLKEM768",
    "NIST-PQC-CAT1-CAT3",
    "SLH-DSA-FIPS205",
    "STATEFUL-HASH-SIG-LMS-XMSS",
    "CNSA2-MLKEM1024-MLDSA87",
})

ALLOWED_REPORT_KEYS = frozenset({
    "schema_version",
    "report_type",
    "epistemic_tier",
    "reporter_anon_id",
    "observed_utc",
    "protocols",
    "plan_b_workstream",
    "severity",
    "attack_fingerprint",
    "drop_reason_counts",
    "affected_standards",
    "jepa_sec_model_id",
    "jepa_sec_prediction_energy",
    "jepa_sec_verdict",
    "anonymized_source_buckets",
    "privacy_guarantee",
    "report_sha256",
})

ALLOWED_JEPA_VERDICTS = frozenset({
    "NORMAL_LATENT_MANIFOLD",
    "ELEVATED_ANOMALY",
    "CRITICAL_NOVEL_ANOMALY",
})

_RAW_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RAW_IPV6_RE = re.compile(r"(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}|::[0-9a-fA-F]{1,4}")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SECRET_LEAK_RE = re.compile(
    r"BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY|ghp_[A-Za-z0-9]{20,}|github_pat_|AKIA[0-9A-Z]{16}|Bearer\s+\S+",
    re.IGNORECASE,
)
_REPO_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_REPORTER_ID_RE = re.compile(r"^[a-f0-9]{16,64}$")
_BUCKET_RE = re.compile(r"^subnet-sha256:[a-f0-9]{16}$")
_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9._-]{3,64}$")
# GitHub login syntax (no bot accounts: `name[bot]` does not match, so bots cannot vote)
_GITHUB_LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$")
_REPORT_FILE_RE = re.compile(r"^[A-Za-z0-9._-]{1,200}\.json$")

SUBMISSION_IDENTITY_NOTICE = (
    "The report body is zero-PII, but opening the issue or pull request publishes it under your "
    "GitHub account. Your GitHub identity is what counts towards the community quorum, so it is "
    "visible and linkable to this attack fingerprint."
)


def _validate_submitter_map(submitter_by_file: Optional[Mapping[str, str]]) -> Dict[str, str]:
    """Validate `{report file name: GitHub login}` provenance and normalise logins to lower case."""
    if submitter_by_file is None:
        return {}
    if not isinstance(submitter_by_file, Mapping):
        raise ValueError("submitter_by_file must be a mapping {report file name: GitHub login}")
    out: Dict[str, str] = {}
    for fname, login in submitter_by_file.items():
        if not isinstance(fname, str) or not _REPORT_FILE_RE.match(fname):
            raise ValueError(f"Invalid report file name in submitter provenance: {fname!r}")
        if not isinstance(login, str) or not _GITHUB_LOGIN_RE.match(login):
            raise ValueError(f"Invalid GitHub login in submitter provenance for {fname!r}: {login!r}")
        out[fname] = login.lower()
    return out


def _validate_repo_slug(repo_slug: str) -> str:
    if not isinstance(repo_slug, str) or repo_slug.count("/") != 1:
        raise ValueError(f"Invalid GitHub repository slug: {repo_slug!r}")
    owner, repo = repo_slug.split("/", 1)
    if (
        not _REPO_OWNER_RE.match(owner)
        or not _REPO_NAME_RE.match(repo)
        or repo in (".", "..")
        or ".." in repo
    ):
        raise ValueError(f"Invalid GitHub repository slug (path traversal or malformed owner/repo): {repo_slug!r}")
    return repo_slug


def _validate_secret_salt(secret_salt: str) -> str:
    """Reject whitespace-only, low-entropy, date-only, or ISO-8601 timestamp salts (L2-M1)."""
    if not isinstance(secret_salt, str):
        raise ValueError("secret_salt must be a high-entropy secret string (>= 16 non-whitespace bytes)")
    cleaned = secret_salt.strip()
    if (
        len(cleaned.encode("utf-8")) < 16
        or len(set(cleaned)) < 6
        or _DATE_ONLY_RE.match(cleaned)
        or _ISO_UTC_RE.match(cleaned)
    ):
        raise ValueError(
            "secret_salt must be a high-entropy secret string (>= 16 bytes, >= 6 distinct chars, never a public date/timestamp)"
        )
    return cleaned


def anonymize_source_subnet(ip_str: str, secret_salt: str) -> str:
    """One-way HMAC-SHA256 bucket over `/24` (IPv4) or `/48` (IPv6) with mandatory high-entropy salt.

    Normalizes IPv4-mapped IPv6 (`::ffff:203.0.113.42`) to IPv4 and refuses low-entropy/date/timestamp salts.
    """
    cleaned_salt = _validate_secret_salt(secret_salt)
    ip_obj = ipaddress.ip_address(ip_str.strip())
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if ip_obj.version == 4:
        net = ipaddress.ip_network(f"{ip_obj}/24", strict=False)
    else:
        net = ipaddress.ip_network(f"{ip_obj}/48", strict=False)
    digest = hmac.new(
        cleaned_salt.encode("utf-8"),
        net.with_prefixlen.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"subnet-sha256:{digest[:16]}"


def _canonical_report_bytes(report_doc: Dict[str, Any]) -> bytes:
    _assert_no_lone_surrogates(report_doc)
    body = {k: v for k, v in report_doc.items() if k != "report_sha256"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def compute_attack_fingerprint(protocols: Sequence[str], drop_reasons: Sequence[str]) -> str:
    """Deterministic attack-pattern fingerprint so identical campaigns from many shields aggregate cleanly."""
    payload = {
        "protocols": sorted({str(p).strip().lower() for p in protocols if str(p).strip()}),
        "drop_reasons": sorted({str(r).strip() for r in drop_reasons if str(r).strip()}),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()[:24]


def _assert_zero_pii_or_secrets(report_doc: Dict[str, Any]) -> None:
    _assert_no_lone_surrogates(report_doc)
    # Strip known safe timestamp/bucket patterns before scanning for raw IPv6/IPv4/email/secrets
    scrub_copy = dict(report_doc)
    scrub_copy.pop("observed_utc", None)
    scrub_copy.pop("anonymized_source_buckets", None)
    serialized = json.dumps(scrub_copy, ensure_ascii=False, allow_nan=False)
    if _RAW_IPV4_RE.search(serialized):
        raise ValueError("Privacy guard FAILED: raw IPv4 address detected in crowd report")
    if _RAW_IPV6_RE.search(serialized):
        raise ValueError("Privacy guard FAILED: raw IPv6 address detected in crowd report")
    if _EMAIL_RE.search(serialized):
        raise ValueError("Privacy guard FAILED: email address detected in crowd report")
    if _SECRET_LEAK_RE.search(serialized):
        raise ValueError("Privacy guard FAILED: private key or token pattern detected in crowd report")


def _validate_non_compliant_standard(std: str) -> str:
    """Reject any protected compliant standard regardless of case, whitespace, or alias (C3)."""
    if not isinstance(std, str) or not std.strip() or len(std) > 64:
        raise ValueError(f"Invalid affected_standard entry: {std!r}")
    if any(ch in std for ch in ("`", "\r", "\n", "<", ">")):
        raise ValueError(f"Disallowed characters in affected_standard: {std!r}")
    norm = std.strip().upper()
    if norm in PROTECTED_COMPLIANT_STANDARDS:
        raise ValueError(f"Anti-poisoning guard FAILED: protected compliant standard {std!r}")
    hit = match_standard_algorithm(std.strip())
    if hit is None:
        raise ValueError(f"Unrecognized affected_standard (must match canonical catalog): {std!r}")
    if (
        hit["canonical_name"].upper() in PROTECTED_COMPLIANT_STANDARDS
        or hit["plan_b_workstream"] == "COMPLIANT"
        or hit["priority"] in ("INTERIM_OK", "COMPLIANT_PQC")
    ):
        raise ValueError(
            f"Anti-poisoning guard FAILED: {std!r} resolves to protected compliant standard {hit['canonical_name']!r}"
        )
    return str(hit["canonical_name"])


def verify_crowd_attack_report(report_doc: Any) -> Dict[str, Any]:
    """Fail-closed validation of closed schema, allowlisted drop reasons, zero PII/secrets, anti-poisoning & SHA-256."""
    if not isinstance(report_doc, dict):
        raise ValueError("Crowd attack report must be a JSON object")
    extra_keys = set(report_doc.keys()) - ALLOWED_REPORT_KEYS
    if extra_keys:
        raise ValueError(f"Unexpected top-level keys in crowd report (closed schema): {sorted(extra_keys)}")

    if report_doc.get("schema_version") != "1.0" or report_doc.get("report_type") != "cryptoshield-crowd-attack":
        raise ValueError("Invalid crowd attack report schema_version or report_type")
    if report_doc.get("epistemic_tier") != "COMMUNITY_TELEMETRY":
        raise ValueError("Crowd attack report epistemic_tier must be 'COMMUNITY_TELEMETRY'")
    if report_doc.get("privacy_guarantee") != "ZERO_PII_ZERO_RAW_IPS_ZERO_PAYLOADS":
        raise ValueError("Invalid privacy_guarantee marker")

    reporter_id = report_doc.get("reporter_anon_id")
    if not isinstance(reporter_id, str) or not _REPORTER_ID_RE.match(reporter_id):
        raise ValueError("reporter_anon_id must be a 16..64 hex anonymous identifier")

    observed_utc = report_doc.get("observed_utc")
    if not isinstance(observed_utc, str) or not _ISO_UTC_RE.match(observed_utc):
        raise ValueError("observed_utc must be a strict ISO-8601 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)")
    try:
        datetime.strptime(observed_utc, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(f"Invalid calendar timestamp in observed_utc: {observed_utc!r}") from exc

    protocols = report_doc.get("protocols")
    if (
        not isinstance(protocols, list)
        or not (1 <= len(protocols) <= 2)
        or len(set(protocols)) != len(protocols)
        or not all(p in ("tls", "ikev2") for p in protocols)
    ):
        raise ValueError("protocols must be 1..2 unique items from {'tls', 'ikev2'}")

    drop_counts = report_doc.get("drop_reason_counts")
    if not isinstance(drop_counts, dict) or not (1 <= len(drop_counts) <= 20):
        raise ValueError("drop_reason_counts must be a non-empty dict of observed firewall drops")
    for k, v in drop_counts.items():
        if k not in KNOWN_FIREWALL_DROP_REASONS:
            raise ValueError(f"Unrecognized or non-allowlisted drop reason in crowd report: {k!r}")
        if isinstance(v, bool) or not isinstance(v, int) or v < 1 or v > 10_000_000:
            raise ValueError(f"Invalid drop count for {k!r}")

    severity = report_doc.get("severity")
    if severity not in ("CRITICAL", "HIGH", "MEDIUM"):
        raise ValueError(f"Invalid crowd report severity: {severity!r}")

    workstream = report_doc.get("plan_b_workstream")
    if workstream not in ("B1", "B2", "B3", "B4", "B5"):
        raise ValueError(f"Invalid plan_b_workstream: {workstream!r}")

    affected = report_doc.get("affected_standards", [])
    if not isinstance(affected, list) or len(affected) > 16:
        raise ValueError("Invalid affected_standards list")
    for std in affected:
        _validate_non_compliant_standard(std)

    jepa_model = report_doc.get("jepa_sec_model_id")
    if not isinstance(jepa_model, str) or not _MODEL_ID_RE.match(jepa_model):
        raise ValueError("Invalid jepa_sec_model_id")
    jepa_verdict = report_doc.get("jepa_sec_verdict")
    if jepa_verdict not in ALLOWED_JEPA_VERDICTS:
        raise ValueError(f"Invalid jepa_sec_verdict: {jepa_verdict!r}")
    jepa_energy = report_doc.get("jepa_sec_prediction_energy")
    if (
        isinstance(jepa_energy, bool)
        or not isinstance(jepa_energy, (int, float))
        or not math.isfinite(float(jepa_energy))
        or not (0.0 <= float(jepa_energy) <= 24.0)
    ):
        raise ValueError("jepa_sec_prediction_energy must be finite in [0.0, 24.0]")

    buckets = report_doc.get("anonymized_source_buckets", [])
    if not isinstance(buckets, list) or len(buckets) > 32:
        raise ValueError("anonymized_source_buckets must be a list of <= 32 hashed subnet buckets")
    for b in buckets:
        if not isinstance(b, str) or not _BUCKET_RE.match(b):
            raise ValueError(f"Privacy guard FAILED: invalid anonymized_source_buckets item {b!r}")

    expected_fp = compute_attack_fingerprint(protocols, list(drop_counts.keys()))
    if report_doc.get("attack_fingerprint") != expected_fp:
        raise ValueError("attack_fingerprint mismatch")

    _assert_zero_pii_or_secrets(report_doc)

    claimed_sha = report_doc.get("report_sha256")
    if not isinstance(claimed_sha, str) or len(claimed_sha) != 64:
        raise ValueError("Missing or malformed 64-hex report_sha256")
    actual_sha = hashlib.sha256(_canonical_report_bytes(report_doc)).hexdigest()
    if not hmac.compare_digest(claimed_sha.lower(), actual_sha):
        raise ValueError("Crowd attack report SHA-256 integrity check FAILED")

    return {
        "verified": True,
        "attack_fingerprint": expected_fp,
        "reporter_anon_id": reporter_id,
        "severity": severity,
        "total_drops": sum(drop_counts.values()),
        "report_sha256": actual_sha,
    }


def build_sanitized_attack_report(
    telemetry_report: Dict[str, Any],
    *,
    reporter_seed: Optional[str] = None,
    subnet_salt: Optional[str] = None,
    raw_source_ips: Optional[Sequence[str]] = None,
    jepa_engine: Optional[JepaSecTinyEngine] = None,
) -> Dict[str, Any]:
    """Build a zero-PII, SHA-256-sealed `AttackReport v1.0` from observed firewall telemetry + advisory JEPA-Sec score.

    Uses a per-node random high-entropy seed if `reporter_seed` is omitted (never collapsing honest nodes
    to a single global placeholder), and keeps deterministic `severity` strictly separate from advisory JEPA-Sec.
    """
    raw_reasons = telemetry_report.get("drop_reasons") or {}
    if not isinstance(raw_reasons, dict):
        raw_reasons = {}
    filtered_drops: Dict[str, int] = {
        str(k): int(v)
        for k, v in raw_reasons.items()
        if str(k) in KNOWN_FIREWALL_DROP_REASONS and not isinstance(v, bool) and isinstance(v, int) and v > 0
    }
    if not filtered_drops:
        raise ValueError("No allowlisted firewall drop events present to build a crowd attack report")

    engine = jepa_engine or JepaSecTinyEngine()
    jepa_res = engine.score_telemetry_report(telemetry_report)

    has_ike = any(r in filtered_drops for r in ("ForbiddenIkeDhGroup", "MissingRfc8784Ppk", "Rfc8784NoPpkDowngrade", "MAX_IKE_INFLIGHT"))
    has_tls = any(r not in ("ForbiddenIkeDhGroup", "MissingRfc8784Ppk", "Rfc8784NoPpkDowngrade", "MAX_IKE_INFLIGHT") for r in filtered_drops)
    protocols = []
    if has_tls:
        protocols.append("tls")
    if has_ike:
        protocols.append("ikev2")

    workstream = "B3" if (has_ike and not has_tls) else "B1"
    # H6: Deterministic severity derives strictly from firewall alert_level — NEVER escalated by HYPOTHETICAL JEPA-Sec
    alert_lvl = str(telemetry_report.get("alert_level", "ELEVATED"))
    if alert_lvl == "CRITICAL_ATTACK":
        severity = "CRITICAL"
    elif alert_lvl == "ELEVATED":
        severity = "HIGH"
    else:
        severity = "MEDIUM"

    affected_standards: List[str] = []
    if "ForbiddenLegacyGroup" in filtered_drops or "DisallowedGroupOrMissingAllowlist" in filtered_drops:
        affected_standards.append("NIST-P256")
    if "LegacyTlsVersion" in filtered_drops or "ForbiddenCipherSuite" in filtered_drops:
        affected_standards.append("TLS-LEGACY-1.0-1.2")
    if has_ike:
        affected_standards.append("LEGACY-DH-IKE-GROUPS-FORBIDDEN")

    now_utc = datetime.now(timezone.utc)
    eff_seed = reporter_seed.strip() if isinstance(reporter_seed, str) and reporter_seed.strip() else secrets.token_hex(16)
    reporter_anon_id = hashlib.sha256(f"cryptoshield-reporter|{eff_seed}".encode("utf-8")).hexdigest()[:32]

    # C2 / L2-M1: Fail closed if caller explicitly passes a weak subnet_salt; otherwise generate ephemeral random salt
    eff_subnet_salt = _validate_secret_salt(subnet_salt) if subnet_salt is not None else secrets.token_hex(16)
    anon_buckets: List[str] = []
    for ip_s in (raw_source_ips or ())[:32]:
        try:
            b = anonymize_source_subnet(ip_s, eff_subnet_salt)
            if b not in anon_buckets:
                anon_buckets.append(b)
        except ValueError:
            continue

    report: Dict[str, Any] = {
        "schema_version": "1.0",
        "report_type": "cryptoshield-crowd-attack",
        "epistemic_tier": "COMMUNITY_TELEMETRY",
        "reporter_anon_id": reporter_anon_id,
        "observed_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "protocols": protocols,
        "plan_b_workstream": workstream,
        "severity": severity,
        "attack_fingerprint": compute_attack_fingerprint(protocols, list(filtered_drops.keys())),
        "drop_reason_counts": dict(sorted(filtered_drops.items())),
        "affected_standards": affected_standards,
        "jepa_sec_model_id": jepa_res["model_id"],
        "jepa_sec_prediction_energy": jepa_res["prediction_energy"],
        "jepa_sec_verdict": jepa_res["verdict"],
        "anonymized_source_buckets": anon_buckets,
        "privacy_guarantee": "ZERO_PII_ZERO_RAW_IPS_ZERO_PAYLOADS",
    }
    report["report_sha256"] = hashlib.sha256(_canonical_report_bytes(report)).hexdigest()
    verify_crowd_attack_report(report)
    return report


def build_github_issue_share_bundle(
    report_doc: Dict[str, Any],
    *,
    repo_slug: str = DEFAULT_COMMUNITY_REPO,
) -> Dict[str, Any]:
    """Build a human-reviewable GitHub Issue payload & length-capped pre-filled URL (opt-in only, zero auto-transmit)."""
    ver = verify_crowd_attack_report(report_doc)
    safe_slug = _validate_repo_slug(repo_slug)

    fp = ver["attack_fingerprint"]
    reasons_str = ", ".join(sorted(report_doc["drop_reason_counts"].keys()))
    title = f"[CrowdShield Threat Report] {report_doc['severity']} {fp} ({reasons_str[:60]})"
    pretty_json = json.dumps(report_doc, indent=2, ensure_ascii=False, allow_nan=False)
    body_md = (
        "### Sanitized SocrateAI CryptoShield Attack Telemetry Report (`v1.0`)\n\n"
        f"- **Attack Fingerprint:** `{fp}`\n"
        f"- **Epistemic Tier:** `{report_doc['epistemic_tier']}`\n"
        f"- **Severity / Workstream:** `{report_doc['severity']}` / `{report_doc['plan_b_workstream']}`\n"
        f"- **JEPA-Sec Advisory Energy (`HYPOTHETICAL_STRESS_TEST`):** `{report_doc['jepa_sec_prediction_energy']}` (`{report_doc['jepa_sec_verdict']}`)\n"
        f"- **Privacy Guarantee:** `{report_doc['privacy_guarantee']}`\n\n"
        "```json\n"
        + pretty_json
        + "\n```\n"
    )
    query = urllib.parse.urlencode({
        "title": title,
        "labels": "crowd-intel,security-advisory",
        "body": body_md,
    })
    issue_url = f"https://github.com/{safe_slug}/issues/new?{query}"
    if len(issue_url) > MAX_GITHUB_ISSUE_URL_CHARS:
        compact_json = json.dumps(report_doc, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        compact_body = (
            f"### CrowdShield Report `{fp}` (`{report_doc['severity']}` / `{report_doc['plan_b_workstream']}`)\n\n"
            f"```json\n{compact_json}\n```\n"
        )
        q2 = urllib.parse.urlencode({"title": title, "labels": "crowd-intel,security-advisory", "body": compact_body})
        issue_url = f"https://github.com/{safe_slug}/issues/new?{q2}"
        if len(issue_url) > MAX_GITHUB_ISSUE_URL_CHARS:
            fallback_body = (
                f"### CrowdShield Report `{fp}`\n\n"
                "Report JSON exceeds URL query cap; paste the downloaded JSON file directly into this issue.\n"
            )
            q3 = urllib.parse.urlencode({"title": title, "labels": "crowd-intel,security-advisory", "body": fallback_body})
            issue_url = f"https://github.com/{safe_slug}/issues/new?{q3}"

    return {
        "repo_slug": safe_slug,
        "opt_in_only": True,
        "title": title,
        "labels": ["crowd-intel", "security-advisory"],
        "body_markdown": body_md,
        "github_new_issue_url": issue_url,
        "pr_target_path": f"crowd_reports/{fp}_{report_doc['reporter_anon_id'][:8]}.json",
        "submission_identity_notice": SUBMISSION_IDENTITY_NOTICE,
        "report": report_doc,
    }


def submit_report_to_github_issue(
    report_doc: Dict[str, Any],
    *,
    github_token: str,
    repo_slug: str = DEFAULT_COMMUNITY_REPO,
    confirm_publish: bool = False,
    timeout_sec: float = 10.0,
) -> Dict[str, Any]:
    """Opt-in authenticated submission to GitHub Issues API (requires explicit `confirm_publish=True`)."""
    if not confirm_publish:
        raise ValueError("Refusing automatic remote publish without explicit confirm_publish=True")
    if (
        isinstance(timeout_sec, bool)
        or not isinstance(timeout_sec, (int, float))
        or not math.isfinite(float(timeout_sec))
        or not (0.1 <= float(timeout_sec) <= 60.0)
    ):
        raise ValueError("timeout_sec must be finite in [0.1, 60.0]")
    if (
        not isinstance(github_token, str)
        or len(github_token.strip()) < 10
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in github_token)
    ):
        raise ValueError("Valid GitHub token without control characters required for authenticated API submission")

    bundle = build_github_issue_share_bundle(report_doc, repo_slug=repo_slug)
    api_url = f"https://api.github.com/repos/{bundle['repo_slug']}/issues"
    host, port, req_path, pinned_ips = _validate_public_https_url(api_url)

    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3

    payload = json.dumps({
        "title": bundle["title"],
        "body": bundle["body_markdown"],
        "labels": bundle["labels"],
    }, ensure_ascii=False, allow_nan=False).encode("utf-8")

    conn = _PinnedHTTPSConnection(host, port, pinned_ips, timeout=float(timeout_sec), context=ctx)
    try:
        conn.request(
            "POST",
            req_path,
            body=payload,
            headers={
                "Host": _format_http_host_header(host, port),
                "Authorization": f"Bearer {github_token.strip()}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "User-Agent": "SocrateAI-CryptoShield-CrowdIntel/1.4.0",
                "X-GitHub-Api-Version": "2022-11-28",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        raw = resp.read(256 * 1024)
    finally:
        conn.close()

    if resp.status not in (200, 201):
        raise ValueError(f"GitHub Issue submission failed with HTTP {resp.status}")
    parsed = strict_json_loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("Unexpected non-object JSON response from GitHub API")
    return {
        "published": True,
        "issue_number": parsed.get("number"),
        "html_url": parsed.get("html_url"),
        "attack_fingerprint": report_doc["attack_fingerprint"],
    }


def aggregate_crowd_reports_into_feed(
    reports_dir: Path,
    feed_path: Path,
    *,
    min_quorum: int = 2,
    hmac_key: Optional[bytes] = None,
    write_update: bool = False,
    submitter_by_file: Optional[Mapping[str, str]] = None,
    allow_unattributed_reports: bool = False,
    require_signed_base: bool = True,
) -> Dict[str, Any]:
    """Byzantine/poisoning-resistant quorum aggregator turning verified crowd reports into a sealed feed update.

    Defenses:
      - Rejects symlink `reports_dir` and non-regular report files.
      - A vote belongs to the GitHub account that submitted the report (`submitter_by_file`, from PR
        provenance). Reports without provenance do not vote unless `allow_unattributed_reports=True`
        (local, single-operator use only: self-chosen anon ids are not Sybil-resistant).
      - Deduplicates strictly to 1 vote per `(attack_fingerprint, submitter)` (H1).
      - Uses majority/median voting across distinct submitters for severity, workstream & energy (H1).
      - Only promotes `affected_standards` confirmed by `>= min_quorum` distinct submitters (<= 16 cap) (C3).
      - The candidate feed carries `expires_utc` (now + DEFAULT_FEED_VALIDITY_DAYS). Without an HMAC key it
        is unsigned and must be signed by the feed maintainer before release.
      - Always runs full `verify_threat_feed()` on the candidate feed even in dry-run (`write_update=False`) (C3).
      - Tags promoted community entries strictly as `COMMUNITY_TELEMETRY` (never `OFFICIAL_POLICY`) (H6).
    """
    if isinstance(min_quorum, bool) or not isinstance(min_quorum, int) or min_quorum < 2:
        raise ValueError("min_quorum must be an integer >= 2 (Byzantine single-reporter poisoning defense)")
    if reports_dir.is_symlink() or not reports_dir.exists() or not reports_dir.is_dir():
        raise ValueError(f"reports_dir must be an existing non-symlink directory: {reports_dir}")

    # L2-H1: Enforce strict flat directory hygiene directly inside aggregator (blocks hidden/subdir/symlink smuggling)
    for item in sorted(reports_dir.iterdir()):
        if item.name.startswith(".") or item.is_symlink() or not item.is_file() or item.suffix != ".json":
            raise ValueError(f"Forbidden entry in crowd_reports directory (flat .json files only): {item.name}")

    provenance = _validate_submitter_map(submitter_by_file)
    base_feed, base_sum = load_threat_feed(feed_path, hmac_key=hmac_key, require_signed=require_signed_base)
    by_fp: Dict[str, Dict[str, Dict[str, Any]]] = {}
    rejected_files: List[Dict[str, str]] = []
    duplicate_reporter_files = 0
    unattributed_files: List[str] = []
    valid_count = 0

    for p in sorted(reports_dir.glob("*.json")):
        try:
            raw = read_regular_file_bounded(p, MAX_REPORT_BYTES)
            doc = strict_json_loads(raw.decode("utf-8"))
            ver = verify_crowd_attack_report(doc)
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            rejected_files.append({"file": p.name, "error": str(exc)})
            continue

        valid_count += 1
        fp = ver["attack_fingerprint"]
        login = provenance.get(p.name)
        if login is not None:
            voter = f"github:{login}"
        elif allow_unattributed_reports:
            voter = f"anon:{ver['reporter_anon_id']}"
        else:
            unattributed_files.append(p.name)
            continue  # No PR provenance: recorded, but never counts towards quorum
        fp_reporters = by_fp.setdefault(fp, {})
        if voter in fp_reporters:
            duplicate_reporter_files += 1
            continue  # Strictly 1 vote per (attack_fingerprint, submitter)!
        fp_reporters[voter] = {
            "protocols": list(doc["protocols"]),
            "drop_reasons": list(doc["drop_reason_counts"].keys()),
            "affected_standards": [_validate_non_compliant_standard(s) for s in doc.get("affected_standards", [])],
            "severity": doc["severity"],
            "workstream": doc["plan_b_workstream"],
            "jepa_energy": float(doc["jepa_sec_prediction_energy"]),
            "total_drops": int(ver["total_drops"]),
        }

    existing_ids = {e["id"] for e in base_feed["entries"]}
    promoted_entries: List[Dict[str, Any]] = []
    below_quorum_fps: List[str] = []
    sev_tie = {"MEDIUM": 0, "HIGH": 1, "CRITICAL": 2}  # conservative tie-break prevents single-rogue escalation

    for fp, reporters_map in sorted(by_fp.items()):
        n_rep = len(reporters_map)
        if n_rep < min_quorum:
            below_quorum_fps.append(fp)
            continue
        eid = f"CS-CROWD-{fp[:10].upper()}"
        if eid in existing_ids:
            continue

        votes = list(reporters_map.values())
        # Majority vote on severity & workstream; median on JEPA energy (resists single-rogue hijacking)
        sev_counts = Counter(v["severity"] for v in votes)
        maj_sev = sorted(sev_counts.items(), key=lambda kv: (-kv[1], sev_tie.get(kv[0], 0)))[0][0]
        ws_counts = Counter(v["workstream"] for v in votes)
        maj_ws = sorted(ws_counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        median_energy = float(statistics.median(v["jepa_energy"] for v in votes))
        total_drops = sum(v["total_drops"] for v in votes)
        protocols_all = sorted({pr for v in votes for pr in v["protocols"]})
        reasons_sorted = sorted({r for v in votes for r in v["drop_reasons"]})[:32]

        # Only promote affected_standards confirmed by >= min_quorum distinct reporters (capped <= 16)
        std_votes: Counter[str] = Counter()
        for v in votes:
            for s in set(v["affected_standards"]):
                std_votes[s] += 1
        quorum_stds = sorted(s for s, cnt in std_votes.items() if cnt >= min_quorum)[:16]

        promoted_entries.append({
            "id": eid,
            "category": "WIRE_ATTACK_SIGNATURE",
            "epistemic_tier": "COMMUNITY_TELEMETRY",
            "severity": maj_sev,
            "plan_b_workstream": maj_ws,
            "title": f"CrowdShield Quorum Alert ({n_rep} distinct submitters): {', '.join(reasons_sorted[:3])}",
            "summary": (
                f"Reported by {n_rep} distinct submitters ({total_drops} total blocked events; "
                f"median JEPA-Sec advisory energy {median_energy:.3f}) across protocols {', '.join(protocols_all)}."
            ),
            "affected_standards": quorum_stds,
            "firewall_drop_reasons": reasons_sorted,
            "recommended_action": (
                "Ensure runux-crypto-fw edge filtering is active and pull this verified feed update across your fleet."
            ),
            "references": [f"CrowdShield Fingerprint {fp}", f"Quorum={n_rep}/{min_quorum}"],
        })

    updated_feed: Optional[Dict[str, Any]] = None
    write_receipt: Optional[Dict[str, Any]] = None
    if promoted_entries:
        candidate = json.loads(json.dumps(base_feed))
        candidate["sequence_number"] = int(base_sum["sequence_number"]) + 1
        now_utc = datetime.now(timezone.utc).replace(microsecond=0)
        candidate["published_utc"] = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        candidate["expires_utc"] = (now_utc + timedelta(days=DEFAULT_FEED_VALIDITY_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        candidate["entries"] = list(base_feed["entries"]) + promoted_entries
        updated_feed = seal_threat_feed(candidate, hmac_key=hmac_key)
        # C3: ALWAYS validate the sealed candidate feed even in dry-run (write_update=False)!
        # Without an HMAC key the candidate is unsigned by design (maintainer signs it before release).
        verify_threat_feed(
            updated_feed,
            current_sequence=int(base_sum["sequence_number"]),
            current_sha256=str(base_sum["feed_sha256"]),
            expected_feed_id=str(base_sum["feed_id"]),
            hmac_key=hmac_key,
            require_signed=hmac_key is not None,
        )
        if write_update:
            write_receipt = apply_threat_feed_update(
                updated_feed,
                feed_path,
                min_sequence=int(base_sum["sequence_number"]),
                current_sha256=str(base_sum["feed_sha256"]),
                expected_feed_id=str(base_sum["feed_id"]),
                hmac_key=hmac_key,
                require_signed=hmac_key is not None,
                allow_unsigned_downgrade=(hmac_key is None),
            )

    return {
        "valid_reports_scanned": valid_count,
        "duplicate_reporter_files_ignored": duplicate_reporter_files,
        "quorum_basis": "ANON_ID_UNATTRIBUTED_LOCAL" if allow_unattributed_reports else "GITHUB_PR_SUBMITTER",
        "unattributed_reports_ignored": len(unattributed_files),
        "unattributed_report_files": unattributed_files,
        "distinct_submitters": len({v for reps in by_fp.values() for v in reps}),
        "rejected_reports_count": len(rejected_files),
        "rejected_reports": rejected_files,
        "min_quorum": min_quorum,
        "promoted_count": len(promoted_entries),
        "promoted_entry_ids": [e["id"] for e in promoted_entries],
        "below_quorum_fingerprints": below_quorum_fps,
        "feed_updated": write_receipt is not None,
        "signature_rotation_required": bool(write_receipt is not None and hmac_key is None),
        "write_receipt": write_receipt,
        "candidate_sequence": updated_feed["sequence_number"] if updated_feed else base_sum["sequence_number"],
    }
