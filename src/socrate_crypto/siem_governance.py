r"""Plan B Wave B6 — CBOM Governance Gate & Zero-PII SIEM Exporter (CEF / OCSF v1.1 / Prometheus).

Provides enterprise and SME operations teams with:
  1. Fail-closed CycloneDX 1.6 CBOM Governance Gate (`evaluate_cbom_governance_gate` / `evaluate_cbom_governance_file`)
     enforcing zero forbidden algorithms, Chrome 164 P-256 CA freeze budgets, optional AT_RISK_HNDL ceilings,
     unknown-algorithm & empty-CBOM fail-closed checks, and SHA-256 sealed governance attestations.
  2. Injection-proof, zero-PII/secret-scrubbed SIEM alert exporters:
     - Common Event Format v0 (`export_findings_to_cef`) with strict CEF header (`|`, `\`) and extension (`=`, `\`,
       `\r`, `\n`) escaping + PII/secret/host-path redaction (`_scrub_siem_text`) + `sec-*` token masking.
     - OCSF v1.1 Security Finding (`export_findings_to_ocsf`, `class_uid=2001`, `category_uid=2`, `state_id=1`,
       `status_id=1`, Title-Case severity captions, `unmapped.epistemic_tag`, deterministic `finding.uid`).
     - OpenMetrics 1.0 compliant Prometheus exposition (`export_plan_to_prometheus`) with strict gauge naming,
       per-workstream series aggregation, strict non-negative integer/finite-ratio validation, and label escaping.

Security & Epistemic Invariants:
- Strictly read-only, zero network egress, zero PII/secret/host-path leakage.
- Rejects symlinked CBOM & output paths (including ancestor symlinks) via `reject_symlink_components`, enforces
  non-blocking regular-file reads (`O_NONBLOCK` + `S_ISREG` + 4 MiB cap) and strict JSON parsing (`strict_json_loads`,
  rejecting `NaN`/`Infinity`, duplicate object keys, and lone surrogates), and writes atomically via `atomic_write_text`.
- Strictly separates `OFFICIAL_POLICY / OPERATIONAL_GOVERNANCE` from `PEER_REVIEWED`, `COMMUNITY_TELEMETRY`,
  and `HYPOTHETICAL_STRESS_TEST`.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import tempfile
import urllib.parse
from collections import Counter
from fractions import Fraction
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .doctor import sanitize_doctor_text
from .standard_matcher import match_cbom_to_plan_b
from .threat_feed import read_regular_file_bounded, strict_json_loads
from .user_rex import reject_symlink_components

SIEM_SCHEMA_VERSION = "1.0.0"
B6_EPISTEMIC_TAG = "OFFICIAL_POLICY / OPERATIONAL_GOVERNANCE"
MAX_CBOM_BYTES = 4 * 1024 * 1024  # 4 MiB hard read cap
MAX_EXPORT_FINDINGS = 5000

_CEF_SEVERITY_MAP: Dict[str, int] = {
    "CRITICAL": 10,
    "HIGH": 8,
    "MEDIUM": 5,
    "LOW": 3,
    "INFO": 1,
}

_OCSF_SEVERITY_MAP: Dict[str, Tuple[int, str]] = {
    "CRITICAL": (5, "Critical"),
    "HIGH": (4, "High"),
    "MEDIUM": (3, "Medium"),
    "LOW": (2, "Low"),
    "INFO": (1, "Informational"),
}

# Zero-PII & secret redaction patterns (aligned with user_rex.py + per-family lookaheads + forward-slash Windows paths)
_SIEM_REDACT_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)",
            re.IGNORECASE,
        ),
        "<REDACTED_KEY>",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9+/_-])(?:LS0tLS1CRUdJTi|MII[A-Za-z0-9+/_-]{3}|MIGH[A-Za-z0-9+/_-]{2}|MIG2[A-Za-z0-9+/_-]{2}|MC4CAQ|MHQCAQ|b3BlbnNzaC1rZXktdjE)[A-Za-z0-9+/_-]{20,}={0,2}"
        ),
        "<REDACTED_KEY>",
    ),
    (re.compile(r"\b(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp(?:256|384|521))\s+[A-Za-z0-9+/=]{16,}", re.IGNORECASE), "<REDACTED_KEY>"),
    (re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*(?![A-Za-z0-9_-])"), "<REDACTED_JWT>"),
    (re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])"), "<REDACTED_TOKEN>"),
    (re.compile(r"(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}(?![A-Za-z0-9])"), "<REDACTED_TOKEN>"),
    (re.compile(r"(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_])"), "<REDACTED_TOKEN>"),
    (re.compile(r"(?<![A-Za-z0-9])sk_(?:live|test)_[A-Za-z0-9]{16,}(?![A-Za-z0-9])"), "<REDACTED_TOKEN>"),
    (re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9]{20,}(?![A-Za-z0-9])"), "<REDACTED_TOKEN>"),
    (re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])", re.IGNORECASE), "<REDACTED_TOKEN>"),
    (re.compile(r"(?<![1-9A-HJ-NP-Za-km-z])[xyzXYZtuvTUV]prv[1-9A-HJ-NP-Za-km-z]{80,120}(?![1-9A-HJ-NP-Za-km-z])"), "<REDACTED_KEY>"),
    (re.compile(r"(?<![1-9A-HJ-NP-Za-km-z])(?:5[HJK][1-9A-HJ-NP-Za-km-z]{49}|[KLc][1-9A-HJ-NP-Za-km-z]{51}|9[1-9A-HJ-NP-Za-km-z]{50})(?![1-9A-HJ-NP-Za-km-z])"), "<REDACTED_KEY>"),
    (re.compile(r"\bbearer\s+[A-Za-z0-9._+/=-]{16,}", re.IGNORECASE), "<REDACTED_TOKEN>"),
    (re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64,}(?![0-9A-Fa-f])"), "<REDACTED_HEX>"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "<REDACTED_EMAIL>"),
    (re.compile(r"(?<![0-9.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![0-9.])"), "<REDACTED_IP>"),
    (re.compile(r"[A-Za-z]:/Users/[A-Za-z0-9._-]+", re.IGNORECASE), "<HOME>"),
)
_IPV6_BRACKETED_RE = re.compile(r"\[([0-9A-Fa-f:.]{2,45})\]")
_IPV6_TOKEN_RE = re.compile(r"(?<![0-9A-Za-z])([0-9A-Fa-f:.]{2,45})(?![0-9A-Za-z])")


def _canonical_sha256(payload: Dict[str, Any]) -> str:
    body = {k: v for k, v in payload.items() if k != "integrity_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _redact_ipv6(text: str) -> str:
    def _repl_bracketed(m: re.Match[str]) -> str:
        cand = m.group(1)
        if ":" not in cand:
            return m.group(0)
        try:
            ipaddress.IPv6Address(cand)
            return "<REDACTED_IP>"
        except ValueError:
            return m.group(0)

    def _repl_bare(m: re.Match[str]) -> str:
        raw = m.group(1)
        if ":" not in raw:
            return raw
        prefix = ""
        suffix = ""
        cand = raw
        if cand.startswith(":") and not cand.startswith("::"):
            prefix = ":"
            cand = cand[1:]
        if cand.endswith("."):
            suffix = "." + suffix
            cand = cand[:-1]
        elif cand.endswith(":") and not cand.endswith("::"):
            suffix = ":" + suffix
            cand = cand[:-1]
        if ":" not in cand:
            return raw
        try:
            ipaddress.IPv6Address(cand)
            return f"{prefix}<REDACTED_IP>{suffix}"
        except ValueError:
            return raw

    out = _IPV6_BRACKETED_RE.sub(_repl_bracketed, text)
    return _IPV6_TOKEN_RE.sub(_repl_bare, out)


def _scrub_siem_text(value: Any, *, default: str = "", max_len: int = 240) -> str:
    """Strip host paths, ANSI/C0/C1 controls, secrets, tokens, emails, and IPs from SIEM output fields."""
    raw = default if value is None else str(value)
    # Apply IPv6 redaction before IPv4 so IPv4-mapped IPv6 (e.g. ::ffff:192.0.2.1) collapses cleanly,
    # and run redaction BEFORE truncation so secrets near the end are never missed.
    scrubbed = _redact_ipv6(raw)
    for rx, repl in _SIEM_REDACT_PATTERNS:
        scrubbed = rx.sub(repl, scrubbed)
    cleaned = sanitize_doctor_text(scrubbed, max_len=max_len)
    if not cleaned.strip() and default:
        return sanitize_doctor_text(default, max_len=max_len)
    return cleaned


def _cef_escape_header(value: Any, *, default: str = "", max_len: int = 128) -> str:
    cleaned = _scrub_siem_text(value, default=default, max_len=max_len)
    return cleaned.replace("\\", "\\\\").replace("|", "\\|")


def _cef_escape_ext_value(value: Any, *, default: str = "", max_len: int = 320) -> str:
    cleaned = _scrub_siem_text(value, default=default, max_len=max_len)
    return cleaned.replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", " ")


def _prom_escape_label_value(value: Any, max_len: int = 128) -> str:
    cleaned = _scrub_siem_text(value, default="UNKNOWN", max_len=max_len)
    return cleaned.replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")


def _validate_nonneg_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer (got {value!r})")
    return value


def _validate_ratio(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number in [0.0, 1.0]")
    fval = float(value)
    if not math.isfinite(fval) or not (0.0 <= fval <= 1.0):
        raise ValueError(f"{name} must be a finite number in [0.0, 1.0] (got {value!r})")
    return fval


def atomic_write_text(path: Path, content: str, *, mode: int = 0o644) -> None:
    """Atomically write UTF-8 text to `path`, refusing symlinks and symlinked ancestors fail-closed."""
    p = Path(path)
    reject_symlink_components(p)
    p.parent.mkdir(parents=True, exist_ok=True)
    reject_symlink_components(p)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{p.name}.", suffix=".tmp", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        reject_symlink_components(p)
        os.replace(tmp_name, p)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def export_findings_to_cef(
    findings: Sequence[Dict[str, Any]],
    *,
    device_vendor: str = "SocrateAI",
    device_product: str = "CryptoShield",
    device_version: str = "2.8.0",
) -> List[str]:
    """Export audit findings as injection-proof, zero-PII CEF v0 lines."""
    if not isinstance(findings, (list, tuple)):
        raise ValueError("findings must be a sequence of finding objects")
    if len(findings) > MAX_EXPORT_FINDINGS:
        raise ValueError(f"findings count ({len(findings)}) exceeds hard cap of {MAX_EXPORT_FINDINGS}")

    v_hdr = _cef_escape_header(device_vendor, max_len=64)
    p_hdr = _cef_escape_header(device_product, max_len=64)
    ver_hdr = _cef_escape_header(device_version, max_len=32)
    lines: List[str] = []

    for item in findings:
        if not isinstance(item, dict):
            raise ValueError("Every finding entry must be a dict")
        rule_id_raw = "unknown-rule" if item.get("rule_id") is None else str(item.get("rule_id"))
        sev_raw = "MEDIUM" if item.get("severity") is None else str(item.get("severity"))
        sev_u = sev_raw.strip().upper()
        cef_sev = _CEF_SEVERITY_MAP.get(sev_u, 5)
        summary_raw = item.get("summary")
        location_raw = item.get("location")
        standard_raw = item.get("standard")
        remediation_raw = item.get("remediation")
        token_raw = "<REDACTED_SECRET>" if rule_id_raw.strip().lower().startswith("sec-") else item.get("matched_token")

        ext_parts = [
            f"filePath={_cef_escape_ext_value(location_raw, default='unknown', max_len=180)}",
            "cs1Label=Standard",
            f"cs1={_cef_escape_ext_value(standard_raw, default='NSA PP-26-4956', max_len=160)}",
            "cs2Label=MatchedToken",
            f"cs2={_cef_escape_ext_value(token_raw, default='', max_len=120)}",
            "cs3Label=EpistemicTag",
            f"cs3={_cef_escape_ext_value(B6_EPISTEMIC_TAG, max_len=80)}",
            f"msg={_cef_escape_ext_value(summary_raw, default='Cryptographic policy finding', max_len=280)}",
        ]
        if remediation_raw is not None and str(remediation_raw).strip():
            ext_parts.append("cs4Label=Remediation")
            ext_parts.append(f"cs4={_cef_escape_ext_value(remediation_raw, max_len=280)}")

        line = (
            f"CEF:0|{v_hdr}|{p_hdr}|{ver_hdr}|"
            f"{_cef_escape_header(rule_id_raw, default='unknown-rule', max_len=96)}|"
            f"{_cef_escape_header(summary_raw, default='Cryptographic policy finding', max_len=120)}|"
            f"{cef_sev}|"
            + " ".join(ext_parts)
        )
        lines.append(line)
    return lines


def export_findings_to_ocsf(
    findings: Sequence[Dict[str, Any]],
    *,
    product_version: str = "2.8.0",
) -> List[Dict[str, Any]]:
    """Export audit findings as OCSF v1.1 Security Finding objects (`class_uid=2001`, `category_uid=2`)."""
    if not isinstance(findings, (list, tuple)):
        raise ValueError("findings must be a sequence of finding objects")
    if len(findings) > MAX_EXPORT_FINDINGS:
        raise ValueError(f"findings count ({len(findings)}) exceeds hard cap of {MAX_EXPORT_FINDINGS}")

    now_ms = int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000)
    records: List[Dict[str, Any]] = []
    tuple_counts: Dict[Tuple[str, str, str], int] = {}

    for item in findings:
        if not isinstance(item, dict):
            raise ValueError("Every finding entry must be a dict")
        rule_id_raw = "unknown-rule" if item.get("rule_id") is None else str(item.get("rule_id"))
        rule_id = _scrub_siem_text(rule_id_raw, default="unknown-rule", max_len=96)
        sev_raw = "MEDIUM" if item.get("severity") is None else str(item.get("severity"))
        sev_u = sev_raw.strip().upper()
        sev_id, sev_caption = _OCSF_SEVERITY_MAP.get(sev_u, (3, "Medium"))
        summary = _scrub_siem_text(item.get("summary"), default="Cryptographic policy finding", max_len=320)
        location = _scrub_siem_text(item.get("location"), default="unknown", max_len=200)
        standard = _scrub_siem_text(item.get("standard"), default="NSA PP-26-4956", max_len=180)
        remediation = _scrub_siem_text(item.get("remediation"), default="", max_len=360)
        token_src = "<REDACTED_SECRET>" if rule_id_raw.strip().lower().startswith("sec-") else item.get("matched_token")
        token = _scrub_siem_text(token_src, default="", max_len=120)

        tok_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]
        dedup_key = (rule_id, location, tok_hash)
        occ = tuple_counts.get(dedup_key, 0)
        tuple_counts[dedup_key] = occ + 1
        uid_seed = json.dumps([rule_id, location, tok_hash, occ], separators=(",", ":"), ensure_ascii=True)
        finding_uid = hashlib.sha256(uid_seed.encode("utf-8")).hexdigest()[:24]

        records.append(
            {
                "class_uid": 2001,
                "class_name": "Security Finding",
                "category_uid": 2,
                "category_name": "Findings",
                "activity_id": 1,
                "activity_name": "Create",
                "type_uid": 200101,
                "time": now_ms,
                "severity_id": sev_id,
                "severity": sev_caption,
                "state_id": 1,
                "state": "New",
                "status_id": 1,
                "status": "Success",
                "metadata": {
                    "version": "1.1.0",
                    "product": {
                        "name": "SocrateAI CryptoShield",
                        "vendor_name": "SocrateAI",
                        "version": _scrub_siem_text(product_version, default="2.8.0", max_len=32),
                    },
                },
                "finding": {
                    "uid": finding_uid,
                    "title": rule_id,
                    "desc": summary,
                    "types": ["Cryptographic Policy Violation"],
                },
                "resources": [
                    {
                        "name": location,
                        "type": "ConfigurationOrSourceFile",
                        "data": {"matched_token": token},
                    }
                ],
                "compliance": {
                    "standards": [standard],
                    "status": "Fail",
                },
                "remediation": {
                    "desc": remediation,
                },
                "unmapped": {
                    "epistemic_tag": B6_EPISTEMIC_TAG,
                },
            }
        )
    return records


def export_plan_to_prometheus(
    plan: Dict[str, Any],
    *,
    cbom_governance: Optional[Dict[str, Any]] = None,
) -> str:
    """Export Plan B remediation & optional CBOM governance metrics in strict OpenMetrics 1.0 text format."""
    if not isinstance(plan, dict):
        raise ValueError("plan must be a dict")

    total_findings = _validate_nonneg_int(plan.get("total_findings", 0), "plan.total_findings")
    dry_run_diffs = _validate_nonneg_int(plan.get("dry_run_patch_diffs_count", 0), "plan.dry_run_patch_diffs_count")
    workstreams = plan.get("workstreams", [])
    if not isinstance(workstreams, list):
        raise ValueError("plan.workstreams must be a list")

    # Aggregate per normalized workstream label so duplicate entries NEVER produce duplicate OpenMetrics series
    agg: Dict[str, List[int]] = {}
    for ws in workstreams:
        if not isinstance(ws, dict):
            raise ValueError("Every entry in plan.workstreams must be a dict")
        ws_id = _prom_escape_label_value(ws.get("workstream", "UNKNOWN"), 32)
        p0 = _validate_nonneg_int(ws.get("p0_findings", 0), f"workstream[{ws_id}].p0_findings")
        p1 = _validate_nonneg_int(ws.get("p1_findings", 0), f"workstream[{ws_id}].p1_findings")
        ws_total = _validate_nonneg_int(ws.get("findings", p0 + p1), f"workstream[{ws_id}].findings")
        other = max(0, ws_total - p0 - p1)
        if ws_id not in agg:
            agg[ws_id] = [0, 0, 0]
        agg[ws_id][0] += p0
        agg[ws_id][1] += p1
        agg[ws_id][2] += other

    lines: List[str] = []
    if agg:
        lines.extend(
            [
                "# HELP socrate_cryptoshield_findings Active cryptographic findings grouped by Plan B workstream and priority.",
                "# TYPE socrate_cryptoshield_findings gauge",
            ]
        )
        for ws_id, (p0, p1, other) in agg.items():
            lines.append(f'socrate_cryptoshield_findings{{workstream="{ws_id}",priority="P0"}} {p0}')
            lines.append(f'socrate_cryptoshield_findings{{workstream="{ws_id}",priority="P1"}} {p1}')
            if other > 0:
                lines.append(f'socrate_cryptoshield_findings{{workstream="{ws_id}",priority="OTHER"}} {other}')

    lines.extend(
        [
            "# HELP socrate_cryptoshield_total_findings Total active cryptographic findings across all Plan B workstreams.",
            "# TYPE socrate_cryptoshield_total_findings gauge",
            f"socrate_cryptoshield_total_findings {total_findings}",
            "# HELP socrate_cryptoshield_dry_run_diffs Safe read-only remediation diffs generated.",
            "# TYPE socrate_cryptoshield_dry_run_diffs gauge",
            f"socrate_cryptoshield_dry_run_diffs {dry_run_diffs}",
        ]
    )

    if cbom_governance is not None:
        if not isinstance(cbom_governance, dict):
            raise ValueError("cbom_governance must be a dict")
        counts = cbom_governance.get("counts")
        if not isinstance(counts, dict):
            raise ValueError("cbom_governance.counts must be a dict")
        c_forb = _validate_nonneg_int(counts.get("forbidden_count", 0), "counts.forbidden_count")
        c_depr = _validate_nonneg_int(counts.get("deprecated_deadline_count", 0), "counts.deprecated_deadline_count")
        c_hndl = _validate_nonneg_int(counts.get("at_risk_hndl_count", 0), "counts.at_risk_hndl_count")
        c_int = _validate_nonneg_int(counts.get("interim_ok_count", 0), "counts.interim_ok_count")
        c_pqc = _validate_nonneg_int(counts.get("pqc_compliant_count", 0), "counts.pqc_compliant_count")
        c_unm = _validate_nonneg_int(counts.get("unmatched_count", 0), "counts.unmatched_count")
        ratio = _validate_ratio(cbom_governance.get("pqc_or_interim_ratio", 0.0), "pqc_or_interim_ratio")
        gate_pass = 1 if cbom_governance.get("verdict") == "PASS" else 0
        lines.extend(
            [
                "# HELP socrate_cryptoshield_cbom_assets CycloneDX 1.6 CBOM cryptographic assets by compliance status.",
                "# TYPE socrate_cryptoshield_cbom_assets gauge",
                f'socrate_cryptoshield_cbom_assets{{status="FORBIDDEN"}} {c_forb}',
                f'socrate_cryptoshield_cbom_assets{{status="DEPRECATED_DEADLINE"}} {c_depr}',
                f'socrate_cryptoshield_cbom_assets{{status="AT_RISK_HNDL"}} {c_hndl}',
                f'socrate_cryptoshield_cbom_assets{{status="INTERIM_OK"}} {c_int}',
                f'socrate_cryptoshield_cbom_assets{{status="PQC_COMPLIANT"}} {c_pqc}',
                f'socrate_cryptoshield_cbom_assets{{status="UNMATCHED"}} {c_unm}',
                "# HELP socrate_cryptoshield_pqc_readiness_ratio Fraction of CBOM crypto assets at INTERIM_OK or PQC_COMPLIANT.",
                "# TYPE socrate_cryptoshield_pqc_readiness_ratio gauge",
                f"socrate_cryptoshield_pqc_readiness_ratio {ratio:.4f}",
                "# HELP socrate_cryptoshield_governance_gate_pass Fail-closed CBOM governance gate status (1=PASS, 0=FAIL).",
                "# TYPE socrate_cryptoshield_governance_gate_pass gauge",
                f"socrate_cryptoshield_governance_gate_pass {gate_pass}",
            ]
        )

    lines.append("# EOF")
    return "\n".join(lines) + "\n"


def evaluate_cbom_governance_gate(
    cbom_doc: Dict[str, Any],
    *,
    max_forbidden: int = 0,
    max_deprecated_deadline: int = 0,
    max_at_risk_hndl: Optional[int] = None,
    min_pqc_or_interim_ratio: float = 0.0,
    allow_unknown: bool = False,
    allow_empty: bool = False,
) -> Dict[str, Any]:
    """Evaluate a CycloneDX 1.6 CBOM against fail-closed Plan B Wave B6 governance policy."""
    if not isinstance(cbom_doc, dict):
        raise ValueError("CBOM document must be a JSON object")
    if cbom_doc.get("bomFormat") != "CycloneDX":
        raise ValueError(f"Unsupported CBOM bomFormat: {cbom_doc.get('bomFormat')!r} (expected 'CycloneDX')")
    comps = cbom_doc.get("components")
    if not isinstance(comps, list):
        raise ValueError("CBOM document missing 'components' list")
    if len(comps) > MAX_EXPORT_FINDINGS:
        raise ValueError(f"CBOM components count ({len(comps)}) exceeds hard cap of {MAX_EXPORT_FINDINGS}")

    max_forb = _validate_nonneg_int(max_forbidden, "max_forbidden")
    max_depr = _validate_nonneg_int(max_deprecated_deadline, "max_deprecated_deadline")
    max_hndl: Optional[int] = (
        _validate_nonneg_int(max_at_risk_hndl, "max_at_risk_hndl")
        if max_at_risk_hndl is not None
        else None
    )
    min_ratio = _validate_ratio(min_pqc_or_interim_ratio, "min_pqc_or_interim_ratio")
    if not isinstance(allow_unknown, bool):
        raise ValueError("allow_unknown must be a boolean")
    if not isinstance(allow_empty, bool):
        raise ValueError("allow_empty must be a boolean")

    matched_report = match_cbom_to_plan_b(cbom_doc)
    assets = matched_report.get("matches", [])
    unmatched = matched_report.get("unmapped_components", [])

    forbidden_count = 0
    deprecated_deadline_count = 0
    at_risk_hndl_count = 0
    interim_ok_count = 0
    pqc_compliant_count = 0

    for a in assets:
        st = str(a.get("current_status", "")).upper()
        if st == "FORBIDDEN":
            forbidden_count += 1
        elif st == "DEPRECATED_DEADLINE":
            deprecated_deadline_count += 1
        elif st == "AT_RISK_HNDL":
            at_risk_hndl_count += 1
        elif st == "INTERIM_OK":
            interim_ok_count += 1
        elif st in ("COMMERCIAL_PQC_COMPLIANT", "CNSA_2_0_COMPLIANT"):
            pqc_compliant_count += 1
        else:
            raise ValueError(f"Unrecognized CBOM asset current_status: {st!r}")

    unmatched_count = len(unmatched)
    total_crypto_assets = len(assets) + unmatched_count
    raw_pqc_or_interim_ratio = (
        (interim_ok_count + pqc_compliant_count) / total_crypto_assets
        if total_crypto_assets > 0
        else 0.0
    )
    # Exact integer floor-truncation to 4 decimals (no IEEE-754 drift, and below-floor CBOMs NEVER round up to PASS)
    pqc_or_interim_ratio = (
        (((interim_ok_count + pqc_compliant_count) * 10000) // total_crypto_assets) / 10000.0
        if total_crypto_assets > 0
        else 0.0
    )

    violations: List[str] = []
    if total_crypto_assets == 0 and not allow_empty:
        violations.append(
            "Empty CBOM (0 cryptographic-asset components) rejected fail-closed (allow_empty=False)"
        )
    if forbidden_count > max_forb:
        violations.append(
            f"FORBIDDEN algorithms ({forbidden_count}) exceed policy ceiling ({max_forb})"
        )
    if deprecated_deadline_count > max_depr:
        violations.append(
            f"DEPRECATED_DEADLINE algorithms ({deprecated_deadline_count}, e.g. Chrome 164 P-256) exceed policy ceiling ({max_depr})"
        )
    if max_hndl is not None and at_risk_hndl_count > max_hndl:
        violations.append(
            f"AT_RISK_HNDL algorithms ({at_risk_hndl_count}) exceed policy ceiling ({max_hndl})"
        )
    if not allow_unknown and unmatched_count > 0:
        violations.append(
            f"Unrecognized cryptographic assets ({unmatched_count}) rejected fail-closed (allow_unknown=False)"
        )
    if total_crypto_assets > 0 and raw_pqc_or_interim_ratio < min_ratio:
        violations.append(
            f"PQC/Interim readiness ratio ({pqc_or_interim_ratio:.4f}) is below policy floor ({min_ratio:.4f})"
        )

    verdict = "PASS" if not violations else "FAIL"
    result: Dict[str, Any] = {
        "schema_version": SIEM_SCHEMA_VERSION,
        "gate": "SocrateAI-PlanB-WaveB6-CBOM-Governance",
        "epistemic_tag": B6_EPISTEMIC_TAG,
        "evaluated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verdict": verdict,
        "exit_code": 0 if verdict == "PASS" else 1,
        "policy": {
            "max_forbidden": max_forb,
            "max_deprecated_deadline": max_depr,
            "max_at_risk_hndl": max_hndl,
            "min_pqc_or_interim_ratio": min_ratio,
            "allow_unknown": allow_unknown,
            "allow_empty": allow_empty,
        },
        "counts": {
            "total_crypto_assets": total_crypto_assets,
            "forbidden_count": forbidden_count,
            "deprecated_deadline_count": deprecated_deadline_count,
            "at_risk_hndl_count": at_risk_hndl_count,
            "interim_ok_count": interim_ok_count,
            "pqc_compliant_count": pqc_compliant_count,
            "unmatched_count": unmatched_count,
        },
        "pqc_or_interim_ratio": pqc_or_interim_ratio,
        "chrome_164_p256_freeze_compliant": (
            (total_crypto_assets > 0 or allow_empty)
            and deprecated_deadline_count == 0
            and forbidden_count == 0
            and unmatched_count == 0
        ),
        "violations": violations,
        "unmatched_assets": [_scrub_siem_text(u, default="unknown", max_len=160) for u in unmatched[:50]],
        "unmatched_assets_truncated": unmatched_count > 50,
    }
    result["integrity_sha256"] = _canonical_sha256(result)
    return result


def evaluate_cbom_governance_file(
    cbom_path: Path,
    *,
    max_forbidden: int = 0,
    max_deprecated_deadline: int = 0,
    max_at_risk_hndl: Optional[int] = None,
    min_pqc_or_interim_ratio: float = 0.0,
    allow_unknown: bool = False,
    allow_empty: bool = False,
) -> Dict[str, Any]:
    """Load a CycloneDX 1.6 CBOM JSON safely (ancestor-symlink refusal, O_NONBLOCK 4 MiB cap, strict JSON) and evaluate governance gate."""
    p = Path(cbom_path)
    reject_symlink_components(p)
    raw = read_regular_file_bounded(p, MAX_CBOM_BYTES)
    doc = strict_json_loads(raw.decode("utf-8"))
    return evaluate_cbom_governance_gate(
        doc,
        max_forbidden=max_forbidden,
        max_deprecated_deadline=max_deprecated_deadline,
        max_at_risk_hndl=max_at_risk_hndl,
        min_pqc_or_interim_ratio=min_pqc_or_interim_ratio,
        allow_unknown=allow_unknown,
        allow_empty=allow_empty,
    )


# ---------------------------------------------------------------------------
# Plan B Wave B6.2 — OASIS SARIF v2.1.0 Exporter & CBOM Drift/Regression Gate
# ---------------------------------------------------------------------------

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"

_SARIF_LEVEL_MAP: Dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

_STATUS_RISK_ORDER: Dict[str, int] = {
    "FORBIDDEN": 5,
    "UNMATCHED": 4,
    "DEPRECATED_DEADLINE": 3,
    "AT_RISK_HNDL": 2,
    "INTERIM_OK": 1,
    "COMMERCIAL_PQC_COMPLIANT": 0,
    "CNSA_2_0_COMPLIANT": 0,
}


def _parse_sarif_location(location_raw: Any) -> Tuple[str, int]:
    """Parse `rel/path:line` into a strict RFC 3986 relative, zero-PII SARIF artifact URI and 1-based line number."""
    loc = _scrub_siem_text(location_raw, default="unknown", max_len=240)
    # Iteratively URL-decode up to 3 rounds so `%2e%2e` or double-encoded traversal cannot slip past
    for _ in range(3):
        dec = urllib.parse.unquote(loc)
        if dec == loc:
            break
        loc = dec
    loc = loc.replace("\\", "/")
    # Certificate findings: `path[:line][#member][cert#N:CN=...]`. Drop the certificate suffix; the line may then sit
    # before the member fragment (`k8s/s.yaml:7#tls.crt`). The fragment itself is stripped below.
    loc = re.sub(r"\[cert#[^\]]*\]$", "", loc) or "unknown"
    uri = loc
    line_num = 1
    m_line = re.search(r":(-?\d+)$", loc) or re.search(r":(-?\d+)(?=#[^/:]*$)", loc)
    if m_line:
        uri = loc[: m_line.start()] or "unknown"
        parsed_ln = int(m_line.group(1))
        line_num = parsed_ln if parsed_ln >= 1 else 1
    # Strip any nested URI schemes (`file://`, `https://`, etc.), leading slashes, and Windows drive prefixes (`C:/`, `D:/`)
    for _ in range(4):
        stripped = re.sub(r"^[A-Za-z][A-Za-z0-9+.-]*:(?://)?", "", uri).lstrip("/")
        if stripped == uri:
            break
        uri = stripped
    # Strip query strings and fragments
    uri = uri.split("?", 1)[0].split("#", 1)[0]
    raw_parts = [p.strip() for p in uri.lstrip("/").split("/") if p.strip() not in ("", ".")]
    safe_parts: List[str] = []
    for seg in raw_parts:
        if seg == ".." or (".." in seg and seg.strip(".") == ""):
            continue
        if re.fullmatch(r"[A-Za-z]:", seg):
            continue
        if seg.startswith("<") and seg.endswith(">"):
            # Drop `<HOME>` / `<REDACTED_*>` synthetic path-prefix markers rather than emitting illegal `<`/`>` in RFC 3986 URI
            continue
        # Remove any remaining angle brackets or control chars before strict RFC 3986 percent-encoding
        cleaned_seg = re.sub(r"[<>\"`]", "", seg)
        if cleaned_seg and cleaned_seg not in (".", ".."):
            safe_parts.append(urllib.parse.quote(cleaned_seg, safe="-._~"))
    safe_uri = "/".join(safe_parts) if safe_parts else "unknown"
    return safe_uri, line_num


def export_findings_to_sarif(
    findings: Sequence[Dict[str, Any]],
    *,
    tool_version: str = "2.14.0",
) -> Dict[str, Any]:
    """Export audit findings as strict OASIS SARIF v2.1.0 JSON (zero PII, masked secrets, GitHub Code Scanning ready)."""
    if not isinstance(findings, (list, tuple)):
        raise ValueError("findings must be a sequence of finding objects")
    if len(findings) > MAX_EXPORT_FINDINGS:
        raise ValueError(f"findings count ({len(findings)}) exceeds hard cap of {MAX_EXPORT_FINDINGS}")

    rules_by_id: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    occ_counts: Dict[Tuple[str, str, int, str], int] = {}

    for item in findings:
        if not isinstance(item, dict):
            raise ValueError("Every finding entry must be a dict")
        rule_id_raw = "unknown-rule" if item.get("rule_id") is None else str(item.get("rule_id"))
        rule_id = _scrub_siem_text(rule_id_raw, default="unknown-rule", max_len=96)
        sev_raw = "MEDIUM" if item.get("severity") is None else str(item.get("severity"))
        sev_u = sev_raw.strip().upper()
        sarif_level = _SARIF_LEVEL_MAP.get(sev_u, "warning")
        summary = _scrub_siem_text(item.get("summary"), default="Cryptographic policy finding", max_len=320)
        standard = _scrub_siem_text(item.get("standard"), default="NSA PP-26-4956", max_len=180)
        remediation = _scrub_siem_text(item.get("remediation"), default="Remediate cryptographic finding per Plan B.", max_len=360)
        token_src = "<REDACTED_SECRET>" if rule_id_raw.strip().lower().startswith("sec-") else item.get("matched_token")
        token = _scrub_siem_text(token_src, default="", max_len=120)
        uri, line_num = _parse_sarif_location(item.get("location"))

        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": re.sub(r"[^A-Za-z0-9]+", "", rule_id.title()) or "CryptoPolicyRule",
                "shortDescription": {"text": f"SocrateAI CryptoShield rule `{rule_id}` ({standard})"},
                "fullDescription": {"text": remediation},
                "defaultConfiguration": {"level": sarif_level},
                "properties": {
                    "tags": ["security", "cryptography", "pqc", "plan-b"],
                    "standard": standard,
                    "epistemic_tag": B6_EPISTEMIC_TAG,
                },
            }

        tok_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]
        fp_key = (rule_id, uri, line_num, tok_hash)
        occ = occ_counts.get(fp_key, 0)
        occ_counts[fp_key] = occ + 1
        fp_seed = json.dumps([rule_id, uri, line_num, tok_hash, occ], separators=(",", ":"), ensure_ascii=True)
        fingerprint = hashlib.sha256(fp_seed.encode("utf-8")).hexdigest()[:32]

        results.append(
            {
                "ruleId": rule_id,
                "level": sarif_level,
                "message": {"text": f"{summary} Remediation: {remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": line_num},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": fingerprint,
                },
                "properties": {
                    "severity": sev_u if sev_u in _SARIF_LEVEL_MAP else "MEDIUM",
                    "standard": standard,
                    "matched_token": token,
                    "epistemic_tag": B6_EPISTEMIC_TAG,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SocrateAI CryptoShield",
                        "version": _scrub_siem_text(tool_version, default="2.14.0", max_len=32),
                        "informationUri": "https://github.com/xaviercallens/SocrateAI-Scientific-CryptoShield",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
                "properties": {
                    "epistemic_tag": B6_EPISTEMIC_TAG,
                },
            }
        ],
    }


def _extract_cbom_multiset(cbom_doc: Dict[str, Any]) -> Tuple[Counter[Tuple[str, str]], Counter[str]]:
    """Return `(matched_multiset[(matched_standard, status)], unmatched_multiset[scrubbed_name])` for a CBOM."""
    matched_report = match_cbom_to_plan_b(cbom_doc)
    matched_counter: Counter[Tuple[str, str]] = Counter()
    for a in matched_report.get("matches", []):
        raw_std = a.get("matched_standard") or a.get("canonical_name")
        if not isinstance(raw_std, str) or not raw_std.strip():
            raise ValueError(f"Malformed CBOM match entry missing 'matched_standard': {a!r}")
        cname = _scrub_siem_text(raw_std, default="", max_len=96)
        if not cname:
            raise ValueError(f"Malformed CBOM match entry with empty sanitized standard name: {a!r}")
        st = str(a.get("current_status", "")).strip().upper()
        if st not in _STATUS_RISK_ORDER:
            raise ValueError(f"Unrecognized CBOM asset current_status: {st!r}")
        matched_counter[(cname, st)] += 1
    unmatched_counter: Counter[str] = Counter()
    for u in matched_report.get("unmapped_components", []):
        unmatched_counter[_scrub_siem_text(u, default="unknown", max_len=120)] += 1
    return matched_counter, unmatched_counter


def diff_cbom_governance_snapshots(
    baseline_cbom: Dict[str, Any],
    candidate_cbom: Dict[str, Any],
    *,
    allow_unknown: bool = False,
    allow_empty: bool = False,
    max_ratio_drop: float = 0.0,
) -> Dict[str, Any]:
    """Compare a candidate CycloneDX 1.6 CBOM against a baseline CBOM to detect cryptographic regressions fail-closed."""
    ratio_tol = _validate_ratio(max_ratio_drop, "max_ratio_drop")
    if not isinstance(allow_unknown, bool):
        raise ValueError("allow_unknown must be a boolean")
    if not isinstance(allow_empty, bool):
        raise ValueError("allow_empty must be a boolean")

    # Validate structure & compute full governance metrics for both snapshots
    base_eval = evaluate_cbom_governance_gate(
        baseline_cbom,
        max_forbidden=MAX_EXPORT_FINDINGS,
        max_deprecated_deadline=MAX_EXPORT_FINDINGS,
        allow_unknown=True,
        allow_empty=True,
    )
    cand_eval = evaluate_cbom_governance_gate(
        candidate_cbom,
        max_forbidden=MAX_EXPORT_FINDINGS,
        max_deprecated_deadline=MAX_EXPORT_FINDINGS,
        allow_unknown=True,
        allow_empty=True,
    )

    base_matched, base_unmatched = _extract_cbom_multiset(baseline_cbom)
    cand_matched, cand_unmatched = _extract_cbom_multiset(candidate_cbom)

    added_matched = cand_matched - base_matched
    removed_matched = base_matched - cand_matched
    added_unmatched = cand_unmatched - base_unmatched
    removed_unmatched = base_unmatched - cand_unmatched

    newly_introduced_regressive: List[Dict[str, Any]] = []
    newly_introduced_compliant: List[Dict[str, Any]] = []
    for (cname, st), delta in sorted(added_matched.items(), key=lambda kv: (-_STATUS_RISK_ORDER.get(kv[0][1], 0), kv[0][0])):
        entry = {"canonical_name": cname, "status": st, "delta_count": delta}
        if st in ("FORBIDDEN", "DEPRECATED_DEADLINE", "AT_RISK_HNDL"):
            newly_introduced_regressive.append(entry)
        else:
            newly_introduced_compliant.append(entry)
    for uname, delta in sorted(added_unmatched.items()):
        newly_introduced_regressive.append({"canonical_name": uname, "status": "UNMATCHED", "delta_count": delta})

    retired_legacy: List[Dict[str, Any]] = []
    removed_compliant: List[Dict[str, Any]] = []
    for (cname, st), delta in sorted(removed_matched.items(), key=lambda kv: (-_STATUS_RISK_ORDER.get(kv[0][1], 0), kv[0][0])):
        entry = {"canonical_name": cname, "status": st, "delta_count": delta}
        if st in ("FORBIDDEN", "DEPRECATED_DEADLINE", "AT_RISK_HNDL"):
            retired_legacy.append(entry)
        else:
            removed_compliant.append(entry)
    for uname, delta in sorted(removed_unmatched.items()):
        retired_legacy.append({"canonical_name": uname, "status": "UNMATCHED", "delta_count": delta})

    bc = base_eval["counts"]
    cc = cand_eval["counts"]
    base_ratio = float(base_eval["pqc_or_interim_ratio"])
    cand_ratio = float(cand_eval["pqc_or_interim_ratio"])
    ratio_delta = round(cand_ratio - base_ratio, 4)

    regressions: List[str] = []
    if cc["total_crypto_assets"] == 0 and not allow_empty:
        regressions.append("Candidate CBOM is empty (0 cryptographic-asset components); rejected fail-closed (allow_empty=False).")
    if bc["total_crypto_assets"] == 0 and not allow_empty:
        regressions.append("Baseline CBOM is empty (0 cryptographic-asset components); rejected fail-closed (allow_empty=False).")

    new_forb = sum(d for (_, st), d in added_matched.items() if st == "FORBIDDEN")
    new_depr = sum(d for (_, st), d in added_matched.items() if st == "DEPRECATED_DEADLINE")
    new_hndl = sum(d for (_, st), d in added_matched.items() if st == "AT_RISK_HNDL")
    new_unm = sum(added_unmatched.values())

    if new_forb > 0:
        regressions.append(f"Candidate introduced {new_forb} new FORBIDDEN cryptographic asset(s).")
    if new_depr > 0:
        regressions.append(f"Candidate introduced {new_depr} new DEPRECATED_DEADLINE asset(s) (e.g. Chrome 164 P-256 / RSA-2048).")
    if new_hndl > 0:
        regressions.append(f"Candidate introduced {new_hndl} new AT_RISK_HNDL cryptographic asset(s).")
    if new_unm > 0 and not allow_unknown:
        regressions.append(f"Candidate introduced {new_unm} unrecognized cryptographic asset(s) (allow_unknown=False).")
    # HIGH-1: Block silent PQC -> classical INTERIM_OK downgrade or deletion of PQC-compliant assets
    if cc["pqc_compliant_count"] < bc["pqc_compliant_count"]:
        regressions.append(
            f"PQC-compliant asset count regressed from {bc['pqc_compliant_count']} to {cc['pqc_compliant_count']} "
            "(downgrade from PQC to classical INTERIM_OK or removal of PQC assets is forbidden fail-closed)."
        )
    if cc["total_crypto_assets"] > 0 and bc["total_crypto_assets"] > 0:
        # Exact rational Fraction check (LOW-1): zero IEEE-754 float drift on readiness & PQC-only ratios
        tol_frac = Fraction(str(ratio_tol))
        base_ok_frac = Fraction(bc["interim_ok_count"] + bc["pqc_compliant_count"], bc["total_crypto_assets"])
        cand_ok_frac = Fraction(cc["interim_ok_count"] + cc["pqc_compliant_count"], cc["total_crypto_assets"])
        ok_drop = base_ok_frac - cand_ok_frac
        if ok_drop > tol_frac:
            regressions.append(
                f"PQC/Interim readiness ratio regressed from {base_ratio:.4f} to {cand_ratio:.4f} "
                f"(exact drop={float(ok_drop):.6f} > max_ratio_drop={ratio_tol:.4f})."
            )
        base_pqc_frac = Fraction(bc["pqc_compliant_count"], bc["total_crypto_assets"])
        cand_pqc_frac = Fraction(cc["pqc_compliant_count"], cc["total_crypto_assets"])
        pqc_drop = base_pqc_frac - cand_pqc_frac
        if pqc_drop > tol_frac:
            regressions.append(
                f"PQC-only readiness ratio regressed from {float(base_pqc_frac):.4f} to {float(cand_pqc_frac):.4f} "
                f"(exact drop={float(pqc_drop):.6f} > max_ratio_drop={ratio_tol:.4f})."
            )

    verdict = "PASS" if not regressions else "FAIL"
    report: Dict[str, Any] = {
        "schema_version": SIEM_SCHEMA_VERSION,
        "gate": "SocrateAI-PlanB-WaveB6.2-CBOM-Drift-Regression-Diff",
        "epistemic_tag": B6_EPISTEMIC_TAG,
        "evaluated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "regression_verdict": verdict,
        "exit_code": 0 if verdict == "PASS" else 1,
        "policy": {
            "allow_unknown": allow_unknown,
            "allow_empty": allow_empty,
            "max_ratio_drop": ratio_tol,
        },
        "baseline_summary": {
            "counts": bc,
            "pqc_or_interim_ratio": base_ratio,
            "pqc_only_ratio": (
                ((bc["pqc_compliant_count"] * 10000) // bc["total_crypto_assets"]) / 10000.0
                if bc["total_crypto_assets"] > 0
                else 0.0
            ),
        },
        "candidate_summary": {
            "counts": cc,
            "pqc_or_interim_ratio": cand_ratio,
            "pqc_only_ratio": (
                ((cc["pqc_compliant_count"] * 10000) // cc["total_crypto_assets"]) / 10000.0
                if cc["total_crypto_assets"] > 0
                else 0.0
            ),
        },
        "deltas": {
            "total_crypto_assets_delta": cc["total_crypto_assets"] - bc["total_crypto_assets"],
            "forbidden_delta": cc["forbidden_count"] - bc["forbidden_count"],
            "deprecated_deadline_delta": cc["deprecated_deadline_count"] - bc["deprecated_deadline_count"],
            "at_risk_hndl_delta": cc["at_risk_hndl_count"] - bc["at_risk_hndl_count"],
            "interim_ok_delta": cc["interim_ok_count"] - bc["interim_ok_count"],
            "pqc_compliant_delta": cc["pqc_compliant_count"] - bc["pqc_compliant_count"],
            "unmatched_delta": cc["unmatched_count"] - bc["unmatched_count"],
            "pqc_or_interim_ratio_delta": ratio_delta,
        },
        "newly_introduced_regressive": newly_introduced_regressive[:100],
        "newly_introduced_regressive_truncated": len(newly_introduced_regressive) > 100,
        "newly_introduced_compliant": newly_introduced_compliant[:100],
        "newly_introduced_compliant_truncated": len(newly_introduced_compliant) > 100,
        "retired_legacy_assets": retired_legacy[:100],
        "retired_legacy_assets_truncated": len(retired_legacy) > 100,
        "removed_compliant_assets": removed_compliant[:100],
        "removed_compliant_assets_truncated": len(removed_compliant) > 100,
        "regressions": regressions,
    }
    report["integrity_sha256"] = _canonical_sha256(report)
    return report


def diff_cbom_governance_files(
    baseline_path: Path,
    candidate_path: Path,
    *,
    allow_unknown: bool = False,
    allow_empty: bool = False,
    max_ratio_drop: float = 0.0,
) -> Dict[str, Any]:
    """Load baseline and candidate CycloneDX 1.6 CBOM JSONs fail-closed (symlink refusal, 4 MiB cap, strict JSON) and diff."""
    bp = Path(baseline_path)
    cp = Path(candidate_path)
    reject_symlink_components(bp)
    reject_symlink_components(cp)
    base_doc = strict_json_loads(read_regular_file_bounded(bp, MAX_CBOM_BYTES).decode("utf-8"))
    cand_doc = strict_json_loads(read_regular_file_bounded(cp, MAX_CBOM_BYTES).decode("utf-8"))
    return diff_cbom_governance_snapshots(
        base_doc,
        cand_doc,
        allow_unknown=allow_unknown,
        allow_empty=allow_empty,
        max_ratio_drop=max_ratio_drop,
    )


# ---------------------------------------------------------------------------
# Plan B Wave B6.3 — In-Toto v1 / DSSE CBOM Attestations & Multi-Framework
# Compliance Control Matrix (NSA PP-26-4956, NIST IR 8547, Chrome 164, DORA, PCI 4.0.1)
# ---------------------------------------------------------------------------

IN_TOTO_STATEMENT_V1_TYPE = "https://in-toto.io/Statement/v1"
CBOM_GATE_PREDICATE_V1_TYPE = "https://socrateai.org/attestations/cbom-gate/v1"
DSSE_IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_SUBJECT_NAME_RE = re.compile(r"\A[A-Za-z0-9._/@:+-]{1,256}\Z")


def dsse_pae_bytes(payload_type: str, payload: bytes) -> bytes:
    """Compute canonical DSSE v1 Pre-Authentication Encoding (PAE) bytes."""
    if not isinstance(payload_type, str) or not payload_type or any(ord(c) < 32 or ord(c) > 126 for c in payload_type):
        raise ValueError("DSSE payload_type must be a non-empty printable ASCII string")
    if not isinstance(payload, (bytes, bytearray)):
        raise ValueError("DSSE payload must be raw bytes")
    pt_b = payload_type.encode("ascii")
    pl_b = bytes(payload)
    return b"DSSEv1 " + str(len(pt_b)).encode("ascii") + b" " + pt_b + b" " + str(len(pl_b)).encode("ascii") + b" " + pl_b


def _require_aware_utc(ts: Optional[dt.datetime], param_name: str = "now_utc") -> dt.datetime:
    """Validate optional datetime is timezone-aware (reject naive datetimes to prevent host-TZ drift, MEDIUM-1)."""
    if ts is None:
        return dt.datetime.now(dt.timezone.utc)
    if not isinstance(ts, dt.datetime) or ts.tzinfo is None or ts.utcoffset() is None:
        raise ValueError(f"{param_name} must be a timezone-aware datetime (got {ts!r})")
    return ts.astimezone(dt.timezone.utc)


def _parse_iso_utc(ts: Any) -> dt.datetime:
    if not isinstance(ts, str) or not ts.endswith("Z"):
        raise ValueError(f"Timestamp must be ISO-8601 UTC string ending with 'Z', got {ts!r}")
    parsed = dt.datetime.fromisoformat(ts[:-1] + "+00:00")
    if parsed.tzinfo is None:
        raise ValueError("Timestamp missing timezone info")
    return parsed.astimezone(dt.timezone.utc)


def build_in_toto_cbom_attestation(
    cbom_doc: Dict[str, Any],
    *,
    subject_name: str,
    subject_sha256: str,
    max_forbidden: int = 0,
    max_deprecated_deadline: int = 0,
    max_at_risk_hndl: Optional[int] = None,
    min_pqc_or_interim_ratio: float = 0.0,
    allow_unknown: bool = False,
    allow_empty: bool = False,
    now_utc: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """Build a canonical, tamper-evident in-toto v1 CBOM Governance Attestation & DSSE PAE digest."""
    if not isinstance(subject_name, str) or not _SUBJECT_NAME_RE.match(subject_name):
        raise ValueError(f"Invalid attestation subject_name: {subject_name!r}")
    if not isinstance(subject_sha256, str) or not _SHA256_HEX_RE.match(subject_sha256.lower()):
        raise ValueError("subject_sha256 must be a valid 64-char hex SHA-256 digest")
    ts_dt = _require_aware_utc(now_utc, "now_utc")
    norm_sub_sha = subject_sha256.lower()

    gate_report = evaluate_cbom_governance_gate(
        cbom_doc,
        max_forbidden=max_forbidden,
        max_deprecated_deadline=max_deprecated_deadline,
        max_at_risk_hndl=max_at_risk_hndl,
        min_pqc_or_interim_ratio=min_pqc_or_interim_ratio,
        allow_unknown=allow_unknown,
        allow_empty=allow_empty,
    )
    issued_utc = ts_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    statement: Dict[str, Any] = {
        "_type": IN_TOTO_STATEMENT_V1_TYPE,
        "subject": [
            {
                "name": subject_name,
                "digest": {"sha256": norm_sub_sha},
            }
        ],
        "predicateType": CBOM_GATE_PREDICATE_V1_TYPE,
        "predicate": {
            "epistemic_tag": B6_EPISTEMIC_TAG,
            "issued_utc": issued_utc,
            "tool": "SocrateAI-CryptoShield-WaveB6.3",
            "gate_report": gate_report,
        },
    }
    canonical_stmt_bytes = json.dumps(
        statement, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")
    stmt_sha256 = hashlib.sha256(canonical_stmt_bytes).hexdigest()
    pae_bytes = dsse_pae_bytes(DSSE_IN_TOTO_PAYLOAD_TYPE, canonical_stmt_bytes)
    pae_sha256 = hashlib.sha256(pae_bytes).hexdigest()

    return {
        "epistemic_tag": B6_EPISTEMIC_TAG,
        "statement": statement,
        "statement_sha256": stmt_sha256,
        "dsse_envelope_unsigned": {
            "payloadType": DSSE_IN_TOTO_PAYLOAD_TYPE,
            "payload": base64.b64encode(canonical_stmt_bytes).decode("ascii"),
            "signatures": [],
        },
        "dsse_pae_sha256": pae_sha256,
    }


def _validate_gate_report_consistency(gate_rep: Dict[str, Any]) -> List[str]:
    """Validate internal consistency of `predicate.gate_report` so forged contradictory reports fail closed (HIGH-2)."""
    errs: List[str] = []
    verdict = gate_rep.get("verdict")
    if verdict not in ("PASS", "FAIL"):
        errs.append(f"Invalid gate_report.verdict: {verdict!r}")
        return errs
    exit_code = gate_rep.get("exit_code")
    if isinstance(exit_code, bool) or not isinstance(exit_code, int):
        errs.append("gate_report.exit_code must be an integer")
    elif (verdict == "PASS" and exit_code != 0) or (verdict == "FAIL" and exit_code == 0):
        errs.append(f"gate_report.exit_code ({exit_code}) contradicts verdict ({verdict})")

    violations = gate_rep.get("violations")
    if not isinstance(violations, list) or not all(isinstance(v, str) for v in violations):
        errs.append("gate_report.violations must be a list of strings")
    elif verdict == "PASS" and len(violations) > 0:
        errs.append("gate_report claims PASS while violations list is non-empty")
    elif verdict == "FAIL" and len(violations) == 0:
        errs.append("gate_report claims FAIL while violations list is empty")

    counts = gate_rep.get("counts")
    policy = gate_rep.get("policy")
    if not isinstance(counts, dict) or not isinstance(policy, dict):
        errs.append("gate_report must include dict 'counts' and 'policy'")
        return errs

    req_count_keys = (
        "total_crypto_assets",
        "forbidden_count",
        "deprecated_deadline_count",
        "at_risk_hndl_count",
        "interim_ok_count",
        "pqc_compliant_count",
        "unmatched_count",
    )
    c_vals: Dict[str, int] = {}
    for ck in req_count_keys:
        cv = counts.get(ck)
        if isinstance(cv, bool) or not isinstance(cv, int) or cv < 0:
            errs.append(f"gate_report.counts.{ck} must be a non-negative integer")
        else:
            c_vals[ck] = cv
    if len(c_vals) != len(req_count_keys):
        return errs

    bucket_sum = (
        c_vals["forbidden_count"]
        + c_vals["deprecated_deadline_count"]
        + c_vals["at_risk_hndl_count"]
        + c_vals["interim_ok_count"]
        + c_vals["pqc_compliant_count"]
        + c_vals["unmatched_count"]
    )
    if bucket_sum != c_vals["total_crypto_assets"]:
        errs.append(
            f"gate_report.counts bucket sum ({bucket_sum}) does not equal total_crypto_assets ({c_vals['total_crypto_assets']})"
        )

    max_forb = policy.get("max_forbidden")
    max_depr = policy.get("max_deprecated_deadline")
    max_hndl = policy.get("max_at_risk_hndl")
    min_ratio = policy.get("min_pqc_or_interim_ratio")
    allow_unk = policy.get("allow_unknown")
    allow_emp = policy.get("allow_empty")
    if isinstance(max_forb, bool) or not isinstance(max_forb, int) or max_forb < 0:
        errs.append("gate_report.policy.max_forbidden must be a non-negative integer")
    if isinstance(max_depr, bool) or not isinstance(max_depr, int) or max_depr < 0:
        errs.append("gate_report.policy.max_deprecated_deadline must be a non-negative integer")
    if max_hndl is not None and (isinstance(max_hndl, bool) or not isinstance(max_hndl, int) or max_hndl < 0):
        errs.append("gate_report.policy.max_at_risk_hndl must be None or a non-negative integer")
    if isinstance(min_ratio, bool) or not isinstance(min_ratio, (int, float)) or not math.isfinite(float(min_ratio)) or not (0.0 <= float(min_ratio) <= 1.0):
        errs.append("gate_report.policy.min_pqc_or_interim_ratio must be in [0.0, 1.0]")
    if not isinstance(allow_unk, bool) or not isinstance(allow_emp, bool):
        errs.append("gate_report.policy allow_unknown/allow_empty must be booleans")
    if errs:
        return errs

    if verdict == "PASS":
        if c_vals["total_crypto_assets"] == 0 and not allow_emp:
            errs.append("gate_report claims PASS on empty CBOM with allow_empty=False")
        if c_vals["forbidden_count"] > max_forb:
            errs.append(f"gate_report claims PASS despite forbidden_count ({c_vals['forbidden_count']}) > max_forbidden ({max_forb})")
        if c_vals["deprecated_deadline_count"] > max_depr:
            errs.append(f"gate_report claims PASS despite deprecated_deadline_count ({c_vals['deprecated_deadline_count']}) > max_deprecated_deadline ({max_depr})")
        if max_hndl is not None and c_vals["at_risk_hndl_count"] > max_hndl:
            errs.append(f"gate_report claims PASS despite at_risk_hndl_count ({c_vals['at_risk_hndl_count']}) > max_at_risk_hndl ({max_hndl})")
        if c_vals["unmatched_count"] > 0 and not allow_unk:
            errs.append(f"gate_report claims PASS despite unmatched_count ({c_vals['unmatched_count']}) > 0 with allow_unknown=False")
        if c_vals["total_crypto_assets"] > 0:
            ratio_f = Fraction(c_vals["interim_ok_count"] + c_vals["pqc_compliant_count"], c_vals["total_crypto_assets"])
            if ratio_f < Fraction(str(float(min_ratio))):
                errs.append("gate_report claims PASS despite pqc_or_interim_ratio below policy floor")
    return errs


def verify_in_toto_cbom_attestation(
    attestation_bundle: Dict[str, Any],
    *,
    expected_subject_sha256: Optional[str] = None,
    max_age_hours: float = 168.0,
    max_future_skew_seconds: float = 300.0,
    require_pass_verdict: bool = True,
    require_signature: bool = False,
    signature_verifier: Optional[Any] = None,
    now_utc: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """Fail-closed offline verifier for in-toto v1 CBOM Governance Attestation bundles."""
    if isinstance(max_age_hours, bool) or not isinstance(max_age_hours, (int, float)) or not math.isfinite(float(max_age_hours)) or float(max_age_hours) <= 0:
        raise ValueError(f"max_age_hours must be a positive finite number, got {max_age_hours!r}")
    if isinstance(max_future_skew_seconds, bool) or not isinstance(max_future_skew_seconds, (int, float)) or not math.isfinite(float(max_future_skew_seconds)) or float(max_future_skew_seconds) < 0:
        raise ValueError(f"max_future_skew_seconds must be a non-negative finite number, got {max_future_skew_seconds!r}")
    if not isinstance(require_pass_verdict, bool):
        raise ValueError(f"require_pass_verdict must be a bool, got {require_pass_verdict!r}")
    if not isinstance(require_signature, bool):
        raise ValueError(f"require_signature must be a bool, got {require_signature!r}")
    if signature_verifier is not None and not callable(signature_verifier):
        raise ValueError("signature_verifier must be callable when provided")
    if expected_subject_sha256 is not None:
        if not isinstance(expected_subject_sha256, str) or not _SHA256_HEX_RE.match(expected_subject_sha256.lower()):
            raise ValueError("expected_subject_sha256 must be a valid 64-char hex SHA-256 digest")
    ref_now = _require_aware_utc(now_utc, "now_utc")

    errors: List[str] = []
    if not isinstance(attestation_bundle, dict):
        return {
            "epistemic_tag": B6_EPISTEMIC_TAG,
            "verified": False,
            "verdict": "FAIL",
            "signature_verified": False,
            "verification_mode": "failed",
            "errors": ["Attestation bundle must be a JSON object"],
        }

    stmt = attestation_bundle.get("statement")
    if not isinstance(stmt, dict):
        return {
            "epistemic_tag": B6_EPISTEMIC_TAG,
            "verified": False,
            "verdict": "FAIL",
            "signature_verified": False,
            "verification_mode": "failed",
            "errors": ["Missing or invalid 'statement' object"],
        }

    if stmt.get("_type") != IN_TOTO_STATEMENT_V1_TYPE:
        errors.append(f"Unsupported in-toto statement _type: {stmt.get('_type')!r}")
    if stmt.get("predicateType") != CBOM_GATE_PREDICATE_V1_TYPE:
        errors.append(f"Unsupported predicateType: {stmt.get('predicateType')!r}")

    subjects = stmt.get("subject")
    all_subject_shas: List[str] = []
    if not isinstance(subjects, list) or len(subjects) == 0:
        errors.append("in-toto statement must include at least one subject")
    else:
        for s_idx, sub in enumerate(subjects):
            if not isinstance(sub, dict):
                errors.append(f"subject[{s_idx}] is not an object")
                continue
            s_name = sub.get("name")
            if not isinstance(s_name, str) or not _SUBJECT_NAME_RE.match(s_name):
                errors.append(f"subject[{s_idx}] has invalid name")
            dig = sub.get("digest")
            if not isinstance(dig, dict) or not isinstance(dig.get("sha256"), str) or not _SHA256_HEX_RE.match(dig["sha256"].lower()):
                errors.append(f"subject[{s_idx}] missing valid 64-hex digest.sha256")
            else:
                sub_sha_low = dig["sha256"].lower()
                all_subject_shas.append(sub_sha_low)
                if expected_subject_sha256 is not None and not hmac.compare_digest(sub_sha_low, expected_subject_sha256.lower()):
                    errors.append(f"subject[{s_idx}] digest.sha256 does not match expected artifact digest")

    # Verify statement_sha256 & strict DSSE envelope + PAE parity (CRITICAL-1)
    try:
        canonical_stmt_bytes = json.dumps(
            stmt, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        ).encode("utf-8")
        recalc_stmt_sha = hashlib.sha256(canonical_stmt_bytes).hexdigest()
    except (TypeError, ValueError) as exc:
        return {
            "epistemic_tag": B6_EPISTEMIC_TAG,
            "verified": False,
            "verdict": "FAIL",
            "signature_verified": False,
            "verification_mode": "failed",
            "errors": [f"Statement serialization error: {exc}"],
        }

    claimed_stmt_sha = attestation_bundle.get("statement_sha256")
    if not isinstance(claimed_stmt_sha, str) or not _SHA256_HEX_RE.match(claimed_stmt_sha.lower()):
        errors.append("Missing or malformed statement_sha256")
    elif not hmac.compare_digest(claimed_stmt_sha.lower(), recalc_stmt_sha):
        errors.append("statement_sha256 mismatch (statement was tampered after issuance)")

    has_unsigned_env = "dsse_envelope_unsigned" in attestation_bundle
    has_signed_env = "dsse_envelope" in attestation_bundle
    sig_verified = False
    if has_unsigned_env and has_signed_env:
        errors.append("Ambiguous attestation bundle: both 'dsse_envelope_unsigned' and 'dsse_envelope' are present")
    elif not has_unsigned_env and not has_signed_env:
        errors.append("Missing required DSSE envelope ('dsse_envelope_unsigned' or 'dsse_envelope')")
    else:
        dsse_env = attestation_bundle["dsse_envelope"] if has_signed_env else attestation_bundle["dsse_envelope_unsigned"]
        if not isinstance(dsse_env, dict) or not dsse_env:
            errors.append("DSSE envelope must be a non-empty JSON object")
        else:
            if dsse_env.get("payloadType") != DSSE_IN_TOTO_PAYLOAD_TYPE:
                errors.append(f"Unexpected DSSE payloadType: {dsse_env.get('payloadType')!r}")
            sigs = dsse_env.get("signatures")
            sigs_valid = isinstance(sigs, list)
            if not sigs_valid:
                errors.append("DSSE envelope 'signatures' must be a list")
            else:
                for sig_i, sig_entry in enumerate(sigs):
                    if not isinstance(sig_entry, dict) or not isinstance(sig_entry.get("sig"), str) or not sig_entry["sig"]:
                        sigs_valid = False
                        errors.append(f"DSSE envelope signatures[{sig_i}] must be an object with non-empty 'sig' string")
            p_b64 = dsse_env.get("payload")
            if not isinstance(p_b64, str) or not p_b64:
                errors.append("DSSE envelope missing non-empty base64 payload")
            else:
                pae_bytes: Optional[bytes] = None
                try:
                    decoded_pl = base64.b64decode(p_b64, validate=True)
                    if not hmac.compare_digest(decoded_pl, canonical_stmt_bytes):
                        errors.append("DSSE envelope payload does not match canonical statement bytes")
                    pae_bytes = dsse_pae_bytes(DSSE_IN_TOTO_PAYLOAD_TYPE, decoded_pl)
                    recalc_pae_sha = hashlib.sha256(pae_bytes).hexdigest()
                    claimed_pae_sha = attestation_bundle.get("dsse_pae_sha256")
                    if not isinstance(claimed_pae_sha, str) or not _SHA256_HEX_RE.match(claimed_pae_sha.lower()) or not hmac.compare_digest(claimed_pae_sha.lower(), recalc_pae_sha):
                        errors.append("dsse_pae_sha256 mismatch")
                except Exception as exc:
                    errors.append(f"Invalid DSSE base64 payload: {exc}")

                if pae_bytes is not None:
                    if signature_verifier is not None:
                        if not sigs_valid or not isinstance(sigs, list) or len(sigs) == 0:
                            errors.append("DSSE envelope contains no valid signatures for signature_verifier")
                        else:
                            try:
                                res_sv = signature_verifier(pae_bytes, sigs)
                                if res_sv is True:
                                    sig_verified = True
                                else:
                                    errors.append("DSSE cryptographic signature_verifier rejected envelope signatures")
                            except Exception as sv_exc:
                                errors.append(f"DSSE signature_verifier raised error: {sv_exc}")
                    elif require_signature:
                        errors.append("require_signature=True requires a cryptographic signature_verifier and non-empty DSSE signatures")

    # Verify predicate gate_report integrity_sha256, internal consistency (HIGH-2), freshness, and verdict
    pred = stmt.get("predicate")
    gate_verdict = "UNKNOWN"
    age_hours: Optional[float] = None
    if not isinstance(pred, dict):
        errors.append("Missing or invalid statement.predicate")
    else:
        issued_raw = pred.get("issued_utc")
        try:
            issued_dt = _parse_iso_utc(issued_raw)
            delta_sec = (ref_now - issued_dt).total_seconds()
            if delta_sec < -float(max_future_skew_seconds):
                errors.append(f"Attestation issued_utc is in the future by {-delta_sec:.1f}s (exceeds {max_future_skew_seconds}s skew)")
            age_hours = round(max(0.0, delta_sec) / 3600.0, 4)
            if delta_sec > float(max_age_hours) * 3600.0:
                errors.append(f"Attestation expired: age {age_hours:.2f}h exceeds max_age_hours={max_age_hours}")
        except Exception as exc:
            errors.append(f"Invalid predicate.issued_utc: {exc}")

        gate_rep = pred.get("gate_report")
        if not isinstance(gate_rep, dict):
            errors.append("Missing or invalid predicate.gate_report")
        else:
            gate_verdict = str(gate_rep.get("verdict", "UNKNOWN"))
            claimed_gate_sha = gate_rep.get("integrity_sha256")
            if not isinstance(claimed_gate_sha, str) or not _SHA256_HEX_RE.match(claimed_gate_sha.lower()):
                errors.append("predicate.gate_report missing valid integrity_sha256")
            else:
                recalc_gate_sha = _canonical_sha256(gate_rep)
                if not hmac.compare_digest(claimed_gate_sha.lower(), recalc_gate_sha):
                    errors.append("predicate.gate_report.integrity_sha256 mismatch (gate report tampered)")
            errors.extend(_validate_gate_report_consistency(gate_rep))
            if require_pass_verdict and gate_verdict != "PASS":
                errors.append(f"Attested CBOM governance gate verdict is {gate_verdict!r} (expected 'PASS')")

    verified = len(errors) == 0
    return {
        "epistemic_tag": B6_EPISTEMIC_TAG,
        "verified": verified,
        "verdict": "PASS" if verified else "FAIL",
        "signature_verified": sig_verified,
        "verification_mode": "cryptographically_signed" if (verified and sig_verified) else ("unsigned_integrity_only" if verified else "failed"),
        "gate_verdict": gate_verdict,
        "subject_sha256": all_subject_shas[0] if all_subject_shas else "",
        "subject_sha256s": all_subject_shas,
        "statement_sha256": recalc_stmt_sha,
        "age_hours": age_hours,
        "errors": errors,
    }


def evaluate_compliance_frameworks(
    cbom_doc: Dict[str, Any],
    *,
    attestation_verified: bool = False,
    allow_unknown: bool = False,
) -> Dict[str, Any]:
    """Map a CycloneDX 1.6 CBOM against 5 real regulatory/standards frameworks (OFFICIAL_POLICY)."""
    if not isinstance(attestation_verified, bool):
        raise ValueError(f"attestation_verified must be a bool, got {attestation_verified!r}")
    if not isinstance(allow_unknown, bool):
        raise ValueError(f"allow_unknown must be a bool, got {allow_unknown!r}")

    gate = evaluate_cbom_governance_gate(
        cbom_doc,
        max_forbidden=0,
        max_deprecated_deadline=0,
        allow_unknown=allow_unknown,
        allow_empty=False,
    )
    c = gate["counts"]
    forb = int(c["forbidden_count"])
    depr = int(c["deprecated_deadline_count"])
    hndl = int(c["at_risk_hndl_count"])
    unm = int(c["unmatched_count"])
    pqc = int(c["pqc_compliant_count"])
    total = int(c["total_crypto_assets"])

    frameworks: List[Dict[str, Any]] = []

    def _add_fw(fw_id: str, name: str, controls: List[str], passed: bool, gaps: List[str]) -> None:
        frameworks.append({
            "framework_id": fw_id,
            "framework_name": name,
            "control_ids": controls,
            "status": "PASS" if passed else "FAIL",
            "gaps": gaps,
        })

    # 1. NSA PP-26-4956 & CNSA 2.0
    nsa_gaps: List[str] = []
    if total == 0:
        nsa_gaps.append("Empty CBOM: zero cryptographic assets inventoried.")
    if forb > 0:
        nsa_gaps.append(f"{forb} FORBIDDEN cryptographic asset(s) violate NSA PP-26-4956 Action 2.")
    if depr > 0:
        nsa_gaps.append(f"{depr} DEPRECATED_DEADLINE asset(s) below NSA PP-26-4956 Action 3 P-384/RSA-3072 interim floor.")
    if unm > 0 and not allow_unknown:
        nsa_gaps.append(f"{unm} unrecognized cryptographic asset(s) fail closed.")
    _add_fw("NSA-PP-26-4956-CNSA2", "NSA Advisory PP-26-4956 & CNSA 2.0", ["PP-26-4956-A2", "PP-26-4956-A3", "CNSA-2.0"], len(nsa_gaps) == 0, nsa_gaps)

    # 2. Google Chrome 164 (Mar 15, 2027 P-256 CA Distrust)
    c164_gaps: List[str] = []
    if total == 0:
        c164_gaps.append("Empty CBOM: cannot attest Chrome 164 P-256 CA readiness.")
    if depr > 0:
        c164_gaps.append(f"{depr} DEPRECATED_DEADLINE asset(s) (e.g. P-256 / RSA-2048) conflict with Chrome 164 Mar 15 2027 freeze.")
    if forb > 0:
        c164_gaps.append(f"{forb} FORBIDDEN cryptographic asset(s) fail Chrome 164 compliance posture.")
    if unm > 0 and not allow_unknown:
        c164_gaps.append(f"{unm} unrecognized cryptographic asset(s) prevent Chrome 164 CA freeze verification.")
    _add_fw("CHROME-164-CA-FREEZE", "Google Chrome 164 P-256 CA Freeze (Mar 15, 2027)", ["CHROME-164-CA-P384"], len(c164_gaps) == 0, c164_gaps)

    # 3. NIST IR 8547 ipd (Nov 2024 initial public draft; accelerated review announced Dec 3, 2026)
    nist_gaps: List[str] = []
    if total == 0:
        nist_gaps.append("Empty CBOM: zero cryptographic inventory for NIST IR 8547 migration plan.")
    if forb > 0 or depr > 0:
        nist_gaps.append(
            f"{forb} FORBIDDEN and {depr} DEPRECATED_DEADLINE asset(s) require immediate retirement "
            "(112-bit RSA/ECC deprecated after 2030 under NIST IR 8547 ipd, Nov 2024)."
        )
    if hndl > 0:
        nist_gaps.append(
            f"{hndl} AT_RISK_HNDL asset(s) (>=128-bit classical) require hybrid ML-KEM / FIPS 203-205 "
            "migration ahead of the 2035 disallowance in NIST IR 8547 ipd (Nov 2024; re-check against "
            "NIST's accelerated timeline announced Dec 3, 2026)."
        )
    if unm > 0 and not allow_unknown:
        nist_gaps.append(f"{unm} unrecognized cryptographic asset(s) fail NIST IR 8547 inventory completeness.")
    if pqc == 0 and total > 0:
        nist_gaps.append("Zero FIPS 203/204/205 / RFC 10024 PQC-compliant assets inventoried yet.")
    _add_fw(
        "NIST-IR-8547",
        "NIST IR 8547 ipd (Nov 2024) Transition to PQC (FIPS 203/204/205)",
        ["NIST-IR-8547-INV", "FIPS-203-204-205"],
        len(nist_gaps) == 0,
        nist_gaps,
    )

    # 4. EU DORA (Regulation 2022/2554 Art. 9 — Cryptographic Controls & Auditable Evidence)
    dora_gaps: List[str] = []
    if total == 0:
        dora_gaps.append("Empty CBOM fails DORA Art. 9 cryptographic asset inventory requirement.")
    if forb > 0 or depr > 0:
        dora_gaps.append(f"{forb} FORBIDDEN and {depr} DEPRECATED_DEADLINE asset(s) breach DORA Art. 9 strong-cryptography mandate.")
    if unm > 0 and not allow_unknown:
        dora_gaps.append(f"{unm} unrecognized cryptographic asset(s) fail DORA Art. 9 complete asset inventory.")
    if not attestation_verified:
        dora_gaps.append("Missing verified tamper-evident in-toto v1 CBOM attestation for DORA audit trail.")
    _add_fw("EU-DORA-ART9", "EU DORA Regulation 2022/2554 (Art. 9 Cryptographic Controls)", ["DORA-ART9-2", "DORA-RTS-ART6"], len(dora_gaps) == 0, dora_gaps)

    # 5. PCI-DSS v4.0.1 (Req. 4.2.1 — Strong Cryptography in Transit)
    pci_gaps: List[str] = []
    if total == 0:
        pci_gaps.append("Empty CBOM: no cryptographic inventory for PCI-DSS v4.0.1 Req. 4.2.1.")
    if forb > 0:
        pci_gaps.append(f"{forb} FORBIDDEN legacy protocol/cipher asset(s) violate PCI-DSS v4.0.1 Req. 4.2.1.")
    if depr > 0:
        pci_gaps.append(f"{depr} DEPRECATED_DEADLINE asset(s) require migration off deprecated key sizes/curves.")
    if unm > 0 and not allow_unknown:
        pci_gaps.append(f"{unm} unrecognized asset(s) prevent complete PCI-DSS cryptographic inventory attestation.")
    _add_fw("PCI-DSS-4.0.1-R4", "PCI-DSS v4.0.1 (Req. 4.2.1 Strong Cryptography)", ["PCI-4.2.1", "PCI-12.3.3"], len(pci_gaps) == 0, pci_gaps)

    passed_n = sum(1 for fw in frameworks if fw["status"] == "PASS")
    report: Dict[str, Any] = {
        "schema_version": SIEM_SCHEMA_VERSION,
        "gate": "SocrateAI-PlanB-WaveB6.3-Compliance-Control-Matrix",
        "epistemic_tag": B6_EPISTEMIC_TAG,
        "evaluated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "attestation_verified": attestation_verified,
        "frameworks_passed": passed_n,
        "frameworks_total": len(frameworks),
        "overall_status": "COMPLIANT" if passed_n == len(frameworks) else "GAPS_IDENTIFIED",
        "cbom_counts": c,
        "frameworks": frameworks,
    }
    report["integrity_sha256"] = _canonical_sha256(report)
    return report
