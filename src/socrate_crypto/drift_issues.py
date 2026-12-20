"""Idempotent baseline-drift GitHub Issue planner consuming `quick-protect --drift-out`.

Deduplicates newly introduced cryptographic findings by fingerprint, embeds `rule_catalog`
remediation inline, and outputs deterministic `create` / `skip_existing` / `close_resolved`
actions so CI creates **at most one issue per newly weak endpoint**.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

from .rule_catalog import render_rule_explanation

_FP_MARKER_RE = re.compile(r"<!--\s*cryptoshield-fp:([A-Za-z0-9_.:-]+)\s*-->")


def _extract_marker_fp(body: str) -> Optional[str]:
    m = _FP_MARKER_RE.search(body or "")
    return m.group(1) if m else None


def _render_issue_body(issue: Dict[str, Any]) -> str:
    fp = str(issue.get("fingerprint", "unknown"))
    rule_id = str(issue.get("rule_id", "unknown"))
    severity = str(issue.get("severity", "INFO")).upper()
    loc = str(issue.get("location", ""))
    summary = str(issue.get("summary", ""))
    standard = str(issue.get("standard", ""))
    remediation = str(issue.get("remediation", ""))

    try:
        explanation = render_rule_explanation(rule_id, fmt="text")
    except KeyError:
        explanation = remediation or f"Run `socrate-crypto explain {rule_id}` for remediation details.\n"

    lines = [
        f"<!-- cryptoshield-fp:{fp} -->",
        f"**Severity:** `{severity}`  |  **Rule:** `{rule_id}`  |  **Location:** `{loc}`",
    ]
    if standard:
        lines.append(f"**Standard / Policy:** {standard}")
    if summary:
        lines.extend(["", "### Finding", summary])
    lines.extend([
        "",
        "### Remediation Guidance",
        explanation.strip(),
        "",
        "_Opened automatically by SocrateAI CryptoShield drift monitoring (one issue per newly weak endpoint)._",
    ])
    return "\n".join(lines) + "\n"


def plan_drift_issues(
    drift_doc: Dict[str, Any],
    existing_open_issues: Optional[Iterable[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Compute idempotent issue-sync actions from a `--drift-out` JSON document."""
    existing_by_fp: Dict[str, Dict[str, Any]] = {}
    for ex in existing_open_issues or ():
        fp = _extract_marker_fp(str(ex.get("body", "")))
        if fp:
            existing_by_fp[fp] = ex

    seen_new: Set[str] = set()
    to_create: List[Dict[str, Any]] = []
    skipped_existing: List[Dict[str, Any]] = []

    for item in drift_doc.get("issues", []):
        fp = str(item.get("fingerprint", "")).strip()
        if not fp or fp in seen_new:
            continue
        seen_new.add(fp)
        if fp in existing_by_fp:
            skipped_existing.append({
                "fingerprint": fp,
                "existing_number": existing_by_fp[fp].get("number"),
                "title": existing_by_fp[fp].get("title"),
            })
            continue
        sev = str(item.get("severity", "INFO")).lower()
        rule_id = str(item.get("rule_id", "unknown"))
        to_create.append({
            "fingerprint": fp,
            "title": str(item.get("title", f"[CryptoShield Drift] {sev.upper()}: {rule_id}")),
            "labels": ["cryptoshield-drift", f"severity:{sev}"],
            "body": _render_issue_body(item),
        })

    to_close: List[Dict[str, Any]] = []
    for fp, ex in sorted(existing_by_fp.items()):
        if fp not in seen_new:
            to_close.append({
                "fingerprint": fp,
                "existing_number": ex.get("number"),
                "title": ex.get("title"),
            })

    return {
        "schema": "socrateai.cryptoshield.drift_issue_plan/v1",
        "create_count": len(to_create),
        "skip_existing_count": len(skipped_existing),
        "close_resolved_count": len(to_close),
        "to_create": to_create,
        "skipped_existing": skipped_existing,
        "to_close": to_close,
    }


def plan_drift_issues_from_files(drift_json: Path, existing_json: Optional[Path] = None) -> Dict[str, Any]:
    drift_doc = json.loads(Path(drift_json).read_text(encoding="utf-8"))
    existing = json.loads(Path(existing_json).read_text(encoding="utf-8")) if existing_json else []
    return plan_drift_issues(drift_doc, existing)
