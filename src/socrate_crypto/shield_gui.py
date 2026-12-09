"""SocrateAI CryptoShield — Turnkey Web GUI & Intelligent Shield Console (`v1.4.0`).

Zero-dependency (Python 3.11 stdlib) hardened web interface designed for small businesses
(PME/startups) and small open-source projects to:
  1. Monitor live `runux-crypto-fw` firewall drops & telemetry anomalies in real time.
  2. Scan their repository/configs (strictly read-only inside `--scan-dir`) for Plan B
     `B1`–`B5` risks, Chrome 164 (Mar 15, 2027) P-256 CA exposure, and dry-run patch diffs.
  3. Match any cryptographic standard / OID / TLS-IKE-JWS-SSH token or CycloneDX 1.6 CBOM
     against the 43-profile Plan B & CNSA 2.0 / PQC migration matrix.
  4. Review and apply verified Threat-Intelligence Feed updates (leaks, AI/math discoveries,
     and new wire-attack signatures) with SHA-256 integrity, optional HMAC-SHA384, and
     monotonic anti-rollback protection.

Security Hardening:
  - Binds strictly to `127.0.0.1` by default; off-loopback binding REQUIRES a >= 24-char
    `auth_token` (`Authorization: Bearer ...` verified via `hmac.compare_digest`).
  - Strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'; ...`) — ZERO
    inline scripts/styles and ZERO `innerHTML` usage in the frontend (immune to DOM XSS).
  - CSRF defense on all state-changing `POST` endpoints (`X-CryptoShield-Request: 1` +
    same-origin `Origin` validation).
  - Never accepts client-supplied filesystem paths (read-only scan jailed to `--scan-dir`).
"""

from __future__ import annotations

import datetime
import hmac
import ipaddress
import json
import os
import socket
import stat
import threading
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple, Union

from .crowd_intel import build_github_issue_share_bundle, build_sanitized_attack_report
from .industry_plan_b import generate_industry_remediation_plan
from .jepa_sec_gwaya import JepaSecTinyEngine, list_open_weights_models
from .mini_cirg import analyze_firewall_telemetry_anomalies
from .risk_engine import rank_all_curves
from .secure_mem import ZeroizingSecretBuf, disable_core_dumps
from .standard_matcher import (
    match_cbom_to_plan_b,
    match_standard_algorithm,
    propose_standard_migration_matrix,
)
from .threat_feed import (
    MAX_FEED_BYTES,
    apply_threat_feed_update,
    build_default_threat_feed,
    correlate_telemetry_with_feed,
    load_threat_feed,
    read_regular_file_tail_lines,
    strict_json_loads,
    verify_threat_feed,
)
from .doctor import run_environment_doctor
from .user_rex import (
    load_rex_backlog,
    reject_symlink_components,
    save_rex_backlog,
    submit_rex_item,
    triage_rex_backlog,
)

MAX_API_BODY_BYTES = MAX_FEED_BYTES  # 2 MiB cap for CBOM & Threat-Feed POST payloads
MAX_TELEMETRY_TAIL_BYTES = 4 * 1024 * 1024  # 4 MiB bounded tail read
MAX_CONCURRENT_HTTP_CONNS = 32
HTTP_SOCKET_TIMEOUT_SEC = 10.0
CHROME_164_CUTOFF = datetime.date(2027, 3, 15)

# Uses exact real `runux-crypto-fw` JSONL DropReason / daemon reason strings
_DEMO_TELEMETRY_SAMPLE: Tuple[str, ...] = (
    '{"ts": 1, "proto": "tls", "verdict": "ALLOW", "reason": "PP26_4956_COMPLIANT"}',
    '{"ts": 2, "proto": "tls", "verdict": "ALLOW", "reason": "PP26_4956_COMPLIANT"}',
    '{"ts": 3, "proto": "tls", "verdict": "DROP", "reason": "ForbiddenLegacyGroup"}',
    '{"ts": 4, "proto": "tls", "verdict": "DROP", "reason": "LegacyTlsVersion"}',
    '{"ts": 5, "proto": "ikev2", "verdict": "DROP", "reason": "ForbiddenIkeDhGroup"}',
    '{"ts": 6, "proto": "ikev2", "verdict": "DROP", "reason": "MissingRfc8784Ppk"}',
    '{"ts": 7, "proto": "tls", "verdict": "DROP", "reason": "DuplicateTlsExtension"}',
)


def _is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    bare = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
    try:
        return ipaddress.ip_address(bare).is_loopback
    except ValueError:
        return False


def _read_telemetry_tail_lines(path: Path, max_bytes: int = MAX_TELEMETRY_TAIL_BYTES) -> List[str]:
    """Bounded seek-from-end reader for JSONL telemetry logs (delegates to shared CWE-675-safe helper)."""
    return read_regular_file_tail_lines(path, max_bytes=max_bytes)


class ShieldState:
    """Thread-safe backend state for the SocrateAI CryptoShield GUI server."""

    def __init__(
        self,
        *,
        scan_dir: Optional[Path] = None,
        telemetry_log: Optional[Path] = None,
        feed_path: Optional[Path] = None,
        rex_path: Optional[Path] = None,
        hmac_key: Optional[Union[bytes, bytearray, ZeroizingSecretBuf]] = None,
        auth_token: Optional[Union[str, ZeroizingSecretBuf]] = None,
    ) -> None:
        self._hmac_buf: Optional[ZeroizingSecretBuf] = None
        self._auth_buf: Optional[ZeroizingSecretBuf] = None
        self._lock = threading.Lock()
        self._scan_lock = threading.Lock()
        self._doctor_lock = threading.Lock()
        self.scan_dir = scan_dir.resolve() if scan_dir is not None else None
        if telemetry_log is not None:
            reject_symlink_components(telemetry_log)
        if feed_path is not None:
            reject_symlink_components(feed_path)
        if rex_path is not None:
            reject_symlink_components(rex_path)
        self.telemetry_log = telemetry_log
        self.feed_path = feed_path
        self.rex_path = rex_path
        self._rex_backlog: Dict[str, Any] = load_rex_backlog(self.rex_path)
        if hmac_key is not None or auth_token is not None:
            disable_core_dumps()
        if isinstance(hmac_key, ZeroizingSecretBuf):
            self._hmac_buf: Optional[ZeroizingSecretBuf] = ZeroizingSecretBuf(bytearray(hmac_key.view()), take_ownership=True)
        elif isinstance(hmac_key, (bytes, bytearray)):
            self._hmac_buf = ZeroizingSecretBuf.from_bytes(hmac_key)
        else:
            self._hmac_buf = None
        if isinstance(auth_token, ZeroizingSecretBuf):
            self._auth_buf: Optional[ZeroizingSecretBuf] = ZeroizingSecretBuf(bytearray(auth_token.view()), take_ownership=True)
        elif isinstance(auth_token, str):
            self._auth_buf = ZeroizingSecretBuf(bytearray(auth_token, "utf-8"), take_ownership=True)
        else:
            self._auth_buf = None
        self._cached_scan: Optional[Dict[str, Any]] = None
        self._cached_doctor: Optional[Dict[str, Any]] = None
        self._cached_doctor_ts: float = 0.0
        self._jepa_engine = JepaSecTinyEngine()
        # C1: Per-instance high-entropy anonymous reporter seed (never shared globally across shields)
        import secrets as _secrets
        self._node_reporter_seed = _secrets.token_hex(16)

        if self.feed_path is not None and self.feed_path.exists():
            self._feed_doc, self._feed_summary = load_threat_feed(self.feed_path, hmac_key=self._hmac_buf)
        else:
            if self._hmac_buf is not None:
                raise ValueError(
                    "Operator HMAC key is configured, but --feed file does not exist; refusing unsigned built-in fallback"
                )
            self._feed_doc = build_default_threat_feed()
            _, self._feed_summary = load_threat_feed(None)

    def has_auth_token(self) -> bool:
        return self._auth_buf is not None

    def verify_bearer_token(self, supplied: str) -> bool:
        if self._auth_buf is None:
            return True
        with ZeroizingSecretBuf(bytearray(supplied, "utf-8"), take_ownership=True) as cand:
            return self._auth_buf.ct_equals(cand)

    def close(self) -> None:
        if self._hmac_buf is not None:
            self._hmac_buf.wipe()
        if self._auth_buf is not None:
            self._auth_buf.wipe()

    def __del__(self) -> None:
        self.close()

    def get_feed(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        with self._lock:
            return dict(self._feed_doc), dict(self._feed_summary)

    def update_feed(self, incoming_doc: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            cur_seq = int(self._feed_summary["sequence_number"])
            cur_sha = str(self._feed_summary["feed_sha256"])
            cur_fid = str(self._feed_summary["feed_id"])

            if self.feed_path is None:
                cur_signed = bool(self._feed_summary.get("asymmetric_sig_verified"))
                summary = verify_threat_feed(
                    incoming_doc,
                    current_sequence=cur_seq,
                    current_sha256=cur_sha,
                    expected_feed_id=cur_fid,
                    hmac_key=self._hmac_buf,
                )
                if cur_signed and not summary["signature_authenticated"]:
                    raise ValueError(
                        "Anti-downgrade violation: refusing to replace an ECDSA-P384 signed in-memory threat feed with an unsigned feed"
                    )
                self._feed_doc = dict(incoming_doc)
                self._feed_summary = summary
                return {
                    "updated": True,
                    "persisted": False,
                    "previous_sequence": cur_seq,
                    "new_sequence": summary["sequence_number"],
                    "entry_count": summary["entry_count"],
                    "feed_sha256": summary["feed_sha256"],
                    "hmac_verified": summary["hmac_verified"],
                }
            receipt = apply_threat_feed_update(
                incoming_doc,
                self.feed_path,
                min_sequence=cur_seq,
                current_sha256=cur_sha,
                expected_feed_id=cur_fid,
                hmac_key=self._hmac_buf,
            )
            self._feed_doc, self._feed_summary = load_threat_feed(self.feed_path, hmac_key=self._hmac_buf)
            receipt["persisted"] = True
            return receipt

    def get_telemetry(self) -> Dict[str, Any]:
        source = "DEMO_SAMPLE"
        lines: List[str]
        if self.telemetry_log is not None and self.telemetry_log.exists():
            try:
                lines = _read_telemetry_tail_lines(self.telemetry_log, MAX_TELEMETRY_TAIL_BYTES)
                source = "LIVE_FIREWALL_LOG"
            except (OSError, ValueError):
                lines = list(_DEMO_TELEMETRY_SAMPLE)
        else:
            lines = list(_DEMO_TELEMETRY_SAMPLE)

        report = analyze_firewall_telemetry_anomalies(lines) if lines else {
            "total_events": 0,
            "allowed": 0,
            "dropped": 0,
            "malformed_lines": 0,
            "drop_ratio": 0.0,
            "alert_level": "NORMAL",
            "drop_reasons": {},
        }
        feed_doc, _ = self.get_feed()
        correlated = correlate_telemetry_with_feed(report, feed_doc)
        jepa_score = self._jepa_engine.score_telemetry_report(report)
        recent_events: List[Dict[str, Any]] = []
        for ln in lines[-25:]:
            try:
                obj = strict_json_loads(ln)
                if isinstance(obj, dict):
                    recent_events.append(obj)
            except (ValueError, json.JSONDecodeError):
                continue
        return {
            "source": source,
            "report": report,
            "jepa_sec": jepa_score,
            "correlated_feed_alerts": correlated,
            "recent_events": list(reversed(recent_events)),
        }

    def get_ai_models_status(self, *, telemetry: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        tel = telemetry if telemetry is not None else self.get_telemetry()
        return {
            "live_jepa_sec": tel["jepa_sec"],
            "models": list_open_weights_models(),
        }

    def get_rex_triage(self) -> Dict[str, Any]:
        with self._lock:
            return triage_rex_backlog(self._rex_backlog)

    def get_doctor_status(self) -> Dict[str, Any]:
        import copy as _copy
        import time as _time
        with self._doctor_lock:
            now = _time.monotonic()
            if self._cached_doctor is not None and (now - self._cached_doctor_ts) < 30.0:
                return _copy.deepcopy(self._cached_doctor)
            eff_feed = self.feed_path if (self.feed_path is not None and self.feed_path.exists()) else None
            eff_rex = self.rex_path if (self.rex_path is not None and self.rex_path.exists()) else None
            report = run_environment_doctor(
                feed_path=eff_feed,
                backlog_path=eff_rex,
                tcp_ports=(),
                udp_ports=(),
            )
            self._cached_doctor = report
            self._cached_doctor_ts = _time.monotonic()
            return _copy.deepcopy(report)

    def submit_rex_feedback(self, body: Dict[str, Any]) -> Dict[str, Any]:
        allowed_fields = {"category", "severity", "title", "summary", "environment", "target_workstream"}
        extra = set(body.keys()) - allowed_fields
        if extra:
            raise ValueError(f"Disallowed REX submission fields: {sorted(extra)}")
        for req_k in ("category", "title", "summary"):
            if not isinstance(body.get(req_k), str):
                raise ValueError(f"Field '{req_k}' must be a string")
        severity = body.get("severity", "MEDIUM")
        environment = body.get("environment", "shield-gui-operator")
        target_workstream = body.get("target_workstream", "B1-B6")
        for opt_k, opt_v in (("severity", severity), ("environment", environment), ("target_workstream", target_workstream)):
            if not isinstance(opt_v, str):
                raise ValueError(f"Field '{opt_k}' must be a string")
        with self._lock:
            updated, item, dedup = submit_rex_item(
                self._rex_backlog,
                category=body["category"],
                severity=severity,
                title=body["title"],
                summary=body["summary"],
                environment=environment,
                target_workstream=target_workstream,
            )
            persisted = False
            if self.rex_path is not None:
                updated = save_rex_backlog(updated, self.rex_path)
                persisted = True
            self._rex_backlog = updated
            return {
                "submitted": True,
                "deduplicated": dedup,
                "persisted": persisted,
                "item": item,
                "integrity_sha256": updated["integrity_sha256"],
            }

    def prepare_crowd_share_bundle(self, *, reporter_seed: Optional[str] = None) -> Dict[str, Any]:
        tel = self.get_telemetry()
        # M2: Never share synthetic built-in DEMO_SAMPLE events as real community threat telemetry!
        if tel.get("source") != "LIVE_FIREWALL_LOG":
            raise ValueError(
                "Refusing to build a CrowdShield report from built-in DEMO_SAMPLE telemetry; attach --telemetry-log with live runux-crypto-fw events"
            )
        report_doc = build_sanitized_attack_report(
            tel["report"],
            reporter_seed=reporter_seed or self._node_reporter_seed,
            jepa_engine=self._jepa_engine,
        )
        return build_github_issue_share_bundle(report_doc)

    def get_scan(self, *, force_refresh: bool = False) -> Dict[str, Any]:
        if self.scan_dir is None:
            return {"configured": False, "message": "No --scan-dir configured on this server."}
        with self._scan_lock:
            if self._cached_scan is None or force_refresh:
                self._cached_scan = generate_industry_remediation_plan(self.scan_dir)
            return dict(self._cached_scan)

    def get_overview(self) -> Dict[str, Any]:
        feed_doc, feed_sum = self.get_feed()
        tel = self.get_telemetry()
        scan = self.get_scan(force_refresh=False)
        today = datetime.date.today()
        chrome_days = max(0, (CHROME_164_CUTOFF - today).days)

        top_curves = [
            {
                "name": c.curve_name,
                "score": round(c.composite_risk_score, 1),
                "tier": c.risk_tier,
                "classical_bits": c.best_peer_classical_bits,
                "logical_qubits": c.chevignard_logical_qubits,
            }
            for c in rank_all_curves()[:6]
        ]

        p0 = int(scan.get("p0_findings", 0)) if scan.get("configured", True) else 0
        p1 = int(scan.get("p1_findings", 0)) if scan.get("configured", True) else 0
        alert_level = str(tel["report"].get("alert_level", "NORMAL"))

        if alert_level == "CRITICAL_ATTACK":
            posture = "CRITICAL_ATTACK"
        elif p0 > 0 or alert_level == "ELEVATED":
            posture = "ACTION_REQUIRED"
        elif p1 > 0:
            posture = "HARDEN_RECOMMENDED"
        else:
            posture = "PROTECTED"

        return {
            "product": "SocrateAI-CryptoShield",
            "version": "1.4.0-crowd-shield-jepa",
            "posture": posture,
            "chrome_164_cutoff_date": CHROME_164_CUTOFF.isoformat(),
            "chrome_164_days_remaining": chrome_days,
            "scan_summary": {
                "configured": self.scan_dir is not None,
                "target_name": scan.get("target_dir", ""),
                "total_findings": scan.get("total_findings", 0),
                "p0_findings": p0,
                "p1_findings": p1,
                "dry_run_patch_diffs_count": scan.get("dry_run_patch_diffs_count", 0),
            },
            "threat_feed": {
                "feed_id": feed_sum["feed_id"],
                "sequence_number": feed_sum["sequence_number"],
                "published_utc": feed_sum["published_utc"],
                "entry_count": feed_sum["entry_count"],
                "feed_sha256": feed_sum["feed_sha256"],
                "hmac_verified": feed_sum["hmac_verified"],
                "categories": feed_sum["categories"],
                "epistemic_tiers": feed_sum["epistemic_tiers"],
                "writable_store": self.feed_path is not None,
            },
            "telemetry": tel,
            "top_curve_risks": top_curves,
            "feed_entries_preview": feed_doc.get("entries", [])[:6],
        }


# ---------------------------------------------------------------------------
# Hardened Static Frontend Assets (Strict CSP — ZERO inline script/style, ZERO innerHTML)
# ---------------------------------------------------------------------------

INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SocrateAI CryptoShield — Intelligent Cryptographic Firewall &amp; Risk Console</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <div class="logo">CS</div>
      <div>
        <h1 id="t-title">SocrateAI CryptoShield</h1>
        <p id="t-subtitle" class="muted">Turnkey Open-Source Cryptographic Firewall &amp; Risk Console for SMEs &amp; OSS</p>
      </div>
    </div>
    <div class="topbar-actions">
      <input id="auth-token-input" class="token-input hidden" type="password" placeholder="Bearer token..." autocomplete="off">
      <button id="auth-token-apply" class="btn btn-secondary hidden" type="button">Unlock</button>
      <span id="posture-badge" class="badge badge-info">LOADING...</span>
      <button id="lang-toggle" class="btn btn-secondary" type="button">FR / EN</button>
      <button id="refresh-all" class="btn btn-primary" type="button">Refresh</button>
    </div>
  </header>

  <nav class="tabs" role="tablist">
    <button class="tab active" data-tab="overview" type="button" id="tab-btn-overview">Shield &amp; Live Alerts</button>
    <button class="tab" data-tab="scanner" type="button" id="tab-btn-scanner">Risk Scan &amp; Standard Matcher</button>
    <button class="tab" data-tab="feed" type="button" id="tab-btn-feed">Threat-Intel Feed (Leaks &amp; AI)</button>
    <button class="tab" data-tab="crowd" type="button" id="tab-btn-crowd">CrowdShield &amp; JEPA-Sec / GWAYA AI</button>
    <button class="tab" data-tab="deploy" type="button" id="tab-btn-deploy">1-Click Protection Guide</button>
  </nav>

  <main class="container">
    <!-- TAB 1: OVERVIEW -->
    <section id="panel-overview" class="panel active">
      <div class="kpi-grid" id="kpi-grid"></div>
      <div class="two-col">
        <div class="card">
          <h2 id="h-wire-alerts">Correlated Firewall Alerts (runux-crypto-fw)</h2>
          <p id="telemetry-source-note" class="muted small"></p>
          <div id="correlated-alerts"></div>
          <h3 id="h-recent-events">Recent Wire Telemetry Events</h3>
          <div id="recent-events" class="table-wrap"></div>
        </div>
        <div class="card">
          <h2 id="h-curve-risks">Top Elliptic Curve Decryption Risk Ranking</h2>
          <p class="muted small" id="p-epistemic-note">Epistemic separation enforced: PEER_REVIEWED vs OFFICIAL_POLICY vs HYPOTHETICAL_STRESS_TEST.</p>
          <div id="curve-risks" class="table-wrap"></div>
        </div>
      </div>
    </section>

    <!-- TAB 2: SCANNER & STANDARD MATCHER -->
    <section id="panel-scanner" class="panel">
      <div class="two-col">
        <div class="card">
          <h2 id="h-std-lookup">Instant Standard Algorithm &amp; OID Matcher (43 Profiles)</h2>
          <p class="muted small" id="p-std-help">Query any algorithm, OID, TLS/IKE hex, JWS alg, or SSH token (e.g., prime256v1, 0x0017, BN254, RS256, 0xC030, X25519MLKEM768).</p>
          <div class="input-row">
            <input id="std-query" type="text" placeholder="e.g. 1.2.840.10045.3.1.7 or BN254 or 0xC030" autocomplete="off">
            <button id="std-search-btn" class="btn btn-primary" type="button">Match</button>
          </div>
          <div id="std-result" class="result-box"></div>

          <h3 id="h-cbom-check">CycloneDX 1.6 CBOM Checker</h3>
          <textarea id="cbom-input" rows="6" placeholder='Paste CycloneDX 1.6 CBOM JSON here...'></textarea>
          <div class="input-row">
            <button id="cbom-check-btn" class="btn btn-primary" type="button">Analyze CBOM</button>
          </div>
          <div id="cbom-result" class="result-box"></div>
        </div>

        <div class="card">
          <div class="card-head">
            <h2 id="h-repo-scan">Workspace Plan B Diagnosis (Read-Only)</h2>
            <button id="rescan-btn" class="btn btn-secondary" type="button">Re-Scan</button>
          </div>
          <div id="scan-workstreams"></div>
          <h3 id="h-scan-standards">Matched Standard Algorithms &amp; Quick Fixes</h3>
          <div id="scan-standards"></div>
          <h3 id="h-scan-diffs">Safe Dry-Run Patch Diffs</h3>
          <div id="scan-diffs"></div>
        </div>
      </div>
    </section>

    <!-- TAB 3: DYNAMIC THREAT-INTEL FEED -->
    <section id="panel-feed" class="panel">
      <div class="card">
        <div class="card-head">
          <h2 id="h-feed-title">Updatable Threat-Intel Feed (Leaks, AI Discoveries &amp; Wire Attacks)</h2>
          <div id="feed-meta" class="muted small"></div>
        </div>
        <div class="filter-bar">
          <button class="chip active" data-cat="ALL" type="button">ALL</button>
          <button class="chip" data-cat="LEAK_OR_BREACH" type="button">Leaks &amp; Breaches</button>
          <button class="chip" data-cat="AI_MATH_DISCOVERY" type="button">AI &amp; Math</button>
          <button class="chip" data-cat="WIRE_ATTACK_SIGNATURE" type="button">Wire Attacks</button>
          <button class="chip" data-cat="POLICY_MANDATE" type="button">Policy Deadlines</button>
        </div>
        <div id="feed-list" class="feed-grid"></div>
      </div>

      <div class="card">
        <h2 id="h-feed-update">Apply Verified Threat-Feed Update (SHA-256 + Anti-Rollback)</h2>
        <p class="muted small" id="p-feed-update-help">Paste a signed/sealed JSON threat feed bundle. Verified fail-closed for canonical SHA-256 integrity, monotonic sequence number, and epistemic tags before applying.</p>
        <textarea id="feed-update-input" rows="6" placeholder='{"schema_version":"1.0", "sequence_number": ..., "feed_sha256": "..."}'></textarea>
        <div class="input-row">
          <button id="feed-update-btn" class="btn btn-primary" type="button">Verify &amp; Apply Update</button>
        </div>
        <div id="feed-update-result" class="result-box"></div>
      </div>
    </section>

    <!-- TAB 4: CROWDSHIELD & JEPA-SEC / GWAYA OPEN-WEIGHTS AI -->
    <section id="panel-crowd" class="panel">
      <div class="two-col">
        <div class="card">
          <div class="card-head">
            <h2 id="h-crowd-title">Open-Source CrowdShield (Zero-PII Collective Sharing via GitHub)</h2>
            <button id="crowd-prepare-btn" class="btn btn-primary" type="button">Prepare Sanitized Report</button>
          </div>
          <p class="muted small" id="p-crowd-help">Opt-in only (zero automatic phone-home). Strips all raw IPs, keys &amp; payloads, seals with SHA-256, and prepares a reviewable GitHub Issue / PR payload for Byzantine quorum aggregation across all CryptoShield nodes.</p>
          <div id="crowd-report-box" class="result-box"></div>
        </div>
        <div class="card">
          <h2 id="h-jepa-live">Live JEPA-Sec Micro Latent Anomaly Engine (&lt; 4 MB CPU)</h2>
          <div id="jepa-live-box"></div>
        </div>
      </div>
      <div class="card">
        <h2 id="h-ai-catalog">Lightweight Open-Weights Models: GWAYA &amp; JEPA-Sec (Defense, Analysis, Both &amp; Adaptation)</h2>
        <div id="ai-models-grid" class="feed-grid"></div>
      </div>
    </section>

    <!-- TAB 5: 1-CLICK DEPLOYMENT GUIDE -->
    <section id="panel-deploy" class="panel">
      <div class="card">
        <h2 id="h-deploy-title">Turnkey Deployment for Small Companies &amp; Open-Source Projects</h2>
        <div class="deploy-grid">
          <div class="deploy-step">
            <h3>1. Docker Compose Shield + GUI (~50 MB RAM)</h3>
            <pre class="code">docker compose -f sdk/docker/docker-compose.shield-gui.yml up -d --build
# Firewall protects TLS :8443 &amp; IKEv2 :8500 (zero TLS termination, 1.12 MB RSS)
# Dashboard live at http://127.0.0.1:8484</pre>
          </div>
          <div class="deploy-step">
            <h3>2. Zero-Dependency Local Quickstart</h3>
            <pre class="code">bash deploy/shield_quickstart.sh --scan-dir /path/to/your/project
# Opens http://127.0.0.1:8484 with live scan + 43-profile matcher</pre>
          </div>
          <div class="deploy-step">
            <h3>3. Automatic Signed Threat-Feed Updates (CLI / Cron)</h3>
            <pre class="code">PYTHONPATH=src python3 -m socrate_crypto.cli threat-feed --verify --require-signed
PYTHONPATH=src python3 -m socrate_crypto.cli threat-feed --apply new_feed.json --require-signed
PYTHONPATH=src python3 -m socrate_crypto.cli threat-feed --fetch-url https://raw.githubusercontent.com/xaviercallens/SocrateAI-Scientific-CryptoShield/main/feeds/cryptoshield_threat_feed_v1.json --require-signed</pre>
          </div>
          <div class="deploy-step">
            <h3>4. GitHub Actions Fail-Closed CI Gate (SARIF 2.1.0)</h3>
            <pre class="code">cp sdk/github-action/cryptoshield-gate-template.yml .github/workflows/cryptoshield.yml</pre>
          </div>
        </div>
      </div>
    </section>
  </main>

  <script src="/app.js" defer></script>
</body>
</html>
"""

STYLE_CSS = """* { box-sizing: border-box; }
:root {
  --bg: #0b1020;
  --panel: #131b31;
  --panel-alt: #1a2442;
  --border: #2a375c;
  --text: #e6edf7;
  --muted: #93a4c4;
  --accent: #4f8cff;
  --ok: #22c55e;
  --warn: #f59e0b;
  --crit: #ef4444;
  --info: #38bdf8;
}
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.45;
}
.topbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 1rem 1.5rem;
  background: var(--panel);
  border-bottom: 1px solid var(--border);
  gap: 1rem;
  flex-wrap: wrap;
}
.brand { display: flex; align-items: center; gap: 0.9rem; }
.logo {
  width: 42px; height: 42px; border-radius: 10px;
  background: linear-gradient(135deg, #2563eb, #06b6d4);
  display: flex; align-items: center; justify-content: center;
  font-weight: 800; font-size: 1.1rem; color: #fff;
}
.topbar h1 { margin: 0; font-size: 1.2rem; }
.topbar p { margin: 0.15rem 0 0; font-size: 0.85rem; }
.topbar-actions { display: flex; align-items: center; gap: 0.6rem; }
.tabs {
  display: flex; gap: 0.4rem; padding: 0.6rem 1.5rem;
  background: #0f1629; border-bottom: 1px solid var(--border); flex-wrap: wrap;
}
.tab {
  background: transparent; color: var(--muted); border: 1px solid transparent;
  padding: 0.5rem 0.9rem; border-radius: 8px; cursor: pointer; font-weight: 600;
}
.tab:hover { color: var(--text); background: var(--panel); }
.tab.active { color: #fff; background: var(--panel-alt); border-color: var(--accent); }
.container { max-width: 1380px; margin: 0 auto; padding: 1.25rem 1.5rem 3rem; }
.panel { display: none; }
.panel.active { display: block; }
.kpi-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 1rem; margin-bottom: 1.25rem;
}
.kpi {
  background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 1rem;
}
.kpi-label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
.kpi-value { font-size: 1.7rem; font-weight: 700; margin-top: 0.25rem; }
.kpi-sub { font-size: 0.8rem; color: var(--muted); margin-top: 0.2rem; }
.two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(460px, 1fr)); gap: 1.25rem; }
.card {
  background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
  padding: 1.15rem; margin-bottom: 1.25rem;
}
.card h2 { margin: 0 0 0.5rem; font-size: 1.05rem; }
.card h3 { margin: 1.1rem 0 0.45rem; font-size: 0.92rem; color: #cbd5e1; }
.card-head { display: flex; justify-content: space-between; align-items: center; gap: 0.75rem; flex-wrap: wrap; }
.muted { color: var(--muted); }
.small { font-size: 0.83rem; }
.btn {
  border: 1px solid var(--border); border-radius: 8px; padding: 0.48rem 0.9rem;
  font-weight: 600; cursor: pointer; font-size: 0.86rem;
}
.btn-primary { background: var(--accent); color: #fff; border-color: var(--accent); }
.btn-secondary { background: var(--panel-alt); color: var(--text); }
.badge {
  display: inline-block; padding: 0.22rem 0.58rem; border-radius: 999px;
  font-size: 0.74rem; font-weight: 700; letter-spacing: 0.03em;
}
.badge-crit { background: rgba(239,68,68,0.18); color: #fca5a5; border: 1px solid rgba(239,68,68,0.45); }
.badge-warn { background: rgba(245,158,11,0.18); color: #fcd34d; border: 1px solid rgba(245,158,11,0.45); }
.badge-ok { background: rgba(34,197,94,0.18); color: #86efac; border: 1px solid rgba(34,197,94,0.45); }
.badge-info { background: rgba(56,189,248,0.18); color: #7dd3fc; border: 1px solid rgba(56,189,248,0.45); }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 0.84rem; margin-top: 0.5rem; }
th, td { text-align: left; padding: 0.48rem 0.55rem; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-weight: 600; }
.input-row { display: flex; gap: 0.55rem; margin: 0.55rem 0; }
input[type="text"], textarea {
  width: 100%; background: #0a0f1d; color: var(--text);
  border: 1px solid var(--border); border-radius: 8px; padding: 0.55rem 0.7rem;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.84rem;
}
.result-box { margin-top: 0.65rem; }
.item-card {
  background: var(--panel-alt); border: 1px solid var(--border); border-radius: 10px;
  padding: 0.8rem; margin-bottom: 0.65rem;
}
.item-meta { display: flex; gap: 0.45rem; flex-wrap: wrap; margin-bottom: 0.35rem; align-items: center; }
.filter-bar { display: flex; gap: 0.45rem; flex-wrap: wrap; margin: 0.75rem 0; }
.chip {
  background: var(--panel-alt); color: var(--muted); border: 1px solid var(--border);
  border-radius: 999px; padding: 0.32rem 0.75rem; cursor: pointer; font-size: 0.8rem; font-weight: 600;
}
.chip.active { background: var(--accent); color: #fff; border-color: var(--accent); }
.feed-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 0.85rem; }
.deploy-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(380px, 1fr)); gap: 1rem; }
.deploy-step { background: var(--panel-alt); border: 1px solid var(--border); border-radius: 10px; padding: 0.9rem; }
.hidden { display: none !important; }
.token-input {
  width: 190px !important;
  background: #0a0f1d;
  color: var(--text);
  border: 1px solid var(--accent);
  border-radius: 8px;
  padding: 0.42rem 0.6rem;
  font-size: 0.8rem;
}
pre.code {
  background: #080c17; border: 1px solid var(--border); border-radius: 8px;
  padding: 0.7rem; overflow-x: auto; font-size: 0.78rem; color: #cbd5e1; white-space: pre-wrap;
}
"""

APP_JS = """"use strict";

const I18N = {
  en: {
    subtitle: "Turnkey Open-Source Cryptographic Firewall & Risk Console for SMEs & OSS",
    tabOverview: "Shield & Live Alerts",
    tabScanner: "Risk Scan & Standard Matcher",
    tabFeed: "Threat-Intel Feed (Leaks & AI)",
    tabCrowd: "CrowdShield & JEPA-Sec / GWAYA AI",
    tabDeploy: "1-Click Protection Guide",
    refresh: "Refresh",
    wireAlerts: "Correlated Firewall Alerts (runux-crypto-fw)",
    recentEvents: "Recent Wire Telemetry Events",
    curveRisks: "Top Elliptic Curve Decryption Risk Ranking",
    stdLookup: "Instant Standard Algorithm & OID Matcher (43 Profiles)",
    cbomCheck: "CycloneDX 1.6 CBOM Checker",
    repoScan: "Workspace Plan B Diagnosis (Read-Only)",
    feedTitle: "Updatable Threat-Intel Feed (Leaks, AI Discoveries & Wire Attacks)",
    feedUpdate: "Apply Verified Threat-Feed Update (SHA-256 + Anti-Rollback)",
    crowdTitle: "Open-Source CrowdShield (Zero-PII Collective Sharing via GitHub)",
    jepaLive: "Live JEPA-Sec Micro Latent Anomaly Engine (< 4 MB CPU)",
    aiCatalog: "Lightweight Open-Weights Models: GWAYA & JEPA-Sec (Defense, Analysis, Both & Adaptation)",
    deployTitle: "Turnkey Deployment for Small Companies & Open-Source Projects",
  },
  fr: {
    subtitle: "Pare-feu Cryptographique Intelligent & Console de Risques Open Source (PME & Projets OSS)",
    tabOverview: "Bouclier & Alertes Live",
    tabScanner: "Scan & Matching Standards",
    tabFeed: "Flux Menaces (Leaks, IA & Attaques)",
    tabCrowd: "CrowdShield & IA JEPA-Sec / GWAYA",
    tabDeploy: "Déploiement 1-Clic",
    refresh: "Actualiser",
    wireAlerts: "Alertes Pare-feu Corrélées (runux-crypto-fw)",
    recentEvents: "Derniers Événements Réseau (Télémétrie)",
    curveRisks: "Classement des Courbes Elliptiques à Risque",
    stdLookup: "Matcher Instantané d'Algorithmes Standards & OID (43 Profils)",
    cbomCheck: "Analyseur CBOM CycloneDX 1.6",
    repoScan: "Diagnostic Plan B du Projet (Lecture Seule)",
    feedTitle: "Flux de Menaces Dynamique (Leaks, Découvertes IA & Attaques)",
    feedUpdate: "Appliquer une Mise à Jour de Flux Vérifiée (SHA-256 + Anti-Rollback)",
    crowdTitle: "CrowdShield Open Source (Partage Collectif Zéro-PII via GitHub)",
    jepaLive: "Moteur d'Anomalie Latente JEPA-Sec Micro Live (< 4 Mo CPU)",
    aiCatalog: "Modèles Légers Open-Weights : GWAYA & JEPA-Sec (Défense, Analyse, Hybride & Adaptation)",
    deployTitle: "Déploiement Clés en Main pour PME & Projets Open Source",
  }
};

let currentLang = "fr";
let cachedFeedEntries = [];
let activeFeedCat = "ALL";
let bearerToken = "";

function authHeaders(extra) {
  const h = Object.assign({ "Accept": "application/json" }, extra || {});
  if (bearerToken) h["Authorization"] = "Bearer " + bearerToken;
  return h;
}

function showTokenPrompt() {
  document.getElementById("auth-token-input").classList.remove("hidden");
  document.getElementById("auth-token-apply").classList.remove("hidden");
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function severityBadgeClass(sev) {
  const s = String(sev || "").toUpperCase();
  if (s === "CRITICAL" || s === "P0" || s === "FORBIDDEN" || s === "CRITICAL_ATTACK" || s === "DROP") return "badge badge-crit";
  if (s === "HIGH" || s === "P1" || s === "ACTION_REQUIRED" || s === "ELEVATED" || s === "DEPRECATED_DEADLINE" || s === "AT_RISK_HNDL") return "badge badge-warn";
  if (s === "PROTECTED" || s === "CLEAN" || s === "ALLOW" || s === "COMPLIANT_PQC" || s === "CNSA_2_0_COMPLIANT") return "badge badge-ok";
  return "badge badge-info";
}

async function apiGet(path) {
  const res = await fetch(path, { headers: authHeaders() });
  if (res.status === 401 || res.status === 403) showTokenPrompt();
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

async function apiPost(path, payloadObj) {
  const res = await fetch(path, {
    method: "POST",
    headers: authHeaders({
      "Content-Type": "application/json",
      "X-CryptoShield-Request": "1"
    }),
    body: JSON.stringify(payloadObj)
  });
  if (res.status === 401 || res.status === 403) showTokenPrompt();
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

function applyLang() {
  const t = I18N[currentLang];
  document.getElementById("t-subtitle").textContent = t.subtitle;
  document.getElementById("tab-btn-overview").textContent = t.tabOverview;
  document.getElementById("tab-btn-scanner").textContent = t.tabScanner;
  document.getElementById("tab-btn-feed").textContent = t.tabFeed;
  document.getElementById("tab-btn-crowd").textContent = t.tabCrowd;
  document.getElementById("tab-btn-deploy").textContent = t.tabDeploy;
  document.getElementById("refresh-all").textContent = t.refresh;
  document.getElementById("h-wire-alerts").textContent = t.wireAlerts;
  document.getElementById("h-recent-events").textContent = t.recentEvents;
  document.getElementById("h-curve-risks").textContent = t.curveRisks;
  document.getElementById("h-std-lookup").textContent = t.stdLookup;
  document.getElementById("h-cbom-check").textContent = t.cbomCheck;
  document.getElementById("h-repo-scan").textContent = t.repoScan;
  document.getElementById("h-feed-title").textContent = t.feedTitle;
  document.getElementById("h-feed-update").textContent = t.feedUpdate;
  document.getElementById("h-crowd-title").textContent = t.crowdTitle;
  document.getElementById("h-jepa-live").textContent = t.jepaLive;
  document.getElementById("h-ai-catalog").textContent = t.aiCatalog;
  document.getElementById("h-deploy-title").textContent = t.deployTitle;
}

function renderOverview(data) {
  const pb = document.getElementById("posture-badge");
  pb.className = severityBadgeClass(data.posture);
  pb.textContent = data.posture;

  const kpiGrid = document.getElementById("kpi-grid");
  clear(kpiGrid);
  const telRep = data.telemetry.report || {};
  const kpis = [
    { label: "Shield Alert Level", val: telRep.alert_level || "NORMAL", sub: "Dropped: " + (telRep.dropped || 0) + " / " + (telRep.total_events || 0) + " events" },
    { label: "P0 Urgent Findings", val: String(data.scan_summary.p0_findings || 0), sub: "P1 Warnings: " + (data.scan_summary.p1_findings || 0) },
    { label: "Chrome 164 P-256 Cutoff", val: data.chrome_164_days_remaining + " d", sub: "Deadline: " + data.chrome_164_cutoff_date },
    { label: "Active Threat Feed", val: "#" + data.threat_feed.sequence_number, sub: data.threat_feed.entry_count + " advisories (SHA-256 OK)" },
  ];
  for (const k of kpis) {
    const box = el("div", "kpi");
    box.appendChild(el("div", "kpi-label", k.label));
    box.appendChild(el("div", "kpi-value", k.val));
    box.appendChild(el("div", "kpi-sub", k.sub));
    kpiGrid.appendChild(box);
  }

  document.getElementById("telemetry-source-note").textContent =
    data.telemetry.source === "LIVE_FIREWALL_LOG"
      ? "Source: Live runux-crypto-fw JSONL telemetry log."
      : "Source: Built-in demonstration telemetry (attach --telemetry-log /var/log/runux-crypto-fw.jsonl for live traffic).";

  const corr = document.getElementById("correlated-alerts");
  clear(corr);
  const alerts = data.telemetry.correlated_feed_alerts || [];
  if (alerts.length === 0) {
    corr.appendChild(el("p", "muted small", "No active correlated wire attacks detected."));
  } else {
    for (const a of alerts) {
      const card = el("div", "item-card");
      const meta = el("div", "item-meta");
      meta.appendChild(el("span", severityBadgeClass(a.severity), a.severity));
      meta.appendChild(el("span", "badge badge-info", a.epistemic_tier));
      meta.appendChild(el("span", "badge badge-warn", a.total_hits + " blocked"));
      meta.appendChild(el("strong", "", a.feed_entry_id + " — " + a.title));
      card.appendChild(meta);
      card.appendChild(el("div", "small muted", "Action: " + a.recommended_action));
      corr.appendChild(card);
    }
  }

  const evWrap = document.getElementById("recent-events");
  clear(evWrap);
  const tbl = el("table");
  const thead = el("thead");
  const hr = el("tr");
  for (const h of ["Proto", "Verdict", "Reason"]) hr.appendChild(el("th", "", h));
  thead.appendChild(hr);
  tbl.appendChild(thead);
  const tbody = el("tbody");
  for (const ev of (data.telemetry.recent_events || []).slice(0, 10)) {
    const tr = el("tr");
    tr.appendChild(el("td", "", ev.proto || "-"));
    const tdv = el("td");
    tdv.appendChild(el("span", severityBadgeClass(ev.verdict), ev.verdict || "-"));
    tr.appendChild(tdv);
    tr.appendChild(el("td", "", ev.reason || "-"));
    tbody.appendChild(tr);
  }
  tbl.appendChild(tbody);
  evWrap.appendChild(tbl);

  const crWrap = document.getElementById("curve-risks");
  clear(crWrap);
  const ctbl = el("table");
  const ch = el("thead");
  const chr = el("tr");
  for (const h of ["Curve", "Risk", "Tier", "Classical (b)", "Qubits (2026)"]) chr.appendChild(el("th", "", h));
  ch.appendChild(chr);
  ctbl.appendChild(ch);
  const cb = el("tbody");
  for (const c of data.top_curve_risks || []) {
    const tr = el("tr");
    tr.appendChild(el("td", "", c.name));
    tr.appendChild(el("td", "", c.score + "/100"));
    const tdt = el("td");
    tdt.appendChild(el("span", severityBadgeClass(c.tier), c.tier));
    tr.appendChild(tdt);
    tr.appendChild(el("td", "", String(c.classical_bits)));
    tr.appendChild(el("td", "", String(c.logical_qubits)));
    cb.appendChild(tr);
  }
  ctbl.appendChild(cb);
  crWrap.appendChild(ctbl);
}

function renderScan(scan) {
  const wsEl = document.getElementById("scan-workstreams");
  const stdEl = document.getElementById("scan-standards");
  const diffEl = document.getElementById("scan-diffs");
  clear(wsEl); clear(stdEl); clear(diffEl);

  if (scan.configured === false) {
    wsEl.appendChild(el("p", "muted small", scan.message || "No scan directory configured."));
    return;
  }

  for (const w of scan.workstreams || []) {
    const c = el("div", "item-card");
    const m = el("div", "item-meta");
    m.appendChild(el("span", severityBadgeClass(w.findings > 0 ? w.priority : "CLEAN"), w.workstream + " · " + w.priority));
    m.appendChild(el("strong", "", w.domain + " (" + w.findings + " findings)"));
    c.appendChild(m);
    for (const act of w.recommended_actions || []) {
      c.appendChild(el("div", "small muted", "• " + act));
    }
    wsEl.appendChild(c);
  }

  const sm = scan.standard_algorithm_matches || [];
  if (sm.length === 0) {
    stdEl.appendChild(el("p", "muted small", "No deprecated standard algorithms detected."));
  } else {
    for (const m of sm) {
      const c = el("div", "item-card");
      const meta = el("div", "item-meta");
      meta.appendChild(el("span", severityBadgeClass(m.priority), m.priority));
      meta.appendChild(el("span", "badge badge-info", m.plan_b_workstream));
      meta.appendChild(el("strong", "", m.canonical_name + " (×" + m.occurrences + ")"));
      c.appendChild(meta);
      c.appendChild(el("div", "small", "Plan B Quick Match: " + m.plan_b_quick_match));
      c.appendChild(el("div", "small muted", "Long-Term PQC: " + m.long_term_pqc_target));
      stdEl.appendChild(c);
    }
  }

  const diffs = scan.dry_run_patch_diffs || [];
  if (diffs.length === 0) {
    diffEl.appendChild(el("p", "muted small", "No automated dry-run config diffs required."));
  } else {
    for (const d of diffs.slice(0, 6)) {
      const c = el("div", "item-card");
      c.appendChild(el("strong", "", d.file));
      c.appendChild(el("pre", "code", d.unified_diff));
      diffEl.appendChild(c);
    }
  }
}

function renderFeedList() {
  const container = document.getElementById("feed-list");
  clear(container);
  const filtered = activeFeedCat === "ALL"
    ? cachedFeedEntries
    : cachedFeedEntries.filter((e) => e.category === activeFeedCat);
  for (const e of filtered) {
    const card = el("div", "item-card");
    const meta = el("div", "item-meta");
    meta.appendChild(el("span", severityBadgeClass(e.severity), e.severity));
    meta.appendChild(el("span", "badge badge-info", e.epistemic_tier));
    meta.appendChild(el("span", "badge badge-info", e.category));
    meta.appendChild(el("span", "badge badge-warn", e.plan_b_workstream));
    card.appendChild(meta);
    card.appendChild(el("strong", "", e.id + " — " + e.title));
    card.appendChild(el("p", "small muted", e.summary));
    card.appendChild(el("div", "small", "Action: " + e.recommended_action));
    container.appendChild(card);
  }
}

function renderAiModels(aiData, liveJepaOverride) {
  const jBox = document.getElementById("jepa-live-box");
  clear(jBox);
  const j = liveJepaOverride || aiData.live_jepa_sec || {};
  const jCard = el("div", "item-card");
  const jMeta = el("div", "item-meta");
  const jBadge = j.verdict === "NORMAL_LATENT_MANIFOLD" ? "PROTECTED" : (j.verdict === "ELEVATED_ANOMALY" ? "HIGH" : "CRITICAL");
  jMeta.appendChild(el("span", severityBadgeClass(jBadge), j.verdict || "UNKNOWN"));
  jMeta.appendChild(el("span", "badge badge-info", j.epistemic_tag || "HYPOTHETICAL_STRESS_TEST"));
  jMeta.appendChild(el("strong", "", "Energy E = " + j.prediction_energy + " (EMA updates: " + j.ema_updates_applied + ")"));
  jCard.appendChild(jMeta);
  jCard.appendChild(el("div", "small muted", j.guardrail_note || ""));
  jBox.appendChild(jCard);

  const grid = document.getElementById("ai-models-grid");
  clear(grid);
  for (const m of aiData.models || []) {
    const card = el("div", "item-card");
    const meta = el("div", "item-meta");
    meta.appendChild(el("span", "badge badge-ok", m.family));
    meta.appendChild(el("span", "badge badge-warn", m.mode));
    meta.appendChild(el("span", "badge badge-info", m.ram_footprint_mb + " MB RAM · " + m.cpu_latency_ms + " ms"));
    card.appendChild(meta);
    card.appendChild(el("strong", "", m.model_id + " (" + m.runtime_status + ")"));
    card.appendChild(el("p", "small muted", m.description));
    card.appendChild(el("div", "small", "Guardrail: " + m.guardrail_guarantee));
    card.appendChild(el("div", "small muted", "Target: " + m.hardware_target));
    grid.appendChild(card);
  }
}

let cachedAiModels = null;

async function refreshAll() {
  try {
    const reqs = [
      apiGet("/api/overview"),
      apiGet("/api/scan"),
      apiGet("/api/threat-feed"),
    ];
    if (!cachedAiModels) reqs.push(apiGet("/api/ai-models"));
    const results = await Promise.all(reqs);
    const ov = results[0], scan = results[1], feed = results[2];
    if (results[3]) cachedAiModels = results[3];
    renderOverview(ov);
    renderScan(scan);
    renderAiModels(cachedAiModels || {}, (ov.telemetry && ov.telemetry.jepa_sec) || null);
    cachedFeedEntries = (feed.feed && feed.feed.entries) || [];
    const s = feed.verification || {};
    document.getElementById("feed-meta").textContent =
      "Seq #" + s.sequence_number + " | Published: " + s.published_utc + " | SHA-256: " + String(s.feed_sha256 || "").slice(0, 16) + "...";
    renderFeedList();
  } catch (err) {
    const pb = document.getElementById("posture-badge");
    pb.className = "badge badge-crit";
    pb.textContent = "ERROR: " + err.message;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  applyLang();

  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById("panel-" + btn.dataset.tab).classList.add("active");
    });
  });

  document.querySelectorAll(".chip").forEach((chip) => {
    chip.addEventListener("click", () => {
      document.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
      chip.classList.add("active");
      activeFeedCat = chip.dataset.cat;
      renderFeedList();
    });
  });

  document.getElementById("lang-toggle").addEventListener("click", () => {
    currentLang = currentLang === "fr" ? "en" : "fr";
    applyLang();
  });

  document.getElementById("refresh-all").addEventListener("click", refreshAll);

  document.getElementById("auth-token-apply").addEventListener("click", () => {
    bearerToken = document.getElementById("auth-token-input").value.trim();
    refreshAll();
  });

  document.getElementById("rescan-btn").addEventListener("click", async () => {
    try {
      const scan = await apiPost("/api/scan/refresh", {});
      renderScan(scan);
      const ov = await apiGet("/api/overview");
      renderOverview(ov);
    } catch (err) {
      const ws = document.getElementById("scan-workstreams");
      clear(ws);
      ws.appendChild(el("div", "badge badge-crit", "Scan error: " + err.message));
    }
  });

  document.getElementById("std-search-btn").addEventListener("click", async () => {
    const q = document.getElementById("std-query").value.trim();
    const box = document.getElementById("std-result");
    clear(box);
    if (!q) return;
    try {
      const res = await apiGet("/api/standards?q=" + encodeURIComponent(q));
      if (!res.matched) {
        box.appendChild(el("div", "badge badge-warn", "No match for: " + q));
        return;
      }
      const m = res.match;
      const card = el("div", "item-card");
      const meta = el("div", "item-meta");
      meta.appendChild(el("span", severityBadgeClass(m.priority), m.priority));
      meta.appendChild(el("span", "badge badge-info", m.plan_b_workstream));
      meta.appendChild(el("span", severityBadgeClass(m.current_status), m.current_status));
      meta.appendChild(el("strong", "", m.canonical_name));
      card.appendChild(meta);
      card.appendChild(el("div", "small", "Plan B Quick Match: " + m.plan_b_quick_match));
      card.appendChild(el("div", "small muted", "Long-Term PQC: " + m.long_term_pqc_target));
      card.appendChild(el("div", "small muted", "Patch Kit: " + (m.patch_kit_artifacts || []).join(", ")));
      box.appendChild(card);
    } catch (err) {
      box.appendChild(el("div", "badge badge-crit", err.message));
    }
  });

  document.getElementById("cbom-check-btn").addEventListener("click", async () => {
    const raw = document.getElementById("cbom-input").value.trim();
    const box = document.getElementById("cbom-result");
    clear(box);
    if (!raw) return;
    try {
      const parsed = JSON.parse(raw);
      const res = await apiPost("/api/cbom/check", parsed);
      const card = el("div", "item-card");
      card.appendChild(el("span", severityBadgeClass(res.action_required ? "ACTION_REQUIRED" : "PROTECTED"),
        res.action_required ? "ACTION REQUIRED" : "COMPLIANT"));
      card.appendChild(el("div", "small",
        "Scanned: " + res.components_scanned + " | P0: " + res.priority_counts.P0 +
        " | P1: " + res.priority_counts.P1 + " | Unmapped: " + res.unmapped_count));
      for (const m of (res.matches || []).slice(0, 12)) {
        card.appendChild(el("div", "small muted", "• " + m.cbom_component + " -> " + m.matched_standard + " [" + m.priority + "]"));
      }
      box.appendChild(card);
    } catch (err) {
      box.appendChild(el("div", "badge badge-crit", "CBOM Error: " + err.message));
    }
  });

  document.getElementById("feed-update-btn").addEventListener("click", async () => {
    const raw = document.getElementById("feed-update-input").value.trim();
    const box = document.getElementById("feed-update-result");
    clear(box);
    if (!raw) return;
    try {
      const parsed = JSON.parse(raw);
      const res = await apiPost("/api/threat-feed/update", parsed);
      box.appendChild(el("div", "badge badge-ok",
        "Feed updated to Seq #" + res.new_sequence + " (" + res.entry_count + " entries, SHA-256 verified)"));
      await refreshAll();
    } catch (err) {
      box.appendChild(el("div", "badge badge-crit", "Rejected: " + err.message));
    }
  });

  document.getElementById("crowd-prepare-btn").addEventListener("click", async () => {
    const box = document.getElementById("crowd-report-box");
    clear(box);
    try {
      const res = await apiPost("/api/crowd/prepare-report", {});
      const card = el("div", "item-card");
      card.appendChild(el("div", "badge badge-ok", "Sanitized Report Ready (ZERO PII · Opt-In Only)"));
      card.appendChild(el("div", "small", "PR Path: " + res.pr_target_path));
      const parsedUrl = new URL(res.github_new_issue_url);
      if (parsedUrl.protocol === "https:" && parsedUrl.hostname === "github.com") {
        const link = document.createElement("a");
        link.href = parsedUrl.toString();
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.className = "btn btn-secondary";
        link.textContent = "Open Pre-Filled GitHub Threat Report (Opt-In)";
        card.appendChild(link);
      }
      card.appendChild(el("pre", "code", JSON.stringify(res.report, null, 2)));
      box.appendChild(card);
    } catch (err) {
      box.appendChild(el("div", "badge badge-crit", "Crowd Report Error: " + err.message));
    }
  });

  refreshAll();
});
"""


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with hard concurrency semaphore & automatic secret zeroization on close."""

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_cls: type,
        max_conns: int = MAX_CONCURRENT_HTTP_CONNS,
        shield_state: Optional[ShieldState] = None,
    ) -> None:
        self._conn_sem = threading.BoundedSemaphore(max_conns)
        self._shield_state = shield_state
        super().__init__(server_address, handler_cls)
        self.daemon_threads = True

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            if self._shield_state is not None:
                self._shield_state.close()

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()


def _build_allowed_hosts(bound_host: str, bound_port: int, extra_hosts: Optional[Sequence[str]] = None) -> FrozenSet[str]:
    allowed = set()
    if _is_loopback_host(bound_host) or bound_host in ("0.0.0.0", "::"):
        for h in ("127.0.0.1", "localhost", "[::1]"):
            allowed.add(f"{h}:{bound_port}")
            if bound_port == 80:
                allowed.add(h)
    if bound_host not in ("0.0.0.0", "::"):
        bh_low = bound_host.lower()
        fmt_h = f"[{bh_low}]" if ":" in bh_low and not bh_low.startswith("[") else bh_low
        allowed.add(f"{fmt_h}:{bound_port}")
        if bound_port == 80:
            allowed.add(fmt_h)
    for eh in extra_hosts or ():
        clean = eh.strip().lower()
        if clean:
            allowed.add(clean)
            if ":" not in clean:
                allowed.add(f"{clean}:{bound_port}")
    return frozenset(allowed)


def create_shield_http_server(
    host: str = "127.0.0.1",
    port: int = 8484,
    *,
    scan_dir: Optional[Path] = None,
    telemetry_log: Optional[Path] = None,
    feed_path: Optional[Path] = None,
    rex_path: Optional[Path] = None,
    hmac_key: Optional[Union[bytes, bytearray, ZeroizingSecretBuf]] = None,
    auth_token: Optional[Union[str, ZeroizingSecretBuf]] = None,
    allowed_hosts: Optional[Sequence[str]] = None,
) -> ThreadingHTTPServer:
    """Create a hardened ThreadingHTTPServer for the CryptoShield Web GUI."""
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty string")
    if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
        raise ValueError(f"port must be an integer in 0..65535, got {port!r}")

    # H5: Fail closed on ANY supplied auth_token (even on loopback) if < 24 chars or whitespace-padded!
    if auth_token is not None:
        if isinstance(auth_token, ZeroizingSecretBuf):
            with auth_token.view() as mv:
                if len(mv) < 24 or mv[0:1].tobytes().isspace() or mv[-1:].tobytes().isspace():
                    raise ValueError("auth_token must be >= 24 bytes with no leading/trailing whitespace")
        elif not isinstance(auth_token, str) or len(auth_token) < 24 or auth_token != auth_token.strip():
            raise ValueError("auth_token must be a >= 24-char string with no leading/trailing whitespace")
    elif not _is_loopback_host(host):
        raise ValueError(
            "Refusing non-loopback binding without a strong --auth-token (>= 24 chars) to protect the console"
        )

    state = ShieldState(
        scan_dir=scan_dir,
        telemetry_log=telemetry_log,
        feed_path=feed_path,
        rex_path=rex_path,
        hmac_key=hmac_key,
        auth_token=auth_token,
    )
    allowed_host_holder: List[FrozenSet[str]] = [frozenset()]

    class CryptoShieldHandler(BaseHTTPRequestHandler):
        server_version = "SocrateAI-CryptoShield/1.4"
        sys_version = ""
        timeout = HTTP_SOCKET_TIMEOUT_SEC

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Keep stdout clean for structured CLI usage & tests

        def _send_security_headers(self, content_type: str, length: int) -> None:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")

        def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self._send_security_headers(content_type, len(body))
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
            raw = (json.dumps(payload, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
            self._send_bytes(status, "application/json; charset=utf-8", raw)

        def send_error(self, code: int, message: Optional[str] = None, explain: Optional[str] = None) -> None:
            # L1/L2-L1: Emit JSON with CSP/security headers, omitting body on HEAD requests
            raw = (json.dumps({"error": message or HTTPStatus(code).phrase}, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
            self.send_response(code)
            self._send_security_headers("application/json; charset=utf-8", len(raw))
            self.end_headers()
            if getattr(self, "command", "") != "HEAD":
                self.wfile.write(raw)

        def _check_host(self) -> bool:
            # H2: Strict Host-header allowlist defeats DNS rebinding against loopback & LAN consoles
            hosts = self.headers.get_all("Host") or []
            if len(hosts) != 1:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid or missing Host header"})
                return False
            req_host = hosts[0].strip().lower()
            if req_host not in allowed_host_holder[0]:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Host header rejected (DNS rebinding protection)"})
                return False
            return True

        def _check_auth(self) -> bool:
            # Reject browser cross-site API requests even on loopback
            if (self.headers.get("Sec-Fetch-Site") or "").strip().lower() == "cross-site":
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Cross-site API request rejected"})
                return False
            if not state.has_auth_token():
                return True
            hdr = self.headers.get("Authorization", "")
            if not hdr.startswith("Bearer "):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Missing Bearer authorization token"})
                return False
            supplied = hdr[len("Bearer ") :]
            if not state.verify_bearer_token(supplied):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid authorization token"})
                return False
            return True

        def _check_csrf(self) -> bool:
            if self.headers.get("X-CryptoShield-Request") != "1":
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing required X-CryptoShield-Request header"})
                return False
            origin = self.headers.get("Origin")
            if origin is not None:
                parsed_orig = urllib.parse.urlparse(origin)
                expected_host = (self.headers.get("Host") or "").strip().lower()
                if parsed_orig.netloc.lower() != expected_host or parsed_orig.scheme not in ("http", "https"):
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Cross-origin POST rejected"})
                    return False
            return True

        def _read_json_body(self) -> Optional[Dict[str, Any]]:
            # L1: Reject Transfer-Encoding & duplicate/non-digit Content-Length (request smuggling guard)
            if self.headers.get("Transfer-Encoding") is not None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Transfer-Encoding is not permitted"})
                return None
            cl_all = self.headers.get_all("Content-Length") or []
            if len(cl_all) == 0:
                self._send_json(HTTPStatus.LENGTH_REQUIRED, {"error": "Content-Length header required"})
                return None
            cl_val = cl_all[0].strip() if len(cl_all) == 1 else ""
            if len(cl_all) != 1 or not (cl_val.isascii() and cl_val.isdigit()):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid or duplicate Content-Length header"})
                return None
            length = int(cl_val)
            if length < 0 or length > MAX_API_BODY_BYTES:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Request body exceeds 2 MiB safety cap"})
                return None
            try:
                raw = self.rfile.read(length) if length > 0 else b"{}"
            except (TimeoutError, socket.timeout, OSError):
                self._send_json(HTTPStatus.REQUEST_TIMEOUT, {"error": "Request body read timed out"})
                return None
            if len(raw) != length and length > 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Truncated request body"})
                return None
            try:
                parsed = strict_json_loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, RecursionError, ValueError, json.JSONDecodeError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Malformed or non-standard JSON request payload"})
                return None
            if not isinstance(parsed, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON payload must be an object"})
                return None
            return parsed

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_host():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path == "/":
                self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", INDEX_HTML.encode("utf-8"))
                return
            if path == "/style.css":
                self._send_bytes(HTTPStatus.OK, "text/css; charset=utf-8", STYLE_CSS.encode("utf-8"))
                return
            if path == "/app.js":
                self._send_bytes(HTTPStatus.OK, "application/javascript; charset=utf-8", APP_JS.encode("utf-8"))
                return

            if path.startswith("/api/"):
                if not self._check_auth():
                    return
                if path == "/api/overview":
                    self._send_json(HTTPStatus.OK, state.get_overview())
                    return
                if path == "/api/threat-feed":
                    doc, ver = state.get_feed()
                    self._send_json(HTTPStatus.OK, {"feed": doc, "verification": ver})
                    return
                if path == "/api/scan":
                    self._send_json(HTTPStatus.OK, state.get_scan(force_refresh=False))
                    return
                if path == "/api/ai-models":
                    self._send_json(HTTPStatus.OK, state.get_ai_models_status())
                    return
                if path == "/api/rex":
                    self._send_json(HTTPStatus.OK, state.get_rex_triage())
                    return
                if path == "/api/doctor":
                    try:
                        self._send_json(HTTPStatus.OK, state.get_doctor_status())
                    except (ValueError, OSError, RuntimeError):
                        self._send_json(
                            HTTPStatus.INTERNAL_SERVER_ERROR,
                            {"error": "Environment preflight check unavailable"},
                        )
                    return
                if path == "/api/standards":
                    qs = urllib.parse.parse_qs(parsed.query)
                    q = qs.get("q", [None])[0]
                    ws = qs.get("workstream", [None])[0]
                    if q is not None:
                        hit = match_standard_algorithm(q)
                        self._send_json(HTTPStatus.OK, {"matched": hit is not None, "query": q, "match": hit})
                        return
                    try:
                        matrix = propose_standard_migration_matrix(workstream=ws)
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                        return
                    self._send_json(HTTPStatus.OK, {"count": len(matrix), "entries": matrix})
                    return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_host():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if not path.startswith("/api/"):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            if not self._check_auth() or not self._check_csrf():
                return

            body = self._read_json_body()
            if body is None:
                return

            if path == "/api/scan/refresh":
                self._send_json(HTTPStatus.OK, state.get_scan(force_refresh=True))
                return
            if path == "/api/cbom/check":
                try:
                    res = match_cbom_to_plan_b(body)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, res)
                return
            if path == "/api/threat-feed/update":
                try:
                    receipt = state.update_feed(body)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, receipt)
                return
            if path == "/api/crowd/prepare-report":
                try:
                    bundle = state.prepare_crowd_share_bundle()
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, bundle)
                return
            if path == "/api/rex":
                try:
                    receipt = state.submit_rex_feedback(body)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                except OSError:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Failed to persist REX backlog"})
                    return
                self._send_json(HTTPStatus.OK, receipt)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    srv = _BoundedThreadingHTTPServer((host, port), CryptoShieldHandler, shield_state=state)
    actual_host, actual_port = srv.server_address[:2]
    allowed_host_holder[0] = _build_allowed_hosts(str(actual_host), int(actual_port), extra_hosts=allowed_hosts)
    return srv
