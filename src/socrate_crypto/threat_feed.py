"""Updatable Cryptographic Threat-Intelligence Feed Engine (`v1.3.0`).

Allows small companies and open-source projects running SocrateAI CryptoShield to update
their active risk alerts, leak advisories, AI/mathematical cryptanalysis watches, and
wire-attack correlation signatures dynamically WITHOUT recompiling `runux-crypto-fw`.

Security & Epistemic Guarantees (Fail-Closed):
  1. Pure declarative RFC 8259 JSON — rejects `NaN`/`Infinity`, lone UTF-16 surrogates,
     and NEVER executes code or shell commands from feed payloads.
  2. Canonical SHA-256 digest (`feed_sha256`) verified on every load/update; optional
     HMAC-SHA384 signature (`feed_hmac_sha384`) verified in constant time when a shared
     operator trust key is configured.
  3. Strict monotonic `sequence_number` anti-rollback + `feed_id` pinning: rejects
     `new_seq < current_seq`, rejects same-sequence content substitution (only allowing
     idempotent re-apply when canonical SHA-256 matches), and rejects `feed_id` swaps.
  4. Strict epistemic separation on every advisory: `VERIFIED_MATH`, `PEER_REVIEWED`,
     `OFFICIAL_POLICY`, or `HYPOTHETICAL_STRESS_TEST`.
  5. Pinned-IP SSRF-hardened HTTPS fetcher: HTTPS-only, rejects NAT64/multicast/private/
     loopback/link-local/reserved/unspecified/wrapped-IPv4 targets, connects directly to
     the validated IP (eliminating DNS rebinding TOCTOU & proxy-env hijack), disables
     redirects, enforces TLS 1.3 + certificate verification, and caps payloads at 2 MiB.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import socket
import ssl
import stat
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

MAX_FEED_BYTES = 2 * 1024 * 1024  # 2 MiB safety cap
MAX_FEED_ENTRIES = 500

_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")

VALID_CATEGORIES = frozenset({
    "LEAK_OR_BREACH",
    "AI_MATH_DISCOVERY",
    "WIRE_ATTACK_SIGNATURE",
    "POLICY_MANDATE",
})

VALID_EPISTEMIC_TIERS = frozenset({
    "VERIFIED_MATH",
    "PEER_REVIEWED",
    "OFFICIAL_POLICY",
    "COMMUNITY_TELEMETRY",
    "HYPOTHETICAL_STRESS_TEST",
})

VALID_SEVERITIES = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"})
VALID_WORKSTREAMS = frozenset({"B1", "B2", "B3", "B4", "B5", "COMPLIANT"})


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token!r}")


def _assert_no_lone_surrogates(obj: Any) -> None:
    """Recursively reject lone UTF-16 surrogates so JSON always encodes cleanly as UTF-8."""
    if isinstance(obj, str):
        try:
            obj.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError("Invalid lone UTF-16 surrogate in JSON string") from exc
    elif isinstance(obj, list):
        for item in obj:
            _assert_no_lone_surrogates(item)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_lone_surrogates(k)
            _assert_no_lone_surrogates(v)


def strict_json_loads(raw_text: str) -> Any:
    """Parse strict RFC 8259 JSON (rejecting NaN/Infinity and lone UTF-16 surrogates)."""
    data = json.loads(raw_text, parse_constant=_reject_json_constant)
    _assert_no_lone_surrogates(data)
    return data


def read_regular_file_bounded(path: Path, max_bytes: int = MAX_FEED_BYTES) -> bytes:
    """Safely read a regular non-symlink file with a hard byte cap (prevents symlink, TOCTOU OOM & double-close)."""
    if path.is_symlink():
        raise ValueError(f"Refusing symlink path: {path.name}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ValueError(f"Unable to open regular file {path.name}: {exc}") from exc
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Path is not a regular file: {path.name}")
        fh = os.fdopen(fd, "rb")
        fd_owned = False  # Ownership transferred to file object `fh` (prevents CWE-675 double-close)
        with fh:
            data = fh.read(max_bytes + 1)
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
    if len(data) > max_bytes:
        raise ValueError(f"File exceeds maximum safe size ({max_bytes} bytes)")
    return data


def read_regular_file_tail_lines(path: Path, max_bytes: int = 4 * 1024 * 1024) -> List[str]:
    """Bounded seek-from-end line reader for regular non-symlink logs (CWE-675 safe, discards truncated first line)."""
    if path.is_symlink():
        raise ValueError(f"Refusing symlink log path: {path.name}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ValueError(f"Unable to open regular file {path.name}: {exc}") from exc
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Path is not a regular file: {path.name}")
        size = st.st_size
        fh = os.fdopen(fd, "rb")
        fd_owned = False
        with fh:
            truncated_head = size > max_bytes
            if truncated_head:
                fh.seek(size - max_bytes)
            raw = fh.read(max_bytes)
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
    if truncated_head:
        nl = raw.find(b"\n")
        raw = raw[nl + 1 :] if nl != -1 else b""
    return [ln for ln in raw.decode("utf-8", errors="ignore").splitlines() if ln.strip()]


def atomic_write_json(dest_path: Path, doc: Any, *, mode: int = 0o644) -> None:
    """Atomically write strict RFC 8259 JSON to a non-symlink regular destination."""
    if dest_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {dest_path.name}")
    _assert_no_lone_surrogates(doc)
    payload = json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".cryptoshield_json_", suffix=".tmp", dir=str(dest_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, dest_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def canonical_feed_bytes(feed_doc: Dict[str, Any]) -> bytes:
    """Serialize the signable body of a threat feed deterministically (excluding digest/signature fields)."""
    _assert_no_lone_surrogates(feed_doc)
    body = {k: v for k, v in feed_doc.items() if k not in ("feed_sha256", "feed_hmac_sha384")}
    return json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def compute_feed_sha256(feed_doc: Dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest over the feed body."""
    return hashlib.sha256(canonical_feed_bytes(feed_doc)).hexdigest()


def sign_feed_hmac_sha384(feed_doc: Dict[str, Any], secret_key: bytes) -> str:
    """Compute HMAC-SHA384 hex tag over the canonical feed body (requires >= 32-byte key)."""
    if not isinstance(secret_key, (bytes, bytearray)) or len(secret_key) < 32:
        raise ValueError("HMAC-SHA384 feed signing key must be >= 32 bytes")
    return hmac.new(bytes(secret_key), canonical_feed_bytes(feed_doc), hashlib.sha384).hexdigest()


def seal_threat_feed(feed_doc: Dict[str, Any], hmac_key: Optional[bytes] = None) -> Dict[str, Any]:
    """Return a copy of `feed_doc` sealed with its canonical `feed_sha256` (and optional HMAC-SHA384)."""
    out = dict(feed_doc)
    out.pop("feed_sha256", None)
    out.pop("feed_hmac_sha384", None)
    out["feed_sha256"] = compute_feed_sha256(out)
    if hmac_key is not None:
        out["feed_hmac_sha384"] = sign_feed_hmac_sha384(out, hmac_key)
    return out


def verify_threat_feed(
    feed_doc: Any,
    *,
    current_sequence: Optional[int] = None,
    current_sha256: Optional[str] = None,
    expected_feed_id: Optional[str] = None,
    hmac_key: Optional[bytes] = None,
) -> Dict[str, Any]:
    """Fail-closed validation of schema, epistemic tags, canonical SHA-256, optional HMAC, feed_id & anti-rollback."""
    if not isinstance(feed_doc, dict):
        raise ValueError("Threat feed must be a JSON object")
    _assert_no_lone_surrogates(feed_doc)

    if feed_doc.get("schema_version") != "1.0":
        raise ValueError("Unsupported or missing threat feed schema_version (expected '1.0')")
    feed_id = feed_doc.get("feed_id")
    if not isinstance(feed_id, str) or not feed_id.strip() or len(feed_id) > 128:
        raise ValueError("Invalid or missing feed_id")
    if expected_feed_id is not None and feed_id != expected_feed_id:
        raise ValueError(f"Feed ID pinning mismatch: expected {expected_feed_id!r}, got {feed_id!r}")

    seq = feed_doc.get("sequence_number")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        raise ValueError("sequence_number must be a positive integer")
    if current_sequence is not None and seq < current_sequence:
        raise ValueError(
            f"Anti-rollback violation: incoming sequence_number ({seq}) < active sequence_number ({current_sequence})"
        )
    published_utc = feed_doc.get("published_utc")
    if not isinstance(published_utc, str) or not published_utc.strip() or len(published_utc) > 64:
        raise ValueError("Invalid or missing published_utc")

    entries = feed_doc.get("entries")
    if not isinstance(entries, list) or len(entries) == 0:
        raise ValueError("Threat feed must contain a non-empty 'entries' list")
    if len(entries) > MAX_FEED_ENTRIES:
        raise ValueError(f"Threat feed exceeds maximum entry cap ({MAX_FEED_ENTRIES})")

    seen_ids = set()
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"Feed entry at index {idx} must be a JSON object")
        eid = entry.get("id")
        if not isinstance(eid, str) or not eid.strip() or len(eid) > 80:
            raise ValueError(f"Invalid entry id at index {idx}")
        if eid in seen_ids:
            raise ValueError(f"Duplicate feed entry id: {eid}")
        seen_ids.add(eid)
        if entry.get("category") not in VALID_CATEGORIES:
            raise ValueError(f"Invalid category in {eid}: {entry.get('category')!r}")
        if entry.get("epistemic_tier") not in VALID_EPISTEMIC_TIERS:
            raise ValueError(f"Invalid epistemic_tier in {eid}: {entry.get('epistemic_tier')!r}")
        if entry.get("severity") not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity in {eid}: {entry.get('severity')!r}")
        if entry.get("plan_b_workstream") not in VALID_WORKSTREAMS:
            raise ValueError(f"Invalid plan_b_workstream in {eid}: {entry.get('plan_b_workstream')!r}")
        for req_str in ("title", "summary", "recommended_action"):
            val = entry.get(req_str)
            if not isinstance(val, str) or not val.strip() or len(val) > 1000:
                raise ValueError(f"Invalid or oversized '{req_str}' in {eid}")
        for list_field in ("affected_standards", "firewall_drop_reasons", "references"):
            lval = entry.get(list_field, [])
            if (
                not isinstance(lval, list)
                or len(lval) > 32
                or not all(isinstance(x, str) and x.strip() and len(x) <= 256 for x in lval)
            ):
                raise ValueError(f"Invalid or empty item in '{list_field}' list in {eid}")

    claimed_sha = feed_doc.get("feed_sha256")
    if not isinstance(claimed_sha, str) or len(claimed_sha) != 64:
        raise ValueError("Missing or malformed 64-hex feed_sha256")
    actual_sha = compute_feed_sha256(feed_doc)
    if not hmac.compare_digest(claimed_sha.lower(), actual_sha):
        raise ValueError("Threat feed SHA-256 integrity check FAILED (tampered or corrupted payload)")

    # Prevent same-sequence silent content substitution (H4)
    if current_sequence is not None and seq == current_sequence:
        if current_sha256 is None or not hmac.compare_digest(actual_sha, current_sha256.lower()):
            raise ValueError(
                f"Anti-rollback violation: sequence_number ({seq}) already active with a different feed_sha256"
            )

    hmac_verified = False
    if hmac_key is not None:
        claimed_hmac = feed_doc.get("feed_hmac_sha384")
        if not isinstance(claimed_hmac, str) or len(claimed_hmac) != 96:
            raise ValueError("Operator HMAC key configured, but feed_hmac_sha384 is missing or malformed")
        expected_hmac = sign_feed_hmac_sha384(feed_doc, hmac_key)
        if not hmac.compare_digest(claimed_hmac.lower(), expected_hmac):
            raise ValueError("Threat feed HMAC-SHA384 signature verification FAILED")
        hmac_verified = True

    return {
        "verified": True,
        "feed_id": feed_id,
        "sequence_number": seq,
        "published_utc": published_utc,
        "entry_count": len(entries),
        "feed_sha256": actual_sha,
        "hmac_verified": hmac_verified,
        "categories": {c: sum(1 for e in entries if e["category"] == c) for c in sorted(VALID_CATEGORIES)},
        "epistemic_tiers": {t: sum(1 for e in entries if e["epistemic_tier"] == t) for t in sorted(VALID_EPISTEMIC_TIERS)},
    }


def build_default_threat_feed() -> Dict[str, Any]:
    """Return the built-in sealed v1.0 SocrateAI CryptoShield Community Threat-Intel Feed."""
    raw_feed: Dict[str, Any] = {
        "schema_version": "1.0",
        "feed_id": "socrateai-cryptoshield-community-feed",
        "sequence_number": 2026120901,
        "published_utc": "2026-12-09T07:05:00Z",
        "publisher": "SocrateAI-Scientific-CryptoShield (Open Source)",
        "description": (
            "Continuously updatable cryptographic risk, leak, AI-cryptanalysis, and wire-attack feed "
            "for small businesses and open-source projects. Epistemically separated."
        ),
        "entries": [
            {
                "id": "CS-POL-2026-001",
                "category": "POLICY_MANDATE",
                "epistemic_tier": "OFFICIAL_POLICY",
                "severity": "CRITICAL",
                "plan_b_workstream": "B1",
                "title": "Google Chrome 164 Hard Distrust of P-256 WebPKI CA Chains (Mar 15, 2027)",
                "summary": "Chrome 164 permanently distrusts publicly trusted CA chains signed with NIST P-256. Sites on legacy P-256 intermediates face browser hard-blocks.",
                "affected_standards": ["NIST-P256", "TLS-LEGACY-1.0-1.2"],
                "firewall_drop_reasons": ["ForbiddenLegacyGroup", "DisallowedGroupOrMissingAllowlist", "LegacyTlsVersion"],
                "recommended_action": "Switch ACME/cert-manager to P-384 (Let's Encrypt E5/E6 -> ISRG Root X2/X1) and enforce TLS 1.3 via Plan B B1 proxy templates or runux-crypto-fw.",
                "references": ["Chrome 164 WebPKI Policy", "NSA PP-26-4956 Action 3 & 6"],
            },
            {
                "id": "CS-AI-2026-002",
                "category": "AI_MATH_DISCOVERY",
                "epistemic_tier": "PEER_REVIEWED",
                "severity": "CRITICAL",
                "plan_b_workstream": "B2",
                "title": "BN254 / alt_bn128 STNFS Classical Margin Eroded to 95.4 Bits (Botrel ePrint 2026/2831)",
                "summary": "Twisted-tower Special Tower Number Field Sieve (STNFS) reduces BN254 classical discrete-log security to 95.4 bits (#1 highest-risk deployed curve at 88.0/100).",
                "affected_standards": ["BN254"],
                "firewall_drop_reasons": [],
                "recommended_action": "Wrap existing BN254 bridges in 25-bucket rolling BN254TimelockGuard.sol immediately, recompile onto EIP-2537 BLS12-381 (+25b), and target hash-based STARKs.",
                "references": ["IACR ePrint 2026/2831", "Ethereum Pectra EIP-2537"],
            },
            {
                "id": "CS-AI-2026-003",
                "category": "AI_MATH_DISCOVERY",
                "epistemic_tier": "PEER_REVIEWED",
                "severity": "HIGH",
                "plan_b_workstream": "B1",
                "title": "Legendre-Compressed Quantum ECDLP Cuts Logical Qubits to 1,193 on P-256 (Chevignard ePrint 2026/280)",
                "summary": "Jacobian projective Legendre compression eliminates quantum modular inversions, dropping 256-bit prime-field ECDLP to 1,193 logical qubits (verified constructively in ChevignardLegendre.lean).",
                "affected_standards": ["NIST-P256", "Curve25519-X25519"],
                "firewall_drop_reasons": ["ForbiddenLegacyGroup", "DisallowedGroupOrMissingAllowlist"],
                "recommended_action": "Enable RFC 10024 X25519MLKEM768 / SecP384r1MLKEM1024 hybrid TLS 1.3 and deploy runux-crypto-fw at the edge to block P-256/X25519-only downgrades.",
                "references": ["IACR ePrint 2026/280", "IETF RFC 10024"],
            },
            {
                "id": "CS-AI-2026-004",
                "category": "AI_MATH_DISCOVERY",
                "epistemic_tier": "PEER_REVIEWED",
                "severity": "HIGH",
                "plan_b_workstream": "B5",
                "title": "secp256k1 Physical Qubit Threshold Lowered to ~480k (Google QAI arXiv:2603.28846)",
                "summary": "GLV endomorphism plus surface-code distillation optimizations put exposed on-chain secp256k1 public keys (P2PK, P2TR, reused EOAs) at long-term key-recovery risk.",
                "affected_standards": ["secp256k1"],
                "firewall_drop_reasons": [],
                "recommended_action": "Eliminate address reuse, sweep exposed P2PK/P2TR cold storage to fresh hash-hidden P2WPKH/EOAs, and deploy CommitRevealCustodyVault.sol (zero L1 hardfork).",
                "references": ["arXiv:2603.28846", "BIP-360 (P2MR)"],
            },
            {
                "id": "CS-AI-2026-005",
                "category": "AI_MATH_DISCOVERY",
                "epistemic_tier": "HYPOTHETICAL_STRESS_TEST",
                "severity": "MEDIUM",
                "plan_b_workstream": "B1",
                "title": "AI-Assisted Algebraic & Cube-Root O(2^(r/3)) Sensitivity Watch (Non-Break Stress Model)",
                "summary": "Monitors hypothetical AI-assisted algebraic speedups (e.g., O(2^(r/3)) ECDLP stress model, reducing 256-bit curves to ~85b while P-384 retains 128b). Verified RH/GRH AI proofs (Alpoge/Claude) yield 0 direct classical break.",
                "affected_standards": ["NIST-P256", "secp256k1", "Curve25519-X25519"],
                "firewall_drop_reasons": [],
                "recommended_action": "Maintain P-384 interim floor (>=128b even under hypothetical r/3) and 256-bit symmetric PSK/PPK floors while tracking peer-reviewed IACR ePrint disclosures.",
                "references": ["SocrateAI ai_math_risk.py", "CIRG Nov 30, 2026 Assessment"],
            },
            {
                "id": "CS-LEAK-2026-006",
                "category": "LEAK_OR_BREACH",
                "epistemic_tier": "OFFICIAL_POLICY",
                "severity": "CRITICAL",
                "plan_b_workstream": "B4",
                "title": "Hardcoded Private Keys & Unauthenticated JWT alg:none / Weak Signing Leakage",
                "summary": "Leaked PEM private keys in Git repositories, static SSH SHA-1 keys (`ssh-rsa`/`ssh-dss`), and JWT `alg: none` or `ES256`/`HS256` tokens remain top breach vectors for SMEs and OSS repos.",
                "affected_standards": ["COMPROMISED-PRIVATE-KEY-MATERIAL", "JWT-ALG-NONE", "SSH-SHA1-DSA-FORBIDDEN", "JWS-ES256-HS256-RS256"],
                "firewall_drop_reasons": [],
                "recommended_action": "Enable Mini-CIRG GWAYA CI gate (SARIF 2.1.0), rotate exposed keys to HSM/step-ssh 8h P-384 certs, and deploy Plan B Python/Node.js fail-closed ES384/HS384 JWT guards.",
                "references": ["RFC 8725", "NSA PP-26-4956 Action 1 & 4"],
            },
            {
                "id": "CS-POL-2026-007",
                "category": "POLICY_MANDATE",
                "epistemic_tier": "OFFICIAL_POLICY",
                "severity": "CRITICAL",
                "plan_b_workstream": "B3",
                "title": "NSA PP-26-4956 Action 2 Immediate Prohibition of IKEv2 Groups 22–24 & Weak MODP",
                "summary": "IKEv2 DH Groups 22–24 (small-subgroup exposure), MODP <= 1024 (Logjam), and unauthenticated IPsec tunnels without RFC 8784 PPK expose site-to-site VPNs to both downgrade and HNDL capture.",
                "affected_standards": ["LEGACY-DH-IKE-GROUPS-FORBIDDEN", "MODP-1536-2048-FFDHE2048"],
                "firewall_drop_reasons": ["ForbiddenIkeDhGroup", "MissingRfc8784Ppk", "Rfc8784NoPpkDowngrade"],
                "recommended_action": "Apply Plan B Libreswan/StrongSwan ECP-384 (Group 20) + mandatory RFC 8784 256-bit PPK or WireGuard 256-bit PSK rotation (~0% CPU overhead).",
                "references": ["NSA Advisory PP-26-4956", "IETF RFC 8784"],
            },
            {
                "id": "CS-ATK-2026-008",
                "category": "WIRE_ATTACK_SIGNATURE",
                "epistemic_tier": "OFFICIAL_POLICY",
                "severity": "CRITICAL",
                "plan_b_workstream": "B1",
                "title": "TLS 1.3 Downgrade Spray, Duplicate Extension & Pipelined Multi-Record Smuggling",
                "summary": "Active wire attacks attempting to bypass edge parsers via duplicate TLS extensions, GREASE/SSLv3 downgrade confusion, TLS 1.2 cipher selection inside TLS 1.3, Slowloris drip, or pipelined ClientHello smuggling.",
                "affected_standards": ["TLS-LEGACY-1.0-1.2", "NIST-P256", "LEGACY-ECC-SUB256"],
                "firewall_drop_reasons": [
                    "DuplicateTlsExtension",
                    "UNEXPECTED_PIPELINED_CLIENT_BYTES",
                    "ForbiddenCipherSuite",
                    "EXPECTED_CLIENT_HELLO",
                    "EXPECTED_SERVER_HELLO",
                    "READ_CLIENT_HELLO_FAILED",
                    "UNEXPECTED_DOUBLE_HRR_OR_TYPE",
                ],
                "recommended_action": "Keep `runux-crypto-fw` zero-termination edge shield active in front of ingress proxies and monitor real-time telemetry alerts in the CryptoShield GUI.",
                "references": ["RFC 8446 §4.1.4 & §D.4", "SocrateAI Live GCP 19/19 Attack Suite"],
            },
            {
                "id": "CS-ATK-2026-009",
                "category": "WIRE_ATTACK_SIGNATURE",
                "epistemic_tier": "OFFICIAL_POLICY",
                "severity": "HIGH",
                "plan_b_workstream": "B3",
                "title": "IKEv2 Pre-SK Cleartext Payload Injection & Malformed/Smuggled Proposals",
                "summary": "Crafted IKE_AUTH packets prepending cleartext Notify payloads before the Encrypted (SK) payload or hiding weak DH proposals after a `more_proposals=0` boundary.",
                "affected_standards": ["LEGACY-DH-IKE-GROUPS-FORBIDDEN"],
                "firewall_drop_reasons": ["MalformedPacket", "MAX_IKE_INFLIGHT"],
                "recommended_action": "Enforce `runux-crypto-fw` UDP 500/4500 inspection (verified across 19/19 live WAN tests) with mandatory RFC 8784 PPK.",
                "references": ["RFC 7296", "RFC 8784 §3"],
            },
            {
                "id": "CS-LEAK-2026-010",
                "category": "LEAK_OR_BREACH",
                "epistemic_tier": "OFFICIAL_POLICY",
                "severity": "HIGH",
                "plan_b_workstream": "B1",
                "title": "Insecure Symmetric Modes (AES-ECB / AES-CBC) & Legacy 3DES/RC4 Exposure",
                "summary": "Unauthenticated ECB/CBC cipher configurations and legacy 64-bit block ciphers (3DES/SWEET32) remain prevalent in small enterprise APIs and legacy gateways.",
                "affected_standards": ["AES-ECB-FORBIDDEN", "AES-CBC-LEGACY", "RSA-1024-3DES-RC4-LEGACY"],
                "firewall_drop_reasons": ["ForbiddenCipherSuite"],
                "recommended_action": "Standardize exclusively on AES-256-GCM (0x1302) AEAD with unique 96-bit nonces and SHA-384/512.",
                "references": ["NIST SP 800-38D", "NSA CNSA 2.0"],
            },
            {
                "id": "CS-AI-2026-011",
                "category": "AI_MATH_DISCOVERY",
                "epistemic_tier": "HYPOTHETICAL_STRESS_TEST",
                "severity": "HIGH",
                "plan_b_workstream": "B1",
                "title": "Preprint Watch: Quantum ECDLP Circuit Refinements on 256-Bit Curves (IACR ePrint 2026/1916)",
                "summary": "Unrefereed IACR ePrint 2026/1916 preprint (IonQ authors) investigates further spacetime and physical-qubit optimizations for Shor's algorithm on 256-bit curves (P-256, secp256k1). Tracked as a preprint watch alongside peer-reviewed ePrint 2026/280 and arXiv:2603.28846.",
                "affected_standards": ["NIST-P256", "secp256k1"],
                "firewall_drop_reasons": ["ForbiddenLegacyGroup", "DisallowedGroupOrMissingAllowlist"],
                "recommended_action": "Upgrade Traefik v3.4+/AWS ALB/Nginx/Caddy to TLS 1.3-only: use ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04 for classical P-384 interim or ELBSecurityPolicy-TLS13-1-3-PQ-2025-09 for RFC 10024 PQ hybrid protection, and eliminate secp256k1 key reuse.",
                "references": ["IACR ePrint 2026/1916 (Preprint)", "IETF RFC 10024", "NIST IR 8547"],
            },
        ],
    }
    return seal_threat_feed(raw_feed)


def load_threat_feed(
    feed_path: Optional[Path] = None,
    *,
    hmac_key: Optional[bytes] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Load and verify a threat feed from disk (or built-in feed if `feed_path` is None)."""
    if feed_path is None:
        if hmac_key is not None:
            raise ValueError("Operator HMAC key is configured; refusing unsigned built-in feed fallback")
        doc = build_default_threat_feed()
    else:
        raw = read_regular_file_bounded(feed_path, MAX_FEED_BYTES)
        doc = strict_json_loads(raw.decode("utf-8"))
    summary = verify_threat_feed(doc, hmac_key=hmac_key)
    return doc, summary


def apply_threat_feed_update(
    new_feed_doc: Dict[str, Any],
    dest_path: Path,
    *,
    min_sequence: Optional[int] = None,
    current_sha256: Optional[str] = None,
    expected_feed_id: Optional[str] = None,
    hmac_key: Optional[bytes] = None,
) -> Dict[str, Any]:
    """Verify (integrity, schema, optional HMAC, feed_id & anti-rollback) and atomically persist an update."""
    if dest_path.is_symlink():
        raise ValueError(f"Refusing to write threat feed through symlink: {dest_path.name}")

    current_seq: Optional[int] = min_sequence
    active_sha: Optional[str] = current_sha256
    active_feed_id: Optional[str] = expected_feed_id

    if dest_path.exists():
        _cur_doc, cur_sum = load_threat_feed(dest_path, hmac_key=hmac_key)
        disk_seq = int(cur_sum["sequence_number"])
        if current_seq is None or disk_seq >= current_seq:
            current_seq = disk_seq
            active_sha = str(cur_sum["feed_sha256"])
        active_feed_id = str(cur_sum["feed_id"])

    summary = verify_threat_feed(
        new_feed_doc,
        current_sequence=current_seq,
        current_sha256=active_sha,
        expected_feed_id=active_feed_id,
        hmac_key=hmac_key,
    )

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(new_feed_doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n"

    # Atomic write in destination directory prevents torn reads during live GUI requests
    fd, tmp_name = tempfile.mkstemp(prefix=".cryptoshield_feed_", suffix=".tmp", dir=str(dest_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, dest_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    return {
        "updated": True,
        "previous_sequence": current_seq,
        "new_sequence": summary["sequence_number"],
        "entry_count": summary["entry_count"],
        "feed_sha256": summary["feed_sha256"],
        "hmac_verified": summary["hmac_verified"],
        "dest_path": str(dest_path.name),
    }


def _is_strictly_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Strictly verify an IP is globally routable (blocking private, loopback, NAT64, multicast & wrapped IPv4)."""
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    ):
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj in _NAT64_WELL_KNOWN or ip_obj in _NAT64_LOCAL:
            return False
        if ip_obj.ipv4_mapped is not None and not _is_strictly_public_ip(ip_obj.ipv4_mapped):
            return False
        if ip_obj.sixtofour is not None and not _is_strictly_public_ip(ip_obj.sixtofour):
            return False
        if ip_obj.teredo is not None:
            server_ip, client_ip = ip_obj.teredo
            if not _is_strictly_public_ip(server_ip) or not _is_strictly_public_ip(client_ip):
                return False
    return True


def _validate_public_https_url(url: str) -> Tuple[str, int, str, List[Tuple[int, str]]]:
    """Validate an HTTPS URL and resolve + pin ALL public IPs (eliminates DNS rebinding TOCTOU & dual-stack loss)."""
    if not isinstance(url, str) or not url.strip() or len(url) > 2048:
        raise ValueError("Invalid feed URL")
    raw_url = url.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in raw_url):
        raise ValueError("Control characters and whitespace in feed URL are forbidden")
    parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError("Remote threat-feed updates strictly require an https:// URL with a valid host")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in feed URLs are forbidden")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in feed URL: {exc}") from exc
    if explicit_port is not None:
        if not (1 <= explicit_port <= 65535):
            raise ValueError(f"Invalid port in feed URL: {explicit_port}")
        port = explicit_port
    else:
        port = 443

    host = parsed.hostname
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Failed to resolve feed host {host!r}: {exc}") from exc
    if not infos:
        raise ValueError(f"No IP addresses resolved for feed host {host!r}")

    pinned_ips: List[Tuple[int, str]] = []
    seen_ips = set()
    for fam, _type, _proto, _canon, sockaddr in infos:
        ip_str = str(sockaddr[0])
        ip_obj = ipaddress.ip_address(ip_str)
        if not _is_strictly_public_ip(ip_obj):
            raise ValueError(f"Refusing non-public IP address ({ip_obj}) resolved for feed host {host!r}")
        if (fam, ip_str) not in seen_ips:
            seen_ips.add((fam, ip_str))
            pinned_ips.append((fam, ip_str))

    req_path = parsed.path or "/"
    if parsed.query:
        req_path = f"{req_path}?{parsed.query}"
    return host, port, req_path, pinned_ips


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials only pre-validated public IPs (zero second DNS lookup, zero proxies)."""

    def __init__(
        self,
        server_hostname: str,
        port: int,
        pinned_ips: List[Tuple[int, str]],
        *,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(host=server_hostname, port=port, timeout=timeout, context=context)
        self._pinned_ips = list(pinned_ips)
        self._server_hostname = server_hostname

    def connect(self) -> None:
        last_exc: Optional[OSError] = None
        for af, ip_str in self._pinned_ips:
            raw_sock = socket.socket(af, socket.SOCK_STREAM)
            raw_sock.settimeout(self.timeout)
            try:
                raw_sock.connect((ip_str, self.port))
                self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._server_hostname)
                return
            except OSError as exc:
                raw_sock.close()
                last_exc = exc
        raise last_exc or OSError("Failed to connect to any validated public IP")


def _format_http_host_header(host: str, port: int) -> str:
    fmt_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return fmt_host if port == 443 else f"{fmt_host}:{port}"


def fetch_and_apply_remote_feed(
    url: str,
    dest_path: Path,
    *,
    hmac_key: Optional[bytes] = None,
    timeout_sec: float = 10.0,
) -> Dict[str, Any]:
    """Safely fetch an HTTPS JSON threat feed (pinned-IP SSRF-hardened, TLS 1.3, <=2 MiB, no redirects) and apply."""
    host, port, req_path, pinned_ips = _validate_public_https_url(url)
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3

    conn = _PinnedHTTPSConnection(
        host, port, pinned_ips, timeout=timeout_sec, context=ctx
    )
    try:
        conn.request(
            "GET",
            req_path,
            headers={
                "Host": _format_http_host_header(host, port),
                "User-Agent": "SocrateAI-CryptoShield-FeedUpdater/1.3.0",
                "Accept": "application/json",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        if 300 <= resp.status < 400:
            raise ValueError(f"HTTP redirects are disabled for threat-feed fetches (HTTP {resp.status})")
        if resp.status != 200:
            raise ValueError(f"Remote threat feed fetch failed with HTTP {resp.status}")
        raw = resp.read(MAX_FEED_BYTES + 1)
    finally:
        conn.close()

    if len(raw) > MAX_FEED_BYTES:
        raise ValueError(f"Remote threat feed exceeded {MAX_FEED_BYTES} bytes cap")
    doc = strict_json_loads(raw.decode("utf-8"))
    return apply_threat_feed_update(doc, dest_path, hmac_key=hmac_key)


def correlate_telemetry_with_feed(
    telemetry_report: Dict[str, Any],
    feed_doc: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Match observed firewall drop reasons (exact case-insensitive equality) against active threat-feed signatures."""
    drop_counts = telemetry_report.get("drop_reasons")
    if not isinstance(drop_counts, dict):
        drop_counts = telemetry_report.get("drop_reason_counts")
    if not isinstance(drop_counts, dict):
        return []

    drop_keys_lower = {
        str(k).strip().lower(): (str(k), int(v))
        for k, v in drop_counts.items()
        if not isinstance(v, bool) and isinstance(v, int) and v > 0 and str(k).strip()
    }
    matched: List[Dict[str, Any]] = []
    for entry in feed_doc.get("entries", []):
        reasons = entry.get("firewall_drop_reasons") or []
        hits: Dict[str, int] = {}
        for r in reasons:
            r_low = str(r).strip().lower()
            if not r_low:
                continue
            hit = drop_keys_lower.get(r_low)
            if hit is not None:
                orig_k, cnt = hit
                hits[orig_k] = cnt
        if hits:
            matched.append({
                "feed_entry_id": entry["id"],
                "title": entry["title"],
                "severity": entry["severity"],
                "epistemic_tier": entry["epistemic_tier"],
                "plan_b_workstream": entry["plan_b_workstream"],
                "observed_drops": hits,
                "total_hits": sum(hits.values()),
                "recommended_action": entry["recommended_action"],
            })
    matched.sort(key=lambda item: (-item["total_hits"], item["feed_entry_id"]))
    return matched
