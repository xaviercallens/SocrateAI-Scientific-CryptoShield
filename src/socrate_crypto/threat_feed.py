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
  5. Freshness: feeds carry a signed `expires_utc`; expired feeds are rejected on every load
     (freeze / indefinite-replay defence). Feeds without `expires_utc` (schema 1.0 feeds signed
     before this field existed) are still readable, but `apply_threat_feed_update` refuses them
     unless the caller opts in with `allow_legacy_no_expiry=True`.
  6. Key set with rotation: signatures are checked against a pinned key set indexed by
     `feed_signer_key_id` (`TRUSTED_FEED_KEYS`); revoked key ids (`REVOKED_FEED_KEY_IDS`) are
     rejected. `require_signed=True` is the library default for verify, load, apply and fetch.
  7. Optional post-quantum co-signature (ML-DSA-87 or SLH-DSA-SHA2-256s, verified by the system
     OpenSSL when it supports them, i.e. OpenSSL >= 3.5). No PQ feed key is shipped yet, so this
     is off by default; see `docs/detectors-and-feed.md`.
  8. Pinned-IP SSRF-hardened HTTPS fetcher: HTTPS-only, rejects NAT64/multicast/private/
     loopback/link-local/reserved/unspecified/wrapped-IPv4 targets, connects directly to
     the validated IP (eliminating DNS rebinding TOCTOU & proxy-env hijack), disables
     redirects, enforces TLS 1.3 + certificate verification, and caps payloads at 2 MiB.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import socket
import ssl
import stat
import subprocess
import tempfile
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple, Union

from .secure_mem import ZeroizingSecretBuf

MAX_FEED_BYTES = 2 * 1024 * 1024  # 2 MiB safety cap
MAX_FEED_ENTRIES = 500
FEED_SIGNER_KEY_ID = "socrateai-feed-p384-2026"
PINNED_FEED_PUBKEY_PEM = """-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEmOxXMoQhrEv0u5VHqAe+gXsjhN44Y5iB
u0Jyl6qZFcL1jFXugTzYmnUYP8C8E29m/gGRRnGAv7ocEkx3gG9PRVZnziO0uXI/
ydo22FsCWzyY6Umv/Mgt5VG15owTLInR
-----END PUBLIC KEY-----
"""

# Pinned key set, indexed by `feed_signer_key_id`. Rotation: a release adds the next key id here,
# feeds are signed with it, and a later release moves the old id to REVOKED_FEED_KEY_IDS.
TRUSTED_FEED_KEYS: Mapping[str, str] = MappingProxyType({FEED_SIGNER_KEY_ID: PINNED_FEED_PUBKEY_PEM})
REVOKED_FEED_KEY_IDS: frozenset = frozenset()
# Post-quantum co-signature keys (key_id -> PEM). Empty: no PQ feed key has been published yet.
TRUSTED_FEED_PQ_KEYS: Mapping[str, str] = MappingProxyType({})
PQ_COSIG_ALGS = ("ML-DSA-87", "SLH-DSA-SHA2-256s")
MAX_FEED_VALIDITY_DAYS = 180  # a signed feed may not claim to stay fresh for longer than this
DEFAULT_FEED_VALIDITY_DAYS = 30
FEED_CLOCK_SKEW = timedelta(minutes=10)
_UTC_FMT = "%Y-%m-%dT%H:%M:%SZ"

LEGACY_NO_EXPIRY_UPGRADE_HINT = (
    "this feed has no 'expires_utc' (a schema 1.0 feed signed before expiry was introduced). "
    "It can still be read and verified, but it cannot be applied as an update, because nothing stops "
    "an attacker from replaying it forever. Ask the feed publisher for a re-signed feed that carries "
    "'expires_utc', or pass allow_legacy_no_expiry=True (CLI: --allow-legacy-no-expiry) to accept it "
    "explicitly for this one update."
)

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


_EXCLUDED_CANONICAL_FIELDS = frozenset({
    "feed_sha256",
    "feed_hmac_sha384",
    "feed_sig_alg",
    "feed_signature_b64",
    "feed_signer_key_id",
    "feed_pq_sig_alg",
    "feed_pq_signer_key_id",
    "feed_pq_signature_b64",
})


def default_trusted_feed_keys() -> Dict[str, str]:
    """Return a mutable copy of the pinned feed key set (key_id -> P-384 public key PEM)."""
    return dict(TRUSTED_FEED_KEYS)


def parse_feed_utc(value: Any, field: str) -> datetime:
    """Parse a strict `YYYY-MM-DDTHH:MM:SSZ` UTC timestamp."""
    if not isinstance(value, str) or len(value) != 20:
        raise ValueError(f"{field} must be a strict UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)")
    try:
        return datetime.strptime(value, _UTC_FMT).replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise ValueError(f"{field} must be a strict UTC timestamp (YYYY-MM-DDTHH:MM:SSZ): {value!r}") from exc


def format_feed_utc(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime(_UTC_FMT)


def _valid_key_id(key_id: Any) -> bool:
    return (
        isinstance(key_id, str)
        and bool(key_id.strip())
        and key_id == key_id.strip()
        and len(key_id) <= 128
        and "|" not in key_id
        and not any(ord(c) < 0x20 or ord(c) == 0x7F for c in key_id)
    )


def _resolve_signer_pubkey(
    feed_doc: Dict[str, Any],
    trusted_keys: Mapping[str, str],
    revoked_key_ids: Iterable[str],
) -> str:
    """Pick the trusted public key named by the (signed) `feed_signer_key_id`, failing closed."""
    key_id = feed_doc.get("feed_signer_key_id")
    if not _valid_key_id(key_id):
        raise ValueError("Threat feed signature has a missing or malformed feed_signer_key_id")
    if key_id in set(revoked_key_ids):
        raise ValueError(f"Threat feed is signed by revoked key id {key_id!r}")
    pem = trusted_keys.get(key_id)
    if not isinstance(pem, str) or "-----BEGIN PUBLIC KEY-----" not in pem:
        raise ValueError(f"Threat feed is signed by unknown key id {key_id!r} (not in the pinned key set)")
    return pem


def canonical_feed_bytes(feed_doc: Dict[str, Any]) -> bytes:
    """Serialize the signable body of a threat feed deterministically (excluding digest/signature fields)."""
    _assert_no_lone_surrogates(feed_doc)
    body = {k: v for k, v in feed_doc.items() if k not in _EXCLUDED_CANONICAL_FIELDS}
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


def sign_feed_hmac_sha384(
    feed_doc: Dict[str, Any],
    secret_key: Union[bytes, bytearray, ZeroizingSecretBuf],
) -> str:
    """Compute HMAC-SHA384 hex tag over the canonical feed body (requires >= 32-byte key)."""
    tmp_buf: Optional[bytearray] = None
    try:
        if isinstance(secret_key, ZeroizingSecretBuf):
            with secret_key.view() as mv:
                tmp_buf = bytearray(mv)
        elif isinstance(secret_key, (bytes, bytearray)):
            tmp_buf = bytearray(secret_key)
        else:
            raise ValueError("HMAC-SHA384 feed signing key must be bytes, bytearray, or ZeroizingSecretBuf")
        if len(tmp_buf) < 32:
            raise ValueError("HMAC-SHA384 feed signing key must be >= 32 bytes")
        return hmac.new(tmp_buf, canonical_feed_bytes(feed_doc), hashlib.sha384).hexdigest()
    finally:
        if tmp_buf is not None:
            for i in range(len(tmp_buf)):
                tmp_buf[i] = 0


def _assert_p384_openssl_key(key_path: Path, *, is_public: bool) -> bool:
    """Verify via OpenSSL that a PEM key is strictly ECDSA P-384 (secp384r1)."""
    cmd = ["openssl", "pkey"]
    if is_public:
        cmd.append("-pubin")
    cmd.extend(["-in", str(key_path), "-text", "-noout"])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
    if proc.returncode != 0:
        return False
    txt = proc.stdout
    return ("ASN1 OID: secp384r1" in txt) or ("NIST CURVE: P-384" in txt)


def canonical_asymmetric_sign_bytes(feed_doc: Dict[str, Any], *, sig_alg: str, key_id: str) -> bytes:
    """Domain-separated signing preimage binding `feed_sig_alg`, `feed_signer_key_id`, and canonical body."""
    if not isinstance(sig_alg, str) or not sig_alg or "|" in sig_alg:
        raise ValueError("Invalid sig_alg for domain-separated signing")
    if (
        not isinstance(key_id, str)
        or not key_id.strip()
        or key_id != key_id.strip()
        or len(key_id) > 128
        or "|" in key_id
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in key_id)
    ):
        raise ValueError("Invalid key_id for domain-separated signing")
    domain = f"CRYPTOSHIELD-FEED-V1|{sig_alg}|{key_id}|".encode("utf-8")
    return domain + canonical_feed_bytes(feed_doc)


def sign_feed_ecdsa_p384(
    feed_doc: Dict[str, Any],
    private_key_pem: str,
    key_id: str = FEED_SIGNER_KEY_ID,
) -> Dict[str, str]:
    """Sign domain-separated `(alg, key_id, canonical_feed_bytes)` with ECDSA P-384 + SHA-384 via OpenSSL."""
    if not isinstance(feed_doc, dict):
        raise ValueError("feed_doc must be a JSON object")
    if not isinstance(private_key_pem, str) or "PRIVATE KEY" not in private_key_pem:
        raise ValueError("private_key_pem must be a valid PEM private key string")
    clean_kid = key_id.strip() if isinstance(key_id, str) else ""
    sig_alg = "ECDSA-P384-SHA384"
    payload = canonical_asymmetric_sign_bytes(feed_doc, sig_alg=sig_alg, key_id=clean_kid)
    with tempfile.TemporaryDirectory(prefix="socrate_feed_sign_") as td:
        priv_path = Path(td) / "signer_priv.pem"
        priv_bytes = bytearray(private_key_pem, "utf-8")
        try:
            fd = os.open(str(priv_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(priv_bytes)
                fh.flush()
            if not _assert_p384_openssl_key(priv_path, is_public=False):
                raise ValueError("Feed signing key MUST be ECDSA P-384 (secp384r1)")
            proc = subprocess.run(
                ["openssl", "dgst", "-sha384", "-sign", str(priv_path)],
                input=payload,
                capture_output=True,
                timeout=5,
                check=True,
            )
        finally:
            for i in range(len(priv_bytes)):
                priv_bytes[i] = 0
            if priv_path.exists():
                try:
                    size = priv_path.stat().st_size
                    priv_path.write_bytes(b"\x00" * size)
                    priv_path.unlink()
                except OSError:
                    pass

    sig_b64 = base64.b64encode(proc.stdout).decode("ascii")
    return {
        "feed_sig_alg": sig_alg,
        "feed_signer_key_id": clean_kid,
        "feed_signature_b64": sig_b64,
    }


def verify_feed_asymmetric_signature(feed_doc: Dict[str, Any], pinned_pubkey_pem: str) -> bool:
    """Verify ECDSA-P384-SHA384 signature binding `feed_sig_alg`, `feed_signer_key_id`, and canonical body."""
    if not isinstance(feed_doc, dict):
        return False
    if not isinstance(pinned_pubkey_pem, str) or "-----BEGIN PUBLIC KEY-----" not in pinned_pubkey_pem:
        return False
    sig_alg = feed_doc.get("feed_sig_alg")
    if sig_alg != "ECDSA-P384-SHA384":
        return False
    key_id = feed_doc.get("feed_signer_key_id")
    if not isinstance(key_id, str) or not key_id or key_id != key_id.strip() or len(key_id) > 128:
        return False
    if pinned_pubkey_pem.strip() == PINNED_FEED_PUBKEY_PEM.strip() and key_id != FEED_SIGNER_KEY_ID:
        return False
    sig_b64 = feed_doc.get("feed_signature_b64")
    if not isinstance(sig_b64, str) or not sig_b64 or len(sig_b64) > 512 or any(ch.isspace() for ch in sig_b64):
        return False
    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return False
    if not (1 <= len(sig_bytes) <= 256):
        return False

    try:
        payload = canonical_asymmetric_sign_bytes(feed_doc, sig_alg=sig_alg, key_id=key_id)
    except ValueError:
        return False

    try:
        with tempfile.TemporaryDirectory(prefix="socrate_feed_verify_") as td:
            tdir = Path(td)
            pub_path = tdir / "pinned_pub.pem"
            sig_path = tdir / "feed.sig"
            pub_path.write_text(pinned_pubkey_pem, encoding="utf-8")
            sig_path.write_bytes(sig_bytes)
            if not _assert_p384_openssl_key(pub_path, is_public=True):
                return False
            proc = subprocess.run(
                ["openssl", "dgst", "-sha384", "-verify", str(pub_path), "-signature", str(sig_path)],
                input=payload,
                capture_output=True,
                timeout=5,
            )
            return proc.returncode == 0 and b"Verified OK" in proc.stdout
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def pq_cosignature_supported(sig_alg: str = "ML-DSA-87") -> bool:
    """True when the system OpenSSL can sign/verify `sig_alg` (OpenSSL >= 3.5 ships ML-DSA and SLH-DSA)."""
    if sig_alg not in PQ_COSIG_ALGS:
        return False
    try:
        proc = subprocess.run(
            ["openssl", "list", "-signature-algorithms"], capture_output=True, text=True, timeout=5
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0 and sig_alg.lower() in proc.stdout.lower()


def canonical_pq_sign_bytes(feed_doc: Dict[str, Any], *, sig_alg: str, key_id: str) -> bytes:
    """Domain-separated preimage for the optional post-quantum co-signature."""
    if sig_alg not in PQ_COSIG_ALGS:
        raise ValueError(f"Unsupported PQ co-signature algorithm: {sig_alg!r}")
    if not _valid_key_id(key_id):
        raise ValueError("Invalid key_id for PQ co-signature")
    return f"CRYPTOSHIELD-FEED-V1-PQ|{sig_alg}|{key_id}|".encode("utf-8") + canonical_feed_bytes(feed_doc)


def _openssl_key_is(key_path: Path, sig_alg: str, *, is_public: bool) -> bool:
    cmd = ["openssl", "pkey"] + (["-pubin"] if is_public else []) + ["-in", str(key_path), "-text", "-noout"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
    return proc.returncode == 0 and proc.stdout.lstrip().startswith(sig_alg)


def sign_feed_pq_cosignature(
    feed_doc: Dict[str, Any],
    private_key_pem: str,
    key_id: str,
    sig_alg: str = "ML-DSA-87",
) -> Dict[str, str]:
    """Produce the optional ML-DSA-87 / SLH-DSA-SHA2-256s co-signature fields via the system OpenSSL."""
    if not pq_cosignature_supported(sig_alg):
        raise ValueError(f"System OpenSSL does not support {sig_alg} (needs OpenSSL >= 3.5)")
    if not isinstance(private_key_pem, str) or "PRIVATE KEY" not in private_key_pem:
        raise ValueError("private_key_pem must be a PEM private key string")
    payload = canonical_pq_sign_bytes(feed_doc, sig_alg=sig_alg, key_id=key_id)
    with tempfile.TemporaryDirectory(prefix="socrate_feed_pqsign_") as td:
        tdir = Path(td)
        priv_path, msg_path, sig_path = tdir / "k.pem", tdir / "m.bin", tdir / "s.bin"
        fd = os.open(str(priv_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(private_key_pem)
        msg_path.write_bytes(payload)
        try:
            if not _openssl_key_is(priv_path, sig_alg, is_public=False):
                raise ValueError(f"PQ co-signing key is not {sig_alg}")
            subprocess.run(
                ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(priv_path), "-in", str(msg_path), "-out", str(sig_path)],
                capture_output=True, timeout=30, check=True,
            )
            sig = sig_path.read_bytes()
        finally:
            priv_path.write_bytes(b"\x00" * max(1, priv_path.stat().st_size))
            priv_path.unlink()
    return {
        "feed_pq_sig_alg": sig_alg,
        "feed_pq_signer_key_id": key_id,
        "feed_pq_signature_b64": base64.b64encode(sig).decode("ascii"),
    }


def verify_feed_pq_cosignature(feed_doc: Dict[str, Any], trusted_pq_keys: Mapping[str, str]) -> bool:
    """Verify the optional PQ co-signature against a pinned PQ key set. False on any failure."""
    sig_alg = feed_doc.get("feed_pq_sig_alg")
    key_id = feed_doc.get("feed_pq_signer_key_id")
    sig_b64 = feed_doc.get("feed_pq_signature_b64")
    if sig_alg not in PQ_COSIG_ALGS or not _valid_key_id(key_id):
        return False
    pem = trusted_pq_keys.get(key_id)
    if not isinstance(pem, str) or "-----BEGIN PUBLIC KEY-----" not in pem:
        return False
    if not isinstance(sig_b64, str) or not sig_b64 or len(sig_b64) > 48_000:
        return False
    try:
        sig = base64.b64decode(sig_b64, validate=True)
        payload = canonical_pq_sign_bytes(feed_doc, sig_alg=sig_alg, key_id=key_id)
    except (ValueError, TypeError):
        return False
    if not pq_cosignature_supported(sig_alg):
        return False
    try:
        with tempfile.TemporaryDirectory(prefix="socrate_feed_pqverify_") as td:
            tdir = Path(td)
            (tdir / "p.pem").write_text(pem, encoding="utf-8")
            (tdir / "m.bin").write_bytes(payload)
            (tdir / "s.bin").write_bytes(sig)
            if not _openssl_key_is(tdir / "p.pem", sig_alg, is_public=True):
                return False
            proc = subprocess.run(
                ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(tdir / "p.pem"),
                 "-in", str(tdir / "m.bin"), "-sigfile", str(tdir / "s.bin")],
                capture_output=True, timeout=30,
            )
            return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def seal_threat_feed(
    feed_doc: Dict[str, Any],
    hmac_key: Optional[Union[bytes, bytearray, ZeroizingSecretBuf]] = None,
) -> Dict[str, Any]:
    """Return a copy of `feed_doc` sealed with its canonical `feed_sha256` (and optional HMAC-SHA384)."""
    out = dict(feed_doc)
    for field in _EXCLUDED_CANONICAL_FIELDS:
        out.pop(field, None)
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
    hmac_key: Optional[Union[bytes, bytearray, ZeroizingSecretBuf]] = None,
    pinned_pubkey_pem: Optional[str] = None,
    require_signed: bool = True,
    trusted_keys: Optional[Mapping[str, str]] = None,
    revoked_key_ids: Optional[Iterable[str]] = None,
    trusted_pq_keys: Optional[Mapping[str, str]] = None,
    require_pq_cosignature: bool = False,
    now_utc: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Fail-closed validation of schema, epistemic tags, canonical SHA-256, HMAC/ECDSA-P384 signatures,
    key-set membership and revocation, freshness (`expires_utc`), feed_id and anti-rollback.

    `require_signed` defaults to True: an unsigned feed (only a self-computed `feed_sha256`) is rejected
    unless the caller explicitly passes `require_signed=False`. Signatures are checked against
    `trusted_keys` (key_id -> PEM, default `TRUSTED_FEED_KEYS`); `pinned_pubkey_pem` is the older
    single-key form and may not be combined with `trusted_keys`.
    """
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

    now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    expires_utc = feed_doc.get("expires_utc")
    if expires_utc is not None:
        pub_dt = parse_feed_utc(published_utc, "published_utc")
        exp_dt = parse_feed_utc(expires_utc, "expires_utc")
        if exp_dt <= pub_dt:
            raise ValueError("expires_utc must be later than published_utc")
        if exp_dt - pub_dt > timedelta(days=MAX_FEED_VALIDITY_DAYS):
            raise ValueError(f"expires_utc is more than {MAX_FEED_VALIDITY_DAYS} days after published_utc")
        if pub_dt > now + FEED_CLOCK_SKEW:
            raise ValueError(f"published_utc {published_utc} is in the future (clock skew or forged feed)")
        if now >= exp_dt:
            raise ValueError(
                f"Stale threat feed: expired at {expires_utc} (now {format_feed_utc(now)}); "
                "refusing a frozen or replayed feed"
            )
        freshness = "FRESH"
    else:
        freshness = "NO_EXPIRY_LEGACY"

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

    if pinned_pubkey_pem is not None and trusted_keys is not None:
        raise ValueError("Pass either pinned_pubkey_pem (single key) or trusted_keys (key set), not both")
    revoked = frozenset(REVOKED_FEED_KEY_IDS) | frozenset(revoked_key_ids or ())

    asymmetric_sig_verified = False
    has_any_sig_field = any(
        feed_doc.get(k) is not None for k in ("feed_signature_b64", "feed_sig_alg", "feed_signer_key_id")
    )
    check_asymmetric = (
        pinned_pubkey_pem is not None
        or has_any_sig_field
        or (require_signed and hmac_key is None)
    )
    signer_key_id: Optional[str] = None
    if check_asymmetric and not has_any_sig_field:
        raise ValueError(
            "Unsigned threat feed rejected: no feed_signature_b64 (signature required by default; "
            "pass require_signed=False only for local, unsigned lab feeds)"
        )
    if check_asymmetric:
        if pinned_pubkey_pem is not None:
            signer_key_id = feed_doc.get("feed_signer_key_id")
            if isinstance(signer_key_id, str) and signer_key_id in revoked:
                raise ValueError(f"Threat feed is signed by revoked key id {signer_key_id!r}")
            effective_pubkey = pinned_pubkey_pem
        else:
            key_set = TRUSTED_FEED_KEYS if trusted_keys is None else trusted_keys
            effective_pubkey = _resolve_signer_pubkey(feed_doc, key_set, revoked)
            signer_key_id = str(feed_doc.get("feed_signer_key_id"))
        if not verify_feed_asymmetric_signature(feed_doc, effective_pubkey):
            raise ValueError("Threat feed ECDSA-P384-SHA384 asymmetric signature verification FAILED")
        asymmetric_sig_verified = True

    if require_signed and not (hmac_verified or asymmetric_sig_verified):
        raise ValueError(
            "Threat feed signature required (library default), but neither HMAC nor asymmetric signature "
            "was verified; unsigned feeds need an explicit require_signed=False"
        )

    pq_keys = TRUSTED_FEED_PQ_KEYS if trusted_pq_keys is None else trusted_pq_keys
    pq_present = feed_doc.get("feed_pq_signature_b64") is not None
    pq_verified = False
    if pq_present or require_pq_cosignature:
        pq_verified = verify_feed_pq_cosignature(feed_doc, pq_keys)
        if not pq_verified and (require_pq_cosignature or feed_doc.get("feed_pq_signer_key_id") in pq_keys):
            raise ValueError("Threat feed post-quantum co-signature verification FAILED")

    return {
        "verified": True,
        "feed_id": feed_id,
        "sequence_number": seq,
        "published_utc": published_utc,
        "expires_utc": expires_utc,
        "freshness": freshness,
        "signer_key_id": signer_key_id,
        "pq_cosignature_verified": pq_verified,
        "entry_count": len(entries),
        "feed_sha256": actual_sha,
        "hmac_verified": hmac_verified,
        "asymmetric_sig_verified": asymmetric_sig_verified,
        "signature_authenticated": bool(hmac_verified or asymmetric_sig_verified),
        "categories": {c: sum(1 for e in entries if e["category"] == c) for c in sorted(VALID_CATEGORIES)},
        "epistemic_tiers": {t: sum(1 for e in entries if e["epistemic_tier"] == t) for t in sorted(VALID_EPISTEMIC_TIERS)},
    }


_DEFAULT_FEED_SIG_ALG = "ECDSA-P384-SHA384"
_DEFAULT_FEED_SIGNER_KEY_ID = FEED_SIGNER_KEY_ID
_DEFAULT_FEED_SIGNATURE_B64 = "MGYCMQC/9A3qaKqNk4qe2aR/IhExAdhur5Lr1Uu+//TURtwnkEH/BEMk5zPobYvDsLlBuDgCMQCe49S73AkSoEpzF5/hvuSoR1KWNYL8iLT+Y/vdDhaocB+EbtP6pQckAAv7B5ofhbM="


def build_default_threat_feed() -> Dict[str, Any]:
    """Return the built-in sealed & ECDSA-P384 signed v1.0 SocrateAI CryptoShield Community Threat-Intel Feed."""
    raw_feed: Dict[str, Any] = {
        "schema_version": "1.0",
        "feed_id": "socrateai-cryptoshield-community-feed",
        "sequence_number": 2026120902,
        "published_utc": "2026-12-09T09:30:00Z",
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
            {
                "id": "CS-LEAK-2026-009",
                "category": "LEAK_OR_BREACH",
                "epistemic_tier": "OFFICIAL_POLICY",
                "severity": "CRITICAL",
                "plan_b_workstream": "B1",
                "title": "HNDL Hybrid PQC Default & AES-256-GCM-SIV Snapshot Nonce-Reuse Safety",
                "summary": "Classical-only TLS 1.3 key agreement exposes sessions to Harvest-Now-Decrypt-Later capture, while VM/container snapshot rollbacks on AES-256-GCM risk nonce reuse enabling universal GF(2^128) GHASH Forbidden Attacks.",
                "affected_standards": ["AES-256-GCM", "AES-256-GCM-SIV", "RFC10024-X25519MLKEM768", "CNSA2-MLKEM1024-MLDSA87"],
                "firewall_drop_reasons": ["ForbiddenLegacyGroup", "DisallowedGroupOrMissingAllowlist"],
                "recommended_action": "Keep `runux-crypto-fw` hybrid PQC enforcement enabled (`require_hybrid_pqc: true`), adopt AES-256-GCM-SIV (RFC 8452) or post-restore key rotation on snapshot-capable hosts, and verify live upstream chains via `audit_live_upstream_tls_cert`.",
                "references": ["IETF RFC 8452 (AES-GCM-SIV)", "IETF RFC 10024", "NIST SP 800-38D"],
            },
            {
                "id": "CS-LEAK-2026-012",
                "category": "LEAK_OR_BREACH",
                "epistemic_tier": "OFFICIAL_POLICY",
                "severity": "HIGH",
                "plan_b_workstream": "B4",
                "title": "Hedged ECDSA (FIPS 186-5) & Asymmetric JWT Verifier Blast-Radius Isolation",
                "summary": "Partial-nonce timing leaks enable HNP lattice key recovery, pure deterministic RFC 6979 is exposed to single-fault glitches, and sharing HS384/HS512 secrets across multiple verifier services lets any compromised verifier forge Admin JWTs.",
                "affected_standards": ["NIST-P384", "secp256k1", "JWS-HS384-HS512", "CNSA2-MLKEM1024-MLDSA87"],
                "firewall_drop_reasons": [],
                "recommended_action": "Mandate FIPS 186-5 Hedged ECDSA (RFC 6979 + fresh CSPRNG + constant-time ladder + post-sign self-verify) and isolate verifiers with asymmetric ES384 (Hedged) or ML-DSA-87 instead of multi-service HS384/HS512.",
                "references": ["NIST FIPS 186-5", "RFC 7518 / RFC 8725", "NIST FIPS 204 (ML-DSA-87)"],
            },
        ],
    }
    sealed = seal_threat_feed(raw_feed)
    sealed["feed_sig_alg"] = _DEFAULT_FEED_SIG_ALG
    sealed["feed_signer_key_id"] = _DEFAULT_FEED_SIGNER_KEY_ID
    sealed["feed_signature_b64"] = _DEFAULT_FEED_SIGNATURE_B64
    return sealed


def load_threat_feed(
    feed_path: Optional[Path] = None,
    *,
    hmac_key: Optional[Union[bytes, bytearray, ZeroizingSecretBuf]] = None,
    pinned_pubkey_pem: Optional[str] = None,
    require_signed: bool = True,
    trusted_keys: Optional[Mapping[str, str]] = None,
    revoked_key_ids: Optional[Iterable[str]] = None,
    now_utc: Optional[datetime] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Load and verify a threat feed from disk (or built-in feed if `feed_path` is None)."""
    if feed_path is None:
        if hmac_key is not None:
            raise ValueError("Operator HMAC key is configured; refusing unsigned built-in feed fallback")
        doc = build_default_threat_feed()
    else:
        raw = read_regular_file_bounded(feed_path, MAX_FEED_BYTES)
        doc = strict_json_loads(raw.decode("utf-8"))
    summary = verify_threat_feed(
        doc,
        hmac_key=hmac_key,
        pinned_pubkey_pem=pinned_pubkey_pem,
        require_signed=require_signed,
        trusted_keys=trusted_keys,
        revoked_key_ids=revoked_key_ids,
        now_utc=now_utc,
    )
    return doc, summary


def require_expiry_for_apply(summary: Dict[str, Any], *, allow_legacy_no_expiry: bool = False) -> None:
    """Refuse to *apply* a feed that has no signed `expires_utc`, unless explicitly allowed."""
    if summary.get("expires_utc") is None and not allow_legacy_no_expiry:
        raise ValueError("Refusing feed update: " + LEGACY_NO_EXPIRY_UPGRADE_HINT)


def apply_threat_feed_update(
    new_feed_doc: Dict[str, Any],
    dest_path: Path,
    *,
    min_sequence: Optional[int] = None,
    current_sha256: Optional[str] = None,
    expected_feed_id: Optional[str] = None,
    hmac_key: Optional[Union[bytes, bytearray, ZeroizingSecretBuf]] = None,
    pinned_pubkey_pem: Optional[str] = None,
    require_signed: bool = True,
    allow_unsigned_downgrade: bool = False,
    trusted_keys: Optional[Mapping[str, str]] = None,
    revoked_key_ids: Optional[Iterable[str]] = None,
    allow_legacy_no_expiry: bool = False,
    now_utc: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Verify (integrity, schema, HMAC/asymmetric sig, key set, freshness, anti-downgrade, feed_id &
    anti-rollback) and atomically persist. The incoming feed must carry `expires_utc` unless
    `allow_legacy_no_expiry=True`."""
    if dest_path.is_symlink():
        raise ValueError(f"Refusing to write threat feed through symlink: {dest_path.name}")

    current_seq: Optional[int] = min_sequence
    active_sha: Optional[str] = current_sha256
    active_feed_id: Optional[str] = expected_feed_id
    disk_was_asymmetric_signed = False

    if dest_path.exists():
        _cur_doc, cur_sum = load_threat_feed(
            dest_path,
            hmac_key=hmac_key,
            pinned_pubkey_pem=pinned_pubkey_pem,
            require_signed=require_signed,
            trusted_keys=trusted_keys,
            revoked_key_ids=revoked_key_ids,
            now_utc=now_utc,
        )
        disk_was_asymmetric_signed = bool(cur_sum.get("asymmetric_sig_verified"))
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
        pinned_pubkey_pem=pinned_pubkey_pem,
        require_signed=require_signed,
        trusted_keys=trusted_keys,
        revoked_key_ids=revoked_key_ids,
        now_utc=now_utc,
    )
    require_expiry_for_apply(summary, allow_legacy_no_expiry=allow_legacy_no_expiry)
    if disk_was_asymmetric_signed and not summary["signature_authenticated"] and not allow_unsigned_downgrade:
        raise ValueError(
            "Anti-downgrade violation: refusing to replace an ECDSA-P384 signed threat feed on disk with an unsigned feed"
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
        "asymmetric_sig_verified": summary["asymmetric_sig_verified"],
        "signature_authenticated": summary["signature_authenticated"],
        "signer_key_id": summary["signer_key_id"],
        "expires_utc": summary["expires_utc"],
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
    hmac_key: Optional[Union[bytes, bytearray, ZeroizingSecretBuf]] = None,
    pinned_pubkey_pem: Optional[str] = None,
    require_signed: bool = True,
    timeout_sec: float = 10.0,
    trusted_keys: Optional[Mapping[str, str]] = None,
    revoked_key_ids: Optional[Iterable[str]] = None,
    allow_legacy_no_expiry: bool = False,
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
    return apply_threat_feed_update(
        doc,
        dest_path,
        hmac_key=hmac_key,
        pinned_pubkey_pem=pinned_pubkey_pem,
        require_signed=require_signed,
        trusted_keys=trusted_keys,
        revoked_key_ids=revoked_key_ids,
        allow_legacy_no_expiry=allow_legacy_no_expiry,
    )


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
