"""Plan B [P1.2] — Zero-Dependency Fail-Closed JWT Policy & HMAC Guard (Python 3.11+).

Enforces strict Plan B B4 policy with zero algorithm-confusion surface:
  - `verify_hmac_jwt(...)`: strictly ALLOWS ONLY `HS384` (>=48B key) and `HS512` (>=64B key),
    verifying canonical Base64URL encoding and constant-time HMAC (`hmac.compare_digest`).
  - `validate_asymmetric_jwt_policy_precheck(...)`: strictly ALLOWS ONLY `ES384` and `PS384`
    for pre-verification policy enforcement before passing to a verified asymmetric JWS library.
  - Strictly REJECTS `none`, legacy 256-bit algorithms, non-canonical Base64URL, `crit` headers,
    future `iat`/`nbf`, expired `exp`, and TTL > 900s (15 min).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from typing import Any, Dict, FrozenSet, Optional, Tuple

ALLOWED_HMAC_ALGS: FrozenSet[str] = frozenset({"HS384", "HS512"})
ALLOWED_ASYMMETRIC_ALGS: FrozenSet[str] = frozenset({"ES384", "PS384"})
FORBIDDEN_HEADER_PARAMS_LOWER: FrozenSet[str] = frozenset({"crit", "jwk", "jku", "x5u", "x5c", "b64", "enc", "zip"})
FORBIDDEN_JSON_KEYS: FrozenSet[str] = frozenset({"__proto__", "constructor", "prototype"})
MAX_TTL_SECONDS = 900
CLOCK_SKEW_SECONDS = 60
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _json_loads_strict(raw_text: str) -> Any:
    """Strictly parse JSON rejecting duplicate object keys and prototype-pollution keys at all depths."""

    def _no_dupes_hook(pairs: Any) -> Dict[str, Any]:
        obj: Dict[str, Any] = {}
        for k, v in pairs:
            if k in FORBIDDEN_JSON_KEYS:
                raise ValueError(f"Forbidden JSON key '{k}' rejected fail-closed")
            if k in obj:
                raise ValueError(f"Duplicate JSON key '{k}' rejected fail-closed")
            obj[k] = v
        return obj

    return json.loads(raw_text, object_pairs_hook=_no_dupes_hook)


def _b64url_decode_strict(segment: str) -> bytes:
    """Strictly decode canonical unpadded Base64URL (rejects non-alphabet chars & non-zero trailing bits)."""
    if not segment or not _B64URL_RE.match(segment):
        raise ValueError("Non-canonical Base64URL segment")
    pad = "=" * ((4 - len(segment) % 4) % 4)
    raw = base64.urlsafe_b64decode(segment + pad)
    reencoded = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    if reencoded != segment:
        raise ValueError("Non-canonical Base64URL trailing bits rejected")
    return raw


def _validate_structure_and_claims(
    token: str,
    allowed_algs: FrozenSet[str],
    expected_iss: str,
    expected_aud: str,
    now_ts: Optional[int],
) -> Tuple[str, Dict[str, Any], Dict[str, Any], Tuple[str, str, str]]:
    if not isinstance(token, str):
        raise ValueError("Token must be a string")
    if not isinstance(expected_iss, str) or not expected_iss.strip():
        raise ValueError("expected_iss must be a non-empty string")
    if not isinstance(expected_aud, str) or not expected_aud.strip():
        raise ValueError("expected_aud must be a non-empty string")
    if now_ts is not None and (not isinstance(now_ts, int) or isinstance(now_ts, bool)):
        raise ValueError("now_ts must be an integer timestamp")

    parts = token.split(".")
    if len(parts) != 3 or any(not p for p in parts):
        raise ValueError("Malformed compact JWS token")

    header = _json_loads_strict(_b64url_decode_strict(parts[0]).decode("utf-8"))
    claims = _json_loads_strict(_b64url_decode_strict(parts[1]).decode("utf-8"))
    _ = _b64url_decode_strict(parts[2])
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError("JWT header and claims must be JSON objects")

    for hdr_key in header:
        if hdr_key.lower() in FORBIDDEN_HEADER_PARAMS_LOWER:
            raise ValueError(f"Forbidden JWT header parameter '{hdr_key}' rejected fail-closed (RFC 8725 / RFC 7797)")
    if "kid" in header:
        kid = header["kid"]
        if not isinstance(kid, str) or not kid.strip() or any(ord(ch) < 32 for ch in kid):
            raise ValueError("JWT header 'kid' must be a non-empty printable string")
    if "typ" in header:
        typ = header["typ"]
        if not isinstance(typ, str) or not typ.strip():
            raise ValueError("JWT header 'typ' must be a non-empty string")

    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in allowed_algs:
        raise ValueError(f"Disallowed JWT algorithm '{alg}'; required one of {sorted(allowed_algs)}")

    now = int(time.time()) if now_ts is None else now_ts
    exp = claims.get("exp")
    iat = claims.get("iat")
    if not isinstance(exp, int) or isinstance(exp, bool) or not isinstance(iat, int) or isinstance(iat, bool):
        raise ValueError("JWT requires integer exp and iat claims")
    if exp <= now:
        raise ValueError("JWT is expired")
    if iat > now + CLOCK_SKEW_SECONDS:
        raise ValueError("JWT issued-at (iat) is in the future")
    if "nbf" in claims:
        nbf = claims["nbf"]
        if not isinstance(nbf, int) or isinstance(nbf, bool):
            raise ValueError("JWT nbf claim must be an integer")
        if nbf > now + CLOCK_SKEW_SECONDS:
            raise ValueError("JWT is not yet valid (nbf in future)")
    if (exp - iat) <= 0 or (exp - iat) > MAX_TTL_SECONDS:
        raise ValueError(f"JWT TTL ({exp - iat}s) exceeds Plan B maximum ({MAX_TTL_SECONDS}s)")
    if claims.get("iss") != expected_iss:
        raise ValueError("JWT issuer mismatch")
    aud = claims.get("aud")
    if aud != expected_aud and not (isinstance(aud, list) and expected_aud in aud):
        raise ValueError("JWT audience mismatch")

    return alg, header, claims, (parts[0], parts[1], parts[2])


def verify_hmac_jwt(
    token: str,
    expected_iss: str,
    expected_aud: str,
    hmac_secret: bytes,
    now_ts: Optional[int] = None,
) -> Dict[str, Any]:
    """Fail-closed verifier for symmetric HS384 (>=48B key) / HS512 (>=64B key) JWTs ONLY."""
    if not isinstance(hmac_secret, (bytes, bytearray)):
        raise ValueError("hmac_secret must be bytes or bytearray")
    alg, header, claims, parts = _validate_structure_and_claims(
        token, ALLOWED_HMAC_ALGS, expected_iss, expected_aud, now_ts
    )
    min_key_len = 48 if alg == "HS384" else 64
    if len(hmac_secret) < min_key_len:
        raise ValueError(f"{alg} requires >= {min_key_len}-byte symmetric secret (RFC 7518 §3.2)")

    digest_fn = hashlib.sha384 if alg == "HS384" else hashlib.sha512
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    expected_sig = hmac.new(bytes(hmac_secret), signing_input, digest_fn).digest()
    provided_sig = _b64url_decode_strict(parts[2])
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise ValueError("Invalid HMAC JWT signature")
    return {"alg": alg, "header": header, "claims": claims, "verified_hmac": True}


def validate_asymmetric_jwt_policy_precheck(
    token: str,
    expected_iss: str,
    expected_aud: str,
    now_ts: Optional[int] = None,
) -> Dict[str, Any]:
    """Pre-verification Plan B policy check for ES384/PS384 tokens (caller MUST still verify signature!)."""
    alg, header, claims, _parts = _validate_structure_and_claims(
        token, ALLOWED_ASYMMETRIC_ALGS, expected_iss, expected_aud, now_ts
    )
    return {
        "alg": alg,
        "header": header,
        "claims": claims,
        "signature_verified": False,
        "note": "Pre-check only; pass to verified ES384/PS384 cryptographic verifier before trusting claims.",
    }
