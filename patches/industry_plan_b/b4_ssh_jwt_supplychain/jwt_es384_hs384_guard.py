"""Plan B [P1.2] — Zero-Dependency Fail-Closed JWT Policy & HMAC Guard (Python 3.11+).

Enforces Plan B B4 policy with zero algorithm-confusion surface:
  - `validate_asymmetric_jwt_policy_precheck(...)`: for every token that crosses a service boundary.
    The accepted algorithm set is configurable and STAGED so a migration never causes an outage:
      * stage "migrate" (default): target algorithms plus the legacy ES256/RS256/PS256/EdDSA set, which is
        still accepted but reported (`legacy_alg=True`) so you can measure what remains;
      * stage "target": ES384 / PS384 / ES512 / PS512 (+ ML-DSA names if your JOSE library implements them);
      * stage "pqc-only": ML-DSA only.
    Select with `stage=...`, an explicit `allowed_algs=...`, or the PLANB_JWT_STAGE environment variable.
    Recommended order for cross-service tokens: ES384 -> PS384 (RSA >= 3072) -> ML-DSA.
  - `verify_hmac_jwt(...)`: HS384 (>=48B key) / HS512 (>=64B key) ONLY for tokens where a single issuer is
    also the single verifier. Any service holding the shared secret can mint tokens, so never use it across
    services. Verifies canonical Base64URL and constant-time HMAC (`hmac.compare_digest`).
  - Always REJECTS `none`, HS* in the asymmetric path, asymmetric algs in the HMAC path, non-canonical
    Base64URL, `crit` headers, future `iat`/`nbf`, expired `exp`, and TTL > 900s (15 min).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
from typing import Any, Dict, FrozenSet, Iterable, Optional, Tuple

ALLOWED_HMAC_ALGS: FrozenSet[str] = frozenset({"HS384", "HS512"})
TARGET_ASYMMETRIC_ALGS: FrozenSet[str] = frozenset({"ES384", "PS384", "ES512", "PS512"})
# ML-DSA JOSE algorithm names follow the IETF JOSE/COSE ML-DSA draft; accept them only if the signature
# library you hand the token to actually implements them.
PQC_ASYMMETRIC_ALGS: FrozenSet[str] = frozenset({"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"})
LEGACY_ASYMMETRIC_ALGS: FrozenSet[str] = frozenset({"ES256", "RS256", "PS256", "EdDSA"})
KNOWN_ASYMMETRIC_ALGS: FrozenSet[str] = TARGET_ASYMMETRIC_ALGS | PQC_ASYMMETRIC_ALGS | LEGACY_ASYMMETRIC_ALGS
ASYMMETRIC_STAGES: Dict[str, FrozenSet[str]] = {
    "migrate": KNOWN_ASYMMETRIC_ALGS,
    "target": TARGET_ASYMMETRIC_ALGS | PQC_ASYMMETRIC_ALGS,
    "pqc-only": PQC_ASYMMETRIC_ALGS,
}
DEFAULT_STAGE = "migrate"
# Backward-compatible name: the end-state classical set.
ALLOWED_ASYMMETRIC_ALGS: FrozenSet[str] = TARGET_ASYMMETRIC_ALGS
MAX_TTL_SECONDS = 900
CLOCK_SKEW_SECONDS = 60
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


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

    parts = token.split(".")
    if len(parts) != 3 or any(not p for p in parts):
        raise ValueError("Malformed compact JWS token")

    header = json.loads(_b64url_decode_strict(parts[0]).decode("utf-8"))
    claims = json.loads(_b64url_decode_strict(parts[1]).decode("utf-8"))
    _ = _b64url_decode_strict(parts[2])
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError("JWT header and claims must be JSON objects")

    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in allowed_algs:
        raise ValueError(f"Disallowed JWT algorithm '{alg}'; required one of {sorted(allowed_algs)}")
    if "crit" in header:
        raise ValueError("Unsupported critical header extensions rejected fail-closed")

    now = int(time.time()) if now_ts is None else int(now_ts)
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
    """Fail-closed verifier for HS384 (>=48B key) / HS512 (>=64B key) JWTs, single issuer = single verifier ONLY."""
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


def resolve_asymmetric_allowlist(
    stage: Optional[str] = None,
    allowed_algs: Optional[Iterable[str]] = None,
) -> Tuple[str, FrozenSet[str]]:
    """Return `(stage, allowed set)`; explicit `allowed_algs` wins, then `stage`, then PLANB_JWT_STAGE, then default."""
    if allowed_algs is not None:
        algs = frozenset(allowed_algs)
        unknown = algs - KNOWN_ASYMMETRIC_ALGS
        if not algs or unknown:
            raise ValueError(f"allowed_algs must be a non-empty subset of {sorted(KNOWN_ASYMMETRIC_ALGS)}; got {sorted(unknown) or 'empty'}")
        return "custom", algs
    chosen = stage if stage is not None else os.environ.get("PLANB_JWT_STAGE", DEFAULT_STAGE)
    if chosen not in ASYMMETRIC_STAGES:
        raise ValueError(f"Unknown JWT migration stage {chosen!r}; expected one of {sorted(ASYMMETRIC_STAGES)}")
    return chosen, ASYMMETRIC_STAGES[chosen]


def validate_asymmetric_jwt_policy_precheck(
    token: str,
    expected_iss: str,
    expected_aud: str,
    now_ts: Optional[int] = None,
    stage: Optional[str] = None,
    allowed_algs: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Pre-verification Plan B policy check for asymmetric tokens (caller MUST still verify the signature!)."""
    used_stage, allowlist = resolve_asymmetric_allowlist(stage, allowed_algs)
    alg, header, claims, _parts = _validate_structure_and_claims(
        token, allowlist, expected_iss, expected_aud, now_ts
    )
    return {
        "alg": alg,
        "header": header,
        "claims": claims,
        "stage": used_stage,
        "legacy_alg": alg in LEGACY_ASYMMETRIC_ALGS,
        "signature_verified": False,
        "note": "Pre-check only; pass to a verified asymmetric JWS library before trusting claims.",
    }
