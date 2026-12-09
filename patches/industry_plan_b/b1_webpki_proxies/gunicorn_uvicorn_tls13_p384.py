"""Plan B [P0.1 / REX-006] — Python Gunicorn 22+ / Uvicorn Hardened TLS 1.3 P-384 Config.

Launch Gunicorn with:
    OPENSSL_CONF=/etc/ssl/openssl35_rfc10024_hybrid.cnf \
      gunicorn -c patches/industry_plan_b/b1_webpki_proxies/gunicorn_uvicorn_tls13_p384.py app:application

IMPORTANT (TLS 1.3 Ciphersuites & OpenSSL 3.5+ RFC 10024 ML-KEM):
- Python's `ssl.SSLContext` has no `set_ciphersuites()` API, so OpenSSL will still accept 128-bit
  `TLS_AES_128_GCM_SHA256` unless `OPENSSL_CONF` sets
  `Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256` (provided by
  `patches/industry_plan_b/b1_webpki_proxies/openssl35_rfc10024_hybrid.cnf`).
- Calling `ctx.set_ecdh_curve("secp384r1")` enforces classical P-384 ECDHE on OpenSSL 3.0-3.4.
- On Python linked against OpenSSL 3.5+ with `OPENSSL_CONF`, set `SOCRATE_USE_OPENSSL_CONF_GROUPS=1`
  to skip `set_ecdh_curve` so Python inherits RFC 10024 ML-KEM hybrid groups.
- For Uvicorn CLI: terminate TLS 1.3 P-384 + RFC 10024 at Nginx/Caddy/Envoy or pass a hardened `ssl.SSLContext`.
"""

from __future__ import annotations

import os
import ssl


def _resolve_mtls_mode() -> int:
    """Parse TLS_REQUIRE_MTLS fail-closed (default ON; rejects typos instead of silently disabling mTLS)."""
    raw = os.environ.get("TLS_REQUIRE_MTLS", "1").strip().lower()
    if raw in {"1", "true", "yes", "on"}:
        return ssl.CERT_REQUIRED
    if raw in {"0", "false", "no", "off"}:
        return ssl.CERT_NONE
    raise ValueError(f"Invalid TLS_REQUIRE_MTLS value: {raw!r} (expected 1/true/yes/on or 0/false/no/off)")


bind = os.environ.get("GUNICORN_BIND", "0.0.0.0:8443")
certfile = os.environ.get("TLS_CERT_FILE", "/etc/app/tls/server-p384.crt")
keyfile = os.environ.get("TLS_KEY_FILE", "/etc/app/tls/server-p384.key")
ca_certs = os.environ.get("TLS_CA_FILE", "/etc/app/tls/ca-p384.crt")
cert_reqs = _resolve_mtls_mode()


def ssl_context(conf, default_ssl_context_factory):
    """Gunicorn hook returning a fail-closed TLS 1.3 P-384 SSLContext with session tickets disabled."""
    ctx = default_ssl_context_factory()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.options |= getattr(ssl, "OP_NO_TICKET", 0)
    if os.environ.get("SOCRATE_USE_OPENSSL_CONF_GROUPS", "0").strip().lower() not in {"1", "true", "yes", "on"}:
        ctx.set_ecdh_curve("secp384r1")
    return ctx
