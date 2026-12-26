"""Plan B — General Industry Quick-Win Non-PQC & Hybrid Cryptographic Protection Suite (`v1.1.0`).

Provides turnkey, battle-tested drop-in patches, an automated stack-aware dry-run
remediation planner (`generate_industry_remediation_plan`), a read-only authorized
live TLS endpoint & Chrome 164 CA chain auditor (`audit_live_tls_endpoint`), and a
complete general-industry patch kit (`patches/industry_plan_b/`) covering all 5
Plan B Priority Workstreams:

  - B1 [P0] WebPKI & Reverse-Proxy / K8s Ingress (Caddy, HAProxy, Envoy, Apache, K8s ConfigMap + cert-manager)
  - B2 [P0] BN254 -> EIP-2537 BLS12-381 (gnark Go template) & Hash-Based STARK adapter
  - B3 [P1] Enterprise VPN & IPsec HNDL Shield (Libreswan RFC 8784 PPK + WireGuard coordinated PSK rotator)
  - B4 [P1] SSH, JWT/OIDC & Supply-Chain Signing (Python & Node.js fail-closed staged ES384 -> PS384 -> ML-DSA
            guards with single-verifier-only HS384/HS512, step-ssh short-lived certs, Cosign dual-sign workflow)
  - B5 [P1] secp256k1 Custody Zero-Hardfork Migration Runbook (Day-1 sweep + Safe/EIP-7702 vault plan)
"""

from __future__ import annotations

import difflib
import ipaddress
import json
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .enterprise_estate_rules import ENTERPRISE_RULE_WORKSTREAMS
from .estate_mesh_db_rules import MESH_DB_KMS_RULE_WORKSTREAMS, MESH_DB_KMS_STANDARD_FALLBACK
from .bn254_migration import audit_bn254_directory
from .secp256k1_custody import audit_secp256k1_custody_file, audit_secp256k1_custody_manifest
from .standard_matcher import (
    match_standard_algorithm,
    match_worst_case_standards,
    risk_precedence_key,
)
from .tls_pki_auditor import (
    _scan_c_style_lines,
    audit_config_directory,
    audit_pem_chain,
    is_postfix_protocol_value_weak,
    iter_yaml_key_path_events,
    hcl_brace_delta,
    hcl_has_unquoted_open_brace,
    strip_hcl_comments_and_heredocs,
)

# ---------------------------------------------------------------------------
# Workstream B1 [P0]: General Industry WebPKI / Reverse-Proxy / K8s Templates
# ---------------------------------------------------------------------------

CADDY_P384_TLS13_CADDYFILE = """# Plan B [P0.1] — Caddy v2 TLS 1.3 + RFC 10024 Hybrid Key Exchange (compatible profile)
# Key exchange: X25519MLKEM768 is offered FIRST; x25519/secp384r1/secp256r1 stay as fallbacks for clients
# without ML-KEM. Version gate: `x25519mlkem768` needs a Caddy release built with Go >= 1.24 (`caddy version`);
# validate with `caddy validate --config Caddyfile` before reloading.
# TLS 1.2 stays enabled as a fallback (Caddy's TLS 1.2 defaults are ECDHE + AEAD suites).
# Strict TLS 1.3-only variant: `protocols tls1.3`, once client telemetry shows no TLS 1.2 handshakes.
# Certificate key: P-384 satisfies Chrome 164 / CNSA 1.0 but does NOT mitigate a structural ECDLP advance.
# Non-ECC WebPKI hedge: replace the key_type value below with `rsa4096`.
{
    key_type p384
    cert_issuer acme {
        dir https://acme-v02.api.letsencrypt.org/directory
        profile shortlived
    }
}

app.example.com {
    tls {
        protocols tls1.2 tls1.3
        curves x25519mlkem768 x25519 secp384r1 secp256r1
    }
    header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
    reverse_proxy 127.0.0.1:8080
}
"""

HAPROXY_P384_TLS13_CFG = """# Plan B [P0.1] — HAProxy 2.6+ TLS 1.3 + RFC 10024 Hybrid Key Exchange (compatible profile)
# Key exchange: X25519MLKEM768 is offered FIRST; X25519/secp384r1/prime256v1 stay as fallbacks.
# Version gates (`.if` blocks, HAProxy >= 2.6): X25519MLKEM768 is only set when HAProxy runs on OpenSSL >= 3.5, because
# an unknown group name is a fatal load error (even with the `?` prefix) on OpenSSL 3.0, e.g. Ubuntu 24.04 / RHEL 9.
# `ssl-default-server-curves` (backend side) only exists in HAProxy >= 3.0; HAProxy 2.8 LTS rejects the keyword.
# Check what you run with `haproxy -vv | grep -i openssl`, then validate with `haproxy -c -f /etc/haproxy/haproxy.cfg`.
# TLS 1.2 stays enabled with forward-secret AEAD suites only (ECDHE + AES-GCM / ChaCha20-Poly1305).
# Strict TLS 1.3-only variant: `ssl-min-ver TLSv1.3`, once client telemetry shows no TLS 1.2 handshakes.
global
    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets
    ssl-default-bind-ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
    ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
    .if openssl_version_atleast(3.5.0)
        ssl-default-bind-curves X25519MLKEM768:X25519:secp384r1:prime256v1
    .else
        ssl-default-bind-curves X25519:secp384r1:prime256v1
    .endif
    ssl-default-server-options ssl-min-ver TLSv1.2 no-tls-tickets
    ssl-default-server-ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
    ssl-default-server-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
    .if version_atleast(3.0)
        .if openssl_version_atleast(3.5.0)
            ssl-default-server-curves X25519MLKEM768:X25519:secp384r1:prime256v1
        .else
            ssl-default-server-curves X25519:secp384r1:prime256v1
        .endif
    .endif

defaults
    mode http
    timeout connect 5s
    timeout client  30s
    timeout server  30s

frontend https_in
    # Certificate: RSA >= 3072 is the non-ECC WebPKI hedge; P-384 meets Chrome 164 / CNSA 1.0 but does not
    # mitigate a structural ECDLP advance.
    bind *:443 ssl crt /etc/haproxy/certs/p384_fullchain.pem alpn h2,http/1.1
    http-response set-header Strict-Transport-Security "max-age=63072000; includeSubDomains"
    default_backend app_servers

backend app_servers
    server app1 127.0.0.1:8080 check
"""

ENVOY_P384_TLS13_YAML = """# Plan B [P0.1] — Envoy Proxy TLS 1.3 + RFC 10024 Hybrid Key Exchange Listener (compatible profile)
# Key exchange: X25519MLKEM768 is offered FIRST; X25519/P-384/P-256 stay as fallbacks.
# Version gate: the X25519MLKEM768 curve name needs an Envoy release whose BoringSSL supports it
# (check your Envoy release notes; validate with `envoy --mode validate -c envoy.yaml`).
# TLS 1.2 stays enabled with forward-secret AEAD suites only (`cipher_suites` applies to TLS <= 1.2).
# Strict TLS 1.3-only variant: tls_minimum_protocol_version: TLSv1_3.
# Certificate: RSA >= 3072 is the non-ECC WebPKI hedge; P-384 meets Chrome 164 / CNSA 1.0 only.
static_resources:
  listeners:
    - name: https_p384_tls13
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 8443
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              common_tls_context:
                tls_params:
                  tls_minimum_protocol_version: TLSv1_2
                  tls_maximum_protocol_version: TLSv1_3
                  cipher_suites:
                    - ECDHE-ECDSA-AES256-GCM-SHA384
                    - ECDHE-RSA-AES256-GCM-SHA384
                    - ECDHE-ECDSA-CHACHA20-POLY1305
                    - ECDHE-RSA-CHACHA20-POLY1305
                  ecdh_curves:
                    - X25519MLKEM768
                    - X25519
                    - P-384
                    - P-256
                tls_certificates:
                  - certificate_chain:
                      filename: /etc/envoy/certs/p384_fullchain.pem
                    private_key:
                      filename: /etc/envoy/certs/p384_privkey.key
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_https
                route_config:
                  name: local_route
                  virtual_hosts:
                    - name: backend
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app_backend }
                http_filters:
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
    - name: app_backend
      connect_timeout: 5s
      type: STATIC
      load_assignment:
        cluster_name: app_backend
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: 127.0.0.1
                      port_value: 8080
"""

APACHE_P384_TLS13_CONF = """# Plan B [P0.1] — Apache HTTPD 2.4+ TLS 1.3 + RFC 10024 Hybrid Key Exchange VHost (compatible profile)
# Key exchange: X25519MLKEM768 is offered FIRST; X25519/secp384r1/prime256v1 stay as fallbacks.
# Version gate: X25519MLKEM768 needs mod_ssl linked against OpenSSL >= 3.5 (mod_ssl logs the library version
# at startup); validate with `apachectl configtest`.
# TLS 1.2 stays enabled with forward-secret AEAD suites only. Strict TLS 1.3-only variant:
# `SSLProtocol -all +TLSv1.3`, once client telemetry shows no TLS 1.2 handshakes.
<VirtualHost *:443>
    ServerName app.example.com
    SSLEngine on
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
    SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
    SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:secp384r1:prime256v1
    SSLHonorCipherOrder on
    SSLSessionTickets off

    # Certificate: RSA >= 3072 is the non-ECC WebPKI hedge; P-384 meets Chrome 164 / CNSA 1.0 only.
    SSLCertificateFile      /etc/apache2/ssl/p384_fullchain.pem
    SSLCertificateKeyFile   /etc/apache2/ssl/p384_privkey.key
    Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
</VirtualHost>
"""

K8S_INGRESS_P384_TLS13_YAML = """# Plan B [P0.1] — Kubernetes ingress-nginx Controller ConfigMap + cert-manager P-384 Certificate + Ingress
# Uses controller ConfigMap (NOT unsafe snippet annotations disabled after CVE-2025-1974).
# Key exchange: X25519MLKEM768 is offered FIRST; X25519/secp384r1/prime256v1 stay as fallbacks.
# Version gate: X25519MLKEM768 needs a controller image built against OpenSSL >= 3.5 (check the image's
# release notes before rollout; an unknown group name makes the generated nginx.conf fail to load).
# TLS 1.2 stays enabled with forward-secret AEAD suites only. Strict TLS 1.3-only variant: ssl-protocols "TLSv1.3".
apiVersion: v1
kind: ConfigMap
metadata:
  name: ingress-nginx-controller
  namespace: ingress-nginx
data:
  ssl-protocols: "TLSv1.2 TLSv1.3"
  ssl-ciphers: "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
  ssl-ecdh-curve: "X25519MLKEM768:X25519:secp384r1:prime256v1"
  ssl-session-tickets: "false"
  use-http2: "true"
  hsts: "true"
  hsts-max-age: "63072000"
  hsts-include-subdomains: "true"
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: app-p384-tls
  namespace: production
spec:
  secretName: app-p384-tls-secret
  duration: 720h
  renewBefore: 240h
  # P-384 meets Chrome 164 / CNSA 1.0 but does not mitigate a structural ECDLP advance;
  # non-ECC WebPKI hedge: algorithm RSA, size 4096.
  privateKey:
    algorithm: ECDSA
    size: 384
    rotationPolicy: Always
  issuerRef:
    name: letsencrypt-prod-p384
    kind: ClusterIssuer
  dnsNames:
    - app.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app-tls13-ingress
  namespace: production
  annotations:
    nginx.ingress.kubernetes.io/force-ssl-redirect: "true"
spec:
  ingressClassName: nginx
  tls:
    - hosts:
        - app.example.com
      secretName: app-p384-tls-secret
  rules:
    - host: app.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: app-service
                port:
                  number: 8080
"""

TRAEFIK_P384_TLS13_YAML = """# Plan B [P0.1] — Traefik v3.4+ (Go 1.24+) TLS 1.3 + RFC 10024 Hybrid Key Exchange Dynamic Config (compatible profile)
# Drop into Traefik's dynamic file provider directory (`/etc/traefik/dynamic/tls13_p384.yaml`).
# Notes:
#   - Key exchange: X25519MLKEM768 is offered FIRST; X25519/CurveP384/CurveP256 stay as fallbacks.
#   - Version gate: `X25519MLKEM768` in `curvePreferences` requires Traefik v3.4+ (built with Go 1.24+).
#   - TLS 1.2 stays enabled with forward-secret AEAD suites only (`cipherSuites` applies to TLS <= 1.2).
#     Strict TLS 1.3-only variant: `minVersion: VersionTLS13`.
#   - Attach `planb-hsts@file` to your HTTPS routers/entrypoints. ACME key type: `EC384` meets Chrome 164
#     (Mar 15, 2027) / CNSA 1.0 but does not mitigate a structural ECDLP advance; `RSA4096` is the non-ECC hedge.
tls:
  options:
    default:
      minVersion: VersionTLS12
      sniStrict: true
      cipherSuites:
        - TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        - TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
      curvePreferences:
        - X25519MLKEM768
        - X25519
        - CurveP384
        - CurveP256

http:
  middlewares:
    planb-hsts:
      headers:
        stsSeconds: 63072000
        stsIncludeSubdomains: true
        stsPreload: true
        forceSTSHeader: true
"""

AWS_ALB_TLS13_PQ_POLICY_TF = """# Plan B [P0.1] — Terraform AWS ALB Hardened TLS 1.3 + Validated ACM P-384 Certificate
# Complies with NSA PP-26-4956 Action 2 (TLS 1.3-only) & Chrome 164 (Mar 15, 2027 P-256 CA cutoff).
# Classical TLS 1.3 interim policy: `ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04`.
# Post-Quantum hybrid TLS 1.3 policy (recommended in supported AWS regions): `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`.
# STRICT profile: TLS13-1-3 policies are TLS 1.3 only. If client telemetry still shows TLS 1.2, the AWS policy
# family that also allows TLS 1.2 with PQ key exchange is `ELBSecurityPolicy-TLS13-1-2-PQ-*` (check the current AWS
# policy table for the exact name before use).
# Certificate: EC_secp384r1 meets Chrome 164 / CNSA 1.0 but does not mitigate a structural ECDLP advance; for the
# non-ECC hedge import an RSA-3072/4096 certificate (check which key algorithms ACM can issue vs. import).

resource "aws_acm_certificate" "planb_p384" {
  domain_name       = "app.example.com"
  validation_method = "DNS"
  key_algorithm     = "EC_secp384r1"

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_acm_certificate_validation" "planb_p384" {
  certificate_arn         = aws_acm_certificate.planb_p384.arn
  validation_record_fqdns = [for record in aws_route53_record.planb_p384_validation : record.fqdn]
}

resource "aws_lb_listener" "https_tls13_only" {
  load_balancer_arn = aws_lb.app.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"
  certificate_arn   = aws_acm_certificate_validation.planb_p384.certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
"""

AWS_CLOUDFRONT_TLS13_POLICY_TF = """# Plan B [P0.1 / Wave B1] — Terraform AWS CloudFront Hardened TLS 1.3_2025 + Validated ACM P-384 (us-east-1)
# Complies with NSA PP-26-4956 Action 2 (TLS 1.3-only) & Google Chrome 164 (Mar 15, 2027 P-256 CA cutoff).
# Note: AWS CloudFront requires ACM certificates to be provisioned in `us-east-1` (`provider = aws.us_east_1`).
# STRICT profile: `TLSv1.3_2025` is TLS 1.3 only for viewers. Certificate: EC_secp384r1 meets Chrome 164 / CNSA 1.0
# but does not mitigate a structural ECDLP advance; an imported RSA-3072/4096 certificate is the non-ECC hedge.

resource "aws_acm_certificate" "cloudfront_p384" {
  provider          = aws.us_east_1
  domain_name       = "cdn.example.com"
  validation_method = "DNS"
  key_algorithm     = "EC_secp384r1"

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_acm_certificate_validation" "cloudfront_p384" {
  provider                = aws.us_east_1
  certificate_arn         = aws_acm_certificate.cloudfront_p384.arn
  validation_record_fqdns = [for record in aws_route53_record.cloudfront_p384_validation : record.fqdn]
}

resource "aws_cloudfront_response_headers_policy" "planb_hsts" {
  name = "planb-strict-hsts-policy"

  security_headers_config {
    strict_transport_security {
      access_control_max_age_sec = 63072000
      include_subdomains         = true
      preload                    = true
      override                   = true
    }
  }
}

resource "aws_cloudfront_distribution" "planb_tls13_cdn" {
  enabled         = true
  is_ipv6_enabled = true
  aliases         = ["cdn.example.com"]

  origin {
    domain_name = "origin.example.com"
    origin_id   = "planb-tls13-origin"

    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      # AWS CloudFront OriginSslProtocols API enum accepts at most "TLSv1.2"; CloudFront automatically
      # negotiates TLS 1.3 when the origin enforces TLS 1.3 minimum (e.g. openssl35_rfc10024_hybrid.cnf / ALB TLS 1.3).
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }

  default_cache_behavior {
    target_origin_id           = "planb-tls13-origin"
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["GET", "HEAD"]
    cached_methods             = ["GET", "HEAD"]
    response_headers_policy_id = aws_cloudfront_response_headers_policy.planb_hsts.id
    cache_policy_id            = "658327ea-f89d-4fab-a63d-7e88639e58f6"
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    acm_certificate_arn      = aws_acm_certificate_validation.cloudfront_p384.certificate_arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.3_2025"
  }
}
"""

OPENSSL35_RFC10024_HYBRID_CNF = """# Plan B [P0.1 / Wave B1] — OpenSSL 3.5+ System-Wide RFC 10024 PQ/T Hybrid Drop-In (STRICT protocol profile)
# Deploy via `OPENSSL_CONF=/etc/ssl/openssl35_rfc10024_hybrid.cnf` or include from `/etc/ssl/openssl.cnf`.
# This is the one Plan B template that is explicitly STRICT: TLS 1.3 only, @SECLEVEL=3, SHA-384+ signature
# algorithms. Because it is system-wide it affects every OpenSSL client and server on the host: stage it with
# `OPENSSL_CONF` on one service first. Compatible variant: `MinProtocol = TLSv1.2` (the CipherString below then
# restricts TLS 1.2 to ECDHE + AEAD).
# Key exchange: hybrids are offered FIRST and X25519/secp384r1/prime256v1 stay as fallbacks.
# Version gate: needs OpenSSL >= 3.5 (`openssl version`); the ML-KEM hybrid group names are unknown before 3.5.
# Disables TLS session tickets to preserve forward secrecy.

openssl_conf = openssl_init

[openssl_init]
providers = provider_sect
ssl_conf  = ssl_sect

[provider_sect]
default = default_sect

[default_sect]
activate = 1

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
MinProtocol  = TLSv1.3
MaxProtocol  = TLSv1.3
# Defense-in-depth CipherString in case a caller explicitly overrides MinProtocol
CipherString = @SECLEVEL=3:ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL
Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
# Leading `?` makes a group optional when the provider lacks it (e.g. a FIPS provider without ML-KEM), so the
# list still loads; X25519/secp384r1/prime256v1 remain as fallbacks for peers without ML-KEM.
Groups       = ?X25519MLKEM768:?SecP384r1MLKEM1024:X25519:secp384r1:prime256v1
# Strict: no SHA-256 signature schemes, so peers presenting P-256 / sha256-only certificates fail under this profile.
SignatureAlgorithms = ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pss_pss_sha384:rsa_pss_pss_sha512
# `-SessionTicket` MUST precede server-only `ServerPreference` so TLS client contexts also disable tickets!
Options      = -SessionTicket,ServerPreference
"""

POSTGRESQL_P384_TLS13_CONF = """# Plan B [P0.1 / REX-004] — PostgreSQL 16/17+ Hardened TLS 1.3 P-384 Drop-In (with PG 18+ ML-KEM Note)
# Deploy to `/etc/postgresql/<ver>/main/conf.d/99-socrate-tls13-p384.conf`.
# Note: Enabling `ssl = on` from `off` is PGC_POSTMASTER and requires a server restart (`systemctl restart postgresql`);
# subsequent cert/cipher updates can use `pg_ctl reload`.
# IMPORTANT (OpenSSL Groups vs PG 16/17): On PostgreSQL 16/17, `ssl_ecdh_curve = 'secp384r1'` calls
# `SSL_CTX_set1_curves(ctx, &nid, 1)` which enforces classical P-384 ECDHE (overriding OpenSSL `Groups`, while
# still inheriting TLS 1.3 `Ciphersuites` from `OPENSSL_CONF=/etc/ssl/openssl35_rfc10024_hybrid.cnf`).
# For native RFC 10024 ML-KEM hybrid KEX on PostgreSQL, upgrade to PostgreSQL 18+ and configure:
#   `ssl_groups = 'X25519MLKEM768:SecP384r1MLKEM1024:secp384r1:secp521r1'`
# or terminate PQ/T hybrid TLS in front of PG 16/17 with an Envoy/HAProxy/Nginx RFC 10024 sidecar.
# In `pg_hba.conf`, enforce: `hostssl all all 10.0.0.0/8 scram-sha-256 clientcert=verify-full`

ssl = on
ssl_min_protocol_version = 'TLSv1.3'
ssl_max_protocol_version = 'TLSv1.3'
ssl_ecdh_curve = 'secp384r1'
ssl_prefer_server_ciphers = on
password_encryption = 'scram-sha-256'

# Provision P-384 server certificate, private key (`0600` owned by `postgres`), and P-384 CA bundle out-of-band:
ssl_cert_file = '/etc/postgresql/ssl/server-p384.crt'
ssl_key_file = '/etc/postgresql/ssl/server-p384.key'
ssl_ca_file = '/etc/postgresql/ssl/ca-p384.crt'
"""

REDIS_VALKEY_P384_TLS13_CONF = """# Plan B [P0.1 / REX-004] — Redis 7.2+ / Valkey 8+ Hardened TLS 1.3 P-384 + mTLS Drop-In
# Include from `/etc/redis/redis.conf` via `include /etc/redis/conf.d/socrate-tls13-p384.conf`.
# Disables cleartext TCP (`port 0`), enforces TLS 1.3-only 256-bit AEAD, mandatory mTLS client certificates,
# and disables server-side TLS session ID caching (`tls-session-caching no`).
# Pair with `OPENSSL_CONF=/etc/ssl/openssl35_rfc10024_hybrid.cnf` to inherit OpenSSL 3.5+ RFC 10024 ML-KEM hybrids
# AND disable stateless TLS 1.3 session tickets (`Options = -SessionTicket`).
# Note: With `tls-replication yes` / `tls-cluster yes` and `tls-auth-clients yes`, peer certificates MUST include
# the `clientAuth` EKU (or supply dedicated `tls-client-cert-file` and `tls-client-key-file`).

port 0
tls-port 6379
protected-mode yes
tls-protocols "TLSv1.3"
tls-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
tls-prefer-server-ciphers yes
tls-session-caching no
tls-auth-clients yes
tls-replication yes
tls-cluster yes

# Provision P-384 PEM files (`0600` key owned by `redis`/`valkey`) via KMS/Vault/cert-manager:
tls-cert-file /etc/redis/tls/redis-p384.crt
tls-key-file /etc/redis/tls/redis-p384.key
tls-ca-cert-file /etc/redis/tls/ca-p384.crt
"""

KAFKA_BROKER_P384_TLS13_PROPERTIES = """# Plan B [P0.1 / REX-004] — Apache Kafka 3.7+/4.0+ KRaft Broker Hardened TLS 1.3 P-384 + mTLS Drop-In
# Merge into `/etc/kafka/server.properties` (disables cleartext PLAINTEXT listeners & enforces HTTPS hostname checks).
# NOTE: Set ONLY `inter.broker.listener.name=SSL` (NEVER combine with `security.inter.broker.protocol`, which Kafka
# rejects as mutually exclusive at startup). For KRaft controllers, also set `controller.listener.names=CONTROLLER`
# and `advertised.listeners=SSL://<broker-fqdn>:9093`.
# On JDK 24+ (JEP 496 ML-KEM), add JVM option: `-Djdk.tls.namedGroups=X25519MLKEM768,secp384r1,secp521r1`
# PEM keystores avoid legacy JKS files and keep private key material in `0600` vault-mounted PEM files (never in Git).

listeners=SSL://0.0.0.0:9093
listener.security.protocol.map=SSL:SSL,CONTROLLER:SSL
inter.broker.listener.name=SSL

ssl.protocol=TLSv1.3
ssl.enabled.protocols=TLSv1.3
ssl.cipher.suites=TLS_AES_256_GCM_SHA384,TLS_CHACHA20_POLY1305_SHA256
ssl.client.auth=required
ssl.endpoint.identification.algorithm=HTTPS

ssl.keystore.type=PEM
ssl.keystore.location=/etc/kafka/tls/broker-p384-keystore.pem
ssl.truststore.type=PEM
ssl.truststore.location=/etc/kafka/tls/ca-p384-truststore.pem
"""

PHP_TLS13_P384_HARDENED_PHP = """<?php
declare(strict_types=1);

/**
 * Plan B [P0.1 / REX-006] — PHP 8.2+/8.4+ Hardened TLS 1.3 P-384 Streams & cURL Helper
 *
 * Enforces TLS 1.3-only transport, mandatory peer + hostname verification (`CURLOPT_SSL_VERIFYHOST => 2`),
 * fail-closed option verification, and zero self-signed bypasses.
 * IMPORTANT (OpenSSL 3.5+ & PHP Streams):
 * - PHP stream contexts cannot override TLS 1.3 ciphersuites or ML-KEM hybrid groups in userland; pair PHP-FPM / CLI
 *   with `OPENSSL_CONF=/etc/ssl/openssl35_rfc10024_hybrid.cnf` so streams inherit 256-bit AEAD suites and RFC 10024
 *   ML-KEM hybrids automatically.
 * - For cURL, `CURLOPT_TLS13_CIPHERS` enforces 256-bit AEAD suites directly, and `CURLOPT_SSL_EC_CURVES` enforces
 *   `secp384r1:secp521r1` unless `$useOpenSslConfGroups = true` (recommended on OpenSSL 3.5+ with `OPENSSL_CONF`).
 * - For inbound PHP-FPM traffic, terminate TLS 1.3 P-384 + RFC 10024 at Nginx/Caddy/HAProxy in front of PHP-FPM.
 */

function socrate_tls13_stream_context(string $caFile = '/etc/ssl/certs/ca-certificates.crt', ?string $clientPem = null): mixed
{
    $ssl = [
        'crypto_method'       => STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT,
        'verify_peer'         => true,
        'verify_peer_name'    => true,
        'allow_self_signed'   => false,
        'verify_depth'        => 5,
        'cafile'              => $caFile,
        'SNI_enabled'         => true,
        'disable_compression' => true,
        'capture_peer_cert'   => true,
    ];
    if ($clientPem !== null && $clientPem !== '') {
        // Vault-mounted 0600 P-384 mTLS client cert+key bundle (never store in Git)
        $ssl['local_cert'] = $clientPem;
    }
    return stream_context_create(['ssl' => $ssl]);
}

function socrate_tls13_curl_handle(
    string $url,
    string $caFile = '/etc/ssl/certs/ca-certificates.crt',
    bool $useOpenSslConfGroups = false
): CurlHandle {
    if (!str_starts_with(strtolower($url), 'https://')) {
        throw new InvalidArgumentException('Refusing non-HTTPS URL for hardened TLS 1.3 cURL handle');
    }
    $ch = curl_init($url);
    if ($ch === false) {
        throw new RuntimeException('curl_init failed');
    }
    $opts = [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_SSLVERSION     => CURL_SSLVERSION_TLSv1_3,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_CAINFO         => $caFile,
        CURLOPT_TLS13_CIPHERS  => 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256',
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_TIMEOUT        => 15,
    ];
    if (defined('CURLOPT_PROTOCOLS_STR') && defined('CURLOPT_REDIR_PROTOCOLS_STR')) {
        $opts[CURLOPT_PROTOCOLS_STR] = 'https';
        $opts[CURLOPT_REDIR_PROTOCOLS_STR] = 'https';
    } else {
        $opts[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
        $opts[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
    }
    if (!$useOpenSslConfGroups && defined('CURLOPT_SSL_EC_CURVES')) {
        $opts[CURLOPT_SSL_EC_CURVES] = 'secp384r1:secp521r1';
    }
    if (!curl_setopt_array($ch, $opts)) {
        curl_close($ch);
        throw new RuntimeException('Failed to apply hardened TLS 1.3 cURL options (fail-closed)');
    }
    return $ch;
}
"""

MYSQL_MARIADB_P384_TLS13_CNF = """# Plan B [P0.1 / REX-006] — MySQL 8.0/8.4+ (and MariaDB 11+ notes) Hardened TLS 1.3 P-384 Drop-In
# Deploy to `/etc/mysql/conf.d/99-socrate-tls13-p384.cnf` and restart mysqld.
# Enforce per-account mTLS in SQL: `ALTER USER 'app'@'10.%' REQUIRE X509;` (with `caching_sha2_password`).
# Pair mysqld with `OPENSSL_CONF=/etc/ssl/openssl35_rfc10024_hybrid.cnf` on OpenSSL 3.5+ for RFC 10024 ML-KEM hybrids.
# MariaDB 11+ compatibility note: Keep `require_secure_transport`, `tls_version`, `ssl_cert`, `ssl_key`, `ssl_ca`;
# remove MySQL-only `tls_ciphersuites`, `admin_tls_version`, and `admin_tls_ciphersuites` on MariaDB (MariaDB inherits
# TLS 1.3 suites via OPENSSL_CONF).

[mysqld]
require_secure_transport = ON
tls_version = TLSv1.3
tls_ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
admin_tls_version = TLSv1.3
admin_tls_ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256

# Provision P-384 PEM files (`0600` key owned by `mysql`) via Vault/KMS/cert-manager:
ssl_cert = /etc/mysql/tls/server-p384.crt
ssl_key = /etc/mysql/tls/server-p384.key
ssl_ca = /etc/mysql/tls/ca-p384.crt
"""

MONGODB_P384_TLS13_YAML = """# Plan B [P0.1 / REX-006] — MongoDB 7.0/8.0+ Hardened TLS 1.3 P-384 + mTLS (`mongod.conf`) Drop-In
# Merge into `/etc/mongod.conf` and restart `mongod`.
# Pair with `OPENSSL_CONF=/etc/ssl/openssl35_rfc10024_hybrid.cnf` on OpenSSL 3.5+ for RFC 10024 ML-KEM hybrid KEX.
# For replica sets / sharded clusters, also enable `security.clusterAuthMode: x509` with P-384 member certs.

net:
  tls:
    mode: requireTLS
    certificateKeyFile: /etc/mongodb/tls/mongod-p384.pem
    CAFile: /etc/mongodb/tls/ca-p384.crt
    disabledProtocols: TLS1_0,TLS1_1,TLS1_2
    allowConnectionsWithoutCertificates: false
    allowInvalidCertificates: false
    allowInvalidHostnames: false
"""

RABBITMQ_P384_TLS13_CONF = """# Plan B [P0.1 / REX-006] — RabbitMQ 3.13+/4.0+ (Erlang/OTP 27+) Hardened TLS 1.3 P-384 + mTLS Drop-In
# Deploy to `/etc/rabbitmq/conf.d/99-socrate-tls13-p384.conf` and restart `rabbitmq-server`.
# Disables cleartext AMQP (`listeners.tcp = none`), enforces TLS 1.3-only 256-bit AEAD + mTLS.
# IMPORTANT (TLS 1.3 Groups in Erlang/OTP 27+): `rabbitmq.conf` does NOT support `ssl_options.eccs.*` (which is
# rejected by cuttlefish and only affects TLS 1.2). To pin TLS 1.3 key-exchange groups to P-384/P-521, also place
# the following in `/etc/rabbitmq/advanced.config`:
#   [{rabbit, [{ssl_options, [{supported_groups, [secp384r1, secp521r1]}]}]}].
# For RFC 10024 ML-KEM hybrid KEX on AMQP, terminate hybrid TLS at a front Envoy/HAProxy/Nginx sidecar or upgrade
# to an OTP release with native ML-KEM groups.
# If enabling the management plugin, also configure `management.ssl.*` with TLS 1.3 and disable cleartext HTTP 15672.

listeners.tcp = none
listeners.ssl.default = 5671

ssl_options.versions.1 = tlsv1.3
ssl_options.verify = verify_peer
ssl_options.fail_if_no_peer_cert = true
ssl_options.honor_cipher_order = true

ssl_options.ciphers.1 = TLS_AES_256_GCM_SHA384
ssl_options.ciphers.2 = TLS_CHACHA20_POLY1305_SHA256

# Provision P-384 PEM files (`0600` key owned by `rabbitmq`) out-of-band:
ssl_options.cacertfile = /etc/rabbitmq/tls/ca-p384.crt
ssl_options.certfile = /etc/rabbitmq/tls/server-p384.crt
ssl_options.keyfile = /etc/rabbitmq/tls/server-p384.key
"""

NODEJS_TLS13_P384_SERVER_MJS = """// Plan B [P0.1 / REX-006] — Node.js 20/22/24+ Hardened TLS 1.3 P-384 + Optional RFC 10024 Hybrid Helper
// Enforces TLS 1.3-only, 256-bit AEAD ciphers, SSL_OP_NO_TICKET, and strict peer certificate verification.
// On Node.js 24+ (OpenSSL 3.5+), pass `{ enableMlKemHybrid: true }` to prepend `X25519MLKEM768` ahead of `secp384r1:secp521r1`
// (or run with `OPENSSL_CONF=/etc/ssl/openssl35_rfc10024_hybrid.cnf`). Never set `NODE_TLS_REJECT_UNAUTHORIZED=0`.

import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';

export function createHardenedTlsOptions({
  certPath,
  keyPath,
  caPath,
  requireClientCert = true,
  enableMlKemHybrid = false,
}) {
  if (!certPath || !keyPath || !caPath) {
    throw new Error('certPath, keyPath, and caPath are required (load from vault-mounted 0600 paths)');
  }
  const ecdhCurve = enableMlKemHybrid
    ? 'X25519MLKEM768:secp384r1:secp521r1'
    : 'secp384r1:secp521r1';

  return {
    cert: fs.readFileSync(certPath),
    key: fs.readFileSync(keyPath),
    ca: fs.readFileSync(caPath),
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    ciphers: 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256',
    ecdhCurve,
    honorCipherOrder: true,
    requestCert: Boolean(requireClientCert),
    rejectUnauthorized: true,
    secureOptions: crypto.constants.SSL_OP_NO_TICKET,
  };
}

export function createHardenedHttpsServer(tlsConfig, requestListener) {
  const options = createHardenedTlsOptions(tlsConfig);
  return https.createServer(options, requestListener);
}
"""

GUNICORN_UVICORN_TLS13_P384_PY = '''"""Plan B [P0.1 / REX-006] — Python Gunicorn 22+ / Uvicorn Hardened TLS 1.3 P-384 Config.

Launch Gunicorn with:
    OPENSSL_CONF=/etc/ssl/openssl35_rfc10024_hybrid.cnf \\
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
'''

SPRING_BOOT_TOMCAT_TLS13_P384_YML = """# Plan B [P0.1 / Wave B1.2] — Java 21/24+ Spring Boot 3.3+ / Embedded Tomcat 10.1+ TLS 1.3 + P-384 + RFC 10024 Hybrid
# Launch JVM with PQ/T hybrid key-exchange groups (JDK 24+ JEP 496 supports X25519MLKEM768 natively; JDK 21 uses secp384r1):
#   JAVA_TOOL_OPTIONS="-Djdk.tls.namedGroups=X25519MLKEM768,secp384r1 -Djdk.tls.ephemeralDHKeySize=3072 -Djdk.tls.server.enableSessionTicketExtension=false"
# Uses Spring Boot 3.2+/3.3+ native PEM SSL Bundles (zero hardcoded keystore passwords; mount secrets read-only via KMS/Vault).
# Note: When `server.ssl.bundle` is set, Embedded Tomcat reads `enabled-protocols` and `ciphers` directly from the bundle `options`.

spring:
  ssl:
    bundle:
      pem:
        p384-server:
          reload-on-update: true
          keystore:
            certificate: ${TLS_CERT_PEM:/etc/app/tls/server-p384.crt}
            private-key: ${TLS_KEY_PEM:/etc/app/tls/server-p384.key}
          truststore:
            certificate: ${TLS_CA_PEM:/etc/app/tls/ca-p384.crt}
          options:
            enabled-protocols:
              - TLSv1.3
            ciphers:
              - TLS_AES_256_GCM_SHA384

server:
  port: ${SERVER_PORT:8443}
  ssl:
    enabled: true
    bundle: p384-server
    client-auth: ${SERVER_SSL_CLIENT_AUTH:need}
  http2:
    enabled: true
"""

GO_TLS13_P384_HYBRID_SERVER_GO = r"""// Plan B [P0.1 / Wave B1.2] — Go 1.24+ Standard Library `crypto/tls` TLS 1.3 + X25519MLKEM768 + P-384 Server & Client
// Enforces TLS 1.3 only, disables TLS session tickets, prefers Go 1.24+ native RFC 10024 X25519MLKEM768 with
// NIST P-384 (secp384r1) fallback, and fails closed on invalid mTLS configuration.
// Note: Go's `crypto/tls` intentionally ignores `CipherSuites` for TLS 1.3 and manages AEAD preference internally.
package tls13hardened

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// ResolveClientAuthMode parses TLS_MTLS_MODE fail-closed (only "required" or "none").
func ResolveClientAuthMode() (tls.ClientAuthType, error) {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("TLS_MTLS_MODE")))
	switch mode {
	case "", "required":
		return tls.RequireAndVerifyClientCert, nil
	case "none":
		return tls.NoClientCert, nil
	default:
		return tls.RequireAndVerifyClientCert, fmt.Errorf("invalid TLS_MTLS_MODE %q (allowed: required, none)", mode)
	}
}

// NewHardenedServerTLSConfig returns a TLS 1.3-only server config preferring X25519MLKEM768 then P-384.
func NewHardenedServerTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server P-384 keypair: %w", err)
	}
	clientAuth, err := ResolveClientAuthMode()
	if err != nil {
		return nil, err
	}
	var clientCAs *x509.CertPool
	if clientAuth == tls.RequireAndVerifyClientCert {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read client CA bundle %s: %w", caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no valid CA certificates parsed from %s", caFile)
		}
		clientCAs = pool
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{cert},
		ClientAuth:             clientAuth,
		ClientCAs:              clientCAs,
		SessionTicketsDisabled: true,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.CurveP384,
		},
	}, nil
}

// NewHardenedClientTLSConfig returns a fail-closed TLS 1.3 client config (InsecureSkipVerify strictly false).
func NewHardenedClientTLSConfig(rootCAFile, serverName string) (*tls.Config, error) {
	pemBytes, err := os.ReadFile(rootCAFile)
	if err != nil {
		return nil, fmt.Errorf("read root CA bundle %s: %w", rootCAFile, err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no valid root CA certificates in %s", rootCAFile)
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		RootCAs:                roots,
		ServerName:             serverName,
		InsecureSkipVerify:     false,
		SessionTicketsDisabled: true,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.CurveP384,
		},
	}, nil
}

// NewHardenedHTTPServer wraps a handler with strict Slowloris/header timeouts and TLS 1.3 P-384/PQ hybrid config.
func NewHardenedHTTPServer(addr string, handler http.Handler, tlsCfg *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}
"""

RUSTLS_PQC_P384_SERVER_RS = r"""// Plan B [P0.1 / Wave B1.2] — Rust `rustls` 0.23+ (`aws-lc-rs`) TLS 1.3 + X25519MLKEM768 + P-384 Server Builder
// Cargo.toml prerequisite:
//   rustls = { version = "0.23", default-features = false, features = ["aws_lc_rs", "std"] }
//   rustls-pemfile = "2"
// Enforces TLS 1.3 ONLY, restricts cipher suites strictly to TLS13_AES_256_GCM_SHA384, restricts key-exchange
// groups strictly to [X25519MLKEM768, SECP384R1], disables TLS session storage & TLS 1.3 tickets, and enforces WebPKI mTLS.

use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::{RootCertStore, ServerConfig};

/// Build a fail-closed `aws-lc-rs` CryptoProvider restricted to AES-256-GCM-SHA384 + X25519MLKEM768 / SECP384R1.
pub fn hardened_pq_p384_provider() -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.cipher_suites = vec![cipher_suite::TLS13_AES_256_GCM_SHA384];
    provider.kx_groups = vec![kx_group::X25519MLKEM768, kx_group::SECP384R1];
    provider
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, Box<dyn std::error::Error>> {
    let mut reader = BufReader::new(File::open(path)?);
    let certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(format!("no PEM certificates found in {}", path.display()).into());
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, Box<dyn std::error::Error>> {
    let mut reader = BufReader::new(File::open(path)?);
    let key = rustls_pemfile::private_key(&mut reader)?
        .ok_or_else(|| format!("no PEM private key found in {}", path.display()))?;
    Ok(key)
}

/// Build a TLS 1.3-only `rustls::ServerConfig` with mandatory P-384 client-certificate verification (mTLS).
pub fn build_hardened_server_config(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: &Path,
) -> Result<Arc<ServerConfig>, Box<dyn std::error::Error>> {
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;

    let mut roots = RootCertStore::empty();
    for ca in load_certs(client_ca_path)? {
        roots.add(ca)?;
    }
    let client_verifier = WebPkiClientVerifier::builder(Arc::new(roots)).build()?;

    let mut cfg = ServerConfig::builder_with_provider(Arc::new(hardened_pq_p384_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(certs, key)?;
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}
"""

ELASTICSEARCH_OPENSEARCH_TLS13_P384_YML = """# Plan B [P0.1 / Wave B1.2] — Elasticsearch 8.x / OpenSearch 2.x TLS 1.3 + P-384 + Full mTLS Hardening
# Deploy into `elasticsearch.yml`. For OpenSearch 2.x (`opensearch.yml`), use the real OpenSearch keys:
#   plugins.security.disabled: false
#   plugins.security.ssl.http.enabled: true
#   plugins.security.ssl.http.enabled_protocols: ["TLSv1.3"]
#   plugins.security.ssl.transport.enabled: true
#   plugins.security.ssl.transport.enforce_hostname_verification: true
#   plugins.security.ssl.transport.enabled_protocols: ["TLSv1.3"]
# Set JVM options in `jvm.options.d/10-socrate-tls13-pq.options`:
#   -Djdk.tls.namedGroups=X25519MLKEM768,secp384r1
#   -Djdk.tls.server.enableSessionTicketExtension=false

xpack.security.enabled: true
xpack.security.enrollment.enabled: false

# 1. External HTTP / REST API TLS 1.3 + P-384 + mTLS
xpack.security.http.ssl.enabled: true
xpack.security.http.ssl.key: /etc/elasticsearch/certs/http-p384.key
xpack.security.http.ssl.certificate: /etc/elasticsearch/certs/http-p384.crt
xpack.security.http.ssl.certificate_authorities:
  - /etc/elasticsearch/certs/ca-p384.crt
xpack.security.http.ssl.supported_protocols:
  - "TLSv1.3"
xpack.security.http.ssl.cipher_suites:
  - "TLS_AES_256_GCM_SHA384"
xpack.security.http.ssl.verification_mode: full
xpack.security.http.ssl.client_authentication: required

# 2. Internal Inter-Node Cluster Transport TLS 1.3 + P-384 + Full Hostname Verification
xpack.security.transport.ssl.enabled: true
xpack.security.transport.ssl.key: /etc/elasticsearch/certs/transport-p384.key
xpack.security.transport.ssl.certificate: /etc/elasticsearch/certs/transport-p384.crt
xpack.security.transport.ssl.certificate_authorities:
  - /etc/elasticsearch/certs/ca-p384.crt
xpack.security.transport.ssl.supported_protocols:
  - "TLSv1.3"
xpack.security.transport.ssl.cipher_suites:
  - "TLS_AES_256_GCM_SHA384"
xpack.security.transport.ssl.verification_mode: full
"""

POSTFIX_SMTP_TLS13_P384_CF = """# Plan B [P0.1 / Wave B1.2] — Postfix 3.8+ Hardened SMTP TLS 1.3 + P-384 + DANE Drop-In (`main.cf`)
# Applies to authenticated submission (port 465/587) & internal relays (`encrypt`).
# For public inbound MX on port 25 where opportunistic STARTTLS is required by RFC 7435, override
# `smtpd_tls_security_level = may` strictly on the port-25 service in `master.cf` while keeping TLS 1.3 protocols.
# On OpenSSL 3.5+, point `tls_cnf_name` to `openssl35_rfc10024_hybrid.cnf` for X25519MLKEM768 hybrid KEX.

smtpd_tls_security_level = encrypt
smtpd_tls_auth_only = yes
smtpd_tls_protocols = >=TLSv1.3
smtpd_tls_mandatory_protocols = >=TLSv1.3
smtpd_tls_ciphers = high
smtpd_tls_mandatory_ciphers = high
smtpd_tls_eccert_file = /etc/postfix/tls/server-p384.crt
smtpd_tls_eckey_file = /etc/postfix/tls/server-p384.key
smtpd_tls_CAfile = /etc/postfix/tls/ca-p384.crt
smtpd_tls_session_cache_timeout = 0s
smtpd_tls_loglevel = 1
smtpd_tls_received_header = yes

smtp_tls_security_level = dane
smtp_dns_support_level = dnssec
smtp_tls_protocols = >=TLSv1.3
smtp_tls_mandatory_protocols = >=TLSv1.3
smtp_tls_ciphers = high
smtp_tls_mandatory_ciphers = high
smtp_tls_CAfile = /etc/postfix/tls/ca-p384.crt
smtp_tls_session_cache_timeout = 0s
smtp_tls_loglevel = 1

tls_preempt_cipherlist = yes
# Postfix 3.2+/3.8+ curve allowlist: explicitly override default (which includes standalone X25519 & P-256).
# On OpenSSL 3.5+, set `tls_eecdh_auto_curves = X25519MLKEM768 secp384r1` (or configure `openssl35_rfc10024_hybrid.cnf`).
tls_eecdh_auto_curves = secp384r1
tls_eecdh_strong_curve = secp384r1
tls_eecdh_ultra_curve = secp384r1
tls_ssl_options = NO_TICKET, NO_COMPRESSION, NO_RENEGOTIATION
"""

# ---------------------------------------------------------------------------
# Workstream B2 [P0]: EIP-2537 BLS12-381 (gnark) & Hash-Based STARK Adapter
# ---------------------------------------------------------------------------

GNARK_BLS12_381_MIGRATION_GO = """// Plan B [P0.2] — Consensys gnark Migration Reference: Legacy 254-bit Pairing -> BLS12-381 (120.4b EIP-2537)
// Targets live Ethereum Pectra EIP-2537 precompiles (0x0b..0x11) with +25 bits STNFS margin.
package main

import (
	"fmt"
	"os"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

type SampleCircuit struct {
	SecretPreimage frontend.Variable `gnark:",secret"`
	PublicTarget   frontend.Variable `gnark:",public"`
}

func (c *SampleCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.SecretPreimage, c.SecretPreimage), c.PublicTarget)
	return nil
}

func main() {
	// CRITICAL PLAN B SWITCH: Compile circuit directly onto ecc.BLS12_381 (EIP-2537)!
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &SampleCircuit{})
	if err != nil {
		panic(err)
	}
	_, vk, err := groth16.Setup(ccs)
	if err != nil {
		panic(err)
	}
	out, err := os.Create("Bls12381Groth16Verifier.sol")
	if err != nil {
		panic(err)
	}
	defer out.Close()
	if err := vk.ExportSolidity(out); err != nil {
		panic(err)
	}
	fmt.Println("Exported EIP-2537 BLS12-381 Groth16 verifier (+25 bits STNFS margin).")
}
"""

STARK_VERIFIER_BRIDGE_ADAPTER_SOL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Plan B [P0.2] — Hash-Based STARK / FRI Bridge Verifier Adapter (Zero Pairing Exposure)
/// @notice Drop-in settlement adapter migrating bridges onto hash-based STARK/FRI verifiers
///         (SP1 / Plonky3 / RISC0) with domain-separated deterministic nullifier binding.
interface IHashStarkVerifier {
    /// @notice Must return `true` strictly for valid proofs (and revert or return `false` otherwise).
    function verifyProof(
        bytes32 programVKey,
        bytes calldata publicValues,
        bytes calldata proofBytes
    ) external view returns (bool);
}

contract StarkBridgeSettlementAdapter {
    address public immutable governance;
    IHashStarkVerifier public immutable starkVerifier;
    bytes32 public immutable allowedProgramVKey;
    bool public paused;
    mapping(bytes32 => bool) public consumedNullifiers;

    error Unauthorized();
    error ContractPaused();
    error InvalidVerifierContract();
    error ProofVerificationFailed();
    error NullifierAlreadyConsumed();

    event PauseStateChanged(bool paused, address indexed caller);
    event StarkSettlementVerified(bytes32 indexed nullifier, bytes32 indexed programVKey, address indexed caller);

    constructor(address _governance, address _starkVerifier, bytes32 _allowedProgramVKey) {
        require(
            _governance != address(0)
                && _governance != address(this)
                && _starkVerifier != address(0)
                && _allowedProgramVKey != bytes32(0),
            "INVALID_CONSTRUCTOR_ARG"
        );
        if (_starkVerifier.code.length == 0) revert InvalidVerifierContract();
        governance = _governance;
        starkVerifier = IHashStarkVerifier(_starkVerifier);
        allowedProgramVKey = _allowedProgramVKey;
    }

    function setPaused(bool _paused) external {
        if (msg.sender != governance) revert Unauthorized();
        paused = _paused;
        emit PauseStateChanged(_paused, msg.sender);
    }

    /// @notice Verify a hash-based STARK proof and consume its domain-bound deterministic nullifier.
    /// @dev Binds nullifier to (chainid, contract, programVKey, publicValues) so valid proofs
    ///      cannot be replayed under alternate caller-supplied nullifiers or front-run griefed.
    function settleWithStarkProof(
        bytes calldata publicValues,
        bytes calldata proofBytes
    ) external returns (bytes32 nullifier) {
        if (paused) revert ContractPaused();
        require(publicValues.length > 0 && proofBytes.length > 0, "EMPTY_INPUT");
        nullifier = keccak256(abi.encode(block.chainid, address(this), allowedProgramVKey, publicValues));
        if (consumedNullifiers[nullifier]) revert NullifierAlreadyConsumed();
        consumedNullifiers[nullifier] = true;
        bool ok = starkVerifier.verifyProof(allowedProgramVKey, publicValues, proofBytes);
        if (!ok) revert ProofVerificationFailed();
        emit StarkSettlementVerified(nullifier, allowedProgramVKey, msg.sender);
    }
}
"""

CIRCOM_TO_BLS12_381_OR_STARK_SH = """#!/usr/bin/env bash
set -euo pipefail
# Plan B [P0.2 / Wave B2] — Circom / ZK Pairing Emergency Migration Helper (DRY-RUN BY DEFAULT)
# Guides rapid migration off 254-bit pairing curves (STNFS 2^95.4, Botrel ePrint 2026/2831) onto:
#   1) Interim Classical Bridge: Ethereum Pectra EIP-2537 BLS12-381 (precompiles 0x0b..0x11, 120.4b STNFS)
#   2) Permanent Post-Quantum Exit: Hash-Based STARK / FRI (SP1 / Plonky3 / RISC0 — zero pairing assumption)

APPLY=false
TARGET_DIR=""
CIRCUIT_FILE=""

usage() {
  echo "Usage: $0 [--dir <REPO_DIR>] [--circuit <FILE.circom>] [--apply]" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir)
      [[ $# -ge 2 && -n "${2:-}" ]] || usage
      TARGET_DIR="$2"
      shift 2
      ;;
    --circuit)
      [[ $# -ge 2 && -n "${2:-}" ]] || usage
      CIRCUIT_FILE="$2"
      shift 2
      ;;
    --apply)
      APPLY=true
      shift
      ;;
    *)
      usage
      ;;
  esac
done

# Guard against leading-dash option injection & embedded newline/CR path truncation
if [[ -n "$TARGET_DIR" ]]; then
  if [[ "$TARGET_DIR" == -* || "$TARGET_DIR" == *$'\\n'* || "$TARGET_DIR" == *$'\\r'* ]]; then
    echo "ERROR: --dir must not start with '-' or contain newline characters" >&2
    exit 2
  fi
fi
if [[ -n "$CIRCUIT_FILE" ]]; then
  if [[ "$CIRCUIT_FILE" == -* || "$CIRCUIT_FILE" == *$'\\n'* || "$CIRCUIT_FILE" == *$'\\r'* ]]; then
    echo "ERROR: --circuit must not start with '-' or contain newline characters" >&2
    exit 2
  fi
fi

echo "=== Plan B [P0.2 / Wave B2] ZK Pairing Emergency Migration Plan ==="
echo "  1) Wrap live on-chain verifiers immediately with 25-bucket rolling timelock guard (patches/wave2/p0_bn254_migration/)."
echo "  2) Recompile Circom circuits explicitly onto the 381-bit pairing prime (never leave default 254-bit prime):"
echo "       circom <circuit.circom> --r1cs --wasm --sym --prime bls12381 -o build_bls12381/"
echo "  3) Re-run Powers-of-Tau ceremony on the 381-bit prime & emit EIP-2537 verifier (precompiles 0x0b..0x11)."
echo "  4) Rust / Go ecosystems: switch Arkworks crate to 'ark-bls12-381', gnark to 'ecc.BLS12_381',"
echo "     or migrate proving stack permanently to hash-based STARK/FRI (SP1 / Plonky3 + StarkBridgeSettlementAdapter.sol)."

if [[ -n "$TARGET_DIR" ]]; then
  while [[ "$TARGET_DIR" != "/" && "$TARGET_DIR" == */ ]]; do
    TARGET_DIR="${TARGET_DIR%/}"
  done
  if [[ -L "$TARGET_DIR" || ! -d "$TARGET_DIR" ]]; then
    echo "ERROR: --dir must be an existing non-symlink directory: $TARGET_DIR" >&2
    exit 2
  fi
  SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
  REPO_SRC="$(cd -- "$SCRIPT_DIR/../../.." && pwd)/src"
  if ! python3 -c "import socrate_crypto" >/dev/null 2>&1; then
    if [[ -d "$REPO_SRC/socrate_crypto" ]]; then
      export PYTHONPATH="${REPO_SRC}${PYTHONPATH:+:$PYTHONPATH}"
    else
      echo "ERROR: socrate_crypto Python package not found (set PYTHONPATH=src or install package)" >&2
      exit 1
    fi
  fi
  echo "[AUDIT] Inspecting workspace '$TARGET_DIR' via SocrateAI Plan B dry-run planner..."
  rc=0
  python3 -m socrate_crypto.cli industry-plan --dir "$TARGET_DIR" || rc=$?
  # Exit code 1 means actionable findings were detected (expected before migration!); fail only on rc >= 2.
  if [[ "$rc" -ge 2 ]]; then
    echo "ERROR: SocrateAI CLI audit failed with exit code $rc" >&2
    exit "$rc"
  fi
fi

if [[ "$APPLY" != "true" ]]; then
  echo "[DRY-RUN] No files modified. Pass --apply with --circuit <FILE.circom> to run local 'circom --prime bls12381'."
  exit 0
fi

if [[ -z "$CIRCUIT_FILE" || -L "$CIRCUIT_FILE" || ! -f "$CIRCUIT_FILE" ]]; then
  echo "ERROR: --apply requires an existing regular non-symlink --circuit <FILE.circom>" >&2
  exit 2
fi
if [[ "$CIRCUIT_FILE" != *.circom ]]; then
  echo "ERROR: --circuit must have a .circom extension" >&2
  exit 2
fi
command -v circom >/dev/null 2>&1 || { echo "ERROR: 'circom' compiler not installed on PATH" >&2; exit 1; }

CIRCUIT_DIR="$(dirname -- "$CIRCUIT_FILE")"
if [[ -L "$CIRCUIT_DIR" ]]; then
  echo "ERROR: Refusing to write inside symlinked circuit directory: $CIRCUIT_DIR" >&2
  exit 2
fi
OUT_DIR="${CIRCUIT_DIR}/build_bls12381"
if [[ -L "$OUT_DIR" ]]; then
  echo "ERROR: Refusing to write into symlinked output directory: $OUT_DIR" >&2
  exit 2
fi
mkdir -p -- "$OUT_DIR"
circom "$CIRCUIT_FILE" --r1cs --wasm --sym --prime bls12381 -o "$OUT_DIR"
echo "CIRCOM_BLS12381_COMPILE: PASS -> $OUT_DIR"
"""

EIP2537_BLS12_381_GROTH16_VERIFIER_SOL = r"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Plan B [P0.2 / Wave B2.2] — Hardened Ethereum Pectra EIP-2537 BLS12-381 Groth16 Verifier
/// @notice Uses live EIP-2537 precompiles (`0x0b` G1ADD, `0x0c` G1MSM, `0x0f` PAIRING_CHECK) for +25 bits STNFS
///         security margin (120.4b vs legacy 95.4b, Botrel ePrint 2026/2831).
///         - Constructor-pins the Groth16 Verifying Key (`vkAlpha`, `vkBeta`, `vkGamma`, `vkDelta`, `ic[]`),
///           rejecting all-zero/identity VK elements and validating canonical Fp (< p) bounds at deployment.
///         - Enforces canonical Fp (< p) and Fr (< r) bounds on proofs & public inputs, rejects identity proof points,
///           and relies on EIP-2537 `0x0c` (G1MSM) & `0x0f` (PAIRING_CHECK) for G1/G2 subgroup membership checks.
///         - Keeps subgroup-unchecked `0x0b` (G1ADD) strictly `internal` on already-validated VK/MSM points.
/// @dev Interim classical bridge ONLY — pair with a hash-based STARK/FRI permanent exit (StarkBridgeSettlementAdapter.sol).
///      EIP-2537 Fp2 ordering: `x = c0 || c1` (real component FIRST, imaginary SECOND — opposite to legacy EIP-197).
contract EIP2537BLS12381Groth16Verifier {
    // EIP-2537 Pectra precompile addresses
    address internal constant BLS12_G1ADD = address(0x0b);
    address internal constant BLS12_G1MSM = address(0x0c);
    address internal constant BLS12_PAIRING_CHECK = address(0x0f);

    // Canonical BLS12-381 base field modulus p (381-bit, EIP-2537 64-byte big-endian (hi, lo)):
    // p = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
    uint256 internal constant BLS12_381_P_HI = 0x000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant BLS12_381_P_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    // Canonical BLS12-381 prime subgroup order r (255-bit)
    uint256 internal constant BLS12_381_R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    struct Fp {
        bytes32 hi; // Upper 16 bytes MUST be zero per EIP-2537 canonical 64-byte encoding
        bytes32 lo;
    }

    struct G1Point {
        Fp x;
        Fp y;
    }

    /// @dev EIP-2537 Fp2 encoding: `c0` (real part) BEFORE `c1` (imaginary part).
    struct G2Point {
        Fp xC0;
        Fp xC1;
        Fp yC0;
        Fp yC1;
    }

    // Constructor-pinned immutable/storage Groth16 Verifying Key (never caller-supplied at verify time)
    G1Point internal vkAlpha;
    G2Point internal vkBeta;
    G2Point internal vkGamma;
    G2Point internal vkDelta;
    G1Point[] internal ic;

    error NonCanonicalFpElement();
    error IdentityPointForbidden();
    error ScalarOutOfField();
    error InvalidInputCount();
    error InvalidVerifyingKey();
    error PrecompileCallFailed(address precompile);

    constructor(
        G1Point memory _vkAlpha,
        G2Point memory _vkBeta,
        G2Point memory _vkGamma,
        G2Point memory _vkDelta,
        G1Point[] memory _ic
    ) {
        if (_ic.length == 0) revert InvalidVerifyingKey();
        _checkNonZeroG1(_vkAlpha);
        _checkNonZeroG2(_vkBeta);
        _checkNonZeroG2(_vkGamma);
        _checkNonZeroG2(_vkDelta);
        vkAlpha = _vkAlpha;
        vkBeta = _vkBeta;
        vkGamma = _vkGamma;
        vkDelta = _vkDelta;
        for (uint256 i = 0; i < _ic.length; ++i) {
            _checkNonZeroG1(_ic[i]);
            ic.push(_ic[i]);
        }
    }

    function icLength() external view returns (uint256) {
        return ic.length;
    }

    function _isZeroFp(Fp memory el) internal pure returns (bool) {
        return el.hi == bytes32(0) && el.lo == bytes32(0);
    }

    function _checkFp(Fp memory el) internal pure {
        uint256 hi = uint256(el.hi);
        uint256 lo = uint256(el.lo);
        if ((hi >> 128) != 0) revert NonCanonicalFpElement();
        if (hi > BLS12_381_P_HI || (hi == BLS12_381_P_HI && lo >= BLS12_381_P_LO)) {
            revert NonCanonicalFpElement();
        }
    }

    function _checkG1(G1Point memory pt) internal pure {
        _checkFp(pt.x);
        _checkFp(pt.y);
    }

    function _checkNonZeroG1(G1Point memory pt) internal pure {
        _checkG1(pt);
        if (_isZeroFp(pt.x) && _isZeroFp(pt.y)) revert IdentityPointForbidden();
    }

    function _checkNonZeroG2(G2Point memory pt) internal pure {
        _checkFp(pt.xC0);
        _checkFp(pt.xC1);
        _checkFp(pt.yC0);
        _checkFp(pt.yC1);
        if (_isZeroFp(pt.xC0) && _isZeroFp(pt.xC1) && _isZeroFp(pt.yC0) && _isZeroFp(pt.yC1)) {
            revert IdentityPointForbidden();
        }
    }

    function _negateG1(G1Point memory pt) internal pure returns (G1Point memory out) {
        _checkG1(pt);
        out.x = pt.x;
        uint256 yHi = uint256(pt.y.hi);
        uint256 yLo = uint256(pt.y.lo);
        if (yHi == 0 && yLo == 0) {
            return out;
        }
        uint256 resLo;
        uint256 borrow;
        unchecked {
            if (BLS12_381_P_LO >= yLo) {
                resLo = BLS12_381_P_LO - yLo;
                borrow = 0;
            } else {
                resLo = type(uint256).max - yLo + BLS12_381_P_LO + 1;
                borrow = 1;
            }
            uint256 resHi = BLS12_381_P_HI - yHi - borrow;
            out.y = Fp(bytes32(resHi), bytes32(resLo));
        }
    }

    /// @dev Write 128-byte EIP-2537 G1 point at `off` inside `buf` (<= 8 EVM stack slots; legacy solc DUP16-safe).
    function _writeG1(bytes memory buf, uint256 off, G1Point memory pt) internal pure {
        bytes32 xh = pt.x.hi;
        bytes32 xl = pt.x.lo;
        bytes32 yh = pt.y.hi;
        bytes32 yl = pt.y.lo;
        assembly {
            mstore(add(buf, off), xh)
            mstore(add(buf, add(off, 32)), xl)
            mstore(add(buf, add(off, 64)), yh)
            mstore(add(buf, add(off, 96)), yl)
        }
    }

    /// @dev Write 128-byte EIP-2537 Fp2 element (`c0 || c1`) at `off` inside `buf` (<= 8 EVM stack slots; DUP16-safe).
    function _writeFp2(bytes memory buf, uint256 off, Fp memory c0, Fp memory c1) internal pure {
        bytes32 c0h = c0.hi;
        bytes32 c0l = c0.lo;
        bytes32 c1h = c1.hi;
        bytes32 c1l = c1.lo;
        assembly {
            mstore(add(buf, off), c0h)
            mstore(add(buf, add(off, 32)), c0l)
            mstore(add(buf, add(off, 64)), c1h)
            mstore(add(buf, add(off, 96)), c1l)
        }
    }

    /// @dev Strictly internal: EIP-2537 G1ADD (`0x0b`) omits subgroup check; called only on pinned VK + `0x0c` G1MSM outputs.
    function _g1Add(G1Point memory a, G1Point memory b) internal view returns (G1Point memory out) {
        _checkG1(a);
        _checkG1(b);
        bytes memory input = new bytes(256);
        _writeG1(input, 32, a);
        _writeG1(input, 160, b);
        (bool ok, bytes memory ret) = BLS12_G1ADD.staticcall(input);
        if (!ok || ret.length != 128) revert PrecompileCallFailed(BLS12_G1ADD);
        (bytes32 xh, bytes32 xl, bytes32 yh, bytes32 yl) = abi.decode(ret, (bytes32, bytes32, bytes32, bytes32));
        out = G1Point(Fp(xh, xl), Fp(yh, yl));
    }

    /// @dev Compute EIP-2537 G1MSM (`0x0c`, enforces G1 subgroup check on every point) for public inputs.
    function _g1Msm(G1Point[] memory points, uint256[] calldata scalars) internal view returns (G1Point memory out) {
        uint256 k = points.length;
        if (k == 0 || k != scalars.length) revert InvalidInputCount();
        bytes memory input = new bytes(160 * k);
        for (uint256 i = 0; i < k; ++i) {
            _checkG1(points[i]);
            uint256 sc = scalars[i];
            if (sc >= BLS12_381_R) revert ScalarOutOfField();
            uint256 off = 32 + i * 160;
            _writeG1(input, off, points[i]);
            assembly {
                mstore(add(input, add(off, 128)), sc)
            }
        }
        (bool ok, bytes memory ret) = BLS12_G1MSM.staticcall(input);
        if (!ok || ret.length != 128) revert PrecompileCallFailed(BLS12_G1MSM);
        (bytes32 rxHi, bytes32 rxLo, bytes32 ryHi, bytes32 ryLo) = abi.decode(ret, (bytes32, bytes32, bytes32, bytes32));
        out = G1Point(Fp(rxHi, rxLo), Fp(ryHi, ryLo));
    }

    /// @dev Write one 384-byte `(G1, G2)` pair into a pre-allocated 1536-byte EIP-2537 `0x0f` payload (<= 6 stack slots; DUP16-safe).
    function _writePairingPair(bytes memory payload, uint256 pairIdx, G1Point memory g1, G2Point memory g2) internal pure {
        uint256 base = 32 + pairIdx * 384;
        _writeG1(payload, base, g1);
        _writeFp2(payload, base + 128, g2.xC0, g2.xC1);
        _writeFp2(payload, base + 256, g2.yC0, g2.yC1);
    }

    /// @notice Verify a Groth16 proof against the constructor-pinned Verifying Key using EIP-2537 (`0x0c` & `0x0f`).
    /// @dev Checks e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1 with G1/G2 subgroup verification.
    function verifyGroth16Proof(
        G1Point calldata proofA,
        G2Point calldata proofB,
        G1Point calldata proofC,
        uint256[] calldata publicInputs
    ) external view returns (bool valid) {
        uint256 nInputs = publicInputs.length;
        if (nInputs + 1 != ic.length) revert InvalidInputCount();

        G1Point memory pA = proofA;
        G2Point memory pB = proofB;
        G1Point memory pC = proofC;
        _checkNonZeroG1(pA);
        _checkNonZeroG2(pB);
        _checkNonZeroG1(pC);

        G1Point memory vkX = ic[0];
        if (nInputs > 0) {
            G1Point[] memory icTail = new G1Point[](nInputs);
            for (uint256 i = 0; i < nInputs; ++i) {
                icTail[i] = ic[i + 1];
            }
            G1Point memory msmAcc = _g1Msm(icTail, publicInputs);
            vkX = _g1Add(vkX, msmAcc);
        }

        bytes memory payload = new bytes(1536);
        _writePairingPair(payload, 0, _negateG1(pA), pB);
        _writePairingPair(payload, 1, vkAlpha, vkBeta);
        _writePairingPair(payload, 2, vkX, vkGamma);
        _writePairingPair(payload, 3, pC, vkDelta);

        (bool ok, bytes memory ret) = BLS12_PAIRING_CHECK.staticcall(payload);
        if (!ok || ret.length != 32) return false;
        return abi.decode(ret, (uint256)) == 1;
    }
}
"""

HALO2_KZG_TO_FRI_STARK_MIGRATION_RS = r"""// Plan B [P0.2 / Wave B2.2] — Rust Zero-Pairing FRI/STARK (Plonky3 / BabyBear / Goldilocks) Settlement Adapter
// Replaces legacy Halo2 KZG pairing verification (`halo2curves::bn256` / BN254) with a pure hash-based FRI/STARK
// verification boundary — ZERO elliptic-curve pairings, ZERO trusted setup, ZERO BN254 SNARK wrapper!
//
// Security invariants:
//   1. `#![forbid(unsafe_code)]`, zero external crate dependencies, FIPS 180-4 SHA-256 domain-separated nullifiers.
//   2. Private immutable domain configuration (`chain_id`, `contract_id`, `allowed_program_vkey`) + non-zero validation.
//   3. Strict proof & public-value size bounds (`MIN_STARK_PROOF_BYTES..=MAX_STARK_PROOF_BYTES`, `MAX_PUBLIC_VALUES_BYTES`).
//   4. Defense-in-depth constant-time 32-byte digest comparison (`#[inline(never)]` + `core::hint::black_box`).
#![forbid(unsafe_code)]

use std::collections::HashSet;

pub const MIN_STARK_PROOF_BYTES: usize = 64;
pub const MAX_STARK_PROOF_BYTES: usize = 512 * 1024; // 512 KiB proof DoS ceiling
pub const MAX_PUBLIC_VALUES_BYTES: usize = 64 * 1024; // 64 KiB public-values DoS ceiling

const DOMAIN_TAG: &[u8; 20] = b"SOCRATE-FRI-STARK-V1";

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Pure-Rust `#![forbid(unsafe_code)]` FIPS 180-4 SHA-256 (verified against NIST CAVP vectors).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len: u64 = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Pure hash-based FRI/STARK backend trait (implemented via Plonky3 / BabyBear / Goldilocks verifier crate).
pub trait HashBasedFriStarkVerifier {
    fn verify_fri_stark_proof(
        &self,
        program_vkey: &[u8; 32],
        public_values: &[u8],
        proof_bytes: &[u8],
    ) -> Result<bool, &'static str>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum SettlementError {
    InvalidGateConfig,
    AdapterPaused,
    EmptyPublicValues,
    PublicValuesTooLarge,
    ProofLengthOutOfBounds,
    ProgramVKeyMismatch,
    NullifierAlreadyConsumed,
    StarkVerificationFailed(&'static str),
}

/// Defense-in-depth constant-time 32-byte digest comparison (no early-exit byte branch).
#[inline(never)]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

/// Cryptographic FIPS 180-4 SHA-256 length-prefixed domain nullifier binding.
pub fn compute_domain_nullifier(
    chain_id: u64,
    contract_id: &[u8; 20],
    program_vkey: &[u8; 32],
    public_values: &[u8],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(20 + 8 + 20 + 32 + 8 + public_values.len());
    preimage.extend_from_slice(DOMAIN_TAG);
    preimage.extend_from_slice(&chain_id.to_be_bytes());
    preimage.extend_from_slice(contract_id);
    preimage.extend_from_slice(program_vkey);
    preimage.extend_from_slice(&(public_values.len() as u64).to_be_bytes());
    preimage.extend_from_slice(public_values);
    sha256(&preimage)
}

/// Fail-closed FRI/STARK settlement gate with private immutable config, pause guard, and SHA-256 replay protection.
pub struct FriStarkSettlementGate<V: HashBasedFriStarkVerifier> {
    chain_id: u64,
    contract_id: [u8; 20],
    allowed_program_vkey: [u8; 32],
    paused: bool,
    verifier: V,
    consumed_nullifiers: HashSet<[u8; 32]>,
}

impl<V: HashBasedFriStarkVerifier> FriStarkSettlementGate<V> {
    pub fn new(
        chain_id: u64,
        contract_id: [u8; 20],
        allowed_program_vkey: [u8; 32],
        verifier: V,
    ) -> Result<Self, SettlementError> {
        if chain_id == 0 || contract_id == [0u8; 20] || allowed_program_vkey == [0u8; 32] {
            return Err(SettlementError::InvalidGateConfig);
        }
        Ok(Self {
            chain_id,
            contract_id,
            allowed_program_vkey,
            paused: false,
            verifier,
            consumed_nullifiers: HashSet::new(),
        })
    }

    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    pub fn contract_id(&self) -> &[u8; 20] {
        &self.contract_id
    }

    pub fn allowed_program_vkey(&self) -> &[u8; 32] {
        &self.allowed_program_vkey
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    pub fn settle(
        &mut self,
        program_vkey: &[u8; 32],
        public_values: &[u8],
        proof_bytes: &[u8],
    ) -> Result<[u8; 32], SettlementError> {
        if self.paused {
            return Err(SettlementError::AdapterPaused);
        }
        if !ct_eq_32(program_vkey, &self.allowed_program_vkey) {
            return Err(SettlementError::ProgramVKeyMismatch);
        }
        if public_values.is_empty() {
            return Err(SettlementError::EmptyPublicValues);
        }
        if public_values.len() > MAX_PUBLIC_VALUES_BYTES {
            return Err(SettlementError::PublicValuesTooLarge);
        }
        if proof_bytes.len() < MIN_STARK_PROOF_BYTES || proof_bytes.len() > MAX_STARK_PROOF_BYTES {
            return Err(SettlementError::ProofLengthOutOfBounds);
        }
        let nullifier = compute_domain_nullifier(
            self.chain_id,
            &self.contract_id,
            program_vkey,
            public_values,
        );
        if self.consumed_nullifiers.contains(&nullifier) {
            return Err(SettlementError::NullifierAlreadyConsumed);
        }
        let verified = self
            .verifier
            .verify_fri_stark_proof(program_vkey, public_values, proof_bytes)
            .map_err(SettlementError::StarkVerificationFailed)?;
        if !verified {
            return Err(SettlementError::StarkVerificationFailed("invalid_fri_stark_proof"));
        }
        self.consumed_nullifiers.insert(nullifier);
        Ok(nullifier)
    }
}
"""

ZK_BRIDGE_CIRCUIT_BREAKER_POLICY_YAML = """# Plan B [P0.2 / Wave B2.2] — Operational ZK Bridge Circuit-Breaker & Staged Pairing Exit Policy
# Addresses Botrel ePrint 2026/2831 (PEER_REVIEWED: BN254 STNFS 2^95.4 vs BLS12-381 2^120.4) and
# NSA PP-26-4956 (OFFICIAL_POLICY: Dec 2, 2026 pairing-curve warning).
# Governs live DeFi/L2 bridges transitioning off legacy 254-bit pairing verifiers without emergency TVL loss.

apiVersion: zksecurity.socrateai.io/v1alpha1
kind: ZkBridgeCircuitBreakerPolicy
metadata:
  name: planb-b2-staged-pairing-exit
  labels:
    workstream: B2
    priority: P0
spec:
  epistemic_basis:
    classical_stnfs_model: "PEER_REVIEWED (Botrel ePrint 2026/2831)"
    evm_precompiles: "OFFICIAL_POLICY (Ethereum Pectra EIP-2537 0x0b..0x11)"
    regulatory_guidance: "OFFICIAL_POLICY (NSA PP-26-4956 Dec 2, 2026)"

  day1_circuit_breaker:
    # Reference guard contract: patches/wave2/p0_bn254_migration/BN254TimelockGuard.sol
    guard_pattern: "TimelockGuard25BucketRolling"
    rolling_window_hours: 24
    rolling_bucket_count: 25
    max_daily_outflow_pct_tvl: 5.0
    large_withdrawal_timelock_hours: 48
    guardian_pause_quorum_min: "2-of-3"
    auto_pause_triggers:
      - "Rolling 24h outflow exceeds 5% of bridge TVL"
      - "Duplicate nullifier or non-canonical Fp/Fr proof element submission burst"
      - "Unexpected verifier verification-key hash mutation"

  staged_migration_targets:
    stage_1_interim_classical_bridge:
      curve: "BLS12-381"
      evm_standard: "EIP-2537"
      precompiles:
        - "0x0b (BLS12_G1ADD)"
        - "0x0c (BLS12_G1MSM)"
        - "0x0f (BLS12_PAIRING_CHECK)"
      stnfs_classical_bits: 120.4
      require_canonical_fp_fr_bounds: true
      require_g1_g2_subgroup_checks: true
      shadow_dual_proof_ramp_days: 14
      # Reference verifier: patches/industry_plan_b/b2_bn254_zk/eip2537_bls12_381_groth16_verifier.sol
      reference_verifier_contract: "EIP2537BLS12381Groth16Verifier"

    stage_2_permanent_post_quantum_exit:
      proof_system: "Hash-Based STARK / FRI"
      allowed_fields:
        - "Goldilocks"
        - "BabyBear"
      pairing_assumption: false
      forbid_legacy_254bit_snark_wrapper_on_chain: true
      # Reference adapters: StarkBridgeSettlementAdapter.sol & halo2_kzg_to_fri_stark_migration.rs
      reference_adapters:
        - "StarkBridgeSettlementAdapter"
        - "FriStarkSettlementGate"
"""

SP1_HASH_STARK_PROVER_POLICY_RS = r"""// Plan B [P0.2 / Wave B2.3] — Succinct SP1 zkVM Native Hash-Based STARK Prover & Verifier Policy Gate
// Addresses Botrel ePrint 2026/2831 (PEER_REVIEWED: 254-bit pairing STNFS 2^95.4) and
// NSA PP-26-4956 (OFFICIAL_POLICY: Dec 2, 2026 pairing-curve exit).
//
// CRITICAL SECURITY INVARIANT:
// Calling SP1 `.groth16()` or `.plonk()` wraps a hash-based STARK inside a legacy 254-bit pairing SNARK,
// silently collapsing post-quantum STARK soundness down to 95.4-bit classical STNFS.
// This standalone zero-dependency Rust policy gate enforces native `CompressedStark` / `CoreStark`
// FRI proofs (BabyBear / KoalaBear / Goldilocks), branchless constant-time vkey pinning,
// fail-closed `SP1_PROVER` env verification, compound FRI soundness (`log2(blowup) * queries >= bits`),
// bounded replay-nullifier storage, and FIPS 180-4 SHA-256 domain-separated nullifiers.

use std::collections::BTreeSet;
use std::hint::black_box;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Sp1ProofEnvelope {
    CoreStark = 1,
    CompressedStark = 2,
    PairingSnarkWrapper = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StarkField {
    BabyBear = 1,
    KoalaBear = 2,
    Goldilocks = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FriHashCommitment {
    Poseidon2 = 1,
    Blake3 = 2,
    Sha256 = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sp1PolicyError {
    InvalidPolicy(&'static str),
    GatePaused,
    MockProverActiveInEnvironment,
    PairingWrapperForbidden,
    CoreStarkNotPermitted,
    MockProverForbidden,
    DisallowedField,
    DisallowedHashCommitment,
    WeakFriSecurityBits { got: u16, min: u16 },
    WeakFriBlowupFactor { got: u16, min: u16 },
    WeakFriQueries { got: u16, min: u16 },
    WeakCompoundFriSoundness { effective_bits: u32, min_bits: u32 },
    InvalidProofLength(usize),
    DomainMismatch,
    ZeroPublicValuesDigest,
    UnknownVerificationKey,
    NullifierAlreadyConsumed,
    NullifierCapacityExceeded,
    CryptographicVerificationFailed,
}

#[derive(Debug, Clone)]
pub struct Sp1StarkPolicy {
    pub allowed_vkey_hashes: Vec<[u8; 32]>,
    pub allowed_fields: Vec<StarkField>,
    pub allowed_hash_commitments: Vec<FriHashCommitment>,
    pub chain_id: u64,
    pub settlement_contract: [u8; 20],
    pub min_fri_conjectured_bits: u16,
    pub min_fri_blowup_factor: u16,
    pub min_fri_queries: u16,
    pub max_tracked_nullifiers: usize,
    pub forbid_mock_prover: bool,
    pub allow_core_stark: bool,
}

#[derive(Debug, Clone)]
pub struct Sp1ProofSubmission {
    pub envelope: Sp1ProofEnvelope,
    pub field: StarkField,
    pub hash_commitment: FriHashCommitment,
    pub vkey_hash: [u8; 32],
    pub public_values_sha256: [u8; 32],
    pub proof_bytes_len: usize,
    pub fri_conjectured_bits: u16,
    pub fri_blowup_factor: u16,
    pub fri_queries: u16,
    pub is_mock_prover: bool,
    pub domain_chain_id: u64,
    pub domain_contract: [u8; 20],
}

pub struct Sp1StarkSettlementGate {
    policy: Sp1StarkPolicy,
    paused: bool,
    consumed_nullifiers: BTreeSet<[u8; 32]>,
}

const MIN_STARK_PROOF_BYTES: usize = 1024;
const MAX_STARK_PROOF_BYTES: usize = 16 * 1024 * 1024;

#[inline(never)]
fn ct_eq_bytes_mask(a: &[u8], b: &[u8]) -> u8 {
    if a.len() != b.len() {
        return 0;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= black_box(a[i]) ^ black_box(b[i]);
    }
    // Branchless equality mask: 1 iff diff == 0, else 0.
    (((black_box(diff) as u16).wrapping_sub(1) >> 8) as u8) & 1
}

#[inline(never)]
fn ct_contains_32(allowlist: &[[u8; 32]], target: &[u8; 32]) -> bool {
    let mut found: u8 = 0;
    for item in allowlist {
        found |= ct_eq_bytes_mask(item, target);
    }
    black_box(found) == 1
}

/// Fail-closed check ensuring `SP1_PROVER` is neither `"mock"` nor non-UTF-8 garbage.
pub fn check_env_sp1_prover_not_mock() -> Result<(), Sp1PolicyError> {
    match std::env::var("SP1_PROVER") {
        Ok(raw) => {
            if raw.trim().eq_ignore_ascii_case("mock") {
                return Err(Sp1PolicyError::MockProverActiveInEnvironment);
            }
            Ok(())
        }
        Err(std::env::VarError::NotPresent) => Ok(()),
        Err(std::env::VarError::NotUnicode(_)) => Err(Sp1PolicyError::MockProverActiveInEnvironment),
    }
}

/// Exact FIPS 180-4 SHA-256 (stdlib-only) for collision-resistant domain-separated nullifiers.
pub fn sha256_fips180_4(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64)
        .checked_mul(8)
        .expect("sha256_fips180_4 input bit-length overflow");
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

impl Sp1StarkPolicy {
    pub fn validate(&self) -> Result<(), Sp1PolicyError> {
        if self.allowed_vkey_hashes.is_empty() {
            return Err(Sp1PolicyError::InvalidPolicy("allowed_vkey_hashes must be non-empty"));
        }
        if self.allowed_vkey_hashes.iter().any(|vk| *vk == [0u8; 32]) {
            return Err(Sp1PolicyError::InvalidPolicy("all-zero vkey_hash is forbidden"));
        }
        if self.allowed_fields.is_empty() {
            return Err(Sp1PolicyError::InvalidPolicy("allowed_fields must be non-empty"));
        }
        if self.allowed_hash_commitments.is_empty() {
            return Err(Sp1PolicyError::InvalidPolicy("allowed_hash_commitments must be non-empty"));
        }
        if self.chain_id == 0 {
            return Err(Sp1PolicyError::InvalidPolicy("chain_id must be non-zero"));
        }
        if self.settlement_contract == [0u8; 20] {
            return Err(Sp1PolicyError::InvalidPolicy("settlement_contract must be non-zero"));
        }
        if self.min_fri_conjectured_bits < 100 {
            return Err(Sp1PolicyError::InvalidPolicy("min_fri_conjectured_bits must be >= 100"));
        }
        if self.min_fri_blowup_factor < 8 || !self.min_fri_blowup_factor.is_power_of_two() {
            return Err(Sp1PolicyError::InvalidPolicy("min_fri_blowup_factor must be a power of two >= 8"));
        }
        if self.min_fri_queries < 34 {
            return Err(Sp1PolicyError::InvalidPolicy("min_fri_queries must be >= 34"));
        }
        let compound_bits = self.min_fri_blowup_factor.trailing_zeros() * (self.min_fri_queries as u32);
        if compound_bits < (self.min_fri_conjectured_bits as u32) {
            return Err(Sp1PolicyError::InvalidPolicy("log2(min_fri_blowup_factor) * min_fri_queries < min_fri_conjectured_bits"));
        }
        if self.max_tracked_nullifiers == 0 {
            return Err(Sp1PolicyError::InvalidPolicy("max_tracked_nullifiers must be >= 1"));
        }
        if !self.forbid_mock_prover {
            return Err(Sp1PolicyError::InvalidPolicy("forbid_mock_prover must be true in production"));
        }
        Ok(())
    }
}

impl Sp1StarkSettlementGate {
    pub fn new(policy: Sp1StarkPolicy) -> Result<Self, Sp1PolicyError> {
        policy.validate()?;
        Ok(Self {
            policy,
            paused: false,
            consumed_nullifiers: BTreeSet::new(),
        })
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    pub fn tracked_nullifier_count(&self) -> usize {
        self.consumed_nullifiers.len()
    }

    pub fn compute_nullifier(&self, submission: &Sp1ProofSubmission) -> [u8; 32] {
        let mut buf = Vec::with_capacity(20 + 8 + 20 + 3 + 32 + 32);
        buf.extend_from_slice(b"SOCRATE_SP1_STARK_V2");
        buf.extend_from_slice(&self.policy.chain_id.to_be_bytes());
        buf.extend_from_slice(&self.policy.settlement_contract);
        buf.push(submission.envelope as u8);
        buf.push(submission.field as u8);
        buf.push(submission.hash_commitment as u8);
        buf.extend_from_slice(&submission.vkey_hash);
        buf.extend_from_slice(&submission.public_values_sha256);
        sha256_fips180_4(&buf)
    }

    /// Enforce policy invariants, run cryptographic STARK verification, and record replay nullifier.
    /// Off-chain verification runs before inserting the nullifier so invalid submissions cannot grief valid proofs.
    pub fn admit_and_verify<F>(
        &mut self,
        submission: &Sp1ProofSubmission,
        verify_stark_fn: F,
    ) -> Result<[u8; 32], Sp1PolicyError>
    where
        F: FnOnce(&Sp1ProofSubmission) -> bool,
    {
        check_env_sp1_prover_not_mock()?;
        if self.paused {
            return Err(Sp1PolicyError::GatePaused);
        }
        match submission.envelope {
            Sp1ProofEnvelope::PairingSnarkWrapper => return Err(Sp1PolicyError::PairingWrapperForbidden),
            Sp1ProofEnvelope::CoreStark if !self.policy.allow_core_stark => {
                return Err(Sp1PolicyError::CoreStarkNotPermitted);
            }
            Sp1ProofEnvelope::CompressedStark | Sp1ProofEnvelope::CoreStark => {}
        }
        if submission.is_mock_prover {
            return Err(Sp1PolicyError::MockProverForbidden);
        }
        if !self.policy.allowed_fields.contains(&submission.field) {
            return Err(Sp1PolicyError::DisallowedField);
        }
        if !self.policy.allowed_hash_commitments.contains(&submission.hash_commitment) {
            return Err(Sp1PolicyError::DisallowedHashCommitment);
        }
        if submission.fri_conjectured_bits < self.policy.min_fri_conjectured_bits {
            return Err(Sp1PolicyError::WeakFriSecurityBits {
                got: submission.fri_conjectured_bits,
                min: self.policy.min_fri_conjectured_bits,
            });
        }
        if submission.fri_blowup_factor < self.policy.min_fri_blowup_factor
            || !submission.fri_blowup_factor.is_power_of_two()
        {
            return Err(Sp1PolicyError::WeakFriBlowupFactor {
                got: submission.fri_blowup_factor,
                min: self.policy.min_fri_blowup_factor,
            });
        }
        if submission.fri_queries < self.policy.min_fri_queries {
            return Err(Sp1PolicyError::WeakFriQueries {
                got: submission.fri_queries,
                min: self.policy.min_fri_queries,
            });
        }
        let eff_bits = submission.fri_blowup_factor.trailing_zeros() * (submission.fri_queries as u32);
        if eff_bits < (self.policy.min_fri_conjectured_bits as u32) {
            return Err(Sp1PolicyError::WeakCompoundFriSoundness {
                effective_bits: eff_bits,
                min_bits: self.policy.min_fri_conjectured_bits as u32,
            });
        }
        if submission.proof_bytes_len < MIN_STARK_PROOF_BYTES
            || submission.proof_bytes_len > MAX_STARK_PROOF_BYTES
        {
            return Err(Sp1PolicyError::InvalidProofLength(submission.proof_bytes_len));
        }
        if submission.domain_chain_id != self.policy.chain_id
            || ct_eq_bytes_mask(&submission.domain_contract, &self.policy.settlement_contract) != 1
        {
            return Err(Sp1PolicyError::DomainMismatch);
        }
        if submission.public_values_sha256 == [0u8; 32] {
            return Err(Sp1PolicyError::ZeroPublicValuesDigest);
        }
        if !ct_contains_32(&self.policy.allowed_vkey_hashes, &submission.vkey_hash) {
            return Err(Sp1PolicyError::UnknownVerificationKey);
        }

        let nullifier = self.compute_nullifier(submission);
        if self.consumed_nullifiers.contains(&nullifier) {
            return Err(Sp1PolicyError::NullifierAlreadyConsumed);
        }
        if self.consumed_nullifiers.len() >= self.policy.max_tracked_nullifiers {
            return Err(Sp1PolicyError::NullifierCapacityExceeded);
        }
        if !verify_stark_fn(submission) {
            return Err(Sp1PolicyError::CryptographicVerificationFailed);
        }
        self.consumed_nullifiers.insert(nullifier);
        Ok(nullifier)
    }
}
"""

RISC0_STARK_VERIFIER_POLICY_RS = r"""// Plan B [P0.2 / Wave B2.3] — RISC Zero zkVM Native Hash-Based STARK Receipt Verifier Policy Gate
// Addresses Botrel ePrint 2026/2831 (PEER_REVIEWED: 254-bit pairing STNFS 2^95.4) and
// NSA PP-26-4956 (OFFICIAL_POLICY: Dec 2, 2026 pairing-curve warning).
//
// Enforces native Succinct/Composite STARK receipts (`ProverOpts::succinct()`), rejects pairing SNARK
// wrappers and fake/dev-mode receipts (`RISC0_DEV_MODE` incl. non-UTF-8 fail-closed), pins `chain_id`,
// `settlement_contract`, `image_id`, `control_root`, and `hash_suite` in branchless constant time,
// enforces compound FRI soundness (`log2(blowup) * queries >= bits`), and bounds replay state.

use std::collections::BTreeSet;
use std::hint::black_box;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Risc0ReceiptKind {
    SuccinctStark = 1,
    CompositeStark = 2,
    PairingSnarkWrapper = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Risc0HashSuite {
    Poseidon2 = 1,
    Sha256 = 2,
    Blake2b = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Risc0PolicyError {
    InvalidPolicy(&'static str),
    GatePaused,
    DevModeActiveInEnvironment,
    DevModeReceiptForbidden,
    PairingWrapperForbidden,
    CompositeStarkNotPermitted,
    DisallowedHashSuite,
    EmptyOrInvalidSealLength(usize),
    WeakFriSecurityBits { got: u16, min: u16 },
    WeakFriBlowupFactor { got: u16, min: u16 },
    WeakFriQueries { got: u16, min: u16 },
    WeakCompoundFriSoundness { effective_bits: u32, min_bits: u32 },
    DomainMismatch,
    ZeroJournalDigest,
    UnknownImageId,
    UnknownControlRoot,
    ReceiptAlreadyConsumed,
    ReceiptCapacityExceeded,
    CryptographicVerificationFailed,
}

#[derive(Debug, Clone)]
pub struct Risc0StarkPolicy {
    pub allowed_image_ids: Vec<[u8; 32]>,
    pub allowed_control_roots: Vec<[u8; 32]>,
    pub allowed_hash_suites: Vec<Risc0HashSuite>,
    pub chain_id: u64,
    pub settlement_contract: [u8; 20],
    pub min_fri_security_bits: u16,
    pub min_fri_blowup_factor: u16,
    pub min_fri_queries: u16,
    pub max_tracked_receipts: usize,
    pub forbid_dev_mode: bool,
    pub allow_composite_stark: bool,
}

#[derive(Debug, Clone)]
pub struct Risc0ReceiptEnvelope {
    pub kind: Risc0ReceiptKind,
    pub hash_suite: Risc0HashSuite,
    pub image_id: [u8; 32],
    pub control_root: [u8; 32],
    pub journal_sha256: [u8; 32],
    pub seal_len_bytes: usize,
    pub fri_security_bits: u16,
    pub fri_blowup_factor: u16,
    pub fri_queries: u16,
    pub dev_mode_flag: bool,
    pub domain_chain_id: u64,
    pub domain_contract: [u8; 20],
}

pub struct Risc0StarkGate {
    policy: Risc0StarkPolicy,
    paused: bool,
    consumed_receipts: BTreeSet<[u8; 32]>,
}

const MIN_SEAL_BYTES: usize = 1024;
const MAX_SEAL_BYTES: usize = 16 * 1024 * 1024;

#[inline(never)]
fn ct_eq_bytes_mask(a: &[u8], b: &[u8]) -> u8 {
    if a.len() != b.len() {
        return 0;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= black_box(a[i]) ^ black_box(b[i]);
    }
    // Branchless equality mask: 1 iff diff == 0, else 0.
    (((black_box(diff) as u16).wrapping_sub(1) >> 8) as u8) & 1
}

#[inline(never)]
fn ct_contains_32(allowlist: &[[u8; 32]], target: &[u8; 32]) -> bool {
    let mut found: u8 = 0;
    for item in allowlist {
        found |= ct_eq_bytes_mask(item, target);
    }
    black_box(found) == 1
}

/// Fail-closed check ensuring `RISC0_DEV_MODE` is absent or explicitly disabled (rejects `"off"` & non-UTF-8!).
/// Matches real `risc0-zkvm` `is_dev_mode()`, where only `""`, `"0"`, `"false"`, `"no"` disable dev mode.
pub fn check_env_dev_mode_disabled() -> Result<(), Risc0PolicyError> {
    match std::env::var("RISC0_DEV_MODE") {
        Ok(raw) => {
            let norm = raw.trim().to_ascii_lowercase();
            if !norm.is_empty() && norm != "0" && norm != "false" && norm != "no" {
                return Err(Risc0PolicyError::DevModeActiveInEnvironment);
            }
            Ok(())
        }
        Err(std::env::VarError::NotPresent) => Ok(()),
        Err(std::env::VarError::NotUnicode(_)) => Err(Risc0PolicyError::DevModeActiveInEnvironment),
    }
}

/// Exact FIPS 180-4 SHA-256 for domain-separated receipt replay nullifiers.
pub fn sha256_fips180_4(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64)
        .checked_mul(8)
        .expect("sha256_fips180_4 input bit-length overflow");
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

impl Risc0StarkPolicy {
    pub fn validate(&self) -> Result<(), Risc0PolicyError> {
        if self.allowed_image_ids.is_empty()
            || self.allowed_image_ids.iter().any(|id| *id == [0u8; 32])
        {
            return Err(Risc0PolicyError::InvalidPolicy("allowed_image_ids must be non-empty and non-zero"));
        }
        if self.allowed_control_roots.is_empty()
            || self.allowed_control_roots.iter().any(|r| *r == [0u8; 32])
        {
            return Err(Risc0PolicyError::InvalidPolicy("allowed_control_roots must be non-empty and non-zero"));
        }
        if self.allowed_hash_suites.is_empty() {
            return Err(Risc0PolicyError::InvalidPolicy("allowed_hash_suites must be non-empty"));
        }
        if self.chain_id == 0 {
            return Err(Risc0PolicyError::InvalidPolicy("chain_id must be non-zero"));
        }
        if self.settlement_contract == [0u8; 20] {
            return Err(Risc0PolicyError::InvalidPolicy("settlement_contract must be non-zero"));
        }
        if self.min_fri_security_bits < 100 {
            return Err(Risc0PolicyError::InvalidPolicy("min_fri_security_bits must be >= 100"));
        }
        if self.min_fri_blowup_factor < 4 || !self.min_fri_blowup_factor.is_power_of_two() {
            return Err(Risc0PolicyError::InvalidPolicy("min_fri_blowup_factor must be a power of two >= 4"));
        }
        if self.min_fri_queries < 50 {
            return Err(Risc0PolicyError::InvalidPolicy("min_fri_queries must be >= 50"));
        }
        let compound_bits = self.min_fri_blowup_factor.trailing_zeros() * (self.min_fri_queries as u32);
        if compound_bits < (self.min_fri_security_bits as u32) {
            return Err(Risc0PolicyError::InvalidPolicy("log2(min_fri_blowup_factor) * min_fri_queries < min_fri_security_bits"));
        }
        if self.max_tracked_receipts == 0 {
            return Err(Risc0PolicyError::InvalidPolicy("max_tracked_receipts must be >= 1"));
        }
        if !self.forbid_dev_mode {
            return Err(Risc0PolicyError::InvalidPolicy("forbid_dev_mode must be true"));
        }
        Ok(())
    }
}

impl Risc0StarkGate {
    pub fn new(policy: Risc0StarkPolicy) -> Result<Self, Risc0PolicyError> {
        policy.validate()?;
        Ok(Self {
            policy,
            paused: false,
            consumed_receipts: BTreeSet::new(),
        })
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    pub fn tracked_receipt_count(&self) -> usize {
        self.consumed_receipts.len()
    }

    /// Nullifier is bound strictly to pinned domain parameters & authenticated receipt digests
    /// (zero caller-malleable unverified metadata).
    pub fn compute_receipt_nullifier(&self, receipt: &Risc0ReceiptEnvelope) -> [u8; 32] {
        let mut buf = Vec::with_capacity(22 + 8 + 20 + 2 + 32 + 32 + 32);
        buf.extend_from_slice(b"SOCRATE_RISC0_STARK_V2");
        buf.extend_from_slice(&self.policy.chain_id.to_be_bytes());
        buf.extend_from_slice(&self.policy.settlement_contract);
        buf.push(receipt.kind as u8);
        buf.push(receipt.hash_suite as u8);
        buf.extend_from_slice(&receipt.image_id);
        buf.extend_from_slice(&receipt.control_root);
        buf.extend_from_slice(&receipt.journal_sha256);
        sha256_fips180_4(&buf)
    }

    pub fn verify_receipt<F>(
        &mut self,
        receipt: &Risc0ReceiptEnvelope,
        verify_stark_fn: F,
    ) -> Result<[u8; 32], Risc0PolicyError>
    where
        F: FnOnce(&Risc0ReceiptEnvelope) -> bool,
    {
        check_env_dev_mode_disabled()?;
        if self.paused {
            return Err(Risc0PolicyError::GatePaused);
        }
        if receipt.dev_mode_flag {
            return Err(Risc0PolicyError::DevModeReceiptForbidden);
        }
        match receipt.kind {
            Risc0ReceiptKind::PairingSnarkWrapper => return Err(Risc0PolicyError::PairingWrapperForbidden),
            Risc0ReceiptKind::CompositeStark if !self.policy.allow_composite_stark => {
                return Err(Risc0PolicyError::CompositeStarkNotPermitted);
            }
            Risc0ReceiptKind::SuccinctStark | Risc0ReceiptKind::CompositeStark => {}
        }
        if !self.policy.allowed_hash_suites.contains(&receipt.hash_suite) {
            return Err(Risc0PolicyError::DisallowedHashSuite);
        }
        if receipt.seal_len_bytes < MIN_SEAL_BYTES || receipt.seal_len_bytes > MAX_SEAL_BYTES {
            return Err(Risc0PolicyError::EmptyOrInvalidSealLength(receipt.seal_len_bytes));
        }
        if receipt.fri_security_bits < self.policy.min_fri_security_bits {
            return Err(Risc0PolicyError::WeakFriSecurityBits {
                got: receipt.fri_security_bits,
                min: self.policy.min_fri_security_bits,
            });
        }
        if receipt.fri_blowup_factor < self.policy.min_fri_blowup_factor
            || !receipt.fri_blowup_factor.is_power_of_two()
        {
            return Err(Risc0PolicyError::WeakFriBlowupFactor {
                got: receipt.fri_blowup_factor,
                min: self.policy.min_fri_blowup_factor,
            });
        }
        if receipt.fri_queries < self.policy.min_fri_queries {
            return Err(Risc0PolicyError::WeakFriQueries {
                got: receipt.fri_queries,
                min: self.policy.min_fri_queries,
            });
        }
        let eff_bits = receipt.fri_blowup_factor.trailing_zeros() * (receipt.fri_queries as u32);
        if eff_bits < (self.policy.min_fri_security_bits as u32) {
            return Err(Risc0PolicyError::WeakCompoundFriSoundness {
                effective_bits: eff_bits,
                min_bits: self.policy.min_fri_security_bits as u32,
            });
        }
        if receipt.domain_chain_id != self.policy.chain_id
            || ct_eq_bytes_mask(&receipt.domain_contract, &self.policy.settlement_contract) != 1
        {
            return Err(Risc0PolicyError::DomainMismatch);
        }
        if receipt.journal_sha256 == [0u8; 32] {
            return Err(Risc0PolicyError::ZeroJournalDigest);
        }
        if !ct_contains_32(&self.policy.allowed_image_ids, &receipt.image_id) {
            return Err(Risc0PolicyError::UnknownImageId);
        }
        if !ct_contains_32(&self.policy.allowed_control_roots, &receipt.control_root) {
            return Err(Risc0PolicyError::UnknownControlRoot);
        }

        let nullifier = self.compute_receipt_nullifier(receipt);
        if self.consumed_receipts.contains(&nullifier) {
            return Err(Risc0PolicyError::ReceiptAlreadyConsumed);
        }
        if self.consumed_receipts.len() >= self.policy.max_tracked_receipts {
            return Err(Risc0PolicyError::ReceiptCapacityExceeded);
        }
        if !verify_stark_fn(receipt) {
            return Err(Risc0PolicyError::CryptographicVerificationFailed);
        }
        self.consumed_receipts.insert(nullifier);
        Ok(nullifier)
    }
}
"""

NOIR_BARRETENBERG_MIGRATION_POLICY_YAML = """# Plan B [P0.2 / Wave B2.3] — Noir / Barretenberg & zkVM Pairing-Exit Policy (Hash-Based STARK / FRI Target)
# Addresses Botrel ePrint 2026/2831 (PEER_REVIEWED: 254-bit pairing STNFS 2^95.4 vs 381-bit pairing 2^120.4)
# and NSA PP-26-4956 (OFFICIAL_POLICY: Dec 2, 2026 pairing-curve warning).
#
# Prevents two critical L2/rollup traps:
#   1) Leaving Noir/Barretenberg circuits on default 254-bit KZG/UltraHonk Solidity verifiers.
#   2) Wrapping SP1/RISC Zero STARK proofs inside a 254-bit Groth16/PLONK verifier or enabling dev/mock mode.

apiVersion: zksecurity.socrateai.io/v1alpha1
kind: ZkVmStarkMigrationPolicy
metadata:
  name: planb-b2-zkvm-and-noir-stark-exit
  labels:
    workstream: B2
    priority: P0
    wave: B2.3
spec:
  epistemic_basis:
    stnfs_complexity: "PEER_REVIEWED (Botrel ePrint 2026/2831)"
    pairing_advisory: "OFFICIAL_POLICY (NSA PP-26-4956 Dec 2, 2026)"
    evm_precompiles: "OFFICIAL_POLICY (Ethereum Pectra EIP-2537 0x0b..0x11)"

  prohibited_patterns:
    forbid_254bit_pairing_precompiles: true
    forbid_pairing_snark_wrappers_around_starks: true
    forbid_dev_mode_and_mock_provers: true
    forbid_unbounded_outflow_on_legacy_verifiers: true
    blocked_env_overrides:
      RISC0_DEV_MODE: "0"
      SP1_PROVER: "cpu"

  fri_stark_security_floor:
    min_conjectured_bits: 100
    min_provable_bits: 100
    min_blowup_factor: 8
    min_log_blowup: 3
    min_queries: 50
    pairing_assumption: false
    allowed_fields:
      - "Goldilocks"
      - "BabyBear"
      - "KoalaBear"
      - "Mersenne31"
    allowed_hash_commitments:
      - "poseidon2"
      - "blake3"
      - "sha256"
      - "blake2s"

  stack_migration_paths:
    sp1_zkvm:
      required_proof_mode: "CompressedStark"
      # Reference Rust gate: patches/industry_plan_b/b2_bn254_zk/sp1_hash_stark_prover_policy.rs
      reference_gate: "Sp1StarkSettlementGate"
      # On-chain adapter: patches/industry_plan_b/b2_bn254_zk/StarkBridgeSettlementAdapter.sol
      on_chain_adapter: "StarkBridgeSettlementAdapter"
    risc0_zkvm:
      required_receipt_kind: "SuccinctStark"
      require_control_root_pinning: true
      # Reference Rust gate: patches/industry_plan_b/b2_bn254_zk/risc0_stark_verifier_policy.rs
      reference_gate: "Risc0StarkGate"
    cairo_starknet_stwo:
      required_verifier_family: "CircleSTARK_Stwo_HashBased"
      forbid_garaga_254bit_pairing_verifier: true
      # Reference Cairo contract: patches/industry_plan_b/b2_bn254_zk/cairo_stwo_stark_settlement_verifier.cairo
      reference_contract: "CairoStwoStarkSettlementGate"
    noir_circuits:
      day1_containment: "Wrap existing L1 settlement with 25-bucket rolling timelock (max 5% TVL / 24h)"
      stage_1_interim_bridge: "381-bit pairing precompiles (EIP-2537 0x0b..0x11) with full Fp/Fr + subgroup checks"
      stage_2_permanent_exit: "Re-target proof generation to hash-based FRI/STARK (Plonky3 / Stwo / SP1 / RISC0)"

  ci_enforcement:
    command: "socrate-crypto industry-plan --dir ."
    max_critical_findings: 0
    require_stark_or_eip2537_readiness: true
"""

CAIRO_STWO_STARK_SETTLEMENT_VERIFIER_CAIRO = """// Plan B [P0.2 / Wave B2.3] — Starknet / Cairo 2.x Native Hash-Based STARK (Stwo) Settlement Gate
// Zero elliptic-curve pairings; zero 254-bit pairing SNARK wrappers.
// Enforces:
//   - Immutable pinned `verifier_contract` (hash-based STARK / Circle-STARK Stwo verifier) & `allowed_program_hash`
//   - Domain-separated Poseidon nullifier binding (version tag, chain_id, contract_address, program_hash, public_inputs_hash)
//   - Checks-Effects-Interactions (CEI) nullifier write prior to external verifier dispatch (atomic revert on false)
//   - 2-step governance transfer (`propose_governance` -> `accept_governance`) + emergency `pause` circuit-breaker

use starknet::ContractAddress;

#[starknet::interface]
pub trait IHashStarkVerifier<TContractState> {
    fn verify_stark_proof(
        self: @TContractState,
        program_hash: felt252,
        public_inputs_hash: felt252,
        proof: Span<felt252>,
    ) -> bool;
}

#[starknet::interface]
pub trait IStarkSettlementGate<TContractState> {
    fn settle_stark_proof(
        ref self: TContractState,
        public_inputs: Span<felt252>,
        proof: Span<felt252>,
    ) -> felt252;
    fn pause(ref self: TContractState);
    fn unpause(ref self: TContractState);
    fn propose_governance(ref self: TContractState, new_governance: ContractAddress);
    fn cancel_governance_proposal(ref self: TContractState);
    fn accept_governance(ref self: TContractState);
    fn get_governance(self: @TContractState) -> ContractAddress;
    fn get_pending_governance(self: @TContractState) -> ContractAddress;
    fn get_verifier_contract(self: @TContractState) -> ContractAddress;
    fn get_allowed_program_hash(self: @TContractState) -> felt252;
    fn get_min_proof_felts(self: @TContractState) -> u32;
    fn is_nullifier_consumed(self: @TContractState, nullifier: felt252) -> bool;
    fn is_paused(self: @TContractState) -> bool;
}

#[starknet::contract]
pub mod CairoStwoStarkSettlementGate {
    use core::num::traits::Zero;
    use core::poseidon::poseidon_hash_span;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_caller_address, get_contract_address, get_tx_info};
    use super::{IHashStarkVerifierDispatcher, IHashStarkVerifierDispatcherTrait};

    const DOMAIN_TAG: felt252 = 'SOCRATE_STARK_SETTLE_V1';
    const MIN_ALLOWED_PROOF_FELTS: u32 = 32;
    const MAX_ALLOWED_PROOF_FELTS: u32 = 16384;
    const MAX_PUBLIC_INPUTS_FELTS: u32 = 1024;

    #[storage]
    struct Storage {
        governance: ContractAddress,
        pending_governance: ContractAddress,
        verifier_contract: ContractAddress,
        allowed_program_hash: felt252,
        min_proof_felts: u32,
        paused: bool,
        consumed_nullifiers: Map<felt252, bool>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        PauseStateChanged: PauseStateChanged,
        GovernanceProposed: GovernanceProposed,
        GovernanceProposalCancelled: GovernanceProposalCancelled,
        GovernanceAccepted: GovernanceAccepted,
        StarkSettlementVerified: StarkSettlementVerified,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PauseStateChanged {
        pub paused: bool,
        #[key]
        pub caller: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct GovernanceProposed {
        #[key]
        pub current_governance: ContractAddress,
        #[key]
        pub proposed_governance: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct GovernanceProposalCancelled {
        #[key]
        pub current_governance: ContractAddress,
        #[key]
        pub cancelled_governance: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct GovernanceAccepted {
        #[key]
        pub previous_governance: ContractAddress,
        #[key]
        pub new_governance: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct StarkSettlementVerified {
        #[key]
        pub nullifier: felt252,
        #[key]
        pub program_hash: felt252,
        pub public_inputs_hash: felt252,
        #[key]
        pub caller: ContractAddress,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        governance: ContractAddress,
        verifier_contract: ContractAddress,
        allowed_program_hash: felt252,
        min_proof_felts: u32,
    ) {
        let this_contract = get_contract_address();
        assert(!governance.is_zero(), 'ZERO_GOVERNANCE');
        assert(governance != this_contract, 'SELF_GOVERNANCE');
        assert(!verifier_contract.is_zero(), 'ZERO_VERIFIER');
        assert(verifier_contract != this_contract, 'SELF_VERIFIER');
        assert(governance != verifier_contract, 'GOV_EQUALS_VERIFIER');
        assert(allowed_program_hash != 0, 'ZERO_PROGRAM_HASH');
        assert(min_proof_felts >= MIN_ALLOWED_PROOF_FELTS, 'PROOF_FLOOR_TOO_SMALL');
        assert(min_proof_felts <= MAX_ALLOWED_PROOF_FELTS, 'PROOF_FLOOR_TOO_LARGE');

        self.governance.write(governance);
        self.pending_governance.write(Zero::zero());
        self.verifier_contract.write(verifier_contract);
        self.allowed_program_hash.write(allowed_program_hash);
        self.min_proof_felts.write(min_proof_felts);
        self.paused.write(false);
    }

    #[abi(embed_v0)]
    impl StarkSettlementGateImpl of super::IStarkSettlementGate<ContractState> {
        fn settle_stark_proof(
            ref self: ContractState,
            public_inputs: Span<felt252>,
            proof: Span<felt252>,
        ) -> felt252 {
            assert(!self.paused.read(), 'SETTLEMENT_PAUSED');
            assert(public_inputs.len() > 0, 'EMPTY_PUBLIC_INPUTS');
            assert(public_inputs.len() <= MAX_PUBLIC_INPUTS_FELTS, 'TOO_MANY_PUBLIC_INPUTS');
            assert(proof.len() >= self.min_proof_felts.read(), 'PROOF_TOO_SHORT');
            assert(proof.len() <= MAX_ALLOWED_PROOF_FELTS, 'PROOF_TOO_LARGE');

            let program_hash = self.allowed_program_hash.read();
            let public_inputs_hash = poseidon_hash_span(public_inputs);
            assert(public_inputs_hash != 0, 'ZERO_PUBLIC_INPUTS_HASH');
            let chain_id = get_tx_info().unbox().chain_id;
            assert(chain_id != 0, 'ZERO_CHAIN_ID');
            let this_addr: felt252 = get_contract_address().into();

            let nullifier = poseidon_hash_span(
                array![DOMAIN_TAG, chain_id, this_addr, program_hash, public_inputs_hash].span(),
            );
            assert(!self.consumed_nullifiers.read(nullifier), 'NULLIFIER_ALREADY_CONSUMED');

            // Checks-Effects-Interactions: mark nullifier consumed before external verifier call;
            // Starknet reverts all state changes atomically if verification fails.
            self.consumed_nullifiers.write(nullifier, true);

            let verifier = IHashStarkVerifierDispatcher {
                contract_address: self.verifier_contract.read(),
            };
            let ok = verifier.verify_stark_proof(program_hash, public_inputs_hash, proof);
            assert(ok, 'STARK_PROOF_INVALID');

            self.emit(StarkSettlementVerified {
                nullifier,
                program_hash,
                public_inputs_hash,
                caller: get_caller_address(),
            });
            nullifier
        }

        fn pause(ref self: ContractState) {
            assert(get_caller_address() == self.governance.read(), 'ONLY_GOVERNANCE');
            assert(!self.paused.read(), 'ALREADY_PAUSED');
            self.paused.write(true);
            self.emit(PauseStateChanged { paused: true, caller: get_caller_address() });
        }

        fn unpause(ref self: ContractState) {
            assert(get_caller_address() == self.governance.read(), 'ONLY_GOVERNANCE');
            assert(self.paused.read(), 'NOT_PAUSED');
            self.paused.write(false);
            self.emit(PauseStateChanged { paused: false, caller: get_caller_address() });
        }

        fn propose_governance(ref self: ContractState, new_governance: ContractAddress) {
            let caller = get_caller_address();
            assert(caller == self.governance.read(), 'ONLY_GOVERNANCE');
            assert(!new_governance.is_zero(), 'ZERO_GOVERNANCE');
            assert(new_governance != caller, 'ALREADY_GOVERNANCE');
            assert(new_governance != get_contract_address(), 'SELF_GOVERNANCE');
            assert(new_governance != self.verifier_contract.read(), 'GOV_EQUALS_VERIFIER');
            self.pending_governance.write(new_governance);
            self.emit(GovernanceProposed {
                current_governance: caller,
                proposed_governance: new_governance,
            });
        }

        fn cancel_governance_proposal(ref self: ContractState) {
            let caller = get_caller_address();
            assert(caller == self.governance.read(), 'ONLY_GOVERNANCE');
            let pending = self.pending_governance.read();
            assert(!pending.is_zero(), 'NO_PENDING_GOVERNANCE');
            self.pending_governance.write(Zero::zero());
            self.emit(GovernanceProposalCancelled {
                current_governance: caller,
                cancelled_governance: pending,
            });
        }

        fn accept_governance(ref self: ContractState) {
            let caller = get_caller_address();
            let pending = self.pending_governance.read();
            assert(!pending.is_zero() && caller == pending, 'ONLY_PENDING_GOVERNANCE');
            let prev = self.governance.read();
            self.governance.write(pending);
            self.pending_governance.write(Zero::zero());
            self.emit(GovernanceAccepted {
                previous_governance: prev,
                new_governance: pending,
            });
        }

        fn get_governance(self: @ContractState) -> ContractAddress {
            self.governance.read()
        }

        fn get_pending_governance(self: @ContractState) -> ContractAddress {
            self.pending_governance.read()
        }

        fn get_verifier_contract(self: @ContractState) -> ContractAddress {
            self.verifier_contract.read()
        }

        fn get_allowed_program_hash(self: @ContractState) -> felt252 {
            self.allowed_program_hash.read()
        }

        fn get_min_proof_felts(self: @ContractState) -> u32 {
            self.min_proof_felts.read()
        }

        fn is_nullifier_consumed(self: @ContractState, nullifier: felt252) -> bool {
            self.consumed_nullifiers.read(nullifier)
        }

        fn is_paused(self: @ContractState) -> bool {
            self.paused.read()
        }
    }
}
"""

# ---------------------------------------------------------------------------
# Workstream B3 [P1]: Enterprise VPN & IPsec HNDL Shield (Libreswan + WG Rotator)
# ---------------------------------------------------------------------------

LIBRESWAN_RFC8784_PPK_CONF = """# Plan B [P1.1] — Libreswan 4.x/5.x IKEv2 + RFC 8784 PPK, staged rollout (RHEL/Ubuntu/Debian)
# RFC 8784 mixes a 256-bit post-quantum preshared key (PPK) into SK_d/SK_pi/SK_pr: the Child SAs and the
# authentication then survive a break of the (EC)DH exchange, with ~0% CPU overhead.
#
# Stage 1 (ship this on BOTH gateways): ppk=permit — use the PPK when the peer supports it, otherwise fall back
#   to a normal IKEv2 SA. No tunnel is lost if one side is not ready yet.
# Stage 2 (promotion, per tunnel): only after BOTH peers are confirmed to negotiate the PPK (check both gateways'
#   logs for the PPK being used on this connection), set `ppk=insist` on both sides and restart the connection.
#   `insist` refuses any SA without the PPK, so promoting before the peer is ready drops the tunnel.
# The PPK itself lives in ipsec.secrets under the id listed in `ppk-ids`; distribute it out of band.
#
# Proposals: ECP-384 (dh20) first, MODP-3072 as the non-ECC fallback. Neither is post-quantum and ECP-384 is not a
# hedge against a structural ECDLP advance: the PPK is the layer that carries that protection. RFC 9370 ML-KEM
# additional key exchange is the long-term target; enable it only on a Libreswan release that documents it.
conn enterprise-site-to-site-ppk
    ikev2=insist
    ppk=permit
    ppk-ids=site-ab-ppk-2026q4
    ike=aes_gcm_c256-sha2_384;dh20,aes_gcm_c256-sha2_384;modp3072
    esp=aes_gcm_c256-null;dh20,aes_gcm_c256-null;modp3072
    pfs=yes
    ikelifetime=4h
    salifetime=1h
    left=%defaultroute
    leftid=@gw-a.example.com
    right=203.0.113.20
    rightid=@gw-b.example.com
    # Non-ECC authentication hedge: authby=rsasig with RSA >= 3072 keys.
    authby=ecdsa
    auto=start
"""

STRONGSWAN_RFC8784_PPK_SWANCTL_CONF = """# Plan B [P1.1 / Wave B3] — StrongSwan 5.9+ `swanctl.conf` Hardened IKEv2 + RFC 8784 Mandatory PPK (+ RFC 9370 ML-KEM-1024 on 6.0+)
# Version gate: StrongSwan 5.9.x (Ubuntu 24.04, Debian 12, RHEL 9) does not know `ke1_mlkem1024`; it rejects the
# proposal and DISCARDS the whole connection ("invalid value for: proposals"), so the tunnel never comes up.
# The active proposals below load on 5.9+; post-quantum protection comes from the mandatory 256-bit RFC 8784 PPK
# (`ppk_required = yes`). On StrongSwan 6.0+ (`swanctl --version`), deploy `strongswan6_mlkem_ppk_swanctl.conf`
# (which enables RFC 9370 ML-KEM-1024 alongside mandatory PPK), or add the RFC 9370 ML-KEM-1024 key exchange first:
#   proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024,aes256gcm16-prfsha384-ecp384
#   esp_proposals = aes256gcm16-ecp384-ke1_mlkem1024,aes256gcm16-ecp384
# Validate with `swanctl --load-conns` ("successfully loaded 1 connections") before relying on the tunnel.
# Deploy to `/etc/swanctl/conf.d/enterprise_ppk.conf` and place your 256-bit PPK in a separate `0600` file
# under `/etc/swanctl/conf.d/ppk_site_ab.conf` (auto-included by default `swanctl.conf`; NEVER commit PPKs to Git!).
connections {
    enterprise-site-to-site-ppk {
        version = 2
        proposals = aes256gcm16-prfsha384-ecp384
        rekey_time = 4h
        dpd_delay = 30s
        ppk_id = site-ab-ppk-2026q4
        ppk_required = yes

        local_addrs = 198.51.100.10
        remote_addrs = 203.0.113.20

        local {
            auth = pubkey
            certs = gw-a-p384.crt
            id = gw-a.example.com
        }
        remote {
            auth = pubkey
            id = gw-b.example.com
        }
        children {
            corp-net {
                local_ts = 10.10.0.0/16
                remote_ts = 10.20.0.0/16
                esp_proposals = aes256gcm16-ecp384
                rekey_time = 1h
                start_action = start
                dpd_action = restart
            }
        }
    }
}
"""

STRONGSWAN6_MLKEM_PPK_SWANCTL_CONF = """# Plan B [P1.1 / Wave B3 Option B] — StrongSwan 6.0+ `swanctl.conf` Hybrid RFC 9370 ML-KEM-1024 + RFC 8784 Mandatory PPK
# Version gate: REQUIRES strongSwan >= 6.0 (`swanctl --version`) with the `ml` / `openssl` ML-KEM plugin enabled.
# Status note: syntax per strongSwan 6.0 docs, not load-tested on strongSwan 6.0 yet (do NOT deploy on 5.9.x LTS —
# 5.9.x rejects `ke1_mlkem1024` and discards the whole connection; use `strongswan_rfc8784_ppk_swanctl.conf` on 5.9.x).
# Defense in depth: RFC 8784 mandatory PPK (`ppk_required = yes`) stays enabled alongside RFC 9370 ML-KEM-1024,
# so both peers retain symmetric post-quantum protection even against a future lattice break.
# Validate with `swanctl --load-conns` ("successfully loaded 1 connections") before cutting over traffic.
# Deploy to `/etc/swanctl/conf.d/enterprise_mlkem_ppk.conf` and place your 256-bit PPK in a separate `0600` file
# under `/etc/swanctl/conf.d/ppk_site_ab.conf` (auto-included by default `swanctl.conf`; NEVER commit PPKs to Git!).
connections {
    enterprise-site-to-site-mlkem-ppk {
        version = 2
        proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024,aes256gcm16-prfsha384-ecp384
        rekey_time = 4h
        dpd_delay = 30s
        ppk_id = site-ab-ppk-2026q4
        ppk_required = yes

        local_addrs = 198.51.100.10
        remote_addrs = 203.0.113.20

        local {
            auth = pubkey
            certs = gw-a-p384.crt
            id = gw-a.example.com
        }
        remote {
            auth = pubkey
            id = gw-b.example.com
        }
        children {
            corp-net {
                local_ts = 10.10.0.0/16
                remote_ts = 10.20.0.0/16
                esp_proposals = aes256gcm16-ecp384-ke1_mlkem1024,aes256gcm16-ecp384
                rekey_time = 1h
                start_action = start
                dpd_action = restart
            }
        }
    }
}
"""

ROSENPASS_WIREGUARD_HYBRID_TOML = """# Plan B [P1.1 / Wave B3] — Rosenpass Post-Quantum Hybrid PSK Sidecar for WireGuard (Direct Broker Mode)
# Continuously rotates WireGuard's 256-bit PresharedKey every ~2 minutes using Classic McEliece + ML-KEM/Kyber,
# eliminating Harvest-Now-Decrypt-Later (HNDL) risk on existing WireGuard tunnels without writing ephemeral PSKs to disk.
# Provision keys out-of-band with: `umask 077 && rosenpass gen-keys /etc/rosenpass/config.toml`
# (NEVER store private keys in Git; uses direct `[peers.wireguard]` broker mode — do NOT mix with `key_out` file sinks).

public_key = "/etc/rosenpass/pqpk"
secret_key = "/etc/rosenpass/pqsk"
listen = ["0.0.0.0:9999"]
verbosity = "Quiet"

[[peers]]
public_key = "/etc/rosenpass/peers/gw-b.pqpk"
endpoint = "203.0.113.20:9999"

[peers.wireguard]
device = "wg0"
peer = "REPLACE_WITH_PEER_B_WIREGUARD_PUBLIC_KEY_B64="
"""

WIREGUARD_PSK_ROTATOR_SH = """#!/usr/bin/env bash
set -euo pipefail
# Plan B [P1.1] — Coordinated 256-Bit WireGuard PresharedKey Rotation Utility (DRY-RUN BY DEFAULT)
# Enforces strict interface & 32-byte Base64 peer-key validation, requires an operator-distributed
# 0600 PSK file (`--psk-file`) for coordinated peer rotation (avoiding single-side tunnel lockout),
# and validates non-zero 256-bit PSK formatting before applying.
#
# Usage:
#   wg genpsk > /dev/shm/peer_ab.psk && chmod 0600 /dev/shm/peer_ab.psk   # distribute securely to both peers
#   bash wireguard_psk_rotator.sh --iface wg0 --peer <BASE64_PUBKEY> --psk-file /dev/shm/peer_ab.psk [--apply]

IFACE=""
PEER_PUB=""
PSK_FILE=""
APPLY=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iface) IFACE="${2:?Missing --iface}"; shift 2 ;;
    --peer) PEER_PUB="${2:?Missing --peer}"; shift 2 ;;
    --psk-file) PSK_FILE="${2:?Missing --psk-file}"; shift 2 ;;
    --apply) APPLY=true; shift ;;
    *) echo "Usage: $0 --iface <wg0> --peer <BASE64_PUBKEY> --psk-file <0600_FILE> [--apply]" >&2; exit 2 ;;
  esac
done

if [[ -z "$IFACE" || -z "$PEER_PUB" || -z "$PSK_FILE" ]]; then
  echo "Usage: $0 --iface <wg0> --peer <BASE64_PUBKEY> --psk-file <0600_FILE> [--apply]" >&2
  exit 2
fi

# Reject leading '-' (blocks flag injection into `wg set`) and enforce Linux IFNAMSIZ <= 15
if [[ ! "$IFACE" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}$ ]]; then
  echo "ERROR: Invalid WireGuard interface name: $IFACE" >&2
  exit 1
fi

# Exact canonical Base64 regex for 32-byte (256-bit) WireGuard keys/PSKs:
# 42*6 + 4 = 256 bits -> 2 trailing zero bits -> 16 valid 43rd Base64 chars [AEIMQUYcgkosw048]
if [[ ! "$PEER_PUB" =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$ ]]; then
  echo "ERROR: Invalid canonical Base64 32-byte WireGuard public key" >&2
  exit 1
fi

if [[ ! -f "$PSK_FILE" || -L "$PSK_FILE" ]]; then
  echo "ERROR: --psk-file must be an existing regular file (not a symlink): $PSK_FILE" >&2
  exit 1
fi

# GNU coreutils `stat -c '%a'` (Linux) with BSD `stat -f '%Lp'` (macOS/*BSD) fallback
PERM="$(stat -c '%a' "$PSK_FILE" 2>/dev/null || stat -f '%Lp' "$PSK_FILE")"
if [[ "$PERM" != "600" && "$PERM" != "400" ]]; then
  echo "ERROR: Refusing PSK file with insecure permissions ($PERM); require 600 or 400" >&2
  exit 1
fi

PSK_CONTENT="$(tr -d '[:space:]' < "$PSK_FILE")"
if [[ ! "$PSK_CONTENT" =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$ ]]; then
  echo "ERROR: PSK file does not contain a valid canonical 32-byte Base64 WireGuard PSK" >&2
  exit 1
fi
if [[ "$PSK_CONTENT" == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" ]]; then
  echo "ERROR: Refusing all-zero WireGuard PSK" >&2
  exit 1
fi

if [[ "$APPLY" != "true" ]]; then
  echo "[DRY-RUN] Validated iface=$IFACE, peer=$PEER_PUB, and 0600 256-bit PSK file ($PSK_FILE)."
  echo "[DRY-RUN] Command with --apply: wg set $IFACE peer $PEER_PUB preshared-key $PSK_FILE"
  exit 0
fi

command -v wg >/dev/null 2>&1 || { echo "ERROR: wireguard-tools ('wg') not installed" >&2; exit 1; }
wg set "$IFACE" peer "$PEER_PUB" preshared-key "$PSK_FILE"
echo "ROTATED_WG_PSK_OK iface=$IFACE peer=$PEER_PUB"
"""

# ---------------------------------------------------------------------------
# Workstream B4 [P1]: Fail-Closed JWT Guards (Python & Node.js), step-ssh, Cosign
# ---------------------------------------------------------------------------

JWT_ES384_HS384_GUARD_PY = '''"""Plan B [P1.2] — Zero-Dependency Fail-Closed JWT Policy & HMAC Guard (Python 3.11+).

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
'''

JWT_ES384_HS384_GUARD_MJS = r"""// Plan B [P1.2] — Zero-Dependency Fail-Closed JWT Policy & HMAC Guard (Node.js 20+ ESM)
// Strictly separates verifyHmacJwt (HS384 >=48B / HS512 >=64B; single issuer = single verifier ONLY) from
// validateAsymmetricJwtPolicyPrecheck (every cross-service token) to eliminate algorithm confusion.
// The asymmetric allowlist is configurable and STAGED so a migration never causes an outage:
//   "migrate" (default): target algs + legacy ES256/RS256/PS256/EdDSA (accepted, reported as legacyAlg);
//   "target": ES384/PS384/ES512/PS512 (+ ML-DSA names if your JOSE library implements them); "pqc-only": ML-DSA.
// Select with { stage } or { allowedAlgs }, or PLANB_JWT_STAGE. Recommended order: ES384 -> PS384 -> ML-DSA.
import crypto from "node:crypto";

export const ALLOWED_HMAC_ALGS = new Set(["HS384", "HS512"]);
export const TARGET_ASYMMETRIC_ALGS = new Set(["ES384", "PS384", "ES512", "PS512"]);
// IETF JOSE/COSE ML-DSA draft names; accept only if your signature library implements them.
export const PQC_ASYMMETRIC_ALGS = new Set(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]);
export const LEGACY_ASYMMETRIC_ALGS = new Set(["ES256", "RS256", "PS256", "EdDSA"]);
export const KNOWN_ASYMMETRIC_ALGS = new Set([...TARGET_ASYMMETRIC_ALGS, ...PQC_ASYMMETRIC_ALGS, ...LEGACY_ASYMMETRIC_ALGS]);
export const ASYMMETRIC_STAGES = {
  migrate: KNOWN_ASYMMETRIC_ALGS,
  target: new Set([...TARGET_ASYMMETRIC_ALGS, ...PQC_ASYMMETRIC_ALGS]),
  "pqc-only": PQC_ASYMMETRIC_ALGS,
};
export const DEFAULT_STAGE = "migrate";
// Backward-compatible name: the end-state classical set.
export const ALLOWED_ASYMMETRIC_ALGS = TARGET_ASYMMETRIC_ALGS;
const FORBIDDEN_HEADER_PARAMS_LOWER = new Set(["crit", "jwk", "jku", "x5u", "x5c", "b64", "enc", "zip"]);
const FORBIDDEN_JSON_KEYS = new Set(["__proto__", "constructor", "prototype"]);
export const MAX_TTL_SECONDS = 900;
export const CLOCK_SKEW_SECONDS = 60;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;

function b64urlDecodeStrict(seg) {
  if (typeof seg !== "string" || !seg || !B64URL_RE.test(seg)) {
    throw new Error("Non-canonical Base64URL segment");
  }
  const buf = Buffer.from(seg, "base64url");
  if (buf.toString("base64url") !== seg) {
    throw new Error("Non-canonical Base64URL trailing bits rejected");
  }
  return buf;
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

// Strict RFC 8259 JSON parser rejecting duplicate object keys and prototype-pollution keys at all depths.
function parseJsonStrictNoDupes(src) {
  let i = 0;
  const n = src.length;
  function skipWs() {
    while (i < n && (src[i] === " " || src[i] === "\t" || src[i] === "\n" || src[i] === "\r")) i++;
  }
  function parseString() {
    if (src[i] !== '"') throw new Error("Expected JSON string");
    const start = i++;
    while (i < n) {
      const ch = src[i++];
      if (ch === "\\") {
        if (i >= n) throw new Error("Unterminated escape in JSON string");
        if (src[i] === "u") i += 5;
        else i += 1;
      } else if (ch === '"') {
        return JSON.parse(src.slice(start, i));
      }
    }
    throw new Error("Unterminated JSON string");
  }
  function parseValue(depth) {
    if (depth > 32) throw new Error("JSON nesting depth exceeded");
    skipWs();
    if (i >= n) throw new Error("Unexpected end of JSON");
    const ch = src[i];
    if (ch === "{") {
      i++;
      skipWs();
      const obj = Object.create(null);
      const seen = new Set();
      if (src[i] === "}") { i++; return obj; }
      while (true) {
        skipWs();
        const key = parseString();
        if (FORBIDDEN_JSON_KEYS.has(key)) throw new Error(`Forbidden JSON key '${key}' rejected fail-closed`);
        if (seen.has(key)) throw new Error(`Duplicate JSON key '${key}' rejected fail-closed`);
        seen.add(key);
        skipWs();
        if (src[i] !== ":") throw new Error("Expected ':' in JSON object");
        i++;
        obj[key] = parseValue(depth + 1);
        skipWs();
        if (src[i] === "}") { i++; return obj; }
        if (src[i] !== ",") throw new Error("Expected ',' or '}' in JSON object");
        i++;
      }
    }
    if (ch === "[") {
      i++;
      skipWs();
      const arr = [];
      if (src[i] === "]") { i++; return arr; }
      while (true) {
        arr.push(parseValue(depth + 1));
        skipWs();
        if (src[i] === "]") { i++; return arr; }
        if (src[i] !== ",") throw new Error("Expected ',' or ']' in JSON array");
        i++;
      }
    }
    if (ch === '"') return parseString();
    const m = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(src.slice(i));
    if (!m) throw new Error("Invalid JSON token");
    i += m[0].length;
    return JSON.parse(m[0]);
  }
  const val = parseValue(0);
  skipWs();
  if (i !== n) throw new Error("Trailing characters in JSON");
  return val;
}

function validateStructureAndClaims(token, allowedAlgs, expectedIss, expectedAud, nowSec) {
  if (typeof token !== "string") throw new Error("Token must be a string");
  if (typeof expectedIss !== "string" || !expectedIss.trim()) throw new Error("expectedIss must be a non-empty string");
  if (typeof expectedAud !== "string" || !expectedAud.trim()) throw new Error("expectedAud must be a non-empty string");

  const now = nowSec === undefined ? Math.floor(Date.now() / 1000) : nowSec;
  if (!Number.isSafeInteger(now)) throw new Error("nowSec must be a finite safe integer");

  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => !p)) throw new Error("Malformed compact JWS token");

  const header = parseJsonStrictNoDupes(b64urlDecodeStrict(parts[0]).toString("utf8"));
  const claims = parseJsonStrictNoDupes(b64urlDecodeStrict(parts[1]).toString("utf8"));
  const sigBytes = b64urlDecodeStrict(parts[2]);
  if (!isPlainObject(header) || !isPlainObject(claims)) {
    throw new Error("JWT header and claims must be plain JSON objects");
  }
  for (const hdrKey of Object.keys(header)) {
    if (FORBIDDEN_HEADER_PARAMS_LOWER.has(hdrKey.toLowerCase())) {
      throw new Error(`Forbidden JWT header parameter '${hdrKey}' rejected fail-closed (RFC 8725 / RFC 7797)`);
    }
  }
  if ("kid" in header) {
    if (typeof header.kid !== "string" || !header.kid.trim() || /[\x00-\x1f]/.test(header.kid)) {
      throw new Error("JWT header 'kid' must be a non-empty printable string");
    }
  }
  if ("typ" in header) {
    if (typeof header.typ !== "string" || !header.typ.trim()) {
      throw new Error("JWT header 'typ' must be a non-empty string");
    }
  }
  if (typeof header.alg !== "string" || !allowedAlgs.has(header.alg)) {
    throw new Error(`Disallowed JWT alg '${header.alg}'; required one of ${[...allowedAlgs].join(",")}`);
  }

  if (!Number.isInteger(claims.exp) || !Number.isInteger(claims.iat)) {
    throw new Error("JWT requires integer exp and iat");
  }
  if (claims.exp <= now) throw new Error("JWT is expired");
  if (claims.iat > now + CLOCK_SKEW_SECONDS) throw new Error("JWT iat is in the future");
  if ("nbf" in claims) {
    if (!Number.isInteger(claims.nbf)) throw new Error("JWT nbf must be an integer");
    if (claims.nbf > now + CLOCK_SKEW_SECONDS) throw new Error("JWT is not yet valid (nbf in future)");
  }
  if (claims.exp - claims.iat <= 0 || claims.exp - claims.iat > MAX_TTL_SECONDS) {
    throw new Error(`JWT TTL (${claims.exp - claims.iat}s) exceeds max ${MAX_TTL_SECONDS}s`);
  }
  if (claims.iss !== expectedIss) throw new Error("JWT issuer mismatch");
  const audOk = claims.aud === expectedAud || (Array.isArray(claims.aud) && claims.aud.includes(expectedAud));
  if (!audOk) throw new Error("JWT audience mismatch");

  return { alg: header.alg, header, claims, parts, sigBytes };
}

export function verifyHmacJwt(token, { expectedIss, expectedAud, hmacSecret, nowSec } = {}) {
  if (!Buffer.isBuffer(hmacSecret)) throw new Error("hmacSecret must be a Node.js Buffer");
  const { alg, header, claims, parts, sigBytes } = validateStructureAndClaims(
    token, ALLOWED_HMAC_ALGS, expectedIss, expectedAud, nowSec
  );
  const minKeyLen = alg === "HS384" ? 48 : 64;
  if (hmacSecret.length < minKeyLen) {
    throw new Error(`${alg} requires >= ${minKeyLen}-byte Buffer secret (RFC 7518 §3.2)`);
  }
  const hash = alg === "HS384" ? "sha384" : "sha512";
  const expected = crypto.createHmac(hash, hmacSecret).update(`${parts[0]}.${parts[1]}`).digest();
  if (expected.length !== sigBytes.length || !crypto.timingSafeEqual(expected, sigBytes)) {
    throw new Error("Invalid HMAC JWT signature");
  }
  return { alg, header, claims, verifiedHmac: true };
}

export function resolveAsymmetricAllowlist({ stage, allowedAlgs } = {}) {
  if (allowedAlgs !== undefined) {
    const algs = new Set(allowedAlgs);
    const unknown = [...algs].filter((a) => !KNOWN_ASYMMETRIC_ALGS.has(a));
    if (algs.size === 0 || unknown.length > 0) {
      throw new Error(`allowedAlgs must be a non-empty subset of ${[...KNOWN_ASYMMETRIC_ALGS].join(",")}`);
    }
    return { stage: "custom", allowlist: algs };
  }
  const chosen = stage ?? process.env.PLANB_JWT_STAGE ?? DEFAULT_STAGE;
  if (!Object.prototype.hasOwnProperty.call(ASYMMETRIC_STAGES, chosen)) {
    throw new Error(`Unknown JWT migration stage '${chosen}'`);
  }
  return { stage: chosen, allowlist: ASYMMETRIC_STAGES[chosen] };
}

export function validateAsymmetricJwtPolicyPrecheck(token, { expectedIss, expectedAud, nowSec, stage, allowedAlgs } = {}) {
  const resolved = resolveAsymmetricAllowlist({ stage, allowedAlgs });
  const { alg, header, claims } = validateStructureAndClaims(
    token, resolved.allowlist, expectedIss, expectedAud, nowSec
  );
  return {
    alg,
    header,
    claims,
    stage: resolved.stage,
    legacyAlg: LEGACY_ASYMMETRIC_ALGS.has(alg),
    signatureVerified: false,
    note: "Pre-check only; pass to a verified asymmetric JWS library before trusting claims.",
  };
}
"""

STEP_SSH_P384_CA_SH = """#!/usr/bin/env bash
set -euo pipefail
# Plan B [P1.2] — Smallstep `step-ca` Short-Lived P-384 SSH Certificate Provisioning (DRY-RUN BY DEFAULT)
# Replaces static RSA-2048/P-256 SSH keys with 8-hour short-lived user certs & 720-hour host certs.
# P-384 meets CNSA 1.0 but does NOT mitigate a structural ECDLP advance; the non-ECC hedge is RSA-4096
# (`--kty RSA --size 4096` instead of `--kty EC --crv P-384`, served as rsa-sha2-512/rsa-sha2-256).
# Session confidentiality comes from the hybrid PQ key exchange, not from the host-key curve.
APPLY=false
[[ "${1:-}" == "--apply" ]] && APPLY=true

echo "=== Plan B [P1.2] Short-Lived P-384 SSH CA Plan ==="
if [[ "$APPLY" != "true" ]]; then
  echo "[DRY-RUN] Commands to initialize an SSH CA and issue P-384 host (720h) & user (8h) certificates:"
  echo "  1) step ca init --ssh --name 'Enterprise-P384-SSH-CA' --dns ca.internal --address :9000 --provisioner admin@example.com"
  echo "  2) ssh-keygen -t ecdsa -b 384 -f /etc/ssh/ssh_host_ecdsa_p384_key -N ''"
  echo "  3) step ssh certificate --host --kty EC --crv P-384 --not-after 720h host.internal /etc/ssh/ssh_host_ecdsa_p384_key.pub"
  echo "  4) step ssh certificate --kty EC --crv P-384 --not-after 8h alice@example.com id_ecdsa_p384"
  echo "  5) Export CA user pubkey to /etc/ssh/ssh_user_ca_p384.pub and deploy 00-socrate-planb-pqc.conf (first-match-wins):"
  echo "       HostKey /etc/ssh/ssh_host_ecdsa_p384_key"
  echo "       HostCertificate /etc/ssh/ssh_host_ecdsa_p384_key-cert.pub"
  echo "       TrustedUserCAKeys /etc/ssh/ssh_user_ca_p384.pub"
  echo "       HostKeyAlgorithms ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp384"
  echo "       KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,<your existing list>"
  echo "       (mlkem768x25519-sha256 needs OpenSSH >= 9.9: check 'ssh -Q kex'; validate with 'sshd -t')"
  echo "  6) Audit live daemon: ssh-audit -j localhost | grep ecdsa-sha2-nistp384"
  exit 0
fi
command -v step >/dev/null 2>&1 || { echo "ERROR: smallstep 'step' CLI not installed" >&2; exit 1; }
step version
"""

COSIGN_DUAL_SIGN_WORKFLOW_YML = """# Plan B [P1.2] — Fail-Closed GitHub Actions Dual-Signing Workflow (Sigstore Keyless OIDC + Mandatory P-384 KMS)
# Supply-chain note: pin third-party actions to full 40-char commit SHAs in production orgs.
name: Plan B Dual-Sign Release Artifacts

on:
  release:
    types: [published]

permissions:
  contents: read
  id-token: write

jobs:
  dual-sign:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: sigstore/cosign-installer@3454372f433991f58a515948a891d04623338f73 # v3.8.0
      - name: Keyless Fulcio/Rekor OIDC Signature + Mandatory Secondary P-384 KMS Signature
        env:
          ARTIFACT: "dist/release-artifact.tar.gz"
          KMS_P384_KEY_URI: "${{ secrets.COSIGN_KMS_P384_URI }}"
        run: |
          set -euo pipefail
          test -f "$ARTIFACT"
          # Fail closed if secondary P-384 KMS key URI is missing (never silently downgrade to keyless-only)
          test -n "$KMS_P384_KEY_URI"
          # 1. Primary keyless Sigstore OIDC signature recorded in Rekor transparency log
          cosign sign-blob --yes --bundle "${ARTIFACT}.sigstore.bundle" "$ARTIFACT"
          # 2. Mandatory secondary P-384 HSM/KMS signature
          cosign sign-blob --yes --key "$KMS_P384_KEY_URI" --output-signature "${ARTIFACT}.p384.sig" "$ARTIFACT"
"""

SSHD_PQC_HYBRID_P384_CONF = """# Plan B [P1.2 / Wave B4] — OpenSSH 8.5+ (ML-KEM on 9.9+) Post-Quantum Hybrid KEX + P-384 Short-Lived Certificate Drop-In
# IMPORTANT (OpenSSH first-match-wins): Deploy to `/etc/ssh/sshd_config.d/00-socrate-planb-pqc.conf` (prefix `00-`,
# NOT `99-`) so earlier distro/cloud drop-ins (e.g., `50-cloud-init.conf`) cannot silently override these directives!
# OpenSSH version gate: an unknown KEX name is a FATAL `sshd -t` error (sshd will not start, even with the `^` prefix).
# The active line below loads on OpenSSH >= 8.5 (Ubuntu 22.04/24.04, Debian 12, RHEL 9) and negotiates the
# sntrup761x25519 post-quantum hybrid; ecdh-sha2-nistp384 keeps every OpenSSH >= 5.7 and PuTTY client connected.
# On OpenSSH >= 9.9 (`ssh -V`), replace it with the ML-KEM hybrid first:
#   KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,ecdh-sha2-nistp384
# Always validate via `sshd -t` before reloading!

KexAlgorithms sntrup761x25519-sha512@openssh.com,ecdh-sha2-nistp384
Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com

# PREREQUISITE: Provision these exact P-384 key/cert/CA files via `step_ssh_p384_ca.sh` BEFORE reloading `sshd`
# (missing HostKey/HostCertificate/TrustedUserCAKeys paths will cause `sshd -t` to fail closed):
HostKey /etc/ssh/ssh_host_ecdsa_p384_key
HostCertificate /etc/ssh/ssh_host_ecdsa_p384_key-cert.pub
TrustedUserCAKeys /etc/ssh/ssh_user_ca_p384.pub

HostKeyAlgorithms ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp384,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-512
# User keys: ed25519 stays accepted so existing users are not locked out; move them to P-384 certificates over time.
PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp384,ssh-ed25519-cert-v01@openssh.com,ssh-ed25519,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-512
CASignatureAlgorithms ecdsa-sha2-nistp384,rsa-sha2-512
RequiredRSASize 3072

StrictModes yes
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
# Note: `AllowTcpForwarding no` disables ProxyJump (`ssh -J`) and port-forwarding tunnels; omit on bastion/jump hosts.
AllowTcpForwarding no
X11Forwarding no
"""

OIDC_JWKS_ES384_POLICY_YAML = """# Plan B [P1.2 / Wave B4] — Fail-Closed OIDC / API Gateway JWKS Policy (RFC 8725 / NSA PP-26-4956)
# Strict asymmetric allowlist-only verification profile for Envoy JWT, Keycloak, Kong, Istio, and OIDC gateways.
# Eliminates algorithm confusion, unauthenticated token bypass, shared-HMAC blast radius (Scenario #8),
# and inline header key-injection (RFC 8725 §3.11). For single-trust-domain internal HMAC, use jwt_es384_hs384_guard.py.
apiVersion: security.socrateai.io/v1alpha1
kind: OidcJwksPolicy
metadata:
  name: enterprise-es384-fail-closed-jwks
spec:
  mode: FAIL_CLOSED_ASYMMETRIC_ALLOWLIST_ONLY
  external_jwks_allowed_algorithms:
    - ES384
    - PS384
  disallow_symmetric_hmac_on_external_jwks: true
  min_rsa_modulus_bits: 3072
  min_ec_curve: P-384
  reject_unlisted_algorithms: true
  reject_header_parameters:
    - crit
    - jwk
    - jku
    - x5u
    - x5c
  token_lifetime:
    require_exp: true
    require_iat: true
    require_iss: true
    require_aud: true
    max_ttl_seconds: 900
    max_clock_skew_seconds: 60
  jwks_transport:
    https_only: true
    min_tls_version: TLSv1.3
    allowed_tls_groups:
      - X25519MLKEM768
      - SecP384r1MLKEM1024
      - secp384r1
    cache_ttl_seconds: 300
    max_keys_per_jwks: 16
"""

# ---------------------------------------------------------------------------
# Workstream B5 [P1 / Wave B5 / REX-003]: Bitcoin BIP-360 P2MR & Safe Custody
# ---------------------------------------------------------------------------

BTC_BIP360_P2MR_READINESS_CHECKLIST_YAML = """# Plan B [P1.3 / Wave B5 / REX-003] — Bitcoin Zero-Hardfork Custody & BIP-360 P2MR Readiness Checklist
# Addresses arXiv:2603.28846 (PEER_REVIEWED: <500k physical qubits in minutes for exposed public keys)
# WITHOUT requiring a Bitcoin L1 hardfork. Operates strictly offline; zero private keys stored here.
apiVersion: custody.socrateai.io/v1alpha1
kind: BitcoinCustodyHardeningPolicy
metadata:
  name: enterprise-btc-zero-hardfork-bip360-readiness
spec:
  epistemic_basis:
    quantum_model: PEER_REVIEWED (arXiv:2603.28846)
    policy_tracking: OFFICIAL_POLICY (BIP-360 P2MR / FIPS 186-5 Hedged ECDSA)
  immediate_day1_controls:
    forbid_address_reuse: true
    sweep_p2pk_outputs_immediately: true
    sweep_p2tr_cold_storage_to_hash_hidden: true
    allowed_cold_storage_scripts:
      - P2WPKH
      - P2WSH
      - P2MR
    require_full_utxo_sweep_to_fresh_change: true
  hardware_signer_requirements:
    airgapped_psbt_verification: true
    hedged_ecdsa_rfc6979_plus_csprng: true
    post_sign_self_verify: true
    constant_time_scalar_ladder: true
    min_multisig_threshold: 2
    min_multisig_signers: 3
  bip360_p2mr_migration_readiness:
    track_segwit_v2_bech32m_z_prefix: true
    require_no_keypath_spend_for_long_term_cold: true
    dry_run_audit_command: "python3 -m socrate_crypto.cli audit-custody --manifest custody_manifest.json"
"""

SAFE_MULTISIG_COMMIT_REVEAL_POLICY_JSON = """{
  "policy_id": "socrate-planb-b5-safe-commit-reveal-v2.4",
  "scope": "Ethereum Cold Treasury & Multisig Zero-Hardfork Hardening (Wave B5 / REX-003)",
  "epistemic_basis": "PEER_REVIEWED (arXiv:2603.28846) + OFFICIAL_POLICY (EIP-7702 risk analysis)",
  "allowed_vault_account_types": [
    "SAFE_COMMIT_REVEAL",
    "ERC4337_COMMIT_REVEAL"
  ],
  "forbid_eip7702_delegated_eoa_for_cold_storage": true,
  "eip7702_rationale": "An EIP-7702 delegated EOA permanently retains its underlying EOA master key (exposed via type-0x04 authorization) and can re-delegate away from commit-reveal code.",
  "commit_reveal_guardrails": {
    "commit_reveal_enabled": true,
    "min_guardian_threshold": 2,
    "min_reveal_delay_seconds": 3600,
    "single_use_guardian_pause_token": true,
    "min_cancel_guardians": 2,
    "require_m_of_n_guardian_key_rotation": true
  },
  "spend_path_protections": {
    "private_mempool_bundle_required_for_eoa_sweep": true,
    "forbid_eoa_address_reuse": true,
    "require_non_zero_20byte_hex_addresses": true,
    "reference_vault_contract": "patches/wave2/p1_secp256k1_custody/CommitRevealCustodyVault.sol"
  }
}
"""

SECP256K1_CUSTODY_SWEEP_DRYRUN_SH = """#!/usr/bin/env bash
set -euo pipefail
# Plan B [P1.3 / Wave B5 / REX-003] — Offline Read-Only Custody Sweep Planner (DRY-RUN ONLY)
# Never touches private keys, never connects to live blockchain RPCs, and validates manifest paths fail-closed.
# Usage: bash secp256k1_custody_sweep_dryrun.sh --manifest <CUSTODY_MANIFEST.json>

MANIFEST=""

usage() {
  echo "Usage: $0 --manifest <CUSTODY_MANIFEST.json>" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --manifest)
      [[ $# -ge 2 && -n "${2:-}" ]] || usage
      MANIFEST="$2"
      shift 2
      ;;
    *)
      usage
      ;;
  esac
done

if [[ -z "$MANIFEST" || "$MANIFEST" == -* || "$MANIFEST" == *$'\\n'* || "$MANIFEST" == *$'\\r'* ]]; then
  echo "ERROR: --manifest must be a safe non-empty file path (no leading '-' or newlines)" >&2
  exit 2
fi

if [[ -L "$MANIFEST" || ! -f "$MANIFEST" ]]; then
  echo "ERROR: --manifest must be an existing regular non-symlink JSON file: $MANIFEST" >&2
  exit 2
fi

# Defense-in-depth ancestor symlink rejection directly in bash (HIGH-1)
CHK_DIR="$(dirname -- "$MANIFEST")"
while [[ "$CHK_DIR" != "/" && "$CHK_DIR" != "." ]]; do
  if [[ -L "$CHK_DIR" ]]; then
    echo "ERROR: Refusing symlinked ancestor directory in --manifest path: $CHK_DIR" >&2
    exit 2
  fi
  NEXT_DIR="$(dirname -- "$CHK_DIR")"
  [[ "$NEXT_DIR" == "$CHK_DIR" ]] && break
  CHK_DIR="$NEXT_DIR"
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_SRC="$(cd -- "$SCRIPT_DIR/../../.." && pwd)/src"
if ! python3 -c "import socrate_crypto" >/dev/null 2>&1; then
  if [[ -d "$REPO_SRC/socrate_crypto" ]]; then
    export PYTHONPATH="${REPO_SRC}${PYTHONPATH:+:$PYTHONPATH}"
  else
    echo "ERROR: socrate_crypto Python package not found (set PYTHONPATH=src or install package)" >&2
    exit 1
  fi
fi

echo "=== Plan B [Wave B5 / REX-003] Offline Read-Only Custody Audit (Zero RPC / Zero Private Keys) ==="
# Fail closed on ANY non-zero exit code from audit-custody (never swallow rc=1 errors!)
python3 -m socrate_crypto.cli audit-custody --manifest "$MANIFEST"
echo "[DRY-RUN] Review immediate_sweep_queue & readiness_summary above; execute sweeps strictly on air-gapped hardware signers."
"""

# ---------------------------------------------------------------------------
# Workstream B6 [P1]: Operational CBOM Governance, SIEM/CEF/OCSF & Prometheus
# ---------------------------------------------------------------------------

PROMETHEUS_CRYPTOSHIELD_ALERTS_YAML = """# Plan B [Wave B6] — Prometheus / Alertmanager Cryptographic Governance Rules
# Deploy as a Kubernetes PrometheusRule or include in Prometheus `rule_files:`.
# Scrapes metrics exported by `socrate-crypto siem-export --format prometheus` and `runux-crypto-fw /metrics`.

apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  name: socrateai-cryptoshield-governance
  labels:
    app.kubernetes.io/part-of: socrateai-cryptoshield
    socrate.epistemic-tier: OFFICIAL_POLICY
spec:
  groups:
    - name: cryptoshield.cbom.governance
      interval: 60s
      rules:
        - alert: CryptoShieldForbiddenAlgorithmRegression
          expr: socrate_cryptoshield_cbom_assets{status="FORBIDDEN"} > 0
          for: 5m
          labels:
            severity: critical
            workstream: B6
          annotations:
            summary: "Forbidden cryptographic primitive detected in CycloneDX 1.6 CBOM"
            description: "CBOM governance gate detected {{ $value }} FORBIDDEN asset(s). Block release and consult Plan B remediation diffs."
        - alert: CryptoShieldCbomGovernanceGateFailed
          expr: socrate_cryptoshield_governance_gate_pass == 0
          for: 5m
          labels:
            severity: critical
            workstream: B6
          annotations:
            summary: "Fail-closed CycloneDX 1.6 CBOM governance gate is FAIL"
            description: "One or more NSA PP-26-4956 / Chrome 164 Mar 15 2027 / unknown-algorithm policy budgets were violated."
        - alert: CryptoShieldDeprecatedDeadlineBudgetExceeded
          expr: socrate_cryptoshield_cbom_assets{status="DEPRECATED_DEADLINE"} > 0
          for: 15m
          labels:
            severity: warning
            workstream: B6
          annotations:
            summary: "Deprecated deadline-bound cryptographic asset still deployed ahead of Chrome 164 (Mar 15 2027)"
            description: "Migrate remaining DEPRECATED_DEADLINE assets to secp384r1 interim or RFC 10024 / CNSA 2.0 targets."
        - alert: CryptoShieldPqcReadinessBelowFloor
          expr: socrate_cryptoshield_pqc_readiness_ratio < 0.80
          for: 30m
          labels:
            severity: warning
            workstream: B6
          annotations:
            summary: "Fleet PQC/Interim cryptographic readiness ratio dropped below 80%"
            description: "Current readiness ratio is {{ $value }}. Review `socrate-crypto industry-plan` dry-run remediation backlog."
"""

SPLUNK_SENTINEL_CRYPTOSHIELD_CEF_RULES_YAML = """# Plan B [Wave B6] — Splunk SPL & Microsoft Sentinel KQL SIEM Correlation Rules
# Consumes zero-PII CEF v0 or OCSF v1.1 (`class_uid=2001`) events emitted by `socrate-crypto siem-export`.

schema_version: "1.0.0"
epistemic_tag: "OFFICIAL_POLICY / OPERATIONAL_GOVERNANCE"
supported_formats:
  - "CEF:0 (ArcSight / Splunk / QRadar / Sentinel)"
  - "OCSF v1.1 Security Finding (class_uid=2001, category_uid=2)"
correlation_rules:
  - id: "SOCRATE-SIEM-001"
    title: "Critical Secret Leakage or Forbidden Primitive in CI/CD or Config"
    severity: "CRITICAL"
    splunk_spl: 'index=security sourcetype=cef deviceVendor="SocrateAI" deviceProduct="CryptoShield" severity>=8 | stats count values(filePath) by signatureId, cs1 | where count > 0'
    sentinel_kql: 'CommonSecurityLog | where DeviceVendor == "SocrateAI" and DeviceProduct == "CryptoShield" and toint(LogSeverity) >= 8 | summarize Alerts=count(), Files=make_set(FilePath, 20) by DeviceEventClassID, DeviceCustomString1'
    response_playbook: "Block deployment pipeline fail-closed; rotate leaked credentials immediately if rule is sec-*."
  - id: "SOCRATE-SIEM-002"
    title: "Data-Tier or Runtime TLS Verification Bypass Spike"
    severity: "HIGH"
    splunk_spl: 'index=security sourcetype=cef deviceVendor="SocrateAI" deviceProduct="CryptoShield" (signatureId="data-tier-tls-or-auth-weak" OR signatureId="oss-runtime-tls-weak") | stats count by filePath, cs2'
    sentinel_kql: 'CommonSecurityLog | where DeviceVendor == "SocrateAI" and DeviceProduct == "CryptoShield" and DeviceEventClassID in ("data-tier-tls-or-auth-weak", "oss-runtime-tls-weak") | summarize Count=count() by FilePath, DeviceEventClassID'
    response_playbook: "Apply Plan B Workstream B1 dry-run diffs (`socrate-crypto industry-plan --dir <repo>`)."
  - id: "SOCRATE-SIEM-003"
    title: "OCSF Security Finding High/Critical Cryptographic Policy Drift"
    severity: "HIGH"
    ocsf_filter: 'class_uid == 2001 and severity_id >= 4 and metadata.product.name == "SocrateAI CryptoShield"'
    response_playbook: "Open remediation ticket and verify CycloneDX 1.6 CBOM gate before next release."
"""

CBOM_GOVERNANCE_POLICY_JSON = """{
  "schema_version": "1.0.0",
  "policy_id": "socrateai-planb-wave-b6-cbom-governance",
  "epistemic_tag": "OFFICIAL_POLICY / OPERATIONAL_GOVERNANCE",
  "standards_aligned": [
    "CycloneDX 1.6 CBOM",
    "NSA PP-26-4956 (Dec 2, 2026)",
    "NSA CNSA 2.0",
    "NIST IR 8547 ipd (Nov 2024; accelerated review Dec 3, 2026)",
    "Google Chrome 164 CA Policy (Mar 15, 2027)",
    "IETF RFC 8446 / RFC 8784 / RFC 10024"
  ],
  "fail_closed_budgets": {
    "max_forbidden": 0,
    "max_deprecated_deadline": 0,
    "min_pqc_or_interim_ratio": 0.9,
    "allow_unknown": false,
    "allow_empty": false
  },
  "siem_export_defaults": {
    "formats": ["cef", "ocsf", "prometheus"],
    "zero_pii_sanitization": true,
    "refuse_symlinks": true,
    "max_cbom_bytes": 4194304
  }
}
"""

FLEET_CBOM_GOVERNANCE_GATE_SH = r"""#!/usr/bin/env bash
# Plan B [Wave B6] — Hardened Fail-Closed CI/CD CBOM Governance & SIEM Export Wrapper
# Strictly read-only on target repository; writes CBOM, governance attestation, CEF, OCSF & Prometheus outputs
# into `--out-dir` (refusing symlinks, trailing-slash symlink bypasses, and leading-hyphen paths fail-closed).
set -euo pipefail

TARGET_DIR=""
OUT_DIR=""
MAX_FORBIDDEN="0"
MAX_DEPRECATED="0"
MAX_AT_RISK_HNDL=""
MIN_READINESS="0.0"

usage() {
  echo "Usage: $0 --dir <repo-dir> --out-dir <artifacts-dir> [--max-forbidden 0] [--max-deprecated 0] [--max-at-risk-hndl N] [--min-readiness 0.0]" >&2
  exit 2
}

strip_trailing_slashes() {
  local s="$1"
  while [[ "$s" == */ && "$s" != "/" ]]; do
    s="${s%/}"
  done
  printf '%s' "$s"
}

check_no_symlinks() {
  local p="$1"
  if [[ -z "$p" || "$p" == -* || "$p" == *$'\n'* || "$p" == *$'\r'* ]]; then
    echo "ERROR: Invalid or leading-hyphen path rejected fail-closed." >&2
    exit 2
  fi
  local probe
  probe="$(strip_trailing_slashes "$p")"
  while true; do
    probe="$(strip_trailing_slashes "$probe")"
    if [[ -L "$probe" ]]; then
      echo "ERROR: Refusing symlink or symlinked ancestor directory: $probe" >&2
      exit 2
    fi
    local parent
    parent="$(dirname -- "$probe")"
    if [[ "$parent" == "$probe" ]]; then
      break
    fi
    probe="$parent"
  done
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir)
      [[ $# -ge 2 ]] || usage
      TARGET_DIR="$2"
      shift 2
      ;;
    --out-dir)
      [[ $# -ge 2 ]] || usage
      OUT_DIR="$2"
      shift 2
      ;;
    --max-forbidden)
      [[ $# -ge 2 ]] || usage
      MAX_FORBIDDEN="$2"
      shift 2
      ;;
    --max-deprecated)
      [[ $# -ge 2 ]] || usage
      MAX_DEPRECATED="$2"
      shift 2
      ;;
    --max-at-risk-hndl)
      [[ $# -ge 2 ]] || usage
      MAX_AT_RISK_HNDL="$2"
      shift 2
      ;;
    --min-readiness)
      [[ $# -ge 2 ]] || usage
      MIN_READINESS="$2"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      usage
      ;;
  esac
done

[[ -n "$TARGET_DIR" && -n "$OUT_DIR" ]] || usage
if [[ ! "$MAX_FORBIDDEN" =~ ^[0-9]+$ ]]; then
  echo "ERROR: --max-forbidden must be a non-negative integer" >&2
  exit 2
fi
if [[ ! "$MAX_DEPRECATED" =~ ^[0-9]+$ ]]; then
  echo "ERROR: --max-deprecated must be a non-negative integer" >&2
  exit 2
fi
if [[ -n "$MAX_AT_RISK_HNDL" && ! "$MAX_AT_RISK_HNDL" =~ ^[0-9]+$ ]]; then
  echo "ERROR: --max-at-risk-hndl must be a non-negative integer" >&2
  exit 2
fi
if [[ ! "$MIN_READINESS" =~ ^(0(\.[0-9]+)?|1(\.0+)?)$ ]]; then
  echo "ERROR: --min-readiness must be a decimal ratio in [0.0, 1.0]" >&2
  exit 2
fi

check_no_symlinks "$TARGET_DIR"
check_no_symlinks "$OUT_DIR"
TARGET_DIR="$(strip_trailing_slashes "$TARGET_DIR")"
OUT_DIR="$(strip_trailing_slashes "$OUT_DIR")"

if [[ ! -d "$TARGET_DIR" ]]; then
  echo "ERROR: Target directory does not exist: $TARGET_DIR" >&2
  exit 2
fi

# Verify socrate_crypto package availability fail-closed (exit 2, never masquerade as rc=1 policy failure)
if ! python3 -c "import socrate_crypto" >/dev/null 2>&1; then
  SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
  REPO_SRC="$(cd -- "${SCRIPT_DIR}/../../.." 2>/dev/null && pwd)/src"
  if [[ -d "${REPO_SRC}/socrate_crypto" ]]; then
    check_no_symlinks "$REPO_SRC"
    export PYTHONPATH="${REPO_SRC}${PYTHONPATH:+:$PYTHONPATH}"
  fi
  if ! python3 -c "import socrate_crypto" >/dev/null 2>&1; then
    echo "ERROR: socrate_crypto Python package not importable (set PYTHONPATH=src or install package)" >&2
    exit 2
  fi
fi

if [[ -e "$OUT_DIR" && ! -d "$OUT_DIR" ]]; then
  echo "ERROR: --out-dir exists and is not a directory: $OUT_DIR" >&2
  exit 2
fi
mkdir -p -- "$OUT_DIR"
check_no_symlinks "$OUT_DIR"

CBOM_PATH="${OUT_DIR}/cbom_cyclonedx16.json"
GATE_PATH="${OUT_DIR}/cbom_governance_attestation.json"
CEF_PATH="${OUT_DIR}/cryptoshield_alerts.cef"
OCSF_PATH="${OUT_DIR}/cryptoshield_findings.ocsf.jsonl"
PROM_PATH="${OUT_DIR}/cryptoshield_metrics.prom"

check_no_symlinks "$CBOM_PATH"
check_no_symlinks "$GATE_PATH"
check_no_symlinks "$CEF_PATH"
check_no_symlinks "$OCSF_PATH"
check_no_symlinks "$PROM_PATH"

python3 -m socrate_crypto.cli cbom --dir "$TARGET_DIR" --out "$CBOM_PATH"
python3 -m socrate_crypto.cli siem-export --dir "$TARGET_DIR" --format cef --out "$CEF_PATH"
python3 -m socrate_crypto.cli siem-export --dir "$TARGET_DIR" --format ocsf --out "$OCSF_PATH"

BUDGET_ARGS=(
  --max-forbidden "$MAX_FORBIDDEN"
  --max-deprecated "$MAX_DEPRECATED"
  --min-readiness "$MIN_READINESS"
)
if [[ -n "$MAX_AT_RISK_HNDL" ]]; then
  BUDGET_ARGS+=(--max-at-risk-hndl "$MAX_AT_RISK_HNDL")
fi

rm -f -- "$GATE_PATH"
set +e
python3 -m socrate_crypto.cli siem-export \
  --cbom "$CBOM_PATH" \
  --gate \
  "${BUDGET_ARGS[@]}" \
  --out "$GATE_PATH"
GATE_RC=$?
set -e

if [[ "$GATE_RC" -ge 2 ]]; then
  echo "ERROR: Wave B6 CBOM Governance Gate operational error (rc=${GATE_RC}); aborting fail-closed." >&2
  exit "$GATE_RC"
fi

python3 -m socrate_crypto.cli siem-export \
  --dir "$TARGET_DIR" \
  --cbom "$CBOM_PATH" \
  --format prometheus \
  "${BUDGET_ARGS[@]}" \
  --out "$PROM_PATH"

if [[ "$GATE_RC" -ne 0 ]]; then
  echo "FAIL-CLOSED: Wave B6 CBOM Governance Gate exited with rc=${GATE_RC} (see ${GATE_PATH})" >&2
  exit "$GATE_RC"
fi
echo "PASS: Wave B6 CBOM Governance Gate & SIEM/Prometheus export completed -> ${OUT_DIR}"
"""

# ---------------------------------------------------------------------------
# Plan B Wave B3.2 — Enterprise VPN, Service Mesh mTLS & Cloud VPN PQ/PPK
# ---------------------------------------------------------------------------

OPENVPN_TLS13_P384_TLS_CRYPT_V2_CONF = """# Plan B [P1.1 / Wave B3.2] — OpenVPN 2.6+ TLS 1.3 + P-384 + tls-crypt-v2 (256-bit Symmetric Control-Channel PQ Wrap)
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2, NIST IR 8547, OpenVPN 2.6+ AEAD & tls-crypt-v2).
# Eliminates BF-CBC/AES-CBC/SHA1/TLS 1.2/P-256 and wraps the entire TLS control channel in a 256-bit
# symmetric pre-shared key (`tls-crypt-v2`) for immediate HNDL & DoS protection at ~0% CPU overhead.
#
# Generate server & per-client tls-crypt-v2 keys (store mode 0600, never commit):
#   openvpn --genkey tls-crypt-v2-server /etc/openvpn/server/tls-crypt-v2-server.key
#   openvpn --tls-crypt-v2 /etc/openvpn/server/tls-crypt-v2-server.key --genkey tls-crypt-v2-client client01.key

port 1194
proto udp4
dev tun
topology subnet
server 10.68.0.0 255.255.255.0

# Enforce TLS 1.3 control channel with P-384 (upgrade to `X25519MLKEM768:secp384r1` on OpenSSL 3.5+ builds)
tls-server
tls-version-min 1.3
tls-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
tls-groups secp384r1
dh none

# AEAD-only 256-bit data channel with strict nonce-rotation ceiling (reneg-sec + reneg-bytes)
data-ciphers AES-256-GCM:CHACHA20-POLY1305
data-ciphers-fallback AES-256-GCM
auth SHA384
reneg-sec 3600
reneg-bytes 268435456

# 256-bit symmetric quantum-resistant control-channel encryption & metadata hiding
tls-crypt-v2 /etc/openvpn/server/tls-crypt-v2-server.key

# P-384 PKI + strict client certificate & CRL enforcement (Chrome 164 / NSA PP-26-4956 aligned)
ca /etc/openvpn/pki/p384-ca.crt
cert /etc/openvpn/pki/p384-server.crt
key /etc/openvpn/pki/p384-server.key
crl-verify /etc/openvpn/pki/crl.pem
remote-cert-tls client
verify-client-cert require

# Least-privilege runtime hardening
persist-key
persist-tun
keepalive 10 60
user nobody
group nogroup
verb 3
"""

WIREGUARD_HARDENED_PSK_CONF = """# Plan B [P1.1 / Wave B3.2] — Hardened WireGuard Interface & Mandatory 256-bit PresharedKey Template
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956, WireGuard Noise_IKpsk2 symmetric quantum floor).
# Standalone WireGuard (X25519 without PresharedKey) is exposed to Harvest-Now-Decrypt-Later (HNDL).
# Adding a unique 256-bit `PresharedKey` per `[Peer]` establishes an immediate 256-bit symmetric PQ floor
# at ~0% CPU. Pair with `rosenpass_wireguard_hybrid.toml` (continuous PQ rekey) or `wireguard_psk_rotator.sh`.
#
# Deployment hardening:
#   umask 077 && chmod 0600 /etc/wireguard/wg0.conf
#   Never commit real PrivateKey or PresharedKey values to Git; inject from KMS/Vault or Rosenpass.

[Interface]
Address = 10.66.0.1/24
ListenPort = 51820
MTU = 1380
SaveConfig = false
PrivateKey = <INJECT_FROM_KMS_OR_WG_GENKEY_MODE_0600>

[Peer]
# Peer: prod-gateway-01 (PresharedKey MANDATORY for Noise_IKpsk2 HNDL protection)
PublicKey = <PEER_CURVE25519_PUBKEY_BASE64>
PresharedKey = <INJECT_256BIT_PSK_FROM_ROSENPASS_OR_WG_GENPSK>
AllowedIPs = 10.66.0.2/32
Endpoint = vpn-peer.example.internal:51820
PersistentKeepalive = 25
"""

ISTIO_CILIUM_MESH_MTLS_P384_YAML = """# Plan B [P1.1 / Wave B3.2] — Kubernetes Service Mesh Strict mTLS (Istio 1.24+) & Cilium Transparent Encryption
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956, NIST SP 800-204A, RFC 10024 X25519MLKEM768 hybrid KEX).
# Docs 1-3 apply to Istio (`kubectl apply` / `istioctl install`); Doc 4 is the Cilium Helm values overlay
# (`helm upgrade cilium cilium/cilium -f cilium-values.yaml`) enforcing strict fail-closed node/pod encryption.
---
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: STRICT
---
apiVersion: networking.istio.io/v1
kind: DestinationRule
metadata:
  name: default-mesh-mtls-strict
  namespace: istio-system
spec:
  host: "*.local"
  trafficPolicy:
    tls:
      mode: ISTIO_MUTUAL
---
apiVersion: install.istio.io/v1alpha1
kind: IstioOperator
metadata:
  name: socrate-planb-p384-hybrid-mesh
  namespace: istio-system
spec:
  meshConfig:
    meshMTLS:
      minProtocolVersion: TLSV1_3
    tlsDefaults:
      minProtocolVersion: TLSV1_3
      ecdhCurves:
        - X25519MLKEM768
        - P-384
      # NOTE (Envoy / BoringSSL): Do NOT set `cipherSuites` for TLS 1.3; BoringSSL's
      # SSL_CTX_set_strict_cipher_list() only accepts TLS 1.2 names and hardcodes TLS 1.3 AEAD suites.
---
# Cilium Helm values overlay (apply via `helm upgrade --values` for L3/L4 eBPF transparent cluster encryption)
encryption:
  enabled: true
  type: wireguard
  nodeEncryption: true
  strictMode:
    enabled: true
    cidr: "10.244.0.0/16"
    allowRemoteNodeIdentities: true
"""

AWS_SITE_TO_SITE_VPN_IKEV2_P384_TF = """# Plan B [P1.1 / Wave B3.2] — AWS Site-to-Site VPN Hardened IKEv2 + ECP-384/521 + AES-256-GCM-16 (Terraform)
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2, CNSA 2.0 IKEv2 AEAD & DH Group 20/21).
# Eliminates AWS defaults that silently negotiate IKEv1, DH Group 2 (1024-bit MODP), AES128-CBC, and SHA1.
# NOTE: AWS managed Site-to-Site VPN does not yet expose native RFC 8784 PPK; for full CNSA 2.0 HNDL defense,
# layer StrongSwan RFC 8784 PPK (`strongswan_rfc8784_ppk_swanctl.conf`) or WireGuard+Rosenpass inside the VPC.

variable "vpn_gateway_id" {
  type        = string
  description = "Target AWS Virtual Private Gateway ID (vgw-...; for Transit Gateway replace vpn_gateway_id with transit_gateway_id)"
}

variable "customer_gateway_id" {
  type        = string
  description = "Target AWS Customer Gateway ID"
}

variable "tunnel1_preshared_key" {
  type        = string
  sensitive   = true
  description = "High-entropy Tunnel 1 IKEv2 PSK injected from AWS Secrets Manager / KMS (never hardcode)"
  validation {
    condition     = length(var.tunnel1_preshared_key) >= 32 && length(var.tunnel1_preshared_key) <= 64 && !startswith(var.tunnel1_preshared_key, "0") && can(regex("^[A-Za-z0-9_.]+$", var.tunnel1_preshared_key))
    error_message = "Tunnel 1 PSK must be 32-64 chars matching AWS VPN charset [A-Za-z0-9_.] and must not start with 0."
  }
}

variable "tunnel2_preshared_key" {
  type        = string
  sensitive   = true
  description = "Distinct high-entropy Tunnel 2 IKEv2 PSK injected from AWS Secrets Manager / KMS"
  validation {
    condition     = length(var.tunnel2_preshared_key) >= 32 && length(var.tunnel2_preshared_key) <= 64 && !startswith(var.tunnel2_preshared_key, "0") && can(regex("^[A-Za-z0-9_.]+$", var.tunnel2_preshared_key))
    error_message = "Tunnel 2 PSK must be 32-64 chars matching AWS VPN charset [A-Za-z0-9_.] and must not start with 0."
  }
}

resource "aws_vpn_connection" "socrate_planb_ikev2_p384" {
  vpn_gateway_id      = var.vpn_gateway_id
  customer_gateway_id = var.customer_gateway_id
  type                = "ipsec.1"
  static_routes_only  = false

  # Tunnel 1: Strict IKEv2 + ECP-384/521 (DH 20/21) + AES-256-GCM-16 + SHA2-384/512
  tunnel1_preshared_key                = var.tunnel1_preshared_key
  tunnel1_ike_versions                 = ["ikev2"]
  tunnel1_phase1_dh_group_numbers      = [20, 21]
  tunnel1_phase2_dh_group_numbers      = [20, 21]
  tunnel1_phase1_encryption_algorithms = ["AES256-GCM-16"]
  tunnel1_phase2_encryption_algorithms = ["AES256-GCM-16"]
  tunnel1_phase1_integrity_algorithms  = ["SHA2-384", "SHA2-512"]
  tunnel1_phase2_integrity_algorithms  = ["SHA2-384", "SHA2-512"]
  tunnel1_phase1_lifetime_seconds      = 14400
  tunnel1_phase2_lifetime_seconds      = 3600
  tunnel1_rekey_margin_time_seconds    = 540
  tunnel1_dpd_timeout_action           = "restart"
  tunnel1_startup_action               = "start"

  # Tunnel 2: Symmetric HA hardening (zero IKEv1/Group 2/CBC fallback on secondary tunnel)
  tunnel2_preshared_key                = var.tunnel2_preshared_key
  tunnel2_ike_versions                 = ["ikev2"]
  tunnel2_phase1_dh_group_numbers      = [20, 21]
  tunnel2_phase2_dh_group_numbers      = [20, 21]
  tunnel2_phase1_encryption_algorithms = ["AES256-GCM-16"]
  tunnel2_phase2_encryption_algorithms = ["AES256-GCM-16"]
  tunnel2_phase1_integrity_algorithms  = ["SHA2-384", "SHA2-512"]
  tunnel2_phase2_integrity_algorithms  = ["SHA2-384", "SHA2-512"]
  tunnel2_phase1_lifetime_seconds      = 14400
  tunnel2_phase2_lifetime_seconds      = 3600
  tunnel2_rekey_margin_time_seconds    = 540
  tunnel2_dpd_timeout_action           = "restart"
  tunnel2_startup_action               = "start"

  lifecycle {
    precondition {
      condition     = var.tunnel1_preshared_key != var.tunnel2_preshared_key
      error_message = "Tunnel 1 and Tunnel 2 PSKs must be cryptographically distinct."
    }
  }
}
"""

# ---------------------------------------------------------------------------
# Plan B Wave B3.3 — Multi-Cloud HA VPN (GCP/Azure), Linkerd P-384 mTLS & Tailscale/Headscale ZTNA
# ---------------------------------------------------------------------------

GCP_HA_VPN_IKEV2_P384_TF = """# Plan B [P1.1 / Wave B3.3] — Google Cloud HA VPN Hardened Dual-Tunnel IKEv2 Policy (Terraform)
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2, CNSA 2.0 interim ECP-384 + AES-256-GCM-16).
# Enforces `ike_version = 2` on both HA VPN interfaces (0 and 1), distinct >=32-char sensitive shared secrets
# (never hardcoded in HCL), and BGP dynamic routing.
# NOTE: GCP Cloud VPN negotiates the strongest mutually offered IKEv2 proposal; configure the peer VPN gateway
# (StrongSwan / Libreswan / AWS / Azure) strictly to `aes256gcm16-prfsha384-ecp384` (+ RFC 8784 PPK where supported).

variable "project_id" {
  type = string
}

variable "region" {
  type    = string
  default = "us-central1"
}

variable "network_self_link" {
  type = string
}

variable "peer_interface_0_ip" {
  type = string
}

variable "peer_interface_1_ip" {
  type = string
}

variable "peer_bgp_asn" {
  type    = number
  default = 65002
}

variable "tunnel0_shared_secret" {
  type      = string
  sensitive = true
  validation {
    condition     = length(var.tunnel0_shared_secret) >= 32
    error_message = "tunnel0_shared_secret must be at least 32 high-entropy characters."
  }
}

variable "tunnel1_shared_secret" {
  type      = string
  sensitive = true
  validation {
    condition     = length(var.tunnel1_shared_secret) >= 32
    error_message = "tunnel1_shared_secret must be at least 32 high-entropy characters."
  }
}

resource "google_compute_ha_vpn_gateway" "p384_ha_gw" {
  name    = "socrate-planb-ha-vpn-gw"
  project = var.project_id
  region  = var.region
  network = var.network_self_link
}

resource "google_compute_external_vpn_gateway" "peer_gw" {
  name            = "socrate-planb-peer-gw"
  project         = var.project_id
  redundancy_type = "TWO_IPS_REDUNDANCY"

  interface {
    id         = 0
    ip_address = var.peer_interface_0_ip
  }

  interface {
    id         = 1
    ip_address = var.peer_interface_1_ip
  }
}

resource "google_compute_router" "ha_vpn_router" {
  name    = "socrate-planb-vpn-router"
  project = var.project_id
  region  = var.region
  network = var.network_self_link

  bgp {
    asn = 65001
  }
}

resource "google_compute_vpn_tunnel" "tunnel_0" {
  name                            = "socrate-planb-ha-tunnel-0"
  project                         = var.project_id
  region                          = var.region
  vpn_gateway                     = google_compute_ha_vpn_gateway.p384_ha_gw.id
  peer_external_gateway           = google_compute_external_vpn_gateway.peer_gw.id
  peer_external_gateway_interface = 0
  vpn_gateway_interface           = 0
  router                          = google_compute_router.ha_vpn_router.id
  ike_version                     = 2
  shared_secret                   = var.tunnel0_shared_secret

  lifecycle {
    precondition {
      condition     = var.tunnel0_shared_secret != var.tunnel1_shared_secret
      error_message = "Tunnel 0 and Tunnel 1 shared secrets must be cryptographically distinct."
    }
  }
}

resource "google_compute_vpn_tunnel" "tunnel_1" {
  name                            = "socrate-planb-ha-tunnel-1"
  project                         = var.project_id
  region                          = var.region
  vpn_gateway                     = google_compute_ha_vpn_gateway.p384_ha_gw.id
  peer_external_gateway           = google_compute_external_vpn_gateway.peer_gw.id
  peer_external_gateway_interface = 1
  vpn_gateway_interface           = 1
  router                          = google_compute_router.ha_vpn_router.id
  ike_version                     = 2
  shared_secret                   = var.tunnel1_shared_secret
}

resource "google_compute_router_interface" "if_tunnel_0" {
  name       = "if-socrate-ha-tunnel-0"
  project    = var.project_id
  region     = var.region
  router     = google_compute_router.ha_vpn_router.name
  ip_range   = "169.254.1.1/30"
  vpn_tunnel = google_compute_vpn_tunnel.tunnel_0.name
}

resource "google_compute_router_peer" "peer_tunnel_0" {
  name                      = "peer-socrate-ha-tunnel-0"
  project                   = var.project_id
  region                    = var.region
  router                    = google_compute_router.ha_vpn_router.name
  peer_ip_address           = "169.254.1.2"
  peer_asn                  = var.peer_bgp_asn
  advertised_route_priority = 100
  interface                 = google_compute_router_interface.if_tunnel_0.name
}

resource "google_compute_router_interface" "if_tunnel_1" {
  name       = "if-socrate-ha-tunnel-1"
  project    = var.project_id
  region     = var.region
  router     = google_compute_router.ha_vpn_router.name
  ip_range   = "169.254.2.1/30"
  vpn_tunnel = google_compute_vpn_tunnel.tunnel_1.name
}

resource "google_compute_router_peer" "peer_tunnel_1" {
  name                      = "peer-socrate-ha-tunnel-1"
  project                   = var.project_id
  region                    = var.region
  router                    = google_compute_router.ha_vpn_router.name
  peer_ip_address           = "169.254.2.2"
  peer_asn                  = var.peer_bgp_asn
  advertised_route_priority = 100
  interface                 = google_compute_router_interface.if_tunnel_1.name
}
"""

AZURE_VPN_GATEWAY_IKEV2_P384_TF = """# Plan B [P1.1 / Wave B3.3] — Azure VPN Gateway Hardened IKEv2 Custom IPsec Policy (Terraform AzureRM)
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2, CNSA 2.0 interim ECP384 + GCMAES256, Microsoft Learn IPsec rules).
# Enforces `connection_protocol = "IKEv2"` and explicit `ipsec_policy` (avoiding Azure weak default proposals):
#   - Phase 1 IKEv2: `dh_group = "ECP384"`, `ike_encryption = "GCMAES256"`, `ike_integrity = "SHA384"`
#   - Phase 2 IPsec: `ipsec_encryption = "GCMAES256"`, `ipsec_integrity = "GCMAES256"` (Azure GCM symmetry rule), `pfs_group = "ECP384"`
#   - Sensitive >=32-char `shared_key` injected via variable/Key Vault (never hardcoded in HCL).

variable "resource_group_name" {
  type = string
}

variable "location" {
  type    = string
  default = "eastus2"
}

variable "virtual_network_gateway_id" {
  type = string
}

variable "local_network_gateway_id" {
  type = string
}

variable "vpn_shared_key" {
  type      = string
  sensitive = true
  validation {
    condition     = length(var.vpn_shared_key) >= 32
    error_message = "vpn_shared_key must be at least 32 high-entropy characters."
  }
}

resource "azurerm_virtual_network_gateway_connection" "ikev2_p384_conn" {
  name                               = "socrate-planb-ikev2-p384-conn"
  location                           = var.location
  resource_group_name                = var.resource_group_name
  type                               = "IPsec"
  connection_protocol                = "IKEv2"
  virtual_network_gateway_id         = var.virtual_network_gateway_id
  local_network_gateway_id           = var.local_network_gateway_id
  shared_key                         = var.vpn_shared_key
  dpd_timeout_seconds                = 45
  use_policy_based_traffic_selectors = false

  ipsec_policy {
    dh_group         = "ECP384"
    ike_encryption   = "GCMAES256"
    ike_integrity    = "SHA384"
    ipsec_encryption = "GCMAES256"
    ipsec_integrity  = "GCMAES256"
    pfs_group        = "ECP384"
    sa_lifetime      = 14400
    sa_datasize      = 102400000
  }
}
"""

LINKERD_MTLS_P384_POLICY_YAML = """# Plan B [P1.1 / Wave B3.3] — CNCF Linkerd 2.16+ Strict mTLS (P-384 Trust Anchor) & Zero-Trust Policy Bundle
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2 P-384 identity CA, NIST SP 800-204A, Linkerd policy.linkerd.io).
# Enforces default-deny inbound policy, P-384 cert-manager identity issuer rotation (24h/48h),
# explicit `Server` (v1beta3) + pinned SPIFFE `MeshTLSAuthentication` + `AuthorizationPolicy` (v1alpha1).
---
apiVersion: v1
kind: Namespace
metadata:
  name: prod-payments
  annotations:
    linkerd.io/inject: enabled
    config.linkerd.io/default-inbound-policy: deny
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: linkerd-identity-issuer
  namespace: linkerd
spec:
  secretName: linkerd-identity-issuer
  duration: 48h
  renewBefore: 24h
  issuerRef:
    name: linkerd-trust-anchor-p384
    kind: ClusterIssuer
  commonName: identity.linkerd.cluster.local
  dnsNames:
    - identity.linkerd.cluster.local
  isCA: true
  privateKey:
    algorithm: ECDSA
    size: 384
    rotationPolicy: Always
  usages:
    - cert sign
    - crl sign
    - server auth
    - client auth
---
apiVersion: policy.linkerd.io/v1beta3
kind: Server
metadata:
  name: payments-api-grpc
  namespace: prod-payments
spec:
  podSelector:
    matchLabels:
      app: payments-api
  port: 8443
  proxyProtocol: HTTP/2
---
apiVersion: policy.linkerd.io/v1alpha1
kind: MeshTLSAuthentication
metadata:
  name: payments-frontend-mtls
  namespace: prod-payments
spec:
  identities:
    - "frontend-api.prod-frontend.serviceaccount.identity.linkerd.cluster.local"
---
apiVersion: policy.linkerd.io/v1alpha1
kind: AuthorizationPolicy
metadata:
  name: payments-api-strict-mtls
  namespace: prod-payments
spec:
  targetRef:
    group: policy.linkerd.io
    kind: Server
    name: payments-api-grpc
  requiredAuthenticationRefs:
    - group: policy.linkerd.io
      kind: MeshTLSAuthentication
      name: payments-frontend-mtls
"""

TAILSCALE_HEADSCALE_ZTNA_ACL_JSON = """{
  "groups": {
    "group:ops": ["alice@example.org"],
    "group:sre": ["bob@example.org"]
  },
  "tagOwners": {
    "tag:prod-app": ["group:sre"],
    "tag:prod-db": ["group:sre"],
    "tag:bastion": ["group:ops"]
  },
  "postures": {
    "posture:managedLinux": [
      "node:os == 'linux'",
      "node:tsVersion >= '1.78.0'"
    ]
  },
  "defaultSrcPosture": [
    "posture:managedLinux"
  ],
  "acls": [
    {
      "action": "accept",
      "src": ["tag:prod-app"],
      "proto": "tcp",
      "dst": ["tag:prod-db:5432"]
    },
    {
      "action": "accept",
      "src": ["group:sre"],
      "proto": "tcp",
      "dst": ["tag:bastion:22"]
    }
  ],
  "ssh": [
    {
      "action": "check",
      "checkPeriod": "12h",
      "src": ["group:sre"],
      "dst": ["tag:bastion"],
      "users": ["autogroup:nonroot"]
    }
  ]
}
"""

# ---------------------------------------------------------------------------
# Plan B Wave B4.2 — OpenSSH Client PQC, Git SSH P-384 Signing & Supply-Chain Policy
# ---------------------------------------------------------------------------

SSH_CLIENT_PQC_HYBRID_P384_CONF = """# Plan B [P1.2 / Wave B4.2] — OpenSSH 8.5+ (ML-KEM on 9.9+) Client Post-Quantum Hybrid KEX + P-384 Hardening Drop-In
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2, CNSA 2.0, CVE-2023-48795 Terrapin mitigation).
# Deploy to `/etc/ssh/ssh_config.d/00-socrate-planb-pqc.conf` (prefix `00-` for OpenSSH first-match-wins)
# or include at the top of `~/.ssh/config`.
# OpenSSH version gate: an unknown KEX name makes EVERY `ssh` command fail under `Host *`. The active line loads on
# OpenSSH >= 8.5 and negotiates the sntrup761x25519 hybrid. On OpenSSH >= 9.9 (`ssh -V`) use the ML-KEM hybrid first:
#   KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,ecdh-sha2-nistp384
# ed25519 host and user keys stay accepted so existing servers and keys keep working; migrate them to P-384 over time.
# Validate syntax cleanly via `ssh -G -F /etc/ssh/ssh_config.d/00-socrate-planb-pqc.conf example.internal`.

Host *
    KexAlgorithms sntrup761x25519-sha512@openssh.com,ecdh-sha2-nistp384
    Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
    MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
    HostKeyAlgorithms ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp384,ssh-ed25519-cert-v01@openssh.com,ssh-ed25519,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-512
    PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp384,ssh-ed25519-cert-v01@openssh.com,ssh-ed25519,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-512
    CASignatureAlgorithms ecdsa-sha2-nistp384,rsa-sha2-512
    RequiredRSASize 3072
    StrictHostKeyChecking yes
    HashKnownHosts yes
    # Note: OpenSSH disables UpdateHostKeys automatically while HashKnownHosts is yes; set no only if using unhashed known_hosts.
    UpdateHostKeys yes
    ForwardAgent no
    ForwardX11 no
    IdentitiesOnly yes
    VerifyHostKeyDNS no
"""

GIT_SSH_P384_SIGNING_GITCONFIG = """# Plan B [P1.2 / Wave B4.2] — Git SSH P-384 Commit/Tag Signing & Object Integrity Hardening
# Epistemic basis: OFFICIAL_POLICY (SLSA v1.0, NSA PP-26-4956 Action 2 P-384 signing, Git fsckObjects).
# Eliminates unsigned commits and legacy SHA-1/RSA-2048 OpenPGP keys by enforcing SSH P-384 signing
# (`ssh-keygen -t ecdsa -b 384 -C "dev@example.org"` or PKCS#11 hardware token PIV NISTP384 via `ssh-keygen -D`;
# note: OpenSSH FIDO2 `ecdsa-sk` is P-256 only, so use PKCS#11 PIV/HSM for hardware-backed P-384).
# Include via `[include] path = ~/.config/git/socrate_planb_p384.gitconfig` and validate with `git config --list`.

[gpg]
    format = ssh

[gpg "ssh"]
    allowedSignersFile = ~/.config/git/allowed_signers
    revocationFile = ~/.config/git/revoked_signers

[commit]
    gpgSign = true

[tag]
    gpgSign = true

[transfer]
    fsckObjects = true

[fetch]
    fsckObjects = true

[receive]
    fsckObjects = true

[http]
    sslVerify = true

[user]
    # Set to your provisioned P-384 SSH public key or PKCS#11 hardware token key:
    # signingKey = ~/.ssh/id_ecdsa_p384.pub
"""

KYVERNO_COSIGN_DUAL_VERIFY_POLICY_YAML = """# Plan B [P1.2 / Wave B4.2] — Kyverno Fail-Closed Container Image Dual-Signature Admission Policy
# Epistemic basis: OFFICIAL_POLICY (SLSA v1.0, NSA PP-26-4956 P-384 HSM/KMS dual signing, Sigstore Cosign).
# Enforces BOTH (AND semantics across list entries of `attestors`):
#   1. Keyless Sigstore OIDC signature logged in Rekor + Fulcio SCT verified (`ignoreSCT: false`), AND
#   2. Mandatory secondary P-384 KMS/HSM signature (`signatureAlgorithm: sha384`) preventing keyless-only downgrade.
# Replace `ghcr.io/your-org/*`, `subjectRegExp`, and the KMS ARN before applying (`kubectl apply -f`).
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: socrate-planb-cosign-dual-verify-p384
  annotations:
    policies.kyverno.io/title: Require Dual Cosign Signatures (Sigstore OIDC + P-384 KMS)
    policies.kyverno.io/severity: high
spec:
  validationFailureAction: Enforce
  background: false
  webhookTimeoutSeconds: 30
  failurePolicy: Fail
  rules:
    - name: verify-dual-cosign-p384
      match:
        any:
          - resources:
              kinds:
                - Pod
      verifyImages:
        - imageReferences:
            - "ghcr.io/your-org/*"
          mutateDigest: true
          verifyDigest: true
          required: true
          attestors:
            - count: 1
              entries:
                - keyless:
                    issuer: "https://token.actions.githubusercontent.com"
                    subjectRegExp: '^https://github\\.com/your-org/.*'
                    rekor:
                      url: "https://rekor.sigstore.dev"
                    ctlog:
                      ignoreSCT: false
            - count: 1
              entries:
                - keys:
                    kms: "awskms:///arn:aws:kms:us-east-1:111122223333:alias/socrate-p384-release-signer"
                    signatureAlgorithm: "sha384"
                    rekor:
                      url: "https://rekor.sigstore.dev"
"""

GITLAB_CI_COSIGN_P384_DUAL_SIGN_YML = """# Plan B [P1.2 / Wave B4.2] — Fail-Closed GitLab CI Dual-Signing Pipeline (Sigstore OIDC + Mandatory P-384 KMS)
# Epistemic basis: OFFICIAL_POLICY (SLSA v1.0 immutable @sha256 digest pinning, NSA PP-26-4956 P-384 dual signing).
# Replace the pinned Cosign image digest with your org's verified mirror digest (`crane digest cgr.dev/chainguard/cosign:latest-dev`).
stages:
  - build
  - sign_and_verify

cosign_dual_sign_release:
  stage: sign_and_verify
  image:
    # PLACEHOLDER digest: replace via `crane digest cgr.dev/chainguard/cosign:latest-dev` before deploying
    name: cgr.dev/chainguard/cosign@sha256:4f8d2b1c9e7a6d5f3c2b1a0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c # PLACEHOLDER
    entrypoint: [""]
  id_tokens:
    SIGSTORE_ID_TOKEN:
      aud: sigstore
  rules:
    - if: '$CI_COMMIT_TAG =~ /^v[0-9]+\\.[0-9]+\\.[0-9]+/'
  artifacts:
    paths:
      - release.sigstore.bundle
    expire_in: 30 days
  script:
    - set -euo pipefail
    # Fail closed unless target image reference is pinned by immutable @sha256:<64-hex> digest
    - test -n "${IMAGE_DIGEST_REF:-}"
    - printf '%s' "$IMAGE_DIGEST_REF" | grep -Eq '@sha256:[0-9a-f]{64}$'
    # Fail closed unless secondary P-384 KMS/HSM key URI is configured (never silently downgrade to keyless-only)
    - test -n "${COSIGN_KMS_P384_URI:-}"
    # 1. Primary keyless Sigstore OIDC signature recorded in Rekor transparency log
    - cosign sign --yes --bundle release.sigstore.bundle "$IMAGE_DIGEST_REF"
    # 2. Mandatory secondary P-384 HSM/KMS signature
    - cosign sign --yes --key "$COSIGN_KMS_P384_URI" --tlog-upload=true "$IMAGE_DIGEST_REF"
    # 3. Verify BOTH keyless OIDC bundle AND secondary P-384 KMS signature before release promotion
    - cosign verify --bundle release.sigstore.bundle --certificate-oidc-issuer "https://gitlab.com" --certificate-identity-regexp "^https://gitlab\\.com/${CI_PROJECT_PATH}//.*" "$IMAGE_DIGEST_REF"
    - cosign verify --key "$COSIGN_KMS_P384_URI" "$IMAGE_DIGEST_REF"
"""

# ---------------------------------------------------------------------------
# Plan B Wave B5.2 — Institutional secp256k1 Custody: BIP-380 Descriptors & ERC-4337/EIP-7702 Guard
# ---------------------------------------------------------------------------

BTC_WSH_MULTISIG_DESCRIPTOR_POLICY_YAML = """# Plan B [P1.3 / Wave B5.2] — Institutional Bitcoin BIP-380 SegWit Multisig Descriptor & BIP-360 Policy
# Epistemic basis: PEER_REVIEWED (arXiv:2603.28846 <500k qubits for secp256k1) & OFFICIAL_POLICY (BIP-380/383/386/360).
# Enforces hash-hidden native SegWit `wsh(sortedmulti(k,...))` (32-byte SHA-256 script hash) for cold storage,
# forbids Taproot `tr(...)` / raw `pk(...)` cold treasury & address reuse, and tracks BIP-360 P2MR upgrade.
apiVersion: custody.socrateai.io/v1alpha1
kind: BitcoinDescriptorPolicy
metadata:
  name: institutional-btc-wsh-multisig-zero-reuse
spec:
  epistemic_basis: "PEER_REVIEWED (arXiv:2603.28846) + OFFICIAL_POLICY (BIP-380 / BIP-360 P2MR)"
  allowed_descriptor_wrappers:
    - "wsh(sortedmulti(k, ...))"
    - "wsh(thresh(k, ...))"
  forbidden_cold_storage_wrappers:
    - "pk(...)"
    - "combo(...)"
    - "tr(...)"
  allow_p2tr_cold_storage: false
  allow_address_reuse: false
  require_bip380_checksum: true
  require_hardened_bip48_origin: true
  require_watch_only_xpub_exports: true
  forbid_extended_private_keys_in_backups: true
  quorum:
    min_threshold: 2
    recommended_profiles:
      - "2-of-3 (3 distinct air-gapped hardware signer vendors)"
      - "3-of-5 (geographically distributed institutional vault)"
  signing_hygiene:
    psbt_standard: "BIP-174 / BIP-370 air-gapped PSBT"
    nonce_generation: "FIPS 186-5 Hedged ECDSA (RFC 6979 s3.6 auxiliary randomness) + post-sign self-verify"
    sweep_policy: "Sweep entire UTXO to a fresh never-spent change output on every spend"
  long_term_upgrade:
    target_script: "BIP-360 P2MR (bc1z... witness v2 Pay-to-Merkle-Root, zero key-path pubkey)"
    audit_command: "socrate-crypto custody-descriptors --file descriptors.json"
"""

ETH_ERC4337_COMMIT_REVEAL_GUARD_SOL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title CommitRevealCustodyGuard — Standalone Commit-Reveal Authorization Module (Wave B5.2)
/// @notice Enforces M-of-N hash-commit + mandatory post-quorum reveal delay (arXiv:2603.28846 mempool defense)
///         and explicitly rejects EIP-7702 delegated EOAs (`0xef0100` 23-byte code designator).
/// @dev SECURITY ARCHITECTURE:
///      - Standalone commit-reveal authorization module invoked by a Safe `TransactionGuard.checkTransaction`
///        adapter or ERC-4337 smart-account execution hook (does NOT claim direct Safe/EntryPoint ABI inheritance).
///      - Rejects `delegatecall` via `SELF` immutable guard; never delegate an EOA via EIP-7702 to this contract.
///      - `readyAt` starts ONLY when `st.approvals == guardianThreshold` (eliminates 0-second pre-aging bypass).
///      - `onlyGuardian` enforces `!_isEip7702Delegated(msg.sender)` on EVERY call (blocks post-deploy EIP-7702).
///      - `_isEip7702Delegated` zeroes scratch memory (`mstore(0, 0)`) and casts from `bytes32` to remain
///        `--via-ir --optimize` clean.
contract CommitRevealCustodyGuard {
    bytes32 public constant DOMAIN_TAG = keccak256("SOCRATEAI_PLANB_B52_COMMIT_REVEAL_GUARD_V2");
    bytes32 public constant ROTATE_TAG = keccak256("SOCRATEAI_PLANB_B52_ROTATE_GUARDIAN");
    bytes32 public constant REMOVE_TAG = keccak256("SOCRATEAI_PLANB_B52_REMOVE_GUARDIAN");
    bytes32 public constant UNPAUSE_TAG = keccak256("SOCRATEAI_PLANB_B52_UNPAUSE");
    bytes32 public constant REARM_PAUSE_TAG = keccak256("SOCRATEAI_PLANB_B52_REARM_PAUSE");

    uint256 public constant MIN_ALLOWED_DELAY = 1 hours;
    uint256 public constant MAX_ALLOWED_DELAY = 30 days;
    uint256 public constant REVEAL_WINDOW = 24 hours;
    uint256 public constant UNPAUSE_GRACE_PERIOD = 6 hours;

    address private immutable SELF;

    mapping(address => bool) public isGuardian;
    mapping(address => bool) public hasPauseToken;
    uint256 public guardianCount;
    uint256 public guardianThreshold;
    uint256 public minRevealDelay;

    mapping(address => uint256) public executionNonce; // per-vault monotonic nonce (prevents cross-vault griefing)
    uint256 public governanceNonce;
    uint256 public guardianEpoch;
    bool public paused;
    uint256 public unpausedAt;

    struct CommitState {
        uint256 boundEpoch;
        uint256 readyAt;
        uint256 expiresAt;
        uint256 approvals;
        uint256 cancelApprovals;
        bool consumed;
        bool cancelled;
    }

    mapping(bytes32 => CommitState) public commits;
    mapping(bytes32 => mapping(address => bool)) public commitApprovedBy;
    mapping(bytes32 => mapping(address => bool)) public commitCancelApprovedBy;
    mapping(bytes32 => uint256) public govApprovals;
    mapping(bytes32 => mapping(address => bool)) public govApprovedBy;

    error NotGuardian();
    error DelegatecallForbidden();
    error GuardPaused();
    error GuardNotPaused();
    error UnpauseGraceActive();
    error InvalidThreshold();
    error InvalidDelay();
    error InvalidAddress();
    error InvalidSalt();
    error DuplicateGuardian();
    error Eip7702DelegatedAccountForbidden(address account);
    error StandaloneContractRequired(address vault);
    error CommitmentInvalidOrUsed();
    error AlreadyApproved();
    error RevealNotReadyOrExpired();
    error InsufficientApprovals();
    error PauseTokenSpent();

    event IntentCommitted(bytes32 indexed commitment, uint256 readyAt, uint256 expiresAt);
    event IntentCancelled(bytes32 indexed commitment);
    event IntentConsumed(bytes32 indexed commitment, address indexed vault, uint256 executionNonce);
    event GuardianRotated(address indexed oldGuardian, address indexed newGuardian, uint256 newEpoch);
    event GuardianRemoved(address indexed removedGuardian, uint256 newGuardianCount, uint256 newEpoch);
    event PauseTokenRearmed(address indexed guardian);
    event GuardPauseChanged(bool paused);

    modifier noDelegatecall() {
        if (address(this) != SELF) revert DelegatecallForbidden();
        _;
    }

    modifier onlyGuardian() {
        if (!isGuardian[msg.sender]) revert NotGuardian();
        if (_isEip7702Delegated(msg.sender)) revert Eip7702DelegatedAccountForbidden(msg.sender);
        _;
    }

    constructor(address[] memory guardians, uint256 threshold, uint256 delaySeconds) {
        SELF = address(this);
        if (threshold < 2 || threshold > guardians.length) revert InvalidThreshold();
        if (delaySeconds < MIN_ALLOWED_DELAY || delaySeconds > MAX_ALLOWED_DELAY) revert InvalidDelay();
        for (uint256 i = 0; i < guardians.length; i++) {
            address g = guardians[i];
            if (g == address(0) || g == address(this)) revert InvalidAddress();
            if (_isEip7702Delegated(g)) revert Eip7702DelegatedAccountForbidden(g);
            if (isGuardian[g]) revert DuplicateGuardian();
            isGuardian[g] = true;
            hasPauseToken[g] = true;
        }
        guardianCount = guardians.length;
        guardianThreshold = threshold;
        minRevealDelay = delaySeconds;
    }

    /// @notice Returns true if `account` carries the 23-byte EIP-7702 delegation designator (`0xef0100 || addr`).
    function isEip7702Delegated(address account) external view returns (bool) {
        return _isEip7702Delegated(account);
    }

    function _isEip7702Delegated(address account) internal view returns (bool) {
        if (account.code.length != 23) return false;
        bytes32 word;
        assembly {
            mstore(0, 0)
            extcodecopy(account, 0, 0, 3)
            word := mload(0)
        }
        return bytes3(word) == bytes3(0xef0100);
    }

    /// @notice Verifies `vault` is a deployed standalone smart contract and NOT an EIP-7702 delegated EOA.
    function requireStandaloneVault(address vault) public view {
        if (vault == address(0) || vault == address(this) || vault.code.length == 0) {
            revert StandaloneContractRequired(vault);
        }
        if (_isEip7702Delegated(vault)) revert Eip7702DelegatedAccountForbidden(vault);
    }

    function computeCommitment(
        address vault,
        address target,
        uint256 value,
        bytes calldata data,
        uint256 nonceVal,
        bytes32 salt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN_TAG, block.chainid, address(this), vault, target, value, keccak256(data), nonceVal, salt)
        );
    }

    /// @notice Step 1: Guardian submits or co-approves an opaque hash commitment; delay starts ONLY upon reaching quorum.
    function approveCommit(bytes32 commitment) external noDelegatecall onlyGuardian {
        if (paused) revert GuardPaused();
        if (commitment == bytes32(0)) revert CommitmentInvalidOrUsed();
        CommitState storage st = commits[commitment];
        if (st.consumed || st.cancelled) revert CommitmentInvalidOrUsed();
        if (st.approvals == 0) {
            st.boundEpoch = guardianEpoch;
        } else if (st.boundEpoch != guardianEpoch) {
            revert CommitmentInvalidOrUsed();
        }
        if (commitApprovedBy[commitment][msg.sender]) revert AlreadyApproved();
        commitApprovedBy[commitment][msg.sender] = true;
        st.approvals += 1;
        // Start mandatory reveal delay ONLY once M-of-N quorum is reached (prevents pre-aging delay bypass)
        if (st.approvals == guardianThreshold && st.readyAt == 0) {
            st.readyAt = block.timestamp + minRevealDelay;
            st.expiresAt = st.readyAt + REVEAL_WINDOW;
            emit IntentCommitted(commitment, st.readyAt, st.expiresAt);
        }
    }

    /// @notice Cancels a pending commitment once `>= 2` distinct guardians approve cancellation.
    function approveCancelCommit(bytes32 commitment) external noDelegatecall onlyGuardian {
        CommitState storage st = commits[commitment];
        if (st.approvals == 0 || st.consumed || st.cancelled || st.boundEpoch != guardianEpoch) {
            revert CommitmentInvalidOrUsed();
        }
        if (commitCancelApprovedBy[commitment][msg.sender]) revert AlreadyApproved();
        commitCancelApprovedBy[commitment][msg.sender] = true;
        st.cancelApprovals += 1;
        if (st.cancelApprovals >= 2) {
            st.cancelled = true;
            emit IntentCancelled(commitment);
        }
    }

    /// @notice Step 2: Standalone Safe/ERC-4337 vault verifies & consumes a delayed commitment before execution.
    function verifyAndConsumeReveal(
        address target,
        uint256 value,
        bytes calldata data,
        bytes32 salt
    ) external noDelegatecall returns (bytes32 commitment) {
        if (paused) revert GuardPaused();
        if (unpausedAt != 0 && block.timestamp < unpausedAt + UNPAUSE_GRACE_PERIOD) revert UnpauseGraceActive();
        if (target == address(0) || target == address(this)) revert InvalidAddress();
        if (salt == bytes32(0)) revert InvalidSalt();
        requireStandaloneVault(msg.sender);
        uint256 usedNonce = executionNonce[msg.sender];
        commitment = computeCommitment(msg.sender, target, value, data, usedNonce, salt);
        CommitState storage st = commits[commitment];
        if (st.consumed || st.cancelled || st.readyAt == 0 || st.boundEpoch != guardianEpoch) {
            revert CommitmentInvalidOrUsed();
        }
        if (st.approvals < guardianThreshold) revert InsufficientApprovals();
        if (block.timestamp < st.readyAt || block.timestamp > st.expiresAt) revert RevealNotReadyOrExpired();
        st.consumed = true;
        executionNonce[msg.sender] = usedNonce + 1;
        emit IntentConsumed(commitment, msg.sender, usedNonce);
    }

    /// @notice Single-use emergency pause prevents 1-of-N permanent treasury freeze.
    function emergencyPause() external noDelegatecall onlyGuardian {
        if (paused) revert GuardPaused();
        if (!hasPauseToken[msg.sender]) revert PauseTokenSpent();
        hasPauseToken[msg.sender] = false;
        paused = true;
        emit GuardPauseChanged(true);
    }

    function approveUnpause() external noDelegatecall onlyGuardian {
        if (!paused) revert GuardNotPaused();
        bytes32 actionHash = keccak256(abi.encode(UNPAUSE_TAG, block.chainid, address(this), governanceNonce));
        if (govApprovedBy[actionHash][msg.sender]) revert AlreadyApproved();
        govApprovedBy[actionHash][msg.sender] = true;
        govApprovals[actionHash] += 1;
        if (govApprovals[actionHash] >= guardianThreshold) {
            governanceNonce += 1;
            paused = false;
            unpausedAt = block.timestamp;
            emit GuardPauseChanged(false);
        }
    }

    function approveRearmPause(address guardian) external noDelegatecall onlyGuardian {
        if (!isGuardian[guardian] || _isEip7702Delegated(guardian)) revert InvalidAddress();
        bytes32 actionHash = keccak256(
            abi.encode(REARM_PAUSE_TAG, block.chainid, address(this), governanceNonce, guardian)
        );
        if (govApprovedBy[actionHash][msg.sender]) revert AlreadyApproved();
        govApprovedBy[actionHash][msg.sender] = true;
        govApprovals[actionHash] += 1;
        if (govApprovals[actionHash] >= guardianThreshold) {
            governanceNonce += 1;
            hasPauseToken[guardian] = true;
            emit PauseTokenRearmed(guardian);
        }
    }

    function approveRotateGuardian(address oldGuardian, address newGuardian) external noDelegatecall onlyGuardian {
        if (!isGuardian[oldGuardian] || newGuardian == address(0) || newGuardian == address(this) || isGuardian[newGuardian]) {
            revert InvalidAddress();
        }
        if (_isEip7702Delegated(newGuardian)) revert Eip7702DelegatedAccountForbidden(newGuardian);
        bytes32 actionHash = keccak256(
            abi.encode(ROTATE_TAG, block.chainid, address(this), governanceNonce, oldGuardian, newGuardian)
        );
        if (govApprovedBy[actionHash][msg.sender]) revert AlreadyApproved();
        govApprovedBy[actionHash][msg.sender] = true;
        govApprovals[actionHash] += 1;
        if (govApprovals[actionHash] >= guardianThreshold) {
            governanceNonce += 1;
            guardianEpoch += 1;
            isGuardian[oldGuardian] = false;
            hasPauseToken[oldGuardian] = false;
            isGuardian[newGuardian] = true;
            hasPauseToken[newGuardian] = true;
            emit GuardianRotated(oldGuardian, newGuardian, guardianEpoch);
        }
    }

    function approveRemoveGuardian(address targetGuardian) external noDelegatecall onlyGuardian {
        if (!isGuardian[targetGuardian]) revert InvalidAddress();
        if (guardianCount - 1 < guardianThreshold || guardianCount - 1 < 2) revert InvalidThreshold();
        bytes32 actionHash = keccak256(
            abi.encode(REMOVE_TAG, block.chainid, address(this), governanceNonce, targetGuardian)
        );
        if (govApprovedBy[actionHash][msg.sender]) revert AlreadyApproved();
        govApprovedBy[actionHash][msg.sender] = true;
        govApprovals[actionHash] += 1;
        if (govApprovals[actionHash] >= guardianThreshold) {
            governanceNonce += 1;
            guardianEpoch += 1;
            isGuardian[targetGuardian] = false;
            hasPauseToken[targetGuardian] = false;
            guardianCount -= 1;
            emit GuardianRemoved(targetGuardian, guardianCount, guardianEpoch);
        }
    }
}
"""

EIP7702_DELEGATION_BLOCKLIST_POLICY_YAML = """# Plan B [P1.3 / Wave B5.2] — Institutional EVM EIP-7702 Delegation Blocklist & Mempool Sweep Policy
# Epistemic basis: PEER_REVIEWED (arXiv:2603.28846 rapid secp256k1 key recovery) & OFFICIAL_POLICY (EIP-7702 / ERC-4337).
# Why EIP-7702 is forbidden for cold treasury: a type-0x04 authorization exposes the EOA secp256k1 pubkey on-chain
# AND the EOA master key retains permanent authority to re-delegate the account to a drainer, bypassing vault code.
apiVersion: custody.socrateai.io/v1alpha1
kind: EvmCustodyGuardPolicy
metadata:
  name: institutional-evm-eip7702-blocklist
spec:
  allow_eip7702_delegated_eoa: false
  reject_code_prefix_hex: "0xef0100"
  required_vault_architecture:
    - "SAFE_COMMIT_REVEAL"
    - "ERC4337_COMMIT_REVEAL"
  commit_reveal_enabled: true
  guardian_threshold: 2
  min_reveal_delay_seconds: 3600
  max_reveal_delay_seconds: 2592000
  unavoidable_eoa_sweep_controls:
    require_private_mempool_rpc: true
    forbid_public_mempool_broadcast: true
    rotate_exposed_signer_after_single_spend: true
  guard_contract_reference: "patches/industry_plan_b/b5_secp256k1_custody/eth_erc4337_commit_reveal_guard.sol"
"""

OPA_CBOM_PQC_GATE_REGO = """# Plan B [P1.4 / Wave B6.2] — Open Policy Agent (Rego v1) Fail-Closed CycloneDX 1.6 CBOM Gate
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956, CNSA 2.0, NIST IR 8547, RFC 10024, Chrome 164 Mar 15 2027).
# Enforces a strict ALLOWLIST over CycloneDX 1.6 cryptographic components & `cryptoProperties` (fail-closed `default allow := false`).
# Usage with Conftest / OPA:
#   opa eval --fail-defined -d opa_cbom_pqc_gate.rego -i cbom.json "data.socrateai.cbom.deny[_]"
#   opa eval --fail         -d opa_cbom_pqc_gate.rego -i cbom.json "data.socrateai.cbom.allow"
#   conftest test cbom.json -p opa_cbom_pqc_gate.rego
package socrateai.cbom

import rego.v1

default allow := false

# Strict interim + PQC allowlist (rejects all legacy/forbidden/Chrome-164-P256/unknown algorithms fail-closed)
allowed_crypto_assets := {
    "tls 1.3",
    "tls-1.3",
    "tlsv1.3",
    "secp384r1",
    "p-384",
    "nist-p384",
    "ecdsa-p384",
    "secp521r1",
    "p-521",
    "nist-p521",
    "aes-256-gcm",
    "aes-256-gcm-siv",
    "chacha20-poly1305",
    "sha-384",
    "sha-512",
    "sha3-384",
    "sha3-512",
    "rsa-3072",
    "rsa-4096",
    "x25519mlkem768",
    "secp384r1mlkem1024",
    "ml-kem-768",
    "ml-kem-1024",
    "ml-dsa-65",
    "ml-dsa-87",
    "slh-dsa",
    "slh-dsa-sha2-256s",
    "mlkem768x25519-sha256",
    "rfc8784-ppk",
    "rosenpass",
}

allowed_oids := {
    "1.3.132.0.34",
    "1.3.132.0.35",
    "2.16.840.1.101.3.4.1.46",
    "2.16.840.1.101.3.4.2.2",
    "2.16.840.1.101.3.4.2.3",
    "2.16.840.1.101.3.4.4.2",
    "2.16.840.1.101.3.4.4.3",
    "2.16.840.1.101.3.4.3.18",
    "2.16.840.1.101.3.4.3.19",
}

allowed_modes := {"gcm", "gcm-siv", "aead"}
allowed_tls_ciphers := {"tls_aes_256_gcm_sha384", "tls_chacha20_poly1305_sha256"}
allowed_key_states := {"pre-activation", "active"}

is_crypto_component(c) if {
    is_object(c)
    t := object.get(c, "type", null)
    is_string(t)
    trim_space(lower(t)) == "cryptographic-asset"
}

is_crypto_component(c) if {
    is_object(c)
    object.get(c, "cryptoProperties", null) != null
}

crypto_components := [c |
    is_object(input)
    comps := object.get(input, "components", null)
    is_array(comps)
    some c in comps
    is_crypto_component(c)
]

# 1. Top-level & structural CycloneDX 1.6 validation (fail-closed on malformed types)
deny contains msg if {
    not is_object(input)
    msg := "CBOM input must be a JSON object."
}

deny contains msg if {
    is_object(input)
    object.get(input, "bomFormat", "") != "CycloneDX"
    msg := sprintf("Unsupported CBOM bomFormat %q (expected CycloneDX).", [object.get(input, "bomFormat", "")])
}

deny contains msg if {
    is_object(input)
    object.get(input, "specVersion", "") != "1.6"
    msg := sprintf("Unsupported CycloneDX specVersion %q (expected 1.6).", [object.get(input, "specVersion", "")])
}

deny contains msg if {
    is_object(input)
    not is_array(object.get(input, "components", null))
    msg := "CBOM 'components' must be a JSON array."
}

deny contains msg if {
    is_object(input)
    comps := object.get(input, "components", null)
    is_array(comps)
    some i, c in comps
    not is_object(c)
    msg := sprintf("CBOM component[%d] must be a JSON object.", [i])
}

deny contains msg if {
    is_object(input)
    comps := object.get(input, "components", null)
    is_array(comps)
    some i, c in comps
    is_object(c)
    t := object.get(c, "type", null)
    not _nonempty_string(t)
    msg := sprintf("CBOM component[%d].type must be a non-empty string (CycloneDX 1.6 required).", [i])
}

_nonempty_string(v) if {
    is_string(v)
    trim_space(v) != ""
}

deny contains msg if {
    is_object(input)
    is_array(object.get(input, "components", null))
    count(crypto_components) == 0
    msg := "Empty CBOM (0 cryptographic-asset components) rejected fail-closed."
}

# 2. Strict component name validation (explicitly rejects null / non-string names so Rego never aborts undefined)
deny contains msg if {
    some c in crypto_components
    not is_string(object.get(c, "name", null))
    msg := "CBOM cryptographic component missing string 'name' (rejected fail-closed)."
}

deny contains msg if {
    some c in crypto_components
    raw_name := object.get(c, "name", null)
    is_string(raw_name)
    not trim_space(lower(raw_name)) in allowed_crypto_assets
    msg := sprintf("Disallowed or non-allowlisted CBOM cryptographic asset %q (NSA PP-26-4956 / Chrome 164 freeze).", [raw_name])
}

# 3. Deep CycloneDX 1.6 `cryptoProperties` inspection (OID, curve, mode, TLS version/ciphers, key state)
deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", null)
    cp != null
    not is_object(cp)
    msg := "CBOM 'cryptoProperties' must be a JSON object."
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    some subkey in {"algorithmProperties", "protocolProperties", "relatedCryptoMaterialProperties"}
    sub := object.get(cp, subkey, null)
    sub != null
    not is_object(sub)
    msg := sprintf("CBOM cryptoProperties.%s must be a JSON object.", [subkey])
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    pp := object.get(cp, "protocolProperties", {})
    is_object(pp)
    suites := object.get(pp, "cipherSuites", null)
    suites != null
    not is_array(suites)
    msg := "CBOM protocolProperties.cipherSuites must be a JSON array."
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    oid := object.get(cp, "oid", null)
    oid != null
    not _valid_oid(oid)
    msg := sprintf("Non-allowlisted CBOM cryptoProperties.oid %v.", [oid])
}

_valid_oid(oid) if {
    is_string(oid)
    trim_space(oid) in allowed_oids
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    ap := object.get(cp, "algorithmProperties", null)
    ap != null
    is_object(ap)
    curve := object.get(ap, "curve", null)
    curve != null
    not _valid_curve(curve)
    msg := sprintf("Non-allowlisted CBOM algorithmProperties.curve %v.", [curve])
}

_valid_curve(curve) if {
    is_string(curve)
    trim_space(lower(curve)) in allowed_crypto_assets
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    ap := object.get(cp, "algorithmProperties", null)
    ap != null
    is_object(ap)
    mode := object.get(ap, "mode", null)
    mode != null
    not _valid_mode(mode)
    msg := sprintf("Non-allowlisted CBOM algorithmProperties.mode %v (require AEAD GCM/GCM-SIV).", [mode])
}

_valid_mode(mode) if {
    is_string(mode)
    trim_space(lower(mode)) in allowed_modes
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    pp := object.get(cp, "protocolProperties", null)
    pp != null
    is_object(pp)
    not _nonempty_string(object.get(pp, "type", null))
    msg := "CBOM protocolProperties.type must be a non-empty string."
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    pp := object.get(cp, "protocolProperties", null)
    pp != null
    is_object(pp)
    ptype := object.get(pp, "type", null)
    is_string(ptype)
    trim_space(lower(ptype)) == "ssl"
    msg := "Forbidden SSL protocol detected in CBOM protocolProperties (NSA PP-26-4956 Action 2)."
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    pp := object.get(cp, "protocolProperties", null)
    pp != null
    is_object(pp)
    ptype := object.get(pp, "type", null)
    is_string(ptype)
    trim_space(lower(ptype)) in {"tls", "dtls"}
    pver := object.get(pp, "version", null)
    not _valid_tls13_version(pver)
    msg := sprintf("Non-TLS-1.3 protocolProperties.version %v (NSA PP-26-4956 Action 2).", [pver])
}

_valid_tls13_version(v) if {
    is_string(v)
    trim_space(lower(v)) in {"1.3", "tls 1.3", "tlsv1.3", "tls-1.3"}
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    pp := object.get(cp, "protocolProperties", null)
    pp != null
    is_object(pp)
    suites := object.get(pp, "cipherSuites", [])
    is_array(suites)
    some cs in suites
    not _valid_cipher_suite(cs)
    msg := sprintf("Non-allowlisted TLS cipherSuite entry %v in protocolProperties.", [cs])
}

_valid_cipher_suite(cs) if {
    is_object(cs)
    cname := object.get(cs, "name", null)
    is_string(cname)
    trim_space(lower(cname)) in allowed_tls_ciphers
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    rcmp := object.get(cp, "relatedCryptoMaterialProperties", null)
    rcmp != null
    is_object(rcmp)
    kstate := object.get(rcmp, "state", null)
    kstate != null
    not _valid_key_state(kstate)
    msg := sprintf("Unsafe relatedCryptoMaterialProperties.state %v (compromised/deactivated key).", [kstate])
}

_valid_key_state(s) if {
    is_string(s)
    trim_space(lower(s)) in allowed_key_states
}

allow if {
    count(deny) == 0
}
"""

GITHUB_ACTIONS_CBOM_DIFF_SARIF_YML = """# Plan B [P1.4 / Wave B6.2] — Fail-Closed GitHub Actions CBOM Drift Gate & SARIF v2.1.0 Code Scanning
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956, Chrome 164 Mar 15 2027, OASIS SARIF v2.1.0).
# Pin every Action to its verified full 40-char commit SHA before enabling in production.
name: CryptoShield CBOM Drift Gate & SARIF Scan

on:
  pull_request:
    branches: ["main"]
  push:
    branches: ["main"]

permissions:
  contents: read
  security-events: write

jobs:
  cbom-drift-and-sarif:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository (SHA-pinned, no persisted credentials)
        # PLACEHOLDER: Replace with your verified commit SHA for actions/checkout v4
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
          fetch-depth: 0

      - name: Set up Python 3.11 (SHA-pinned)
        # PLACEHOLDER: Replace with your verified commit SHA for actions/setup-python v5
        uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
        with:
          python-version: "3.11"

      - name: Export zero-PII OASIS SARIF v2.1.0 cryptographic findings
        run: |
          set -euo pipefail
          PYTHONPATH=src python3 -m socrate_crypto.cli siem-export \\
            --dir . \\
            --format sarif \\
            --out cryptoshield-findings.sarif

      - name: Absolute Fail-Closed CBOM Governance Gate on candidate CBOM
        run: |
          set -euo pipefail
          test -f cbom/candidate_cbom.json
          PYTHONPATH=src python3 -m socrate_crypto.cli siem-export \\
            --cbom cbom/candidate_cbom.json \\
            --gate \\
            --max-forbidden 0 \\
            --max-deprecated 0 \\
            --min-readiness 0.90 \\
            --out cbom-gate-report.json

      - name: Fail-closed CBOM Drift Gate against protected base-branch baseline
        run: |
          set -euo pipefail
          TMP_BASELINE=""
          trap 'rm -f "${TMP_BASELINE:-}"' EXIT
          if [ "${GITHUB_EVENT_NAME:-}" = "pull_request" ] && [ -n "${GITHUB_BASE_REF:-}" ]; then
            TMP_BASELINE="$(mktemp)"
            git show "origin/${GITHUB_BASE_REF}:cbom/baseline_cbom.json" > "$TMP_BASELINE"
            BASELINE_PATH="$TMP_BASELINE"
          else
            BASELINE_PATH="cbom/baseline_cbom.json"
          fi
          test -f "$BASELINE_PATH"
          test -f cbom/candidate_cbom.json
          PYTHONPATH=src python3 -m socrate_crypto.cli cbom-diff \\
            --baseline "$BASELINE_PATH" \\
            --candidate cbom/candidate_cbom.json \\
            --max-ratio-drop 0.0 \\
            --out cbom-diff-report.json

      - name: Upload SARIF v2.1.0 to GitHub Code Scanning (SHA-pinned, skip fork PRs without write token)
        if: always() && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)
        # PLACEHOLDER: Replace with your verified commit SHA for github/codeql-action/upload-sarif v3
        uses: github/codeql-action/upload-sarif@2d92b76c45b91eb80fc44c74ce3fce0ee94e8f9d
        with:
          sarif_file: cryptoshield-findings.sarif
          category: socrateai-cryptoshield
"""

K8S_CRONJOB_CBOM_FLEET_AUDIT_YAML = """# Plan B [P1.4 / Wave B6.2] — Hardened Kubernetes CronJob for Scheduled CBOM Governance & SIEM Export
# Epistemic basis: OFFICIAL_POLICY (Kubernetes Restricted Pod Security Standards + NSA PP-26-4956).
# Uses `subPath: fleet_cbom.json` so Kubernetes bind-mounts a regular file (avoiding `..data` symlinks rejected by O_NOFOLLOW).
# Replace the container image digest placeholder with your signed internal CryptoShield image digest before apply.
apiVersion: batch/v1
kind: CronJob
metadata:
  name: cryptoshield-cbom-fleet-audit
  namespace: security-governance
  labels:
    app.kubernetes.io/name: socrateai-cryptoshield
    app.kubernetes.io/component: cbom-governance-audit
spec:
  schedule: "0 */6 * * *"
  concurrencyPolicy: Forbid
  successfulJobsHistoryLimit: 3
  failedJobsHistoryLimit: 3
  jobTemplate:
    spec:
      backoffLimit: 1
      activeDeadlineSeconds: 300
      template:
        metadata:
          labels:
            app.kubernetes.io/name: socrateai-cryptoshield
        spec:
          restartPolicy: Never
          automountServiceAccountToken: false
          securityContext:
            runAsNonRoot: true
            runAsUser: 65532
            runAsGroup: 65532
            fsGroup: 65532
            seccompProfile:
              type: RuntimeDefault
          containers:
            - name: cbom-gate
              # PLACEHOLDER: Replace digest with your Cosign dual-signed CryptoShield container digest
              image: ghcr.io/your-org/socrateai-cryptoshield@sha256:0000000000000000000000000000000000000000000000000000000000000000
              imagePullPolicy: IfNotPresent
              command: ["python3", "-m", "socrate_crypto.cli"]
              args:
                - "siem-export"
                - "--cbom"
                - "/etc/cryptoshield/cbom/fleet_cbom.json"
                - "--gate"
                - "--max-forbidden"
                - "0"
                - "--max-deprecated"
                - "0"
                - "--min-readiness"
                - "0.90"
                - "--format"
                - "prometheus"
                - "--out"
                - "/var/run/cryptoshield/metrics.prom"
              securityContext:
                allowPrivilegeEscalation: false
                readOnlyRootFilesystem: true
                runAsNonRoot: true
                capabilities:
                  drop:
                    - "ALL"
              resources:
                requests:
                  cpu: "50m"
                  memory: "64Mi"
                limits:
                  cpu: "250m"
                  memory: "128Mi"
              volumeMounts:
                - name: cbom-input
                  mountPath: /etc/cryptoshield/cbom/fleet_cbom.json
                  subPath: fleet_cbom.json
                  readOnly: true
                - name: metrics-out
                  mountPath: /var/run/cryptoshield
          volumes:
            - name: cbom-input
              configMap:
                name: fleet-cbom-snapshot
                defaultMode: 0444
                optional: false
            - name: metrics-out
              emptyDir:
                sizeLimit: 16Mi
"""

GCP_CLOUD_LB_TLS13_POLICY_TF = """# Plan B [P0.9 / Wave B1.3] — Google Cloud Load Balancer TLS 1.3 + RESTRICTED SSL Policy (Terraform)
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2, CNSA 2.0, Chrome 164 Mar 15 2027 P-256 CA distrust).
# Enforces TLS 1.3 (`min_tls_version = "TLS_1_3"`, requires hashicorp/google >= 6.x on Global/Regional External Application LB;
# incompatible with `profile = "CUSTOM"`) paired with `profile = "RESTRICTED"`.
# NOTE on GCP Certificate Manager API: `google_certificate_manager_certificate_issuance_config.key_algorithm` currently
# accepts only `"RSA_2048"` or `"ECDSA_P256"`. To deploy Chrome 164-compliant P-384 certificates on GCP LB today, upload
# CAS/ACME-issued P-384 fullchain certs via `google_certificate_manager_certificate.self_managed`.

resource "google_compute_ssl_policy" "pp26_4956_tls13_restricted" {
  name            = "socrateai-pp26-4956-tls13-restricted"
  description     = "NSA PP-26-4956 Action 2 & Chrome 164 interim hardened TLS 1.3 RESTRICTED SSL policy"
  profile         = "RESTRICTED"
  min_tls_version = "TLS_1_3"
}

resource "google_certificate_manager_certificate" "p384_self_managed" {
  name        = "socrateai-p384-edge-cert"
  description = "External/CAS-issued ECDSA P-384 certificate chain (Chrome 164 & NSA PP-26-4956 compliant)"

  self_managed {
    # PLACEHOLDER: Supply paths to your externally issued ECDSA P-384 fullchain & private key via CI secrets/KMS
    pem_certificate = file("${path.module}/certs/p384-fullchain.pem")
    pem_private_key = file("${path.module}/certs/p384-leaf.key")
  }
}

# Attach SSL policy to your HTTPS target proxy:
# resource "google_compute_target_https_proxy" "hardened_https" {
#   name            = "socrateai-hardened-https-proxy"
#   url_map         = google_compute_url_map.default.id
#   ssl_policy      = google_compute_ssl_policy.pp26_4956_tls13_restricted.id
#   certificate_map = "//certificatemanager.googleapis.com/${google_certificate_manager_certificate_map.default.id}"
# }
"""

AZURE_APP_GATEWAY_TLS13_POLICY_TF = """# Plan B [P0.10 / Wave B1.3] — Azure Application Gateway v2 & Front Door Hardened TLS Policy (Terraform)
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2, CNSA 2.0, Chrome 164 Mar 15 2027).
# PROVIDER API CAP DISCLOSURE (hashicorp/azurerm v3/v4):
# - `azurerm_application_gateway` `ssl_policy`: `CustomV2` caps `min_protocol_version` at `"TLSv1_2"` (requires `cipher_suites`);
#   Azure's strict AEAD predefined policy is `policy_type = "Predefined"` + `policy_name = "AppGwSslPolicy20220101S"`, which
#   negotiates TLS 1.3 automatically and restricts TLS 1.2 fallback strictly to ECDHE + AES-GCM suites.
# - `azurerm_cdn_frontdoor_custom_domain` `tls.minimum_tls_version`: ARM enum caps at `"TLS12"` (auto-negotiates TLS 1.3).
# - Where strict TLS 1.3-only termination is mandated (NSA PP-26-4956 Action 2), place `runux-crypto-fw` / Envoy / NGINX in front.

variable "azure_resource_group_name" {
  type    = string
  default = "rg-socrateai-prod"
}

# Drop-in `ssl_policy` block for `azurerm_application_gateway` (Standard_v2 / WAF_v2):
#   ssl_policy {
#     policy_type = "Predefined"
#     policy_name = "AppGwSslPolicy20220101S"
#   }

resource "azurerm_cdn_frontdoor_profile" "hardened_edge" {
  name                = "afd-socrateai-hardened"
  resource_group_name = var.azure_resource_group_name
  sku_name            = "Premium_AzureFrontDoor"
}

resource "azurerm_cdn_frontdoor_custom_domain" "hardened_domain" {
  name                     = "afd-domain-hardened"
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.hardened_edge.id
  # PLACEHOLDER: Replace with your production FQDN
  host_name = "api.example.com"

  tls {
    certificate_type    = "ManagedCertificate"
    minimum_tls_version = "TLS12"
  }
}
"""

KONG_GATEWAY_TLS13_P384_CONF = """# Plan B [P0.11 / Wave B1.3] — Kong API Gateway 3.x TLS 1.3 + P-384 + RFC 10024 Hybrid Drop-In (kong.conf)
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2, RFC 10024, Chrome 164 Mar 15 2027).
# Uses valid Kong 3.x NGINX directive injection (`nginx_http_ssl_*`) and OpenSSL `Ciphersuites` conf_command for TLS 1.3.

# Client-facing proxy listeners (HTTPS only; disable cleartext HTTP listener on production edge)
proxy_listen = 0.0.0.0:8443 ssl http2, [::]:8443 ssl http2
admin_listen = 127.0.0.1:8444 ssl

# Strict TLS 1.3 floor, TLS 1.3 256-bit AEAD Ciphersuites & RFC 10024 PQ/T hybrid + P-384 curves (Kong 3.x NGINX injection)
ssl_cipher_suite = modern
nginx_http_ssl_protocols = TLSv1.3
nginx_http_ssl_conf_command = Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
nginx_http_ssl_ecdh_curve = X25519MLKEM768:SecP384r1MLKEM1024:secp384r1:secp521r1
nginx_http_ssl_prefer_server_ciphers = on
nginx_http_ssl_session_tickets = off

# ECDSA P-384 leaf certificate & full intermediate chain (replace with your P-384 PKI paths)
ssl_cert = /etc/kong/certs/server-p384-fullchain.pem
ssl_cert_key = /etc/kong/certs/server-p384.key
admin_ssl_cert = /etc/kong/certs/admin-p384-fullchain.pem
admin_ssl_cert_key = /etc/kong/certs/admin-p384.key

# Upstream TLS 1.3 & strict certificate chain verification
lua_ssl_protocols = TLSv1.3
lua_ssl_trusted_certificate = system
lua_ssl_verify_depth = 3

# Hardened PostgreSQL control-plane connection (TLS 1.3 + strict certificate verification)
pg_ssl = on
pg_ssl_verify = on
pg_ssl_version = tlsv1_3
"""

DOTNET_KESTREL_TLS13_P384_CS = """// Plan B [P0.12 / Wave B1.3] — .NET 8/9 ASP.NET Core Kestrel & HttpClient TLS 1.3 + P-384 Hardening
// Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2, CNSA 2.0, Chrome 164 Mar 15 2027).
// Enforces SslProtocols.Tls13, Linux-guarded CipherSuitesPolicy (avoids PlatformNotSupportedException on Windows/macOS),
// full P-384 leaf + intermediate chain loading, optional mTLS, and strict online X.509 revocation checks.

using System;
using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Https;

namespace SocrateAI.CryptoShield.PlanB
{
    public static class HardenedTls13Bootstrap
    {
        public static void ConfigureHardenedKestrel(
            WebApplicationBuilder builder,
            string p384FullchainPemPath,
            string p384KeyPemPath,
            bool requireMutualTls = false)
        {
            var leafCert = X509Certificate2.CreateFromPemFile(p384FullchainPemPath, p384KeyPemPath);
            var fullChain = new X509Certificate2Collection();
            fullChain.ImportFromPemFile(p384FullchainPemPath);
            var certContext = SslStreamCertificateContext.Create(leafCert, fullChain, offline: false);

            builder.WebHost.ConfigureKestrel(serverOptions =>
            {
                serverOptions.ConfigureHttpsDefaults(httpsOptions =>
                {
                    httpsOptions.SslProtocols = SslProtocols.Tls13;
                    httpsOptions.CheckCertificateRevocation = true;
                    // Bind ServerCertificate + full intermediate chain directly so Kestrel startup succeeds on Linux/Docker without dev certs
                    httpsOptions.ServerCertificate = leafCert;
                    httpsOptions.ServerCertificateChain = fullChain;
                    httpsOptions.ClientCertificateMode = requireMutualTls
                        ? ClientCertificateMode.RequireCertificate
                        : ClientCertificateMode.NoCertificate;
                    httpsOptions.OnAuthenticate = (_, sslAuthOptions) =>
                    {
                        sslAuthOptions.EnabledSslProtocols = SslProtocols.Tls13;
                        sslAuthOptions.ServerCertificateContext = certContext;
                        // CipherSuitesPolicy is supported on Linux (OpenSSL); Windows Schannel enforces suites via OS policy
                        if (OperatingSystem.IsLinux())
                        {
                            sslAuthOptions.CipherSuitesPolicy = new CipherSuitesPolicy(new[]
                            {
                                TlsCipherSuite.TLS_AES_256_GCM_SHA384,
                                TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
                            });
                        }
                    };
                });
            });
        }

        public static SocketsHttpHandler CreateHardenedHttpHandler()
        {
            var sslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.Online,
            };
            if (OperatingSystem.IsLinux())
            {
                sslOptions.CipherSuitesPolicy = new CipherSuitesPolicy(new[]
                {
                    TlsCipherSuite.TLS_AES_256_GCM_SHA384,
                    TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
                });
            }
            return new SocketsHttpHandler
            {
                PooledConnectionLifetime = TimeSpan.FromMinutes(10),
                SslOptions = sslOptions,
            };
        }
    }
}
"""

# ---------------------------------------------------------------------------
# Plan B Round 3 — Wave B4.3: CI/CD SLSA Provenance, SPIFFE/SPIRE P-384,
# HashiCorp Vault PKI P-384 + OIDC Terraform & Sigstore ClusterImagePolicy
# ---------------------------------------------------------------------------

GITHUB_ACTIONS_SLSA_PQC_PROVENANCE_YML = """# Plan B [P1.2 / Wave B4.3] — Hardened GitHub Actions SLSA Level 3 & Dual-Signed Release Provenance
# Epistemic basis: OFFICIAL_POLICY (SLSA v1.0, NSA PP-26-4956, Sigstore Rekor/Fulcio + P-384 KMS dual anchor).
# Security invariants:
#   - Top-level `permissions: {}` (deny-by-default); minimal per-job permissions only.
#   - Triggered ONLY on immutable release tags (NEVER `pull_request_target` with PR head checkout).
#   - Every third-party Action pinned to a verified 40-char commit SHA with `persist-credentials: false`.
#   - Fail-closed dual signing (Sigstore OIDC + mandatory secondary P-384 KMS `--key` signature) with Rekor tlog enabled.
name: Plan B SLSA L3 & Dual-Signed Release Provenance

on:
  push:
    tags:
      - "v*.*.*"

permissions: {}

jobs:
  build-attest-sign:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
      attestations: write
      # Add `packages: write` ONLY in workflows that push signed container images to GHCR.
    steps:
      - name: Checkout tagged release (SHA-pinned, no persisted credentials)
        # PLACEHOLDER: Verify commit SHA for actions/checkout v4 before enabling in production
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false

      - name: Install Cosign (SHA-pinned)
        # PLACEHOLDER: Verify commit SHA for sigstore/cosign-installer v3 before enabling in production
        uses: sigstore/cosign-installer@3454372f433991f58a515948a891d04623338f73

      - name: Build deterministic release artifact & SHA-384 digest
        run: |
          set -euo pipefail
          mkdir -p dist
          printf 'release=%s\\n' "${GITHUB_REF_NAME}" > dist/release-manifest.txt
          sha384sum dist/release-manifest.txt > dist/release-manifest.sha384

      - name: Generate SLSA v1.0 Build Provenance Attestation (SHA-pinned)
        # PLACEHOLDER: Verify commit SHA for actions/attest-build-provenance v2 before enabling in production
        uses: actions/attest-build-provenance@c074443f1aee8d4aeeae555aebba3282517141b2
        with:
          subject-path: "dist/release-manifest.txt"

      - name: Fail-Closed Dual Cosign Signature (Keyless Rekor OIDC + Mandatory P-384 KMS Anchor)
        env:
          ARTIFACT: "dist/release-manifest.txt"
          KMS_P384_KEY_URI: "${{ secrets.COSIGN_KMS_P384_URI }}"
        run: |
          set -euo pipefail
          test -f "$ARTIFACT"
          # Fail closed if secondary P-384 HSM/KMS key URI is absent (never downgrade to keyless-only)
          test -n "$KMS_P384_KEY_URI"
          # 1. Keyless Fulcio/Rekor OIDC signature (tlog upload enforced by default)
          cosign sign-blob --yes --bundle "${ARTIFACT}.sigstore.bundle" "$ARTIFACT"
          # 2. Mandatory secondary P-384 KMS signature anchor (CNSA 2.0 / NSA PP-26-4956 interim)
          cosign sign-blob --yes --key "$KMS_P384_KEY_URI" --output-signature "${ARTIFACT}.p384.sig" "$ARTIFACT"
"""

SPIFFE_SPIRE_SERVER_P384_CONF = """# Plan B [P1.2 / Wave B4.3] — Hardened CNCF SPIFFE/SPIRE Server & Agent Config (P-384 CA + Short-Lived SVIDs)
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 3, Chrome 164 P-384 CA floor, NIST SP 800-207 Zero Trust).
# Enforces `ca_key_type = "ec-p384"`, 24h CA TTL, 1h X.509 SVID TTL, 5m JWT-SVID TTL, and zero insecure bootstrap.
server {
    bind_address = "0.0.0.0"
    bind_port = "8081"
    socket_path = "/tmp/spire-server/private/api.sock"
    trust_domain = "prod.example.internal"
    data_dir = "/opt/spire/data/server"
    log_level = "INFO"

    # NSA PP-26-4956 / Chrome 164 compliant P-384 CA key (ban ec-p256 and rsa-2048)
    ca_key_type = "ec-p384"

    # Short-lived rotation floors limiting blast radius & HNDL exposure
    ca_ttl = "24h"
    default_x509_svid_ttl = "1h"
    default_jwt_svid_ttl = "5m"
    jwt_issuer = "https://oidc.prod.example.internal"

    ca_subject {
        country = ["US"]
        organization = ["Example Zero-Trust Platform"]
        common_name = "prod.example.internal-ca-p384"
    }
}

plugins {
    DataStore "sql" {
        plugin_data {
            database_type = "postgres"
            # Configure TLS 1.3 verify-full DSN via environment/secret injection in production
            connection_string = "host=spire-db.internal port=5432 dbname=spire sslmode=verify-full"
        }
    }

    NodeAttestor "k8s_psat" {
        plugin_data {
            clusters = {
                "prod-cluster" = {
                    service_account_allow_list = ["spire:spire-agent"]
                }
            }
        }
    }

    KeyManager "disk" {
        plugin_data {
            keys_path = "/opt/spire/data/server/keys.json"
        }
    }

    UpstreamAuthority "vault" {
        plugin_data {
            vault_addr = "https://vault.example.internal:8200"
            pki_mount_point = "pki_int_p384"
            ca_cert_path = "/etc/spire/certs/vault-ca-p384.pem"
            k8s_auth {
                k8s_auth_mount_point = "kubernetes"
                k8s_auth_role_name = "spire-server"
                token_path = "/var/run/secrets/kubernetes.io/serviceaccount/token"
            }
        }
    }
}

health_checks {
    listener_enabled = true
    bind_address = "127.0.0.1"
    bind_port = "8080"
    live_path = "/live"
    ready_path = "/ready"
}
"""

HASHICORP_VAULT_PKI_P384_OIDC_TF = """# Plan B [P1.2 / Wave B4.3] — Terraform HashiCorp Vault PKI (ECDSA P-384) & Pinned OIDC/JWT Auth
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 3, Chrome 164 Mar 15 2027 P-256 CA cutoff, RFC 8725).
# Enforces P-384 (`key_type = "ec"`, `key_bits = 384`, `signature_bits = 384`), 24h short-lived leaf roles,
# `allow_any_name = false`, `allow_wildcard_certificates = false`, and pinned OIDC/JWT `ES384`/`PS384` roles.

resource "vault_mount" "pki_root_p384" {
  path                      = "pki_root_p384"
  type                      = "pki"
  description               = "Plan B Wave B4.3 Offline-Equivalent P-384 Root PKI"
  default_lease_ttl_seconds = 3600
  max_lease_ttl_seconds     = 315360000
}

resource "vault_pki_secret_backend_root_cert" "root_p384" {
  backend        = vault_mount.pki_root_p384.path
  type           = "internal"
  common_name    = "Example Enterprise Root CA P-384"
  ttl            = "315360000"
  key_type       = "ec"
  key_bits       = 384
  signature_bits = 384
}

resource "vault_mount" "pki_int_p384" {
  path                      = "pki_int_p384"
  type                      = "pki"
  description               = "Plan B Wave B4.3 Issuing Intermediate P-384 PKI"
  default_lease_ttl_seconds = 3600
  max_lease_ttl_seconds     = 86400
}

resource "vault_pki_secret_backend_intermediate_cert_request" "int_p384_csr" {
  backend     = vault_mount.pki_int_p384.path
  type        = "internal"
  common_name = "Example Enterprise Issuing CA P-384"
  key_type    = "ec"
  key_bits    = 384
}

resource "vault_pki_secret_backend_root_sign_intermediate" "int_p384_signed" {
  backend        = vault_mount.pki_root_p384.path
  csr            = vault_pki_secret_backend_intermediate_cert_request.int_p384_csr.csr
  common_name    = "Example Enterprise Issuing CA P-384"
  ttl            = "31536000"
  signature_bits = 384
  format         = "pem_bundle"
}

resource "vault_pki_secret_backend_intermediate_set_signed" "int_p384_bundle" {
  backend     = vault_mount.pki_int_p384.path
  certificate = vault_pki_secret_backend_root_sign_intermediate.int_p384_signed.certificate
}

resource "vault_pki_secret_backend_role" "workload_leaf_p384" {
  backend                     = vault_mount.pki_int_p384.path
  name                        = "workload-leaf-p384"
  allowed_domains             = ["svc.example.internal"]
  allow_subdomains            = true
  allow_any_name              = false
  allow_glob_domains          = false
  allow_wildcard_certificates = false
  enforce_hostnames           = true
  require_cn                  = false
  key_type                    = "ec"
  key_bits                    = 384
  signature_bits              = 384
  ttl                         = 3600
  max_ttl                     = 86400
}

resource "vault_jwt_auth_backend" "spire_or_enterprise_oidc" {
  path               = "jwt_workload_oidc"
  type               = "jwt"
  # Point directly at an ES384/PS384-capable OIDC issuer (e.g., SPIRE OIDC Discovery matching
  # `spiffe_spire_server_p384.conf` or enterprise IdP). Note: GitHub's native public OIDC
  # (`token.actions.githubusercontent.com`) currently signs with RS256 and requires an ES384
  # federation/token-exchange broker before enforcing `jwt_supported_algs = ["ES384", "PS384"]`.
  oidc_discovery_url = "https://oidc.prod.example.internal"
  bound_issuer       = "https://oidc.prod.example.internal"
  # Strictly allow CNSA/PP-26-4956 interim-safe JWS algorithms (ban RS256/ES256/HS256/none)
  jwt_supported_algs = ["ES384", "PS384"]
}

resource "vault_jwt_auth_backend_role" "ci_release_signer" {
  backend         = vault_jwt_auth_backend.spire_or_enterprise_oidc.path
  role_name       = "ci-release-signer"
  role_type       = "jwt"
  token_policies  = ["pki-int-p384-issue"]
  user_claim      = "sub"
  bound_audiences = ["https://vault.example.internal"]
  bound_claims = {
    sub = "spiffe://prod.example.internal/ns/release/sa/signer"
  }
  token_ttl     = 300
  token_max_ttl = 900
}
"""

SIGSTORE_POLICY_CONTROLLER_P384_YAML = """# Plan B [P1.2 / Wave B4.3] — Hardened CNCF Sigstore Policy Controller ClusterImagePolicy
# Epistemic basis: OFFICIAL_POLICY (SLSA v1.0, NSA PP-26-4956, Sigstore policy.sigstore.dev/v1beta1).
# Enforces fail-closed `mode: enforce`, Rekor transparency log verification (zero `insecureIgnoreTlog`),
# and CUE policy requiring BOTH pinned GitHub OIDC keyless attestation AND secondary P-384 KMS signature.
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: planb-dual-signed-p384-enforce
spec:
  mode: enforce
  images:
    - glob: "ghcr.io/example-org/**"
  authorities:
    - name: keyless-github-oidc
      keyless:
        url: https://fulcio.sigstore.dev
        identities:
          - issuer: https://token.actions.githubusercontent.com
            subjectRegExp: "^https://github\\\\.com/example-org/[^/]+/\\\\.github/workflows/release\\\\.yml@refs/tags/v[0-9]+\\\\.[0-9]+\\\\.[0-9]+$"
      ctlog:
        url: https://rekor.sigstore.dev
    - name: kms-p384-release-anchor
      key:
        kms: "gcpkms://projects/example-prod/locations/global/keyRings/release-p384/cryptoKeys/cosign-p384/cryptoKeyVersions/1"
        hashAlgorithm: sha384
      ctlog:
        url: https://rekor.sigstore.dev
  policy:
    type: cue
    includeSpec: false
    data: |
      package sigstore
      authorityMatches: {
        "keyless-github-oidc": {
          signatures: [_, ...]
        }
        "kms-p384-release-anchor": {
          signatures: [_, ...]
        }
      }
"""

# ---------------------------------------------------------------------------
# Plan B Round 3 — Wave B5.3: Institutional BIP-174/370 PSBT v2, FIPS 140-3
# HSM Hedged ECDSA, Safe Timelock Guard & CGGMP21/DKLs23 MPC Custody Policies
# ---------------------------------------------------------------------------

BTC_PSBT_AIRGAP_SIGNING_POLICY_YAML = """# Plan B [P1.3 / Wave B5.3] — Institutional Bitcoin BIP-174 / BIP-370 (PSBT v2) Air-Gapped Signing Policy
# Epistemic basis:
#   - PEER_REVIEWED: Google QAI / Stanford / EF arXiv:2603.28846 (<500k physical qubits for exposed secp256k1 pubkeys)
#   - OFFICIAL_POLICY: BIP-174 / BIP-370 PSBT v2, BIP-360 P2MR tracking, FIPS 186-5 Hedged ECDSA
apiVersion: custody.socrateai.org/v1
kind: BitcoinPsbtSigningPolicy
metadata:
  name: institutional-btc-psbt-v2-airgap-policy
spec:
  psbt_version_min: 2
  require_full_utxo_verification: true
  require_bip32_derivation_origin: true
  require_change_output_verification: true
  allowed_sighash_types:
    - SIGHASH_ALL
  max_fee_rate_sat_vb: 250
  max_fee_share_pct: 5.0
  max_fee_sats: 1000000
  forbid_p2tr_and_p2pk_outputs: true
  allowed_cold_output_scripts:
    - P2WSH
    - P2WPKH
    - P2MR
  forbid_address_reuse: true
  require_zero_private_key_export: true
  mandatory_hedged_rfc6979_and_post_sign_verify: true
"""

HSM_PKCS11_HEDGED_ECDSA_POLICY_YAML = """# Plan B [P1.3 / Wave B5.3] — FIPS 140-3 Level 3 HSM / PKCS#11 Custody Signer Policy
# Epistemic basis: OFFICIAL_POLICY (FIPS 140-3 Level 3, FIPS 186-5 Hedged ECDSA, NSA PP-26-4956).
# Defeats partial-nonce HNP lattice recovery AND single-fault glitch attacks on pure deterministic RFC 6979.
apiVersion: custody.socrateai.org/v1
kind: HsmCustodySignerPolicy
metadata:
  name: institutional-fips140-3-hedged-ecdsa-hsm
spec:
  fips_140_3_level_min: 3
  ecdsa_nonce_mode: FIPS_186_5_HEDGED_RFC6979_CSPRNG
  post_sign_self_verify_required: true
  key_extractable: false
  key_sensitive: true
  allow_raw_hash_blind_signing: false
  quorum_m_of_n_min: 2
  hardware_attestation_required: true
  audit_log_tamper_evident: true
  allowed_curves_interim:
    - secp384r1
    - secp256k1_hash_hidden_only
"""

ETH_SAFE_TIMELOCK_GUARD_POLICY_JSON = """{
  "schema": "socrateai.eth_safe_timelock_guard_policy/v1",
  "epistemic_basis": {
    "quantum_margin": "PEER_REVIEWED (arXiv:2603.28846)",
    "operational_controls": "OFFICIAL_POLICY (Safe v1.4.1+, Zodiac Delay Modifier, EIP-712)"
  },
  "require_contract_only_safe": true,
  "forbid_eip7702_delegated_owners": true,
  "min_owner_threshold": 3,
  "min_owner_count": 5,
  "timelock_delay_seconds": 86400,
  "timelock_expiration_seconds": 604800,
  "allow_delegatecall": false,
  "allow_blind_eth_sign": false,
  "require_eip712_domain_chain_id_binding": true,
  "allow_unlimited_erc20_approvals": false,
  "require_simulation_and_commit_reveal": true
}
"""

MPC_THRESHOLD_ECDSA_CUSTODY_POLICY_YAML = """# Plan B [P1.3 / Wave B5.3] — Institutional Threshold ECDSA / MPC Custody Policy (CGGMP21 / DKLs23)
# Epistemic basis:
#   - PEER_REVIEWED: CVE-2023-33241 (BitForge) proves unverified Paillier/factoring proofs in GG18/GG20 leak key shares.
#   - OFFICIAL_POLICY: Enforces identifiable abort, full ZKP verification, proactive share refresh & multi-region isolation.
apiVersion: custody.socrateai.org/v1
kind: MpcThresholdCustodyPolicy
metadata:
  name: institutional-mpc-cggmp21-dkls23-policy
spec:
  protocol_allowlist:
    - CGGMP21
    - DKLS23
  require_identifiable_abort: true
  require_paillier_blum_and_no_small_factors_zkp: true
  min_threshold_t: 2
  min_parties_n: 3
  require_proactive_key_refresh_days: 30
  forbid_single_vendor_colocated_shares: true
  require_tee_or_hsm_backed_shares: true
"""

# ---------------------------------------------------------------------------
# Plan B Round 3 — Wave B6.3: Native K8s ValidatingAdmissionPolicy (CEL),
# In-Toto v1 CBOM Attestation Policy, OpenTelemetry Hardened Collector &
# Multi-Framework Compliance Matrix (CNSA 2.0 / NIST IR 8547 / Chrome 164 / DORA / PCI 4.0.1)
# ---------------------------------------------------------------------------

K8S_VALIDATING_ADMISSION_CBOM_CEL_YAML = """# Plan B [P1.4 / Wave B6.3] — Kubernetes 1.30+ Native ValidatingAdmissionPolicy (CEL) for CBOM Gate
# Epistemic basis: OFFICIAL_POLICY / OPERATIONAL_GOVERNANCE (NSA PP-26-4956, Chrome 164, K8s admissionregistration.k8s.io/v1).
# Fail-closed native admission (zero webhook latency): requires SHA-256 CBOM digest & PASS verdict on production workloads.
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: cryptoshield-cbom-pqc-gate-cel
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: ["apps"]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["deployments", "statefulsets", "daemonsets"]
  validations:
    - expression: >-
        has(object.spec.template.metadata) &&
        has(object.spec.template.metadata.annotations) &&
        'cryptoshield.socrateai.org/cbom-sha256' in object.spec.template.metadata.annotations &&
        object.spec.template.metadata.annotations['cryptoshield.socrateai.org/cbom-sha256'].matches('^[0-9a-f]{64}$')
      message: "Workload must declare a valid 64-hex cryptoshield.socrateai.org/cbom-sha256 annotation."
    - expression: >-
        has(object.spec.template.metadata) &&
        has(object.spec.template.metadata.annotations) &&
        'cryptoshield.socrateai.org/pqc-gate-verdict' in object.spec.template.metadata.annotations &&
        object.spec.template.metadata.annotations['cryptoshield.socrateai.org/pqc-gate-verdict'] == 'PASS'
      message: "Workload requires cryptoshield.socrateai.org/pqc-gate-verdict=PASS from CryptoShield CBOM gate."
    - expression: >-
        !has(object.spec.template.spec.hostNetwork) || !object.spec.template.spec.hostNetwork
      message: "Production workloads must not enable hostNetwork."
    - expression: >-
        object.spec.template.spec.containers.all(c,
          has(c.securityContext) &&
          (!has(c.securityContext.privileged) || !c.securityContext.privileged) &&
          has(c.securityContext.allowPrivilegeEscalation) && !c.securityContext.allowPrivilegeEscalation
        ) &&
        (!has(object.spec.template.spec.initContainers) ||
         object.spec.template.spec.initContainers.all(c,
          has(c.securityContext) &&
          (!has(c.securityContext.privileged) || !c.securityContext.privileged) &&
          has(c.securityContext.allowPrivilegeEscalation) && !c.securityContext.allowPrivilegeEscalation
        ))
      message: "All containers and initContainers must disable privileged mode and allowPrivilegeEscalation."
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: cryptoshield-cbom-pqc-gate-cel-binding
spec:
  policyName: cryptoshield-cbom-pqc-gate-cel
  validationActions:
    - Deny
  matchResources:
    namespaceSelector:
      matchLabels:
        cryptoshield.socrateai.org/enforce: "true"
"""

IN_TOTO_CBOM_ATTESTATION_POLICY_JSON = """{
  "schema": "socrateai.in_toto_cbom_attestation_policy/v1",
  "epistemic_tag": "OFFICIAL_POLICY / OPERATIONAL_GOVERNANCE",
  "statement_type": "https://in-toto.io/Statement/v1",
  "dsse_payload_type": "application/vnd.in-toto+json",
  "allowed_predicate_types": [
    "https://cyclonedx.org/bom/v1.6",
    "https://socrateai.org/attestations/cbom-gate/v1"
  ],
  "allowed_dsse_signature_algs": [
    "ES384",
    "PS384",
    "ML-DSA-87"
  ],
  "forbid_unsigned_envelopes": true,
  "require_rekor_tlog_inclusion": true,
  "require_subject_sha256_digest": true,
  "max_attestation_age_hours": 168
}
"""

OTEL_COLLECTOR_CRYPTOSHIELD_PIPELINE_YAML = """# Plan B [P1.4 / Wave B6.3] — Hardened OpenTelemetry Collector Pipeline for Zero-PII CryptoShield Telemetry
# Epistemic basis: OFFICIAL_POLICY / OPERATIONAL_GOVERNANCE (NSA PP-26-4956 Action 2 TLS 1.3 + P-384 mTLS).
extensions:
  health_check:
    endpoint: 127.0.0.1:13133

receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
        tls:
          min_version: "1.3"
          cert_file: /etc/otelcol/certs/collector-p384.crt
          key_file: /etc/otelcol/certs/collector-p384.key
          client_ca_file: /etc/otelcol/certs/ca-p384.crt

processors:
  memory_limiter:
    check_interval: 5s
    limit_mib: 256
  batch:
    timeout: 5s
    send_batch_size: 512
  attributes/scrub_pii:
    actions:
      - key: user.email
        action: delete
      - key: client.address
        action: delete
      - key: http.request.header.authorization
        action: delete

exporters:
  otlp/siem:
    endpoint: siem-ingest.example.internal:4317
    tls:
      insecure: false
      insecure_skip_verify: false
      min_version: "1.3"
      ca_file: /etc/otelcol/certs/ca-p384.crt
      cert_file: /etc/otelcol/certs/collector-p384.crt
      key_file: /etc/otelcol/certs/collector-p384.key

service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [memory_limiter, attributes/scrub_pii, batch]
      exporters: [otlp/siem]
    metrics:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [otlp/siem]
"""

COMPLIANCE_CONTROL_MATRIX_CNSA2_DORA_PCI4_YAML = """# Plan B [P1.4 / Wave B6.3] — Multi-Framework Cryptographic Compliance Control Matrix Policy
# Epistemic basis: OFFICIAL_POLICY / OPERATIONAL_GOVERNANCE (NSA PP-26-4956, CNSA 2.0, NIST IR 8547, Chrome 164, EU DORA, PCI-DSS 4.0.1).
apiVersion: compliance.socrateai.org/v1
kind: CryptoComplianceControlMatrix
metadata:
  name: enterprise-cnsa2-dora-pci4-matrix
spec:
  require_signed_cbom_attestation: true
  forbid_unverified_waivers: true
  max_evidence_age_days: 30
  max_waiver_duration_days: 90
  frameworks:
    - id: NSA-PP-26-4956-CNSA2
      controls: ["PP-26-4956-A2", "PP-26-4956-A3", "CNSA-2.0"]
      max_forbidden: 0
      max_deprecated_deadline: 0
    - id: CHROME-164-CA-FREEZE
      controls: ["CHROME-164-CA-P384"]
      cutoff_date: "2027-03-15"
      max_deprecated_deadline: 0
    - id: NIST-IR-8547
      controls: ["NIST-IR-8547-INV", "FIPS-203-204-205"]
      pqc_hybrid_required_before: "2030-01-01"
    - id: EU-DORA-ART9
      controls: ["DORA-ART9-2", "DORA-RTS-ART6"]
      require_tamper_evident_attestation: true
    - id: PCI-DSS-4.0.1-R4
      controls: ["PCI-4.2.1", "PCI-12.3.3"]
      tls_min_version: "1.3"
"""

# ---------------------------------------------------------------------------
# Plan B Round 4 — Wave B1.4: Edge CDN (Cloudflare), cert-manager P-384,
# Kubernetes Gateway API (Envoy Gateway) & etcd Control-Plane TLS 1.3 Templates
# ---------------------------------------------------------------------------

CLOUDFLARE_EDGE_TLS13_POLICY_TF = """# Plan B [P0.4 / Wave B1.4] — Cloudflare Edge TLS 1.3 Strict + Authenticated Origin Pulls (Terraform)
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2 TLS 1.3 floor, Chrome 164 CA freeze, RFC 10024 PQ/T edge).
# Enforces end-to-end strict origin certificate verification, TLS 1.3 minimum, HSTS preload, and mTLS origin pulls.

variable "cloudflare_zone_id" {
  type        = string
  description = "Cloudflare Zone ID injected via environment/workspace (never hardcode tokens or zone IDs)."
}

resource "cloudflare_zone_settings_override" "cryptoshield_tls13_strict" {
  zone_id = var.cloudflare_zone_id

  settings {
    ssl                      = "strict"
    min_tls_version          = "1.3"
    tls_1_3                  = "on"
    always_use_https         = "on"
    automatic_https_rewrites = "on"
    tls_client_auth          = "on"

    security_header {
      enabled            = true
      preload            = true
      max_age            = 31536000
      include_subdomains = true
      nosniff            = true
    }
  }
}
"""

K8S_CERT_MANAGER_P384_ISSUER_YAML = """# Plan B [P0.4 / Wave B1.4] — CNCF cert-manager v1 ECDSA P-384 ClusterIssuer & Rotating Certificate
# Epistemic basis: OFFICIAL_POLICY (Chrome 164 Mar 15 2027 CA freeze, NSA PP-26-4956 Action 3 P-384 interim floor).
# Eliminates default legacy 2048-bit key generation and enforces fresh private-key rotation on every renewal.
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: letsencrypt-prod-p384
spec:
  acme:
    server: https://acme-v02.api.letsencrypt.org/directory
    email: pki-ops@example.internal
    privateKeySecretRef:
      name: acme-account-p384-key
    solvers:
      - http01:
          ingress:
            ingressClassName: nginx
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: prod-edge-p384-tls
  namespace: production
spec:
  secretName: prod-edge-p384-tls-secret
  duration: 720h
  renewBefore: 240h
  issuerRef:
    name: letsencrypt-prod-p384
    kind: ClusterIssuer
    group: cert-manager.io
  privateKey:
    algorithm: ECDSA
    size: 384
    encoding: PKCS8
    rotationPolicy: Always
  dnsNames:
    - api.example.internal
"""

K8S_GATEWAY_API_TLS13_POLICY_YAML = """# Plan B [P0.4 / Wave B1.4] — Kubernetes Gateway API v1 + Envoy Gateway ClientTrafficPolicy & BackendTLSPolicy
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2 TLS 1.3 floor, Chrome 164 P-384 WebPKI, RFC 8446).
# Replaces legacy Ingress annotations with typed Gateway API TLS 1.3 edge termination and strict backend CA validation.
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: cryptoshield-edge-gw
  namespace: production
spec:
  gatewayClassName: eg
  listeners:
    - name: https-p384
      protocol: HTTPS
      port: 443
      hostname: api.example.internal
      tls:
        mode: Terminate
        certificateRefs:
          - group: ""
            kind: Secret
            name: prod-edge-p384-tls-secret
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: ClientTrafficPolicy
metadata:
  name: cryptoshield-gw-tls13-policy
  namespace: production
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: Gateway
      name: cryptoshield-edge-gw
  tls:
    minVersion: "1.3"
    alpnProtocols:
      - h2
---
apiVersion: gateway.networking.k8s.io/v1alpha3
kind: BackendTLSPolicy
metadata:
  name: cryptoshield-backend-mtls-policy
  namespace: production
spec:
  targetRefs:
    - group: ""
      kind: Service
      name: backend-api
  validation:
    hostname: backend.production.svc.cluster.local
    caCertificateRefs:
      - group: ""
        kind: ConfigMap
        name: cluster-p384-ca-bundle
"""

ETCD_TLS13_P384_CLUSTER_YAML = """# Plan B [P0.4 / Wave B1.4] — CNCF Kubernetes Control-Plane etcd v3.5+/v3.6 TLS 1.3 P-384 mTLS Config
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2 TLS 1.3, Action 3 P-384 mTLS, CIS Kubernetes Benchmark).
# Enforces mandatory client & peer certificate authentication, TLS 1.3 minimum, zero cleartext HTTP, and zero auto-tls.
name: etcd-prod-node-1
data-dir: /var/lib/etcd
listen-peer-urls: https://10.0.1.11:2380
listen-client-urls: https://10.0.1.11:2379
initial-advertise-peer-urls: https://10.0.1.11:2380
advertise-client-urls: https://10.0.1.11:2379
tls-min-version: "TLS1.3"
client-transport-security:
  cert-file: /etc/etcd/pki/server-p384.crt
  key-file: /etc/etcd/pki/server-p384.key
  client-cert-auth: true
  trusted-ca-file: /etc/etcd/pki/ca-p384.crt
  auto-tls: false
peer-transport-security:
  cert-file: /etc/etcd/pki/peer-p384.crt
  key-file: /etc/etcd/pki/peer-p384.key
  client-cert-auth: true
  trusted-ca-file: /etc/etcd/pki/peer-ca-p384.crt
  auto-tls: false
"""

# ---------------------------------------------------------------------------
# Plan B Round 4 — Wave B2.4: Plonky3/WHIR FRI Soundness, Fiat-Shamir
# Transcript Hardening, ZK-Rollup Multi-Prover Gate & EIP-4844 KZG DA Transition
# ---------------------------------------------------------------------------

PLONKY3_FRI_WHIR_SECURITY_POLICY_YAML = """# Plan B [P0.4 / Wave B2.4] — Plonky3 / WHIR Hash-Based STARK & FRI Soundness Policy
# Epistemic basis: VERIFIED_MATH / PEER_REVIEWED (Ben-Sasson FRI / Johnson bound, ethSTARK, Plonky3/WHIR).
# Enforces >=124-bit conjectured and >=100-bit proven Johnson-bound FRI soundness with 124-bit extension field & 256-bit hash.
apiVersion: zk.socrateai.org/v1
kind: Plonky3FriWhirSecurityPolicy
metadata:
  name: prod-plonky3-whir-stark-floor
spec:
  field_profile: KoalaBear_Ext4_124b
  hash_commitment: BLAKE3_256
  log_blowup_min: 3
  num_queries_min: 56
  pow_grinding_bits_min: 16
  extension_field_bits_min: 124
  min_conjectured_bits: 124
  min_proven_johnson_bits: 100
  forbid_pairing_snark_wrapper: true
"""

FIAT_SHAMIR_TRANSCRIPT_HARDENING_POLICY_YAML = """# Plan B [P0.4 / Wave B2.4] — Frozen Heart Defense: Fiat-Shamir Transcript Integrity Policy
# Epistemic basis: VERIFIED_MATH / OFFICIAL_POLICY (Frozen Heart disclosure, RFC 9380 domain separation).
# Prevents forged ZK proofs from unabsorbed public inputs, missing VK absorption, or weak/truncated transcript sponges.
apiVersion: zk.socrateai.org/v1
kind: FiatShamirTranscriptPolicy
metadata:
  name: prod-fiat-shamir-transcript-guard
spec:
  require_domain_separation_tag: true
  absorb_vk_and_public_inputs_first: true
  forbid_unabsorbed_public_inputs: true
  forbid_legacy_or_truncated_hash: true
  sponge_capacity_bits_min: 256
  hash_function_allowlist:
    - BLAKE3
    - SHA3-256
    - SHA-384
    - POSEIDON2-256
"""

ZK_ROLLUP_PROOF_AGGREGATION_GATE_YAML = """# Plan B [P0.4 / Wave B2.4] — L2 ZK-Rollup Multi-Prover Diversity & Verifier Timelock Settlement Policy
# Epistemic basis: OFFICIAL_POLICY / OPERATIONAL_GOVERNANCE (NSA PP-26-4956, L2BEAT Stage-2 defense-in-depth).
# Eliminates single-prover pairing trust and instant admin verifier-swap risk via multi-prover quorum + 7-day timelock.
apiVersion: zk.socrateai.org/v1
kind: ZkRollupSettlementGatePolicy
metadata:
  name: prod-l2-multi-prover-settlement-gate
spec:
  require_multi_prover_diversity: true
  min_independent_prover_families: 2
  forbid_single_pairing_settlement: true
  require_onchain_vk_hash_pinning: true
  forbid_instant_admin_verifier_upgrade: true
  challenge_window_seconds_min: 86400
  require_timelock_verifier_upgrade_seconds_min: 604800
  approved_prover_families:
    - SP1_COMPRESSED_STARK
    - RISC0_SUCCINCT_STARK
    - PLONKY3_WHIR_STARK
"""

EIP4844_KZG_DA_PQC_TRANSITION_POLICY_JSON = """{
  "schema": "socrateai.eip4844_kzg_da_pqc_transition_policy/v1",
  "epistemic_tag": "OFFICIAL_POLICY / PEER_REVIEWED",
  "da_commitment_scheme": "EIP-4844-KZG-INTERIM",
  "pqc_da_migration_target": "FRI-WHIR-HASH-DAS",
  "forbid_legacy_pairing_ceremony": true,
  "require_ceremony_transcript_verification": true,
  "require_da_hash_commitment_dual_anchor": true,
  "max_blob_finality_trust_window_days": 18
}
"""

# ---------------------------------------------------------------------------
# Plan B Round 4 — Wave B3.4: HashiCorp Consul Connect mTLS P-384,
# Cloudflare Tunnel (cloudflared) ZTNA, CNCF Calico WireGuard & Nebula Mesh
# ---------------------------------------------------------------------------

CONSUL_CONNECT_MTLS_P384_HCL = """# Plan B [P1.4 / Wave B3.4] — HashiCorp Consul Connect Service Mesh TLS 1.3 + P-384 mTLS
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2 TLS 1.3, Action 3 P-384 CA, Zero-Trust mTLS).
# Enforces TLSv1_3 minimum, strict incoming/outgoing/hostname verification, gossip encryption, and EC P-384 CA.

datacenter = "prod-dc1"
data_dir   = "/opt/consul/data"

encrypt_verify_incoming = true
encrypt_verify_outgoing = true

tls {
  defaults {
    ca_file         = "/etc/consul.d/pki/consul-ca-p384.pem"
    cert_file       = "/etc/consul.d/pki/server-p384.pem"
    key_file        = "/etc/consul.d/pki/server-p384.key"
    tls_min_version = "TLSv1_3"
    verify_incoming = true
    verify_outgoing = true
  }
  internal_rpc {
    verify_server_hostname = true
  }
}

connect {
  enabled     = true
  ca_provider = "consul"
  ca_config {
    private_key_type      = "ec"
    private_key_bits      = 384
    leaf_cert_ttl         = "72h"
    intermediate_cert_ttl = "8760h"
  }
}
"""

CLOUDFLARED_TUNNEL_TLS13_ZTNA_YAML = """# Plan B [P1.4 / Wave B3.4] — Cloudflare Zero Trust Tunnel (cloudflared) Hardened TLS 1.3 Origin Policy
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2 TLS 1.3, Zero-Trust Origin Verification).
# Enforces strict origin CA verification (`noTLSVerify: false`), HTTP/2 TLS 1.3 origin transport, and default-404 catch-all.
tunnel: 11111111-2222-3333-4444-555555555555
credentials-file: /etc/cloudflared/tunnel-credentials.json
protocol: http2
originRequest:
  noTLSVerify: false
  http2Origin: true
  originServerName: api.example.internal
  caPool: /etc/cloudflared/origin-ca-p384.pem
ingress:
  - hostname: api.example.internal
    service: https://10.0.2.10:8443
    originRequest:
      noTLSVerify: false
      originServerName: api.example.internal
  - service: http_status:404
"""

CALICO_WIREGUARD_ENCRYPTION_POLICY_YAML = """# Plan B [P1.4 / Wave B3.4] — CNCF Calico Cluster-Wide WireGuard CNI Encryption & Default-Deny Policy
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956, CIS Kubernetes Benchmark, Zero-Trust Pod-to-Pod Encryption).
# Enforces cluster-wide WireGuard node-to-node encryption (IPv4 + IPv6) and default-drop endpoint-to-host posture.
apiVersion: projectcalico.org/v3
kind: FelixConfiguration
metadata:
  name: default
spec:
  wireguardEnabled: true
  wireguardEnabledV6: true
  defaultEndpointToHostAction: Drop
  bpfEnabled: true
---
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: cryptoshield-default-deny-pod-traffic
spec:
  selector: projectcalico.org/namespace != "kube-system"
  types:
    - Ingress
    - Egress
"""

NEBULA_MESH_P384_OVERLAY_YAML = """# Plan B [P1.4 / Wave B3.4] — Nebula Zero-Trust Overlay Mesh (AES-256-GCM + Strict Revocation & Default-Drop Firewall)
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956, CNSA 2.0 AES-256-GCM AEAD, Zero-Trust Mesh).
# Cryptographic boundary note (RT-B34-M3): Upstream Nebula protobuf certs support Curve25519 / NIST 256-bit curves only
# (NOT P-384). Pair this AES-256-GCM overlay with an RFC 8784 PPK / Rosenpass / PQC underlay for HNDL defense, and enforce
# immediate disconnect on expired/revoked certs (`disconnect_invalid: true`) plus strict default-drop firewall rules.
pki:
  ca: /etc/nebula/ca.crt
  cert: /etc/nebula/host.crt
  key: /etc/nebula/host.key
  disconnect_invalid: true

cipher: aes

lighthouse:
  am_lighthouse: false
  interval: 60
  hosts:
    - "10.100.0.1"

listen:
  host: 0.0.0.0
  port: 4242

punchy:
  punch: true
  respond: true

tun:
  disabled: false
  dev: nebula1
  mtu: 1300

firewall:
  outbound_action: drop
  inbound_action: drop
  outbound:
    - port: 443
      proto: tcp
      groups:
        - prod-api
  inbound:
    - port: 8443
      proto: tcp
      groups:
        - prod-gateway
"""

# ---------------------------------------------------------------------------
# Plan B Round 4 — Wave B4.4: Keycloak OIDC ES384, CNCF Dex OIDC,
# CNCF Argo CD GitOps Signature Policy & CNCF Flux CD OCI Verify Policy
# ---------------------------------------------------------------------------

KEYCLOAK_REALM_ES384_OIDC_JSON = """{
  "realm": "cryptoshield-prod",
  "displayName": "SocrateAI CryptoShield Hardened OIDC Realm (Plan B Wave B4.4)",
  "enabled": true,
  "sslRequired": "all",
  "defaultSignatureAlgorithm": "ES384",
  "accessTokenLifespan": 300,
  "ssoSessionIdleTimeout": 1800,
  "revokeRefreshToken": true,
  "refreshTokenMaxReuse": 0,
  "bruteForceProtected": true,
  "verifyEmail": true,
  "clients": [
    {
      "clientId": "cryptoshield-api-gateway",
      "protocol": "openid-connect",
      "enabled": true,
      "publicClient": false,
      "standardFlowEnabled": true,
      "implicitFlowEnabled": false,
      "directAccessGrantsEnabled": false,
      "serviceAccountsEnabled": false,
      "attributes": {
        "pkce.code.challenge.method": "S256",
        "id.token.signed.response.alg": "ES384",
        "access.token.signed.response.alg": "ES384",
        "user.info.response.signature.alg": "ES384"
      }
    }
  ]
}
"""

DEX_OIDC_ES384_CONFIG_YAML = """# Plan B [P1.4 / Wave B4.4] — CNCF Dex OIDC Identity Broker Hardened TLS 1.3 Configuration
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2 TLS 1.3, RFC 8725 / OAuth 2.1 Authorization Code + PKCE).
# Enforces HTTPS-only issuer & TLS 1.3 listener, disables legacy static password DB, and forbids implicit OAuth flows.
issuer: https://dex.example.internal

storage:
  type: kubernetes
  config:
    inCluster: true

web:
  https: 0.0.0.0:5556
  tlsCert: /etc/dex/tls/tls-p384.crt
  tlsKey: /etc/dex/tls/tls-p384.key
  tlsMinVersion: "1.3"

oauth2:
  skipApprovalScreen: false
  responseTypes:
    - code

expiry:
  signingKeys: "6h"
  idTokens: "15m"
  refreshTokens:
    reuseInterval: "0s"
    validIfNotUsedFor: "24h"
    absoluteLifetime: "168h"

enablePasswordDB: false
"""

ARGOCD_GITOPS_SIGNATURE_POLICY_YAML = """# Plan B [P1.4 / Wave B4.4] — CNCF Argo CD GitOps TLS 1.3 & Cryptographic Commit Signature Policy
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2 TLS 1.3, SLSA v1.0 Source Integrity, Zero-Trust GitOps).
# Enforces TLS 1.3 across API/repo/Dex servers, disables cleartext `server.insecure` & static admin, and pins AppProject signature keys.
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-cmd-params-cm
  namespace: argocd
data:
  server.insecure: "false"
  server.tls.minversion: "1.3"
  reposerver.tls.minversion: "1.3"
  dexserver.tls.minversion: "1.3"
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-cm
  namespace: argocd
data:
  accounts.admin.enabled: "false"
  url: "https://argocd.example.internal"
---
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata:
  name: cryptoshield-prod
  namespace: argocd
spec:
  description: Hardened production GitOps project with mandatory signed commits
  sourceRepos:
    - "https://github.com/org/gitops-prod.git"
  destinations:
    - namespace: "prod-apps"
      server: "https://kubernetes.default.svc"
  signatureKeys:
    - keyID: "F1E2D3C4B5A69788"
"""

FLUX_NOTATION_OCI_VERIFY_POLICY_YAML = """# Plan B [P1.4 / Wave B4.4] — CNCF Flux CD v2 Signed OCI & GitRepository Supply-Chain Policy
# Epistemic basis: OFFICIAL_POLICY (SLSA v1.0, NSA PP-26-4956, Zero-Trust GitOps Artifact Verification).
# Enforces TLS-only OCI/Git transport (`insecure: false`) and mandatory Cosign/Notation + GPG signature verification.
apiVersion: source.toolkit.fluxcd.io/v1beta2
kind: OCIRepository
metadata:
  name: prod-manifests
  namespace: flux-system
spec:
  interval: 5m
  url: oci://ghcr.io/org/prod-manifests
  ref:
    tag: v2.24.0
  insecure: false
  verify:
    provider: cosign
    secretRef:
      name: cosign-p384-pub
---
apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata:
  name: prod-gitops
  namespace: flux-system
spec:
  interval: 5m
  url: https://github.com/org/prod-gitops.git
  ref:
    branch: main
  verify:
    mode: HEAD
    secretRef:
      name: git-gpg-pubkeys
"""

# ---------------------------------------------------------------------------
# Workstream B5 [P1.4 / Wave B5.4]: Cloud KMS HSM Signers, Bitcoin Miniscript
# Vaults, Ethereum Web3Signer Remote Validators & EIP-712/Permit2 Guardrails
# ---------------------------------------------------------------------------

CLOUD_KMS_SIGNING_KEY_POLICY_TF = """# Plan B [P1.4 / Wave B5.4] — Multi-Cloud KMS / CloudHSM Asymmetric Signing Key Policy (AWS / GCP / Azure)
# Epistemic basis:
#   - OFFICIAL_POLICY: NSA PP-26-4956, CNSA 2.0, Chrome 164 (Mar 15 2027), FIPS 140-3 Level 3 HSM non-exportable keys.
#   - PEER_REVIEWED: arXiv:2603.28846 (secp256k1/P-256 margin erosion -> mandate P-384 / HSM-backed signing keys).

resource "aws_kms_key" "custody_p384_signer" {
  description              = "CryptoShield Plan B5.4 P-384 signing key (non-exportable, 30-day deletion window)"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P384"
  deletion_window_in_days  = 30
  multi_region             = false

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowCustodySignerRoleOnly"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${var.aws_account_id}:role/custody-signer-p384" }
        Action    = ["kms:Sign", "kms:GetPublicKey", "kms:DescribeKey"]
        Resource  = "*"
      }
    ]
  })
}

resource "google_kms_crypto_key" "custody_hsm_p384_signer" {
  name                       = "custody-hsm-p384-signer"
  key_ring                   = google_kms_key_ring.custody.id
  purpose                    = "ASYMMETRIC_SIGN"
  destroy_scheduled_duration = "2592000s"

  version_template {
    algorithm        = "EC_SIGN_P384_SHA384"
    protection_level = "HSM"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "azurerm_key_vault" "custody_hsm_vault" {
  name                       = "kv-cryptoshield-custody-hsm"
  location                   = var.azure_location
  resource_group_name        = var.azure_resource_group
  tenant_id                  = var.azure_tenant_id
  sku_name                   = "premium"
  soft_delete_retention_days = 90
  purge_protection_enabled   = true
}

resource "azurerm_key_vault_key" "custody_hsm_p384_signer" {
  name         = "custody-hsm-p384-signer"
  key_vault_id = azurerm_key_vault.custody_hsm_vault.id
  key_type     = "EC-HSM"
  curve        = "P-384"
  key_opts     = ["sign", "verify"]
  exportable   = false
}
"""

BTC_MINISCRIPT_VAULT_POLICY_YAML = """# Plan B [P1.4 / Wave B5.4] — Institutional & Self-Custody Bitcoin BIP-380/388 Miniscript wsh() Vault Policy
# Epistemic basis:
#   - PEER_REVIEWED: Google QAI / Stanford / EF arXiv:2603.28846 (<500k physical qubits for exposed secp256k1 pubkeys)
#   - OFFICIAL_POLICY: BIP-380 Output Descriptors, BIP-388 Wallet Policies, BIP-68 CSV Timelocks, BIP-360 P2MR readiness
apiVersion: custody.socrateai.org/v1
kind: BitcoinMiniscriptVaultPolicy
metadata:
  name: institutional-btc-miniscript-wsh-timelock-vault
spec:
  descriptor_wrapper: "wsh"
  forbid_taproot_keypath: true
  require_bip388_wallet_policy_registration: true
  require_hardened_derivation_paths: true
  bip48_derivation_template: "m/48'/0'/0'/2'"
  min_active_quorum: 2
  min_total_signers: 3
  require_distinct_hardware_vendors: true
  require_csv_relative_timelock: true
  min_recovery_timelock_blocks: 4320
  max_recovery_timelock_blocks: 52560
  forbid_address_reuse: true
  forbid_non_standard_miniscript: true
  bip360_p2mr_migration_ready: true
"""

ETH_WEB3SIGNER_VALIDATOR_POLICY_YAML = """# Plan B [P1.4 / Wave B5.4] — Hardened Ethereum Web3Signer Institutional Validator & Remote Signer Policy
# Epistemic basis:
#   - OFFICIAL_POLICY: NSA PP-26-4956 Action 2 (mTLS, zero unauthenticated remote signing), EIP-3076 slashing protection.
#   - PEER_REVIEWED: arXiv:2603.28846 (zero plaintext local keystores; external HSM/Vault/KMS backed signing).
http-listen-host: "127.0.0.1"
http-listen-port: 9000
http-host-allowlist:
  - "signer.internal.example"
http-cors-origins:
  - "https://validator.internal.example"
tls-keystore-file: "/etc/web3signer/tls/p384_keystore.p12"
tls-keystore-password-file: "/run/secrets/web3signer_tls_pw"
tls-known-clients-file: "/etc/web3signer/tls/known_clients.txt"
tls-allow-any-client: false
slashing-protection-enabled: true
slashing-protection-db-url: "jdbc:postgresql://pg-slashing.internal.example:5432/web3signer?sslmode=verify-full"
slashing-protection-pruning-enabled: true
key-manager-backend: "hashicorp-vault-hsm"
allow-raw-blind-signing: false
metrics-enabled: true
metrics-host: "127.0.0.1"
"""

EIP712_PERMIT2_SIGNING_POLICY_JSON = """{
  "schema": "socrateai.eip712_permit2_signing_policy/v1",
  "epistemic_basis": {
    "quantum_margin": "PEER_REVIEWED (arXiv:2603.28846)",
    "signing_standard": "OFFICIAL_POLICY (EIP-712, EIP-2612, Permit2, EIP-7702 Defense)"
  },
  "require_domain_chain_id": true,
  "require_non_zero_verifying_contract": true,
  "forbid_unlimited_approvals": true,
  "max_permit_deadline_seconds": 3600,
  "max_permit2_expiration_seconds": 86400,
  "forbid_blind_eth_sign": true,
  "forbid_set_approval_for_all": true,
  "forbid_delegatecall_typed_data": true,
  "forbid_eip7702_authorization_signing": true,
  "require_spender_allowlist": true,
  "allowed_spenders": [
    "0x000000000022D473030F116dDEE9F6B43aC78BA3",
    "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45"
  ]
}
"""

# ---------------------------------------------------------------------------
# Industry Patch Kit Generator (`patches/industry_plan_b/`)
# ---------------------------------------------------------------------------

def generate_industry_plan_b_kit(out_dir: Path) -> Dict[str, Any]:
    """Write all general-industry Plan B (Workstreams B1–B6) drop-in templates to `out_dir`."""
    files_map: Dict[str, str] = {
        "b1_webpki_proxies/Caddyfile.p384_tls13": CADDY_P384_TLS13_CADDYFILE,
        "b1_webpki_proxies/haproxy_p384_tls13.cfg": HAPROXY_P384_TLS13_CFG,
        "b1_webpki_proxies/envoy_p384_tls13.yaml": ENVOY_P384_TLS13_YAML,
        "b1_webpki_proxies/apache_p384_tls13.conf": APACHE_P384_TLS13_CONF,
        "b1_webpki_proxies/k8s_ingress_p384_tls13.yaml": K8S_INGRESS_P384_TLS13_YAML,
        "b1_webpki_proxies/traefik_p384_tls13.yaml": TRAEFIK_P384_TLS13_YAML,
        "b1_webpki_proxies/aws_alb_tls13_pq_policy.tf": AWS_ALB_TLS13_PQ_POLICY_TF,
        "b1_webpki_proxies/aws_cloudfront_tls13_policy.tf": AWS_CLOUDFRONT_TLS13_POLICY_TF,
        "b1_webpki_proxies/gcp_cloud_lb_tls13_policy.tf": GCP_CLOUD_LB_TLS13_POLICY_TF,
        "b1_webpki_proxies/azure_app_gateway_tls13_policy.tf": AZURE_APP_GATEWAY_TLS13_POLICY_TF,
        "b1_webpki_proxies/kong_gateway_tls13_p384.conf": KONG_GATEWAY_TLS13_P384_CONF,
        "b1_webpki_proxies/dotnet_kestrel_tls13_p384.cs": DOTNET_KESTREL_TLS13_P384_CS,
        "b1_webpki_proxies/openssl35_rfc10024_hybrid.cnf": OPENSSL35_RFC10024_HYBRID_CNF,
        "b1_webpki_proxies/postgresql_p384_tls13.conf": POSTGRESQL_P384_TLS13_CONF,
        "b1_webpki_proxies/redis_valkey_p384_tls13.conf": REDIS_VALKEY_P384_TLS13_CONF,
        "b1_webpki_proxies/kafka_broker_p384_tls13.properties": KAFKA_BROKER_P384_TLS13_PROPERTIES,
        "b1_webpki_proxies/cloudflare_edge_tls13_policy.tf": CLOUDFLARE_EDGE_TLS13_POLICY_TF,
        "b1_webpki_proxies/k8s_cert_manager_p384_issuer.yaml": K8S_CERT_MANAGER_P384_ISSUER_YAML,
        "b1_webpki_proxies/k8s_gateway_api_tls13_policy.yaml": K8S_GATEWAY_API_TLS13_POLICY_YAML,
        "b1_webpki_proxies/etcd_tls13_p384_cluster.yaml": ETCD_TLS13_P384_CLUSTER_YAML,
        "b1_webpki_proxies/php_tls13_p384_hardened.php": PHP_TLS13_P384_HARDENED_PHP,
        "b1_webpki_proxies/mysql_mariadb_p384_tls13.cnf": MYSQL_MARIADB_P384_TLS13_CNF,
        "b1_webpki_proxies/mongodb_p384_tls13.yaml": MONGODB_P384_TLS13_YAML,
        "b1_webpki_proxies/rabbitmq_p384_tls13.conf": RABBITMQ_P384_TLS13_CONF,
        "b1_webpki_proxies/nodejs_tls13_p384_server.mjs": NODEJS_TLS13_P384_SERVER_MJS,
        "b1_webpki_proxies/gunicorn_uvicorn_tls13_p384.py": GUNICORN_UVICORN_TLS13_P384_PY,
        "b1_webpki_proxies/spring_boot_tomcat_tls13_p384.yml": SPRING_BOOT_TOMCAT_TLS13_P384_YML,
        "b1_webpki_proxies/go_tls13_p384_hybrid_server.go": GO_TLS13_P384_HYBRID_SERVER_GO,
        "b1_webpki_proxies/rustls_pqc_p384_server.rs": RUSTLS_PQC_P384_SERVER_RS,
        "b1_webpki_proxies/elasticsearch_opensearch_tls13_p384.yml": ELASTICSEARCH_OPENSEARCH_TLS13_P384_YML,
        "b1_webpki_proxies/postfix_smtp_tls13_p384.cf": POSTFIX_SMTP_TLS13_P384_CF,
        "b2_bn254_zk/gnark_bls12_381_migration.go": GNARK_BLS12_381_MIGRATION_GO,
        "b2_bn254_zk/StarkBridgeSettlementAdapter.sol": STARK_VERIFIER_BRIDGE_ADAPTER_SOL,
        "b2_bn254_zk/circom_to_bls12_381_or_stark.sh": CIRCOM_TO_BLS12_381_OR_STARK_SH,
        "b2_bn254_zk/eip2537_bls12_381_groth16_verifier.sol": EIP2537_BLS12_381_GROTH16_VERIFIER_SOL,
        "b2_bn254_zk/halo2_kzg_to_fri_stark_migration.rs": HALO2_KZG_TO_FRI_STARK_MIGRATION_RS,
        "b2_bn254_zk/zk_bridge_circuit_breaker_policy.yaml": ZK_BRIDGE_CIRCUIT_BREAKER_POLICY_YAML,
        "b2_bn254_zk/sp1_hash_stark_prover_policy.rs": SP1_HASH_STARK_PROVER_POLICY_RS,
        "b2_bn254_zk/risc0_stark_verifier_policy.rs": RISC0_STARK_VERIFIER_POLICY_RS,
        "b2_bn254_zk/noir_barretenberg_migration_policy.yaml": NOIR_BARRETENBERG_MIGRATION_POLICY_YAML,
        "b2_bn254_zk/cairo_stwo_stark_settlement_verifier.cairo": CAIRO_STWO_STARK_SETTLEMENT_VERIFIER_CAIRO,
        "b2_bn254_zk/plonky3_fri_whir_security_policy.yaml": PLONKY3_FRI_WHIR_SECURITY_POLICY_YAML,
        "b2_bn254_zk/fiat_shamir_transcript_hardening_policy.yaml": FIAT_SHAMIR_TRANSCRIPT_HARDENING_POLICY_YAML,
        "b2_bn254_zk/zk_rollup_proof_aggregation_gate.yaml": ZK_ROLLUP_PROOF_AGGREGATION_GATE_YAML,
        "b2_bn254_zk/eip4844_kzg_da_pqc_transition_policy.json": EIP4844_KZG_DA_PQC_TRANSITION_POLICY_JSON,
        "b3_vpn_ipsec/libreswan_rfc8784_ppk.conf": LIBRESWAN_RFC8784_PPK_CONF,
        "b3_vpn_ipsec/strongswan_rfc8784_ppk_swanctl.conf": STRONGSWAN_RFC8784_PPK_SWANCTL_CONF,
        "b3_vpn_ipsec/strongswan6_mlkem_ppk_swanctl.conf": STRONGSWAN6_MLKEM_PPK_SWANCTL_CONF,
        "b3_vpn_ipsec/rosenpass_wireguard_hybrid.toml": ROSENPASS_WIREGUARD_HYBRID_TOML,
        "b3_vpn_ipsec/wireguard_psk_rotator.sh": WIREGUARD_PSK_ROTATOR_SH,
        "b3_vpn_ipsec/openvpn_tls13_p384_tls_crypt_v2.conf": OPENVPN_TLS13_P384_TLS_CRYPT_V2_CONF,
        "b3_vpn_ipsec/wireguard_hardened_psk.conf": WIREGUARD_HARDENED_PSK_CONF,
        "b3_vpn_ipsec/istio_cilium_mesh_mtls_p384.yaml": ISTIO_CILIUM_MESH_MTLS_P384_YAML,
        "b3_vpn_ipsec/aws_site_to_site_vpn_ikev2_p384.tf": AWS_SITE_TO_SITE_VPN_IKEV2_P384_TF,
        "b3_vpn_ipsec/gcp_ha_vpn_ikev2_p384.tf": GCP_HA_VPN_IKEV2_P384_TF,
        "b3_vpn_ipsec/azure_vpn_gateway_ikev2_p384.tf": AZURE_VPN_GATEWAY_IKEV2_P384_TF,
        "b3_vpn_ipsec/linkerd_mtls_p384_policy.yaml": LINKERD_MTLS_P384_POLICY_YAML,
        "b3_vpn_ipsec/tailscale_headscale_ztna_acl.json": TAILSCALE_HEADSCALE_ZTNA_ACL_JSON,
        "b3_vpn_ipsec/consul_connect_mtls_p384.hcl": CONSUL_CONNECT_MTLS_P384_HCL,
        "b3_vpn_ipsec/cloudflared_tunnel_tls13_ztna.yaml": CLOUDFLARED_TUNNEL_TLS13_ZTNA_YAML,
        "b3_vpn_ipsec/calico_wireguard_encryption_policy.yaml": CALICO_WIREGUARD_ENCRYPTION_POLICY_YAML,
        "b3_vpn_ipsec/nebula_mesh_p384_overlay.yaml": NEBULA_MESH_P384_OVERLAY_YAML,
        "b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py": JWT_ES384_HS384_GUARD_PY,
        "b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.mjs": JWT_ES384_HS384_GUARD_MJS,
        "b4_ssh_jwt_supplychain/step_ssh_p384_ca.sh": STEP_SSH_P384_CA_SH,
        "b4_ssh_jwt_supplychain/cosign_dual_sign_workflow.yml": COSIGN_DUAL_SIGN_WORKFLOW_YML,
        "b4_ssh_jwt_supplychain/sshd_pqc_hybrid_p384.conf": SSHD_PQC_HYBRID_P384_CONF,
        "b4_ssh_jwt_supplychain/oidc_jwks_es384_policy.yaml": OIDC_JWKS_ES384_POLICY_YAML,
        "b4_ssh_jwt_supplychain/ssh_client_pqc_hybrid_p384.conf": SSH_CLIENT_PQC_HYBRID_P384_CONF,
        "b4_ssh_jwt_supplychain/git_ssh_p384_signing.gitconfig": GIT_SSH_P384_SIGNING_GITCONFIG,
        "b4_ssh_jwt_supplychain/kyverno_cosign_dual_verify_policy.yaml": KYVERNO_COSIGN_DUAL_VERIFY_POLICY_YAML,
        "b4_ssh_jwt_supplychain/gitlab_ci_cosign_p384_dual_sign.yml": GITLAB_CI_COSIGN_P384_DUAL_SIGN_YML,
        "b4_ssh_jwt_supplychain/github_actions_slsa_pqc_provenance.yml": GITHUB_ACTIONS_SLSA_PQC_PROVENANCE_YML,
        "b4_ssh_jwt_supplychain/spiffe_spire_server_p384.conf": SPIFFE_SPIRE_SERVER_P384_CONF,
        "b4_ssh_jwt_supplychain/hashicorp_vault_pki_p384_oidc.tf": HASHICORP_VAULT_PKI_P384_OIDC_TF,
        "b4_ssh_jwt_supplychain/sigstore_policy_controller_p384.yaml": SIGSTORE_POLICY_CONTROLLER_P384_YAML,
        "b4_ssh_jwt_supplychain/keycloak_realm_es384_oidc.json": KEYCLOAK_REALM_ES384_OIDC_JSON,
        "b4_ssh_jwt_supplychain/dex_oidc_es384_config.yaml": DEX_OIDC_ES384_CONFIG_YAML,
        "b4_ssh_jwt_supplychain/argocd_gitops_signature_policy.yaml": ARGOCD_GITOPS_SIGNATURE_POLICY_YAML,
        "b4_ssh_jwt_supplychain/flux_notation_oci_verify_policy.yaml": FLUX_NOTATION_OCI_VERIFY_POLICY_YAML,
        "b5_secp256k1_custody/btc_bip360_p2mr_readiness_checklist.yaml": BTC_BIP360_P2MR_READINESS_CHECKLIST_YAML,
        "b5_secp256k1_custody/safe_multisig_commit_reveal_policy.json": SAFE_MULTISIG_COMMIT_REVEAL_POLICY_JSON,
        "b5_secp256k1_custody/secp256k1_custody_sweep_dryrun.sh": SECP256K1_CUSTODY_SWEEP_DRYRUN_SH,
        "b5_secp256k1_custody/btc_wsh_multisig_descriptor_policy.yaml": BTC_WSH_MULTISIG_DESCRIPTOR_POLICY_YAML,
        "b5_secp256k1_custody/eth_erc4337_commit_reveal_guard.sol": ETH_ERC4337_COMMIT_REVEAL_GUARD_SOL,
        "b5_secp256k1_custody/eip7702_delegation_blocklist_policy.yaml": EIP7702_DELEGATION_BLOCKLIST_POLICY_YAML,
        "b5_secp256k1_custody/btc_psbt_airgap_signing_policy.yaml": BTC_PSBT_AIRGAP_SIGNING_POLICY_YAML,
        "b5_secp256k1_custody/hsm_pkcs11_hedged_ecdsa_policy.yaml": HSM_PKCS11_HEDGED_ECDSA_POLICY_YAML,
        "b5_secp256k1_custody/eth_safe_timelock_guard_policy.json": ETH_SAFE_TIMELOCK_GUARD_POLICY_JSON,
        "b5_secp256k1_custody/mpc_threshold_ecdsa_custody_policy.yaml": MPC_THRESHOLD_ECDSA_CUSTODY_POLICY_YAML,
        "b5_secp256k1_custody/cloud_kms_signing_key_policy.tf": CLOUD_KMS_SIGNING_KEY_POLICY_TF,
        "b5_secp256k1_custody/btc_miniscript_vault_policy.yaml": BTC_MINISCRIPT_VAULT_POLICY_YAML,
        "b5_secp256k1_custody/eth_web3signer_validator_policy.yaml": ETH_WEB3SIGNER_VALIDATOR_POLICY_YAML,
        "b5_secp256k1_custody/eip712_permit2_signing_policy.json": EIP712_PERMIT2_SIGNING_POLICY_JSON,
        "b6_cbom_siem_governance/prometheus_cryptoshield_alerts.yaml": PROMETHEUS_CRYPTOSHIELD_ALERTS_YAML,
        "b6_cbom_siem_governance/splunk_sentinel_cryptoshield_cef_rules.yaml": SPLUNK_SENTINEL_CRYPTOSHIELD_CEF_RULES_YAML,
        "b6_cbom_siem_governance/cbom_governance_policy.json": CBOM_GOVERNANCE_POLICY_JSON,
        "b6_cbom_siem_governance/fleet_cbom_governance_gate.sh": FLEET_CBOM_GOVERNANCE_GATE_SH,
        "b6_cbom_siem_governance/opa_cbom_pqc_gate.rego": OPA_CBOM_PQC_GATE_REGO,
        "b6_cbom_siem_governance/github_actions_cbom_diff_sarif.yml": GITHUB_ACTIONS_CBOM_DIFF_SARIF_YML,
        "b6_cbom_siem_governance/k8s_cronjob_cbom_fleet_audit.yaml": K8S_CRONJOB_CBOM_FLEET_AUDIT_YAML,
        "b6_cbom_siem_governance/k8s_validating_admission_cbom_cel.yaml": K8S_VALIDATING_ADMISSION_CBOM_CEL_YAML,
        "b6_cbom_siem_governance/in_toto_cbom_attestation_policy.json": IN_TOTO_CBOM_ATTESTATION_POLICY_JSON,
        "b6_cbom_siem_governance/otel_collector_cryptoshield_pipeline.yaml": OTEL_COLLECTOR_CRYPTOSHIELD_PIPELINE_YAML,
        "b6_cbom_siem_governance/compliance_control_matrix_cnsa2_dora_pci4.yaml": COMPLIANCE_CONTROL_MATRIX_CNSA2_DORA_PCI4_YAML,
    }

    written: List[str] = []
    for rel, content in files_map.items():
        p = out_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        if p.suffix == ".sh":
            p.chmod(0o755)
        written.append(rel)

    manifest = {
        "kit_version": "2.25.0-planb-wave-b5-kms-miniscript-web3signer-eip712",
        "scope": "Plan B General Industry Quick-Win Non-PQC & Hybrid Protection Suite (Workstreams B1-B6)",
        "epistemic_basis": "OFFICIAL_POLICY (Chrome 164 Mar 15 2027, NSA PP-26-4956, NIST IR 8547, RFC 8784, RFC 8725, RFC 10024, EIP-2537, BIP-360 P2MR)",
        "workstreams": {
            "B1_P0_WebPKI_Proxies": [
                "Caddy", "HAProxy", "Envoy", "Apache HTTPD",
                "Kubernetes ingress-nginx ConfigMap + cert-manager",
                "Traefik v3", "AWS ALB Terraform TLS 1.3 + ACM P-384",
                "AWS CloudFront Terraform TLSv1.3_2025 + ACM P-384",
                "GCP Cloud Load Balancer TLS 1.3 RESTRICTED SSL Policy + P-384 CAS",
                "Azure Application Gateway CustomV2 / Front Door TLS 1.3 Policy",
                "Kong API Gateway 3.x TLS 1.3 + RFC 10024 Hybrid + P-384",
                "C# / .NET 8/9 Kestrel & SocketsHttpHandler TLS 1.3 + P-384",
                "Cloudflare Edge TLS 1.3 Strict + Authenticated Origin Pulls Terraform",
                "CNCF cert-manager v1 ECDSA P-384 ClusterIssuer & Rotating Certificate",
                "Kubernetes Gateway API v1 + Envoy Gateway ClientTrafficPolicy & BackendTLSPolicy",
                "CNCF Kubernetes Control-Plane etcd v3.5+/v3.6 TLS 1.3 P-384 mTLS Config",
                "OpenSSL 3.5+ RFC 10024 PQ/T Hybrid System Config",
                "PostgreSQL 16/17+ TLS 1.3 P-384 + SCRAM-SHA-256",
                "Redis 7.2+ / Valkey 8+ TLS 1.3 P-384 + mTLS",
                "Apache Kafka 3.7+/4.0+ KRaft Broker TLS 1.3 P-384 + mTLS",
                "PHP 8.2+/8.4+ Streams & cURL TLS 1.3 P-384",
                "MySQL 8.0/8.4+ & MariaDB 11+ TLS 1.3 P-384",
                "MongoDB 7.0/8.0+ requireTLS P-384 + mTLS",
                "RabbitMQ 3.13+/4.0+ AMQPS TLS 1.3 P-384 + mTLS",
                "Node.js 20/22/24+ TLS 1.3 P-384 + Optional ML-KEM Hybrid",
                "Python Gunicorn 22+ / Uvicorn TLS 1.3 P-384",
                "Java 21/24+ Spring Boot 3.3+ / Embedded Tomcat TLS 1.3 + P-384 + JDK 24 ML-KEM",
                "Go 1.24+ stdlib crypto/tls TLS 1.3 + X25519MLKEM768 + P-384",
                "Rust rustls 0.23+ aws-lc-rs TLS 1.3 + X25519MLKEM768 + P-384",
                "Elasticsearch 8.x / OpenSearch 2.x HTTP + Transport mTLS 1.3 + P-384",
                "Postfix 3.8+ SMTP TLS 1.3 + P-384 + DANE",
            ],
            "B2_P0_BN254_ZK": [
                "gnark BLS12-381 EIP-2537",
                "Hash-Based STARK Settlement Adapter",
                "Circom/snarkjs/Arkworks -> BLS12-381 / STARK Dry-Run Exit Helper",
                "Hardened EIP-2537 BLS12-381 Groth16 Verifier (0x0b/0x0c/0x0f, Fp/Fr bounds)",
                "Rust Zero-Pairing FRI/STARK Settlement Adapter (Plonky3/BabyBear/Goldilocks)",
                "ZK Bridge Circuit-Breaker & Staged Pairing Exit Policy YAML",
                "Succinct SP1 Native Hash-Based STARK Prover/Verifier Policy Gate (Rust)",
                "RISC Zero Native Succinct STARK Receipt Policy Gate & Dev-Mode Guard (Rust)",
                "Aztec Noir / Barretenberg & zkVM Pairing-Exit FRI Security Policy YAML",
                "Starknet / Cairo 2.x Native Stwo Hash-Based STARK Settlement Gate (Cairo)",
                "Plonky3 / WHIR Hash-Based STARK & FRI Soundness Policy YAML",
                "Frozen Heart Defense: Fiat-Shamir Transcript Integrity Policy YAML",
                "L2 ZK-Rollup Multi-Prover Diversity & Verifier Timelock Settlement Policy YAML",
                "Ethereum EIP-4844 / PeerDAS KZG DA & FRI-WHIR PQC Transition Policy JSON",
            ],
            "B3_P1_VPN_IPsec": [
                "Libreswan RFC 8784 PPK (permit, then insist)",
                "StrongSwan 5.9 LTS swanctl.conf RFC 8784 Mandatory PPK (safe default)",
                "StrongSwan 6.0+ swanctl.conf Hybrid RFC 9370 ML-KEM-1024 + RFC 8784 Mandatory PPK",
                "Rosenpass Post-Quantum Hybrid PSK Sidecar for WireGuard",
                "WireGuard Coordinated PSK Rotator",
                "OpenVPN 2.6+ TLS 1.3 + P-384 + tls-crypt-v2 256-bit PQ Wrap",
                "Hardened WireGuard Interface & Mandatory 256-bit PresharedKey",
                "Kubernetes Istio Strict mTLS (TLS 1.3 + X25519MLKEM768) & Cilium Encryption",
                "AWS Site-to-Site VPN Terraform IKEv2 + DH 20/21 + AES256-GCM-16",
                "GCP HA VPN Terraform Dual-Tunnel IKEv2 + Distinct Sensitive Secrets",
                "Azure VPN Gateway Terraform IKEv2 + Custom ECP384 + GCMAES256 IPsec Policy",
                "CNCF Linkerd 2.16+ Strict mTLS (P-384 CA) & Default-Deny AuthorizationPolicy",
                "Tailscale / Headscale Zero-Trust WireGuard ACL & SSH Check-Mode Policy JSON",
                "HashiCorp Consul Connect Service Mesh TLS 1.3 + P-384 mTLS HCL Config",
                "Cloudflare Zero Trust Tunnel (cloudflared) Strict Origin TLS 1.3 YAML",
                "CNCF Calico Cluster-Wide WireGuard CNI Encryption & Default-Deny Policy YAML",
                "Nebula Zero-Trust Overlay Mesh (AES-256-GCM + Revocation Disconnect + Drop Firewall) YAML",
            ],
            "B4_P1_SSH_JWT_SupplyChain": [
                "Python staged ES384/PS384/ML-DSA + single-verifier HS384 Guard (RFC 8725 §3.11 header-injection reject)",
                "Node.js staged ES384/PS384/ML-DSA + single-verifier HS384 Guard (RFC 8725 §3.11 header-injection reject)",
                "OpenSSH 9.9+/10.0+ ML-KEM-768 Hybrid KEX + P-384 Cert Drop-In",
                "Fail-Closed OIDC / API Gateway ES384/PS384 JWKS Policy YAML",
                "step-ssh SSH CA (P-384 or RSA-4096)",
                "Cosign Fail-Closed Dual-Sign Workflow",
                "OpenSSH 9.9+/10.0+ Client PQC Hybrid KEX + StrictHostKeyChecking Drop-In",
                "Git SSH P-384 Commit/Tag Signing & Object Integrity (.gitconfig)",
                "Kyverno Fail-Closed Container Image Dual-Signature Admission Policy",
                "GitLab CI SHA-Pinned Cosign Dual-Sign Pipeline (OIDC + P-384 KMS)",
                "GitHub Actions SLSA Level 3 & Dual-Signed P-384 Release Provenance Workflow",
                "CNCF SPIFFE/SPIRE Server P-384 CA & Short-Lived SVID HCL Config",
                "HashiCorp Vault PKI P-384 & Pinned OIDC/JWT Auth Terraform Module",
                "CNCF Sigstore Policy Controller ClusterImagePolicy Dual-Authority Enforce YAML",
            ],
            "B5_P1_secp256k1_Custody": [
                "Bitcoin Zero-Hardfork & BIP-360 P2MR Readiness Checklist YAML",
                "Gnosis Safe / ERC-4337 Standalone Commit-Reveal Policy JSON",
                "Offline Read-Only Custody Sweep Dry-Run Planner Shell Helper",
                "Institutional Bitcoin BIP-380 SegWit wsh(sortedmulti) Descriptor Policy YAML",
                "Standalone ERC-4337 / Safe Commit-Reveal & EIP-7702 Reject Guard (Solidity)",
                "Institutional EVM EIP-7702 Delegation Blocklist & Mempool Sweep Policy YAML",
                "Institutional Bitcoin BIP-174 / BIP-370 (PSBT v2) Air-Gapped Signing Policy YAML",
                "FIPS 140-3 Level 3 HSM / PKCS#11 Hedged ECDSA & Post-Sign Verify Policy YAML",
                "Institutional Gnosis Safe v1.4.1+ Timelock & EIP-712 Guard Policy JSON",
                "Institutional Threshold ECDSA / MPC Custody Policy (CGGMP21 / DKLs23) YAML",
                "Multi-Cloud KMS / CloudHSM Asymmetric P-384 Non-Exportable Signing Key Policy Terraform (AWS/GCP/Azure)",
                "Institutional Bitcoin BIP-380/388 Miniscript wsh() CSV Timelock Vault Policy YAML",
                "Hardened Ethereum Web3Signer Institutional Validator & Remote Signer mTLS/Slashing Policy YAML",
                "Institutional EIP-712 Typed-Data & Permit2 Signing Guardrail Policy JSON",
            ],
            "B6_P1_CBOM_SIEM_Governance": [
                "Prometheus / Alertmanager CBOM Governance Alert Rules YAML",
                "Splunk SPL & Microsoft Sentinel KQL CEF/OCSF Correlation Rules YAML",
                "Declarative CycloneDX 1.6 CBOM Release-Gate Policy JSON",
                "Fail-Closed Fleet CBOM Governance & SIEM Export Shell Wrapper",
                "Open Policy Agent (Rego v1) Strict-Allowlist CycloneDX 1.6 CBOM Gate",
                "GitHub Actions SHA-Pinned CBOM Drift Gate & SARIF v2.1.0 Upload Workflow",
                "Kubernetes Restricted-PSS Scheduled CBOM Fleet Audit CronJob YAML",
                "Kubernetes 1.30+ Native ValidatingAdmissionPolicy (CEL) CBOM Gate YAML",
                "In-Toto v1 / DSSE CBOM Attestation Verification Policy JSON",
                "OpenTelemetry Collector Hardened TLS 1.3 P-384 Zero-PII Telemetry Pipeline YAML",
                "Multi-Framework Compliance Control Matrix (NSA PP-26-4956 / NIST IR 8547 / Chrome 164 / DORA / PCI 4.0.1) YAML",
            ],
        },
        "file_count": len(written),
        "files": sorted(written),
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


# ---------------------------------------------------------------------------
# Safe Automated Dry-Run Config Patch & Unified Diff Generator (Plan B Engine)
# ---------------------------------------------------------------------------

_NGINX_SSL_PROTO_RE = re.compile(r"^(\s*ssl_protocols\s+)([^;]+)(;.*)$", re.IGNORECASE)
_NGINX_ECDH_RE = re.compile(r"^(\s*ssl_ecdh_curve\s+)([^;]+)(;.*)$", re.IGNORECASE)
_APACHE_SSL_PROTO_RE = re.compile(r"^(\s*SSLProtocol\s+)(.+)$", re.IGNORECASE)
_HAPROXY_BIND_OPT_RE = re.compile(r"^(\s*ssl-default-bind-options\s+)(.+)$", re.IGNORECASE)
_HAPROXY_MIN_VER_RE = re.compile(r"\bssl-min-ver\s+\S+", re.IGNORECASE)
# IKE/IPsec proposal directives (Libreswan `ike=`/`esp=`/`phase2alg=`, strongSwan swanctl `proposals`/`esp_proposals`/`ah_proposals`).
# Anchored at line start or right after `{`/`;`, so nested swanctl blocks (`children { net { esp_proposals = ... } }`)
# are rewritten exactly like top-level `proposals`, while prose such as `description: esp = ...` is not.
_IKE_PROPOSAL_RE = re.compile(
    r"((?:^|[{;])\s*(?:ike|esp|phase2alg|proposals|esp_proposals|ah_proposals)\s*[=:]\s*)([^\s{}#]+)",
    re.IGNORECASE,
)
# MODP <= 2048 (incl. RFC 5114 groups 22-24 as strongSwan names them) and Libreswan dhN aliases.
_IKE_WEAK_MODP_RE = re.compile(r"\bmodp(?:768|1024|1536|2048)(?:s160|s224|s256)?\b", re.IGNORECASE)
_IKE_WEAK_DH_ALIAS_RE = re.compile(r"(?<![A-Za-z0-9])dh(?:1|2|5|14|22|23|24)(?![0-9A-Za-z])", re.IGNORECASE)
_TLS_FFDHE2048_RE = re.compile(r"\bffdhe2048\b", re.IGNORECASE)
# OpenSSH hybrid post-quantum key exchanges, offered first. mlkem768x25519-sha256 needs OpenSSH >= 9.9;
# sntrup761x25519-sha512@openssh.com needs >= 8.5 (default since 9.0). Unknown names make sshd refuse to start.
SSH_HYBRID_KEX_PREPEND: Tuple[str, ...] = ("mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com")
# ssh-rsa (SHA-1) -> SHA-2 signatures over the SAME RSA keys (RFC 8332): RSA users are never locked out.
_SSH_RSA_SHA2_REPLACEMENTS: Dict[str, Tuple[str, ...]] = {
    "ssh-rsa": ("rsa-sha2-512", "rsa-sha2-256"),
    "ssh-rsa-cert-v01@openssh.com": ("rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com"),
}
_SSH_DSA_TOKENS = frozenset({"ssh-dss", "ssh-dss-cert-v01@openssh.com"})
# nginx `ssl_ecdh_curve` target: hybrid first, then the classical fallbacks most clients still need.
NGINX_HYBRID_GROUPS: Tuple[str, ...] = ("X25519MLKEM768", "X25519", "secp384r1", "prime256v1")
_NGINX_GROUP_SYNONYMS: Dict[str, str] = {
    "x25519mlkem768": "X25519MLKEM768",
    "x25519": "X25519",
    "secp384r1": "secp384r1",
    "p-384": "secp384r1",
    "prime256v1": "prime256v1",
    "secp256r1": "prime256v1",
    "p-256": "prime256v1",
}
_SSH_ALG_DIRECTIVE_RE = re.compile(
    r"^(\s*(?:HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms)(?:\s*=\s*|\s+))(.+)$",
    re.IGNORECASE,
)
_SSH_KEX_DIRECTIVE_RE = re.compile(r"^(\s*KexAlgorithms(?:\s*=\s*|\s+))(.+)$", re.IGNORECASE)
_SSH_CIPHERS_DIRECTIVE_RE = re.compile(r"^(\s*Ciphers(?:\s*=\s*|\s+))(.+)$", re.IGNORECASE)
_SSH_MACS_DIRECTIVE_RE = re.compile(r"^(\s*MACs(?:\s*=\s*|\s+))(.+)$", re.IGNORECASE)
# SHA-1 key exchanges (RFC 9142 "MUST NOT"/"SHOULD NOT"): removed only when another entry remains.
_SSH_SHA1_KEX_TOKENS = frozenset({
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
})
_SSH_WEAK_CIPHER_TOKENS = frozenset({
    "aes128-cbc", "aes192-cbc", "aes256-cbc", "3des-cbc", "blowfish-cbc", "cast128-cbc",
    "arcfour", "arcfour128", "arcfour256", "rijndael-cbc@lysator.liu.se",
    "aes128-ctr", "aes192-ctr", "aes128-gcm@openssh.com",
})
_SSH_WEAK_MAC_TOKENS = frozenset({
    "hmac-sha1", "hmac-sha1-96", "hmac-sha1-96-etm@openssh.com", "hmac-sha1-etm@openssh.com",
    "hmac-md5", "hmac-md5-96", "hmac-md5-96-etm@openssh.com", "hmac-md5-etm@openssh.com",
    "umac-64@openssh.com", "umac-64-etm@openssh.com", "umac-128@openssh.com",
    "hmac-sha2-256", "hmac-sha2-512",
})
_TRAEFIK_MIN_VER_RE = re.compile(
    r"^(\s*minVersion\s*[:=]\s*)(['\"]?)(VersionTLS1[012])(\2,?\s*)$",
    re.IGNORECASE,
)
_AWS_ALB_SSL_POLICY_RE = re.compile(
    r"^(\s*ssl_policy\s*=\s*)(['\"])(ELBSecurityPolicy-(?:201[1-6]-\d{2}|FS-2018-06|(?:TLS|FS)-1-[012]-[A-Za-z0-9-]+|TLS13-1-[012]-[A-Za-z0-9-]+))(\2,?\s*)$",
    re.IGNORECASE,
)
_AWS_CLOUDFRONT_MIN_PROTO_RE = re.compile(
    r"^(\s*minimum_protocol_version\s*=\s*)(['\"])(SSLv3|TLSv1(?:_\d{4})?|TLSv1\.[012]_\d{4})(\2,?\s*)$",
    re.IGNORECASE,
)
_IKE_KEYEXCHANGE_V1_RE = re.compile(r"^(\s*keyexchange\s*=\s*)(ikev1)(\s*)$", re.IGNORECASE)
_LIBRESWAN_IKEV2_NO_RE = re.compile(r"^(\s*ikev2\s*=\s*)(no|never|permit|propose)(\s*)$", re.IGNORECASE)
# ppk=no/never -> permit. `permit` is left alone: promoting to `insist` before every peer has a PPK drops tunnels.
_LIBRESWAN_PPK_WEAK_RE = re.compile(r"^(\s*ppk\s*=\s*)(no|never)(\s*)$", re.IGNORECASE)
_SWANCTL_VERSION_WEAK_RE = re.compile(r"^(\s*version\s*=\s*)([01])(\s*)$", re.IGNORECASE)
# REX-004 Data-Tier directive-anchored dry-run rewrite regexes (PostgreSQL, Redis/Valkey, Apache Kafka)
_PG_MIN_PROTO_RE = re.compile(
    r"^(\s*ssl_min_protocol_version(?:\s*=\s*|\s+))(['\"]?)(TLSv1(?:\.[012])?|SSLv[23])(\2\s*)$",
    re.IGNORECASE,
)
_PG_EMPTY_MIN_PROTO_RW_RE = re.compile(
    r"^(\s*ssl_min_protocol_version(?:\s*=\s*|\s+))(['\"])(\2\s*)$",
    re.IGNORECASE,
)
_PG_MAX_PROTO_RE = re.compile(
    r"^(\s*ssl_max_protocol_version(?:\s*=\s*|\s+))(['\"]?)(TLSv1(?:\.[012])?|SSLv[23])(\2\s*)$",
    re.IGNORECASE,
)
_PG_ECDH_CURVE_RE = re.compile(
    r"^(\s*ssl_ecdh_curve(?:\s*=\s*|\s+))(['\"]?)(prime256v1|secp256r1|P-256|X25519|secp256k1|secp224r1|brainpoolP256r1)(\2\s*)$",
    re.IGNORECASE,
)
_PG_MD5_PWD_RE = re.compile(r"^(\s*password_encryption(?:\s*=\s*|\s+))(['\"]?)(md5)(\2\s*)$", re.IGNORECASE)
_PG_SSL_OFF_RW_RE = re.compile(r"^(\s*ssl(?:\s*=\s*|\s+))(['\"]?)(off|false|no|0|f|n)(\2\s*)$", re.IGNORECASE)
_REDIS_TLS_PORT_ACTIVE_RE = re.compile(r"^\s*tls-port\s+['\"]?[1-9]\d*['\"]?\s*$", re.IGNORECASE | re.MULTILINE)
_REDIS_CLEARTEXT_PORT_RW_RE = re.compile(r"^(\s*port\s+)(['\"]?)([1-9]\d*)(\2\s*)$", re.IGNORECASE)
_REDIS_TLS_PROTO_RE = re.compile(r"^(\s*tls-protocols\s+)(['\"]?)([^'\"]+)(\2\s*)$", re.IGNORECASE)
_REDIS_EMPTY_TLS_PROTO_RW_RE = re.compile(r"^(\s*tls-protocols\s+)(['\"])(\2\s*)$", re.IGNORECASE)
_REDIS_TLS_AUTH_RE = re.compile(r"^(\s*tls-auth-clients\s+)(['\"]?)(no|optional)(\2\s*)$", re.IGNORECASE)
_REDIS_TLS_REPL_CLUSTER_RW_RE = re.compile(r"^(\s*tls-(?:replication|cluster)\s+)(['\"]?)(no)(\2\s*)$", re.IGNORECASE)
_KAFKA_ENABLED_PROTOS_RE = re.compile(
    r"^(\s*(?:listener\.name\.[^.\s:=]+\.)?ssl\.enabled\.protocols\s*[:=]\s*)(['\"]?)(.+?)(\2\s*)$",
    re.IGNORECASE,
)
_KAFKA_SSL_PROTO_RE = re.compile(
    r"^(\s*(?:listener\.name\.[^.\s:=]+\.)?ssl\.protocol\s*[:=]\s*)(['\"]?)(TLSv1(?:\.[012])?|SSLv[23])(\2\s*)$",
    re.IGNORECASE,
)
_KAFKA_HOST_VERIFY_EMPTY_RE = re.compile(
    r"^(\s*(?:listener\.name\.[^.\s:=]+\.)?ssl\.endpoint\.identification\.algorithm\s*[:=]\s*)(['\"]?)(?:\s*|none|false)(\2\s*)$",
    re.IGNORECASE,
)
_KAFKA_PLAINTEXT_IB_RW_RE = re.compile(
    r"^(\s*security\.inter\.broker\.protocol\s*[:=]\s*)(['\"]?)(PLAINTEXT|SASL_PLAINTEXT)(\2\s*)$",
    re.IGNORECASE,
)
_KAFKA_PROTO_MAP_RW_RE = re.compile(
    r"^(\s*listener\.security\.protocol\.map\s*[:=]\s*)(['\"]?)(.+?)(\2\s*)$",
    re.IGNORECASE,
)
_KAFKA_CLIENT_AUTH_NONE_RE = re.compile(
    r"^(\s*(?:listener\.name\.[^.\s:=]+\.)?ssl\.client\.auth\s*[:=]\s*)(['\"]?)(none|requested)(\2\s*)$",
    re.IGNORECASE,
)
# REX-006 Top OSS Stack directive-anchored dry-run rewrite regexes (MySQL/MariaDB, MongoDB, RabbitMQ, Node.js env)
_MYSQL_CTX_ACTIVE_RE = re.compile(
    r"(?:^\s*\[(?:mysqld|mariadb|mysql|client)\]\s*$|\b(?:require[_-]secure[_-]transport|tls[_-]version|admin_tls_version|innodb_buffer_pool|mysqld)\b)",
    re.IGNORECASE | re.MULTILINE,
)
_MYSQL_REQ_SECURE_OFF_RW_RE = re.compile(
    r"^(\s*require[_-]secure[_-]transport\s*=\s*)(['\"]?)(off|0|false|no)(\2\s*)$",
    re.IGNORECASE,
)
_MYSQL_SSL_OFF_RW_RE = re.compile(
    r"^(\s*ssl\s*=\s*)(['\"]?)(0|off|false|no)(\2\s*)$",
    re.IGNORECASE,
)
_MYSQL_SSL_MODE_WEAK_RW_RE = re.compile(
    r"^(\s*ssl[_-]mode\s*=\s*)(['\"]?)(DISABLED|PREFERRED)(\2\s*)$",
    re.IGNORECASE,
)
_MYSQL_TLS_VER_RW_RE = re.compile(
    r"^(\s*(?:admin_)?tls[_-]version\s*=\s*)(['\"]?)(.+?)(\2\s*)$",
    re.IGNORECASE,
)
_MYSQL_TLS_VER_EMPTY_RW_RE = re.compile(
    r"^(\s*(?:admin_)?tls[_-]version\s*=\s*)(['\"])(\2\s*)$",
    re.IGNORECASE,
)
_MONGO_CTX_ACTIVE_RE = re.compile(
    r"\b(?:certificateKeyFile|allowInvalidCertificates|allowInvalidHostnames|allowConnectionsWithoutCertificates|disabledProtocols|clusterAuthMode|mongod)\b",
    re.IGNORECASE,
)
_MONGO_NET_KEY_ACTIVE_RE = re.compile(r"^\s*net\s*:\s*$", re.IGNORECASE | re.MULTILINE)
_MONGO_TLS_KEY_ACTIVE_RE = re.compile(r"^\s*(?:tls|ssl)\s*:\s*$", re.IGNORECASE | re.MULTILINE)
_MONGO_MODE_WEAK_RW_RE = re.compile(
    r"^(\s*(?:net\.(?:tls|ssl)\.)?mode\s*[:=]\s*)(['\"]?)(disabled|allowTLS|preferTLS|allowSSL|preferSSL)(\2\s*)$",
    re.IGNORECASE,
)
_MONGO_DISABLED_PROTOS_RW_RE = re.compile(
    r"^(\s*(?:net\.(?:tls|ssl)\.)?disabledProtocols\s*[:=]\s*)(['\"]?)(TLS1_[012](?:\s*,\s*TLS1_[012])*|TLSv1\.[012](?:\s*,\s*TLSv1\.[012])*|none)(\2\s*)$",
    re.IGNORECASE,
)
_MONGO_VERIFY_BYPASS_RW_RE = re.compile(
    r"^(\s*(?:net\.(?:tls|ssl)\.)?(?:allowInvalidCertificates|allowInvalidHostnames|allowConnectionsWithoutCertificates)\s*[:=]\s*)(['\"]?)(true|1|yes)(\2\s*)$",
    re.IGNORECASE,
)
_RABBITMQ_VERIFY_NONE_RW_RE = re.compile(
    r"^(\s*(?:management\.)?ssl_options\.verify\s*=\s*)(['\"]?)(verify_none)(\2\s*)$",
    re.IGNORECASE,
)
_RABBITMQ_NO_PEER_RW_RE = re.compile(
    r"^(\s*(?:management\.)?ssl_options\.fail_if_no_peer_cert\s*=\s*)(['\"]?)(false|0|no)(\2\s*)$",
    re.IGNORECASE,
)
_RABBITMQ_TLS_VER_RW_RE = re.compile(
    r"^(\s*(?:management\.)?ssl_options\.versions\.[A-Za-z0-9_]+\s*=\s*)(['\"]?)(tlsv1\.2|tlsv1\.1|tlsv1|sslv3)(\2\s*)$",
    re.IGNORECASE,
)
_RABBITMQ_TLS13_PRESENT_RE = re.compile(
    r"^\s*(?:management\.)?ssl_options\.versions\.[A-Za-z0-9_]+\s*=\s*['\"]?tlsv1\.3['\"]?\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_RABBITMQ_SSL_LISTENER_ACTIVE_RE = re.compile(r"^\s*listeners\.ssl\.[A-Za-z0-9_]+\s*=", re.IGNORECASE | re.MULTILINE)
_RABBITMQ_TCP_OPEN_RW_RE = re.compile(
    r"^(\s*)listeners\.tcp\.[A-Za-z0-9_]+\s*=\s*(?!none\b)(\S+)(\s*)$",
    re.IGNORECASE,
)
_NODE_TLS_REJECT_ENV_RW_RE = re.compile(
    r"^(\s*(?:-\s+|(?:export|ENV)\s+)?['\"]?NODE_TLS_REJECT_UNAUTHORIZED(?:\s*[:=]\s*|\s+))(['\"]?)(0)(\2['\"]?\s*)$",
    re.IGNORECASE,
)
# Wave B1.2 safe dry-run rewrite patterns (Spring Boot, Elasticsearch/OpenSearch, Postfix, Go, Rust)
_SPRING_SSL_DISABLED_RW_RE = re.compile(
    r"^(\s*server\.ssl\.enabled\s*[:=]\s*)(['\"]?)(false)(\2\s*)$",
    re.IGNORECASE,
)
_SPRING_SSL_ENABLED_PROTO_RW_RE = re.compile(
    r"^(\s*(?:server\.ssl\.)?enabled-protocols\s*[:=]\s*)(.+?)(\s*)$",
    re.IGNORECASE,
)
_SPRING_SSL_PROTO_RW_RE = re.compile(
    r"^(\s*server\.ssl\.protocol\s*[:=]\s*)(['\"]?)(SSL|SSLv[23]|TLSv1\.[012]|TLSv1)(\2\s*)$",
    re.IGNORECASE,
)
_ES_SECURITY_DISABLED_RW_RE = re.compile(
    r"^(\s*(?:xpack|plugins)\.security\.enabled\s*:\s*)(['\"]?)(false)(\2\s*)$",
    re.IGNORECASE,
)
_OS_SECURITY_DISABLED_RW_RE = re.compile(
    r"^(\s*plugins\.security\.disabled\s*:\s*)(['\"]?)(true)(\2\s*)$",
    re.IGNORECASE,
)
_ES_TLS_DISABLED_RW_RE = re.compile(
    r"^(\s*(?:(?:xpack|plugins)\.security\.(?:http|transport)\.ssl|plugins\.security\.ssl\.(?:http|transport))\.enabled\s*:\s*)(['\"]?)(false)(\2\s*)$",
    re.IGNORECASE,
)
_ES_TLS_VERIFY_NONE_RW_RE = re.compile(
    r"^(\s*(?:xpack|plugins)\.security\.(?:http|transport)\.ssl\.verification_mode\s*:\s*)(['\"]?)(none)(\2\s*)$",
    re.IGNORECASE,
)
_OS_HOSTNAME_VERIFY_OFF_RW_RE = re.compile(
    r"^(\s*plugins\.security\.ssl\.(?:http|transport)\.enforce_hostname_verification\s*:\s*)(['\"]?)(false)(\2\s*)$",
    re.IGNORECASE,
)
_ES_TLS_PROTO_RW_RE = re.compile(
    r"^(\s*(?:(?:xpack|plugins)\.security\.(?:http|transport)\.ssl\.supported_protocols|plugins\.security\.ssl\.(?:http|transport)\.enabled_protocols)\s*:\s*)(.+?)(\s*)$",
    re.IGNORECASE,
)
_POSTFIX_TLS_SECURITY_NONE_RW_RE = re.compile(
    r"^(\s*(?:smtpd?|lmtp|tlsproxy)_tls_security_level\s*=\s*)(['\"]?)(none)(\2\s*)$",
    re.IGNORECASE,
)
_POSTFIX_TLS_PROTOCOLS_RW_RE = re.compile(
    r"^(\s*(?:smtpd?|lmtp|tlsproxy)_tls_(?:mandatory_)?protocols\s*=\s*)(.*?)(\s*)$",
    re.IGNORECASE,
)
_POSTFIX_TLS_WEAK_CIPHERS_RW_RE = re.compile(
    r"^(\s*(?:smtpd?|lmtp|tlsproxy)_tls_(?:mandatory_)?ciphers\s*=\s*)(['\"]?)(export|low|medium|null)(\2\s*)$",
    re.IGNORECASE,
)
_GO_INSECURE_SKIP_RW_RE = re.compile(r"(\bInsecureSkipVerify\s*[:=]\s*)true\b")
_GO_VER_LEGACY_RW_RE = re.compile(r"(\b(?:MinVersion|MaxVersion)\s*[:=]\s*[A-Za-z_]\w*\.)Version(?:SSL30|TLS1[012])\b")
_RUST_DANGER_ACCEPT_RW_RE = re.compile(r"(\bdanger_accept_invalid_(?:certs|hostnames)\s*\(\s*)true(\s*\))")
_YAML_SCALAR_FALSE_RW_RE = re.compile(
    r"^(\s*(?:['\"][A-Za-z0-9_.-]+['\"]|[A-Za-z0-9_.-]+)\s*:\s*)(['\"]?)(false)(\2\s*)$",
    re.IGNORECASE,
)
_YAML_SCALAR_TRUE_RW_RE = re.compile(
    r"^(\s*(?:['\"][A-Za-z0-9_.-]+['\"]|[A-Za-z0-9_.-]+)\s*:\s*)(['\"]?)(true)(\2\s*)$",
    re.IGNORECASE,
)
_YAML_SCALAR_NONE_RW_RE = re.compile(
    r"^(\s*(?:['\"][A-Za-z0-9_.-]+['\"]|[A-Za-z0-9_.-]+)\s*:\s*)(['\"]?)(none)(\2\s*)$",
    re.IGNORECASE,
)
_YAML_SCALAR_PROTO_RW_RE = re.compile(
    r"^(\s*(?:['\"][A-Za-z0-9_.-]+['\"]|[A-Za-z0-9_.-]+)\s*:\s*)(['\"]?)(SSL|SSLv[23]|TLSv1\.[012]|TLSv1)(\2\s*)$",
    re.IGNORECASE,
)
_YAML_LIST_LEGACY_PROTO_RW_RE = re.compile(
    r"^(\s*-\s*)(['\"]?)(SSLv[23]|TLSv1\.[012](?!\d)|TLSv1(?!\.\d))(\2\s*)$",
    re.IGNORECASE,
)
_LEGACY_TLS_TOKEN_RW_RE = re.compile(r"\b(?:SSLv[23]|TLSv1\.[012](?!\d)|TLSv1(?!\.\d))\b", re.IGNORECASE)

# Complete 100% coverage of CONFIG_AUDIT_RULES (tls_pki_auditor) + BN254 rules (bn254_migration)
_RULE_TO_WORKSTREAM: Dict[str, Tuple[str, str, str]] = {
    # B1 [P0] WebPKI / TLS / Curves / Forbidden Symmetric
    "chrome164-p256-ca-distrust": ("B1", "P0", "Re-chain CA/intermediate before Mar 15, 2027: RSA-3072/4096 as the non-ECC WebPKI hedge, P-384 (e.g. Let's Encrypt E-series) only where CNSA 1.0 compliance requires it; internal CAs: ML-DSA/SLH-DSA"),
    "tls-legacy-protocol": ("B1", "P0", "Remove TLS <= 1.1; enable TLS 1.3 with X25519MLKEM768 first using a B1 proxy/CDN/data-tier/OSS/enterprise template (nginx/Caddy/HAProxy/Envoy/Apache/K8s/Traefik/AWS ALB/CloudFront/OpenSSL 3.5+/PostgreSQL/Redis/Kafka/PHP/MySQL/MongoDB/RabbitMQ/Node/Gunicorn/Spring/Go/Rust/Elasticsearch/Postfix); keep TLS 1.2 forward-secret AEAD until client telemetry allows TLS 1.3-only"),
    "data-tier-tls-or-auth-weak": ("B1", "P0", "Harden PostgreSQL/Redis/Kafka data-tier TLS 1.3 P-384, mTLS, hostname verification & SCRAM-SHA-256 (REX-004 templates)"),
    "oss-runtime-tls-weak": ("B1", "P0", "Harden PHP/MySQL/MongoDB/RabbitMQ/Node.js/Python TLS 1.3 P-384 & peer verification (REX-006 templates)"),
    "enterprise-runtime-tls-weak": ("B1", "P0", "Harden Java/Spring Boot, Go crypto/tls, Rust rustls, Elasticsearch/OpenSearch & Postfix TLS 1.3 + P-384 / RFC 10024 hybrid (Wave B1.2 templates)"),
    "cloud-gateway-or-dotnet-tls-weak": ("B1", "P0", "Enforce TLS 1.3 + P-384 across GCP Cloud LB (`gcp_cloud_lb_tls13_policy.tf`), Azure AppGw/FrontDoor (`azure_app_gateway_tls13_policy.tf`), Kong Gateway (`kong_gateway_tls13_p384.conf`), and .NET Kestrel/HttpClient (`dotnet_kestrel_tls13_p384.cs`)"),
    "edge-certmgr-gateway-etcd-weak": ("B1", "P0", "Enforce Cloudflare strict TLS 1.3 (`cloudflare_edge_tls13_policy.tf`), cert-manager ECDSA P-384 rotating certificates (`k8s_cert_manager_p384_issuer.yaml`), Kubernetes Gateway API TLS 1.3 (`k8s_gateway_api_tls13_policy.yaml`), and etcd TLS 1.3 mTLS (`etcd_tls13_p384_cluster.yaml`)"),
    "crypto-forbidden-symmetric-cipher": ("B1", "P0", "Eliminate AES-ECB/3DES/RC4 immediately; enforce AES-256-GCM AEAD on TLS 1.3"),
    "ecc-p256-standalone": ("B1", "P0", "Key exchange: X25519MLKEM768:X25519:secp384r1:prime256v1 (hybrid first, fallbacks kept, OpenSSL >= 3.5); certificates: RSA-3072/4096 WebPKI hedge or ML-DSA internal PKI (P-384 does not mitigate a structural ECDLP advance)"),
    "ecc-binary-or-legacy-curve": ("B1", "P0", "Remove P-192/P-224/K-233/B-233 immediately; hybrid ML-KEM key exchange (RFC 10024) and RSA-3072/4096 or ML-DSA authentication"),
    "ecc-25519-standalone": ("B1", "P0", "Upgrade standalone Curve25519/Ed25519 to RFC 10024 X25519MLKEM768 or WireGuard 256-bit PSK"),
    # B2 [P0] BN254 / Pairing ZK
    "ecc-bn254-pairing-critical": ("B2", "P0", "Wrap bridge in 25-bucket rolling BN254TimelockGuard.sol -> migrate to EIP-2537 BLS12-381 or STARK"),
    "ecc-bls12-381-pairing": ("B2", "P0", "Plan long-term transition from BLS12-381 pairings onto hash-based STARK/FRI (SP1/Plonky3)"),
    "bn254-precompile-ecpairing": ("B2", "P0", "Wrap bridge in 25-bucket rolling BN254TimelockGuard.sol -> migrate to EIP-2537 BLS12-381 or STARK"),
    "bn254-precompile-ecadd-ecmul": ("B2", "P0", "Recompile circuit onto EIP-2537 BLS12-381 (gnark/snarkjs) or SP1/Plonky3 STARK"),
    "bn254-curve-identifier": ("B2", "P0", "Replace BN254/alt_bn128/bn256/ark_bn254 dependency with EIP-2537 BLS12-381 or hash-based STARK"),
    "bn254-zk-toolchain-default": ("B2", "P0", "Recompile snarkjs/Circom/Noir/Halo2/ZoKrates circuit onto --prime bls12381 (EIP-2537) or hash-based STARK/FRI"),
    "bn254-snark-wrapped-stark": ("B2", "P0", "Eliminate BN254 Groth16/PLONK/UltraHonk on-chain wrapper around STARK proofs; verify native FRI/STARK or interim EIP-2537 BLS12-381"),
    "bn254-hardcoded-field-prime": ("B2", "P0", "Eliminate hardcoded BN254 field modulus; recompile onto BLS12-381 or hash-based STARK"),
    "zkvm-bn254-wrapper-downgrade": ("B2", "P0", "Switch SP1/RISC0/Cairo off BN254 Groth16/PLONK wrappers onto native compressed/succinct/Stwo STARK (`sp1_hash_stark_prover_policy.rs`, `risc0_stark_verifier_policy.rs`, `cairo_stwo_stark_settlement_verifier.cairo`)"),
    "zkvm-dev-mode-or-weak-fri": ("B2", "P0", "Disable `RISC0_DEV_MODE`/`SP1_PROVER=mock`/FakeReceipt bypasses and enforce >=100-bit FRI security floor (`noir_barretenberg_migration_policy.yaml`)"),
    "zkvm-stark-wrapper-or-devmode": ("B2", "P0", "Eliminate zkVM BN254 SNARK wrappers, dev/mock prover bypasses, and sub-100-bit FRI configs (Wave B2.3 templates)"),
    "zk-fri-fiatshamir-rollup-weak": ("B2", "P0", "Enforce >=118b Plonky3/WHIR FRI soundness (`plonky3_fri_whir_security_policy.yaml`), Fiat-Shamir domain separation & input absorption (`fiat_shamir_transcript_hardening_policy.yaml`), multi-prover ZK-Rollup timelock (`zk_rollup_proof_aggregation_gate.yaml`), and EIP-4844 KZG DA dual-anchor (`eip4844_kzg_da_pqc_transition_policy.json`)"),
    # B3 [P1] VPN / IKE / DH / Service Mesh
    "crypto-deprecated-dh-ike": ("B3", "P1", "Strip IKE groups 22-24 & MODP<=2048/ffdhe2048 (MODP-3072+ fallback, not ECP-384); add RFC 9370 ML-KEM + RFC 8784 PPK (permit, then insist) / WireGuard PSK; SSH: ssh-rsa -> rsa-sha2-512,rsa-sha2-256"),
    "vpn-wireguard-missing-psk": ("B3", "P1", "Add mandatory 256-bit PresharedKey per WireGuard [Peer] and rotate via Rosenpass (`wireguard_hardened_psk.conf`)"),
    "vpn-openvpn-weak-crypto": ("B3", "P1", "Enforce OpenVPN 2.6+ TLS 1.3, P-384, AES-256-GCM AEAD, SHA384 & tls-crypt-v2 (`openvpn_tls13_p384_tls_crypt_v2.conf`)"),
    "mesh-mtls-permissive-or-weak": ("B3", "P1", "Enforce Istio PeerAuthentication STRICT mTLS (TLS 1.3 + X25519MLKEM768) and Cilium strict encryption (`istio_cilium_mesh_mtls_p384.yaml`)"),
    "cloud-vpn-weak-ike": ("B3", "P1", "Pin Cloud Site-to-Site/HA VPN (AWS/GCP/Azure) strictly to IKEv2, DH Group 20/21 (ECP384/521) & AES256-GCM-16 with sensitive secrets (`aws_site_to_site_vpn_ikev2_p384.tf`, `gcp_ha_vpn_ikev2_p384.tf`, `azure_vpn_gateway_ikev2_p384.tf`)"),
    "ztna-or-linkerd-policy-weak": ("B3", "P1", "Enforce Linkerd default-deny P-384 mTLS (`linkerd_mtls_p384_policy.yaml`) and Tailscale/Headscale least-privilege ACLs, SSH check mode & key expiry (`tailscale_headscale_ztna_acl.json`)"),
    "ztna-mesh-cni-encryption-weak": ("B3", "P0", "Enforce Consul Connect TLSv1_3 P-384 mTLS (`consul_connect_mtls_p384.hcl`), cloudflared strict origin TLS (`cloudflared_tunnel_tls13_ztna.yaml`), Calico WireGuard CNI (`calico_wireguard_encryption_policy.yaml`), and Nebula disconnect_invalid + default-drop firewall (`nebula_mesh_p384_overlay.yaml`)"),
    # B4 [P1] SSH / JWT / Hash / Keys / Supply Chain
    "jwt-unsafe-alg-policy": ("B4", "P0", "Fail-closed reject `alg: none` & unverified JWTs; enforce ES384/PS384 or internal HS384/HS512 via jwt_es384_hs384_guard"),
    "jwt-legacy-256-alg": ("B4", "P1", "Upgrade legacy RS256/HS256/PS256 JWTs to ES384/PS384 (RSA>=3072) or internal HS384 (>=48B) / HS512 (>=64B) with TTL <= 900s"),
    "ssh-legacy-cipher-or-mac": ("B4", "P1", "Enforce OpenSSH 256-bit AEAD ciphers (`aes256-gcm@openssh.com`) & ETM MACs (`hmac-sha2-512-etm@openssh.com`) + ML-KEM-768 hybrid KEX"),
    "ssh-client-mitm-or-weak-policy": ("B4", "P0", "Enforce OpenSSH `StrictHostKeyChecking yes`, `ForwardAgent no`, `RequiredRSASize 3072`, and P-384 host/pubkey algorithms (`ssh_client_pqc_hybrid_p384.conf`)"),
    "supplychain-unpinned-crypto-action": ("B4", "P1", "Pin all signing/release GitHub Actions to full 40-char commit SHAs (see cosign_dual_sign_workflow.yml)"),
    "supplychain-cosign-missing-secondary-kms": ("B4", "P1", "Add mandatory secondary P-384 HSM/KMS `--key` signature alongside keyless Sigstore OIDC"),
    "supplychain-container-policy-weak": ("B4", "P1", "Enforce Kyverno/Sigstore fail-closed dual image verification (`kyverno_cosign_dual_verify_policy.yaml`, `sigstore_policy_controller_p384.yaml`) and immutable `@sha256:` digests in GitLab CI (`gitlab_ci_cosign_p384_dual_sign.yml`)"),
    "ci-oidc-supplychain-policy-weak": ("B4", "P0", "Eliminate GitHub Actions `permissions: write-all`, `pull_request_target` head checkout, unpinned cloud-OIDC actions, and unsafe Cosign tlog/wildcard flags (`github_actions_slsa_pqc_provenance.yml`)"),
    "workload-identity-pki-weak": ("B4", "P1", "Enforce SPIRE `ca_key_type = \"ec-p384\"` & short SVID TTLs (`spiffe_spire_server_p384.conf`) and HashiCorp Vault PKI P-384 + pinned OIDC/JWT roles (`hashicorp_vault_pki_p384_oidc.tf`)"),
    "idp-gitops-signing-policy-weak": ("B4", "P0", "Harden Keycloak OIDC ES384/SSL-all (`keycloak_realm_es384_oidc.json`), Dex TLS 1.3 (`dex_oidc_es384_config.yaml`), Argo CD TLS 1.3 + signed AppProject (`argocd_gitops_signature_policy.yaml`), and Flux CD Cosign/Notation OCI verify (`flux_notation_oci_verify_policy.yaml`)"),
    "git-signing-policy-weak": ("B4", "P1", "Enforce Git SSH P-384 commit/tag signing, `fsckObjects = true`, `http.sslVerify = true`, and SHA-384/512 + AES256 GnuPG prefs (`git_ssh_p384_signing.gitconfig`)"),
    "crypto-weak-hash": ("B4", "P1", "Upgrade MD5/SHA-1 to SHA-384/SHA-512 (CNSA 2.0)"),
    "sec-hardcoded-private-key": ("B4", "P1", "Revoke exposed key immediately; move signing to KMS/HSM/step-ca/Cosign"),
    # B5 [P1] secp256k1 Custody
    "ecc-secp256k1-standalone": ("B5", "P1", "Audit on-chain key exposure & adopt hash-hidden P2WPKH/unspent EOAs + CommitRevealCustodyVault"),
    "sec-btc-extended-privkey": ("B5", "P0", "Purge Bitcoin xprv/yprv/zprv/tprv immediately, rotate compromised seed, and store strictly xpub watch-only descriptors"),
    "custody-eip7702-or-descriptor-weak": ("B5", "P1", "Migrate Taproot/P2PK descriptors to wsh(sortedmulti(2,...)) and reject EIP-7702 delegated EOAs using standalone CommitRevealCustodyGuard"),
    "custody-psbt-hsm-mpc-weak": ("B5", "P0", "Enforce PSBT v2 SIGHASH_ALL + hash-hidden outputs (`btc_psbt_airgap_signing_policy.yaml`), FIPS 140-3 L3 non-extractable Hedged ECDSA HSM (`hsm_pkcs11_hedged_ecdsa_policy.yaml`), Safe Timelock Guard (`eth_safe_timelock_guard_policy.json`), and CGGMP21/DKLs23 MPC with ZKP & identifiable abort (`mpc_threshold_ecdsa_custody_policy.yaml`)"),
    "custody-kms-signer-eip712-weak": ("B5", "P0", "Enforce Cloud KMS HSM P-384 non-exportable keys (`cloud_kms_signing_key_policy.tf`), Bitcoin Miniscript wsh() CSV timelock vaults (`btc_miniscript_vault_policy.yaml`), Web3Signer mTLS + EIP-3076 slashing protection (`eth_web3signer_validator_policy.yaml`), and EIP-712/Permit2 guardrails (`eip712_permit2_signing_policy.json`)"),
    # B6 [P1] CBOM / OPA / K8s Fleet Governance (mapped into B4 supply-chain/governance bucket)
    **ENTERPRISE_RULE_WORKSTREAMS,
    **MESH_DB_KMS_RULE_WORKSTREAMS,
    "governance-cbom-policy-weak": ("B4", "P1", "Enforce fail-closed CBOM governance (max_forbidden=0, max_deprecated_deadline=0, allow_unknown=false), OPA default allow := false (`opa_cbom_pqc_gate.rego`), and K8s Restricted PSS (`k8s_cronjob_cbom_fleet_audit.yaml`)"),
    "governance-admission-otel-weak": ("B4", "P0", "Enforce K8s ValidatingAdmissionPolicy `failurePolicy: Fail` & `Deny` (`k8s_validating_admission_cbom_cel.yaml`), OTel Collector TLS 1.3 mTLS (`otel_collector_cryptoshield_pipeline.yaml`), signed in-toto v1 ES384/ML-DSA-87 attestations (`in_toto_cbom_attestation_policy.json`), and strict compliance waivers (`compliance_control_matrix_cnsa2_dora_pci4.yaml`)"),
}


def _split_line_and_comment(raw_line: str, *, is_properties: bool = False, is_ovpn: bool = False) -> Tuple[str, str, str]:
    """Split a line into `(code_part, comment_part, eol)` preserving inline `#`, HCL `//`, or OpenVPN `;` comments outside quotes and CRLF/LF."""
    if raw_line.endswith("\r\n"):
        body, eol = raw_line[:-2], "\r\n"
    elif raw_line.endswith("\n"):
        body, eol = raw_line[:-1], "\n"
    else:
        body, eol = raw_line, ""
    if (is_properties and body.lstrip().startswith("!")) or (is_ovpn and body.lstrip().startswith(";")):
        return "", body, eol
    in_single = False
    in_double = False
    escaped = False
    for i, ch in enumerate(body):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and (in_single or in_double):
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "#" or (is_ovpn and ch == ";"):
                return body[:i], body[i:], eol
            if ch == "/" and i + 1 < len(body) and body[i + 1] == "/" and (i == 0 or body[i - 1] != ":"):
                return body[:i], body[i:], eol
            if ch == "/" and i + 1 < len(body) and body[i + 1] == "*":
                end_idx = body.find("*/", i + 2)
                if end_idx != -1 and not body[end_idx + 2 :].strip():
                    return body[:i], body[i:], eol
    return body, "", eol





_IKE_DH_TARGETS = frozenset({"modp3072", "dh15"})


def _dedupe_ike_dh_targets(value: str) -> str:
    """Drop repeated MODP-3072 targets inside one proposal (`modp1024-modp2048` -> `modp3072`, `;dh14;dh22` -> `;dh15`).

    Proposals (`,`) are kept apart; only a repeated rewrite target is removed, never any other token.
    """
    out = []
    for proposal in value.split(","):
        parts = re.split(r"([-;+])", proposal)
        seen = False
        kept: List[str] = []
        for tok in parts:
            if tok.lower() in _IKE_DH_TARGETS:
                if seen:
                    if kept and kept[-1] in "-;+":
                        kept.pop()
                    continue
                seen = True
            kept.append(tok)
        out.append("".join(kept))
    return ",".join(out)


def _rewrite_ssh_token_list(
    raw_list: str,
    weak_tokens: frozenset,
    replacements: Sequence[str],
    cert_weak_tokens: Optional[frozenset] = None,
    cert_replacement: Optional[str] = None,
) -> Tuple[str, bool]:
    """Safely rewrite comma-separated OpenSSH algorithm directives (unwraps quotes, skips `-` negations, preserves `+`/`^`, deduplicates)."""
    stripped = raw_list.strip()
    if not stripped:
        return raw_list, False
    quote_ch = ""
    if len(stripped) >= 2 and ((stripped[0] == '"' and stripped[-1] == '"') or (stripped[0] == "'" and stripped[-1] == "'")):
        quote_ch = stripped[0]
        inner = stripped[1:-1].strip()
    else:
        inner = stripped
    if not inner or inner.startswith("-"):
        return raw_list, False
    prefix_op = "+" if inner.startswith("+") else "^" if inner.startswith("^") else ""
    tokens = [t.strip() for t in inner[len(prefix_op):].split(",") if t.strip()]
    new_tokens: List[str] = []
    changed = False
    for tok in tokens:
        t_low = tok.lower()
        if cert_weak_tokens is not None and cert_replacement is not None and t_low in cert_weak_tokens:
            changed = True
            if cert_replacement not in new_tokens:
                new_tokens.append(cert_replacement)
        elif t_low in weak_tokens:
            changed = True
            for repl in replacements:
                if repl not in new_tokens:
                    new_tokens.append(repl)
        elif tok not in new_tokens:
            new_tokens.append(tok)
    if not changed:
        return raw_list, False
    rebuilt = f"{prefix_op}{','.join(new_tokens)}"
    return f"{quote_ch}{rebuilt}{quote_ch}", True


def _rewrite_code_spans_only(
    raw_body: str,
    code_spans: Sequence[Tuple[int, int]],
    rewriter: Any,
) -> Tuple[str, List[str]]:
    """Apply `rewriter(seg) -> (new_seg, notes)` strictly inside non-comment, non-string code spans."""
    if not code_spans:
        return raw_body, []
    out_parts: List[str] = []
    notes: List[str] = []
    cursor = 0
    for s, e in code_spans:
        if s > cursor:
            out_parts.append(raw_body[cursor:s])
        seg = raw_body[s:e]
        new_seg, seg_notes = rewriter(seg)
        out_parts.append(new_seg)
        for n in seg_notes:
            if n not in notes:
                notes.append(n)
        cursor = e
    if cursor < len(raw_body):
        out_parts.append(raw_body[cursor:])
    return "".join(out_parts), notes


def _rewrite_config_line_safely(
    raw_line: str,
    *,
    is_swanctl_file: bool = False,
    is_ssh_file: bool = False,
    is_pg_file: bool = False,
    has_redis_tls_port: bool = False,
    is_properties_file: bool = False,
    is_mongo_file: bool = False,
    is_mysql_file: bool = False,
    has_rabbitmq_tls13: bool = False,
    has_rabbitmq_ssl_listener: bool = False,
    is_go_file: bool = False,
    is_rust_file: bool = False,
    c_code_spans: Optional[Sequence[Tuple[int, int]]] = None,
    yaml_line_events: Optional[Sequence[Tuple[Tuple[str, ...], str, bool]]] = None,
    yaml_paths_with_tls13: Optional[set] = None,
    yaml_doc_kind: str = "",
    yaml_doc_has_verify_images: bool = False,
    is_ovpn_file: bool = False,
    is_cloud_vpn_tf: bool = False,
    is_gitconfig_file: bool = False,
    git_section: str = "",
    is_gcp_ssl_tf: bool = False,
    is_azure_tls_tf: bool = False,
    is_kong_file: bool = False,
    is_sp1_rust_file: bool = False,
    is_rust_pattern_or_denylist: bool = False,
    is_dockerfile_file: bool = False,
    is_azure_vpn_tf: bool = False,
    az_vpn_sync_p2_gcm: bool = False,
    az_vpn_sync_p1_sha384: bool = False,
    cloud_vpn_res_type: Optional[str] = None,
    is_yaml_file: bool = False,
    yaml_doc_is_linkerd: bool = False,
    yaml_doc_is_sigstore: bool = False,
    is_gha_workflow_file: bool = False,
    is_spire_conf: bool = False,
    vault_pki_res_type: str = "",
    vault_pki_key_mode: str = "",
    is_custody_policy_file: bool = False,
    is_json_file: bool = False,
    is_otel_file: bool = False,
    is_gov_b63_policy_file: bool = False,
    is_zk_b24_policy_file: bool = False,
    in_yaml_block_scalar: bool = False,
    cloudflare_res_type: str = "",
    cloudflare_setting_id: str = "",
    yaml_doc_is_certmgr: bool = False,
    yaml_doc_certmgr_alg: str = "",
    yaml_doc_is_gateway_api: bool = False,
    yaml_doc_is_etcd: bool = False,
    is_consul_hcl: bool = False,
    is_consul_json: bool = False,
    consul_ca_key_type: str = "",
    yaml_doc_is_cloudflared: bool = False,
    yaml_doc_is_calico: bool = False,
    yaml_doc_is_nebula: bool = False,
    is_keycloak_json: bool = False,
    yaml_doc_is_dex: bool = False,
    yaml_doc_is_argocd_cm: bool = False,
    yaml_doc_is_flux: bool = False,
    kms_res_type: str = "",
    is_b54_custody_policy_file: bool = False,
) -> Tuple[str, List[str]]:
    """Apply conservative, directive-anchored Plan B rewrites preserving comments, CRLF, and unrelated flags."""
    if is_go_file or is_rust_file:
        if raw_line.endswith("\r\n"):
            body, eol = raw_line[:-2], "\r\n"
        elif raw_line.endswith("\n"):
            body, eol = raw_line[:-1], "\n"
        else:
            body, eol = raw_line, ""
        spans = list(c_code_spans) if c_code_spans is not None else [(0, len(body))]
        if is_go_file:
            def _rw_go(seg: str) -> Tuple[str, List[str]]:
                n_list: List[str] = []
                res = seg
                if _GO_INSECURE_SKIP_RW_RE.search(res):
                    res = _GO_INSECURE_SKIP_RW_RE.sub(r"\1false", res)
                    n_list.append("Enforce Go crypto/tls InsecureSkipVerify false (Wave B1.2)")
                if _GO_VER_LEGACY_RW_RE.search(res):
                    res = _GO_VER_LEGACY_RW_RE.sub(r"\1VersionTLS13", res)
                    n_list.append("Enforce Go crypto/tls MinVersion/MaxVersion VersionTLS13 (Wave B1.2)")
                return res, n_list

            new_body, notes = _rewrite_code_spans_only(body, spans, _rw_go)
            return f"{new_body}{eol}", notes
        else:
            _rust_code_joined = " ".join(body[s:e] for s, e in spans)
            _is_rust_guard_or_import = is_rust_pattern_or_denylist or bool(
                re.search(
                    r"^\s*(?:pub\s+)?use\b|=>|==|!=|\bmatches!\s*\(|\bassert_(?:eq|ne)!\s*\(|\b(?:if|while)\b|\[|\||(?:\b(?:FORBIDDEN|DISALLOWED|BLOCKED|DENY|DENYLIST|REJECT)\b)",
                    _rust_code_joined,
                    re.IGNORECASE,
                )
            )

            def _rw_rust(seg: str) -> Tuple[str, List[str]]:
                n_list: List[str] = []
                res = seg
                if _RUST_DANGER_ACCEPT_RW_RE.search(res):
                    res = _RUST_DANGER_ACCEPT_RW_RE.sub(r"\1false\2", res)
                    n_list.append("Disable Rust TLS danger_accept_invalid_certs/hostnames bypass (Wave B1.2)")
                # Rule 17 (Wave B2.3): Replace zkVM BN254 SNARK wrappers with native hash-based STARK modes
                # HIGH-3 guard: NEVER rewrite `use` imports, `match` arms (`=>`), or comparison/assertion guards!
                if not _is_rust_guard_or_import:
                    if re.search(r"\bSP1ProofMode\s*::\s*(?:Groth16|Plonk)\b", res):
                        res = re.sub(r"\bSP1ProofMode\s*::\s*(?:Groth16|Plonk)\b", "SP1ProofMode::Compressed", res)
                        n_list.append("Replace SP1ProofMode::Groth16/Plonk with native STARK SP1ProofMode::Compressed (Wave B2.3)")
                    if re.search(r"\bProverOpts\s*::\s*groth16\s*\(\s*\)", res):
                        res = re.sub(r"\bProverOpts\s*::\s*groth16\s*\(\s*\)", "ProverOpts::succinct()", res)
                        n_list.append("Replace RISC Zero ProverOpts::groth16() with native STARK ProverOpts::succinct() (Wave B2.3)")
                    if is_sp1_rust_file and re.search(r"\.\s*(?:groth16|plonk)\s*\(\s*\)", res):
                        res = re.sub(r"\.\s*(?:groth16|plonk)\s*\(\s*\)", ".compressed()", res)
                        n_list.append("Replace SP1 .groth16()/.plonk() BN254 wrapper with native STARK .compressed() (Wave B2.3)")
                return res, n_list

            new_body, notes = _rewrite_code_spans_only(body, spans, _rw_rust)
            return f"{new_body}{eol}", notes

    code, comment, eol = _split_line_and_comment(
        raw_line,
        is_properties=is_properties_file,
        is_ovpn=(is_ovpn_file or is_gitconfig_file),
    )
    if not code.strip():
        return raw_line, []

    notes: List[str] = []
    updated = code
    trail_ws = ""
    if comment:
        stripped_end = updated.rstrip(" \t")
        trail_ws = updated[len(stripped_end):]
        updated = stripped_end

    # 1. Nginx ssl_protocols -> TLSv1.3 (only if legacy protocol present)
    m = _NGINX_SSL_PROTO_RE.match(updated)
    if m and re.search(r"\b(?:TLSv1(?:\.[012])?|SSLv[23])\b", m.group(2), re.IGNORECASE):
        updated = f"{m.group(1)}TLSv1.3{m.group(3)}"
        notes.append("Enforce TLS 1.3 minimum (NSA PP-26-4956 Action 2)")

    # 2. Nginx ssl_ecdh_curve: ADD the RFC 10024 hybrid first and KEEP the classical fallbacks
    #    (X25519MLKEM768:X25519:secp384r1:prime256v1). Version gate: X25519MLKEM768 needs nginx linked
    #    against OpenSSL >= 3.5 (`nginx -V`); `nginx -t` rejects unknown group names.
    m = _NGINX_ECDH_RE.match(updated)
    if m:
        groups = [g.strip() for g in m.group(2).split(":") if g.strip()]
        lowered = {g.lower() for g in groups}
        needs_hybrid = "x25519mlkem768" not in lowered and bool(
            lowered & {"prime256v1", "secp256r1", "p-256", "x25519", "ffdhe2048"}
        )
        if needs_hybrid:
            new_groups: List[str] = list(NGINX_HYBRID_GROUPS)
            for g in groups:
                canon = _NGINX_GROUP_SYNONYMS.get(g.lower(), g)
                if canon.lower() == "ffdhe2048" or canon in new_groups:
                    continue
                new_groups.append(canon)
            updated = f"{m.group(1)}{':'.join(new_groups)}{m.group(3)}"
            notes.append(
                "Offer X25519MLKEM768 first and keep X25519/secp384r1/prime256v1 fallbacks "
                "(requires OpenSSL >= 3.5: check `nginx -V`, then `nginx -t`)"
            )

    # 3. Apache SSLProtocol -> -all +TLSv1.3 (only if not already strictly TLSv1.3)
    m = _APACHE_SSL_PROTO_RE.match(updated)
    if m and m.group(2).strip().lower() != "-all +tlsv1.3":
        updated = f"{m.group(1)}-all +TLSv1.3"
        notes.append("Enforce Apache HTTPD TLS 1.3 minimum")

    # 4. HAProxy ssl-default-bind-options: preserve ALL other flags (e.g., prefer-client-ciphers)!
    m = _HAPROXY_BIND_OPT_RE.match(updated)
    if m:
        opts = m.group(2)
        if _HAPROXY_MIN_VER_RE.search(opts):
            if not re.search(r"\bssl-min-ver\s+TLSv1\.3\b", opts, re.IGNORECASE):
                new_opts = _HAPROXY_MIN_VER_RE.sub("ssl-min-ver TLSv1.3", opts)
                updated = f"{m.group(1)}{new_opts}"
                notes.append("Enforce HAProxy TLS 1.3 minimum while preserving existing flags")
        else:
            updated = f"{m.group(1)}ssl-min-ver TLSv1.3 {opts}"
            notes.append("Add HAProxy ssl-min-ver TLSv1.3 while preserving existing flags")

    # 5. IKE/IPsec proposals (ike=, esp=, proposals, esp_proposals, ah_proposals): MODP <= 2048 -> MODP-3072,
    #    the non-ECC fallback. Never rewrite onto ECP-384: that moves IKE into the ECDLP family. The quantum
    #    and ECDLP-independent layers are RFC 9370 ML-KEM additional key exchange + RFC 8784 PPK (see docs).
    def _rewrite_ike_value(mo: "re.Match[str]") -> str:
        val = mo.group(2)
        # Libreswan (`ike`/`esp`/`phase2alg`) takes the dhN aliases; strongSwan proposals only know `modp3072`.
        directive = re.search(r"(ike|esp|phase2alg|proposals|esp_proposals|ah_proposals)\s*[=:]", mo.group(1), re.I)
        libreswan = bool(directive) and directive.group(1).lower() in {"ike", "esp", "phase2alg"}
        val2 = _IKE_WEAK_MODP_RE.sub("modp3072", val)
        val2 = _IKE_WEAK_DH_ALIAS_RE.sub("dh15" if libreswan else "modp3072", val2)
        if val2 != val:
            val2 = _dedupe_ike_dh_targets(val2)
        return f"{mo.group(1)}{val2}"

    ike_updated = _IKE_PROPOSAL_RE.sub(_rewrite_ike_value, updated)
    if ike_updated != updated:
        updated = ike_updated
        notes.append(
            "Replace MODP<=2048 with MODP-3072 (non-ECC fallback, not ECP-384) in IKE/ESP proposals; "
            "add RFC 9370 ML-KEM + RFC 8784 PPK (ppk=permit/propose, insist after both peers confirm)"
        )
    m = re.match(r"^(\s*(?:ssl_dhparam|ssl_ecdh_curve|groups|curves)\s*[=:]?\s*)(.+)$", updated, re.IGNORECASE)
    if m and _TLS_FFDHE2048_RE.search(m.group(2)):
        updated = f"{m.group(1)}{_TLS_FFDHE2048_RE.sub('ffdhe3072', m.group(2))}"
        notes.append("Replace TLS ffdhe2048 with ffdhe3072 (RFC 7919 non-ECC fallback)")

    # 6. OpenSSH algorithm directives ONLY: skip negation tokens (`-ssh-rsa`) & deduplicate lists!
    #    ssh-rsa -> rsa-sha2-512,rsa-sha2-256 (same RSA keys, SHA-2 signatures; RFC 8332); ssh-dss dropped.
    m = _SSH_ALG_DIRECTIVE_RE.match(updated)
    if m:
        raw_list = m.group(2).strip()
        if not raw_list.startswith("-"):
            prefix_op = "+" if raw_list.startswith("+") else "^" if raw_list.startswith("^") else ""
            tokens = [t.strip() for t in raw_list[len(prefix_op):].split(",") if t.strip()]
            new_tokens: List[str] = []
            changed_ssh = False
            for tok in tokens:
                low_tok = tok.lower()
                if low_tok in _SSH_RSA_SHA2_REPLACEMENTS:
                    changed_ssh = True
                    for repl in _SSH_RSA_SHA2_REPLACEMENTS[low_tok]:
                        if repl not in new_tokens:
                            new_tokens.append(repl)
                elif low_tok in _SSH_DSA_TOKENS:
                    changed_ssh = True
                elif tok not in new_tokens:
                    new_tokens.append(tok)
            if changed_ssh:
                if not new_tokens:
                    new_tokens = list(_SSH_RSA_SHA2_REPLACEMENTS["ssh-rsa"])
                updated = f"{m.group(1)}{prefix_op}{','.join(new_tokens)}"
                notes.append(
                    "Replace SHA-1 ssh-rsa with rsa-sha2-512,rsa-sha2-256 (same RSA keys, RFC 8332) and drop ssh-dss"
                )

    # 6b. OpenSSH KexAlgorithms: PREPEND the hybrid PQ key exchanges, keep every existing entry after them.
    #     `+list` (append to default) and `-list` (remove from default) forms are left untouched.
    m = _SSH_KEX_DIRECTIVE_RE.match(updated)
    if m:
        raw_list = m.group(2).strip()
        if raw_list and raw_list[0] not in "+-":
            prefix_op = "^" if raw_list.startswith("^") else ""
            tokens = [t.strip() for t in raw_list[len(prefix_op):].split(",") if t.strip()]
            present = {t.lower() for t in tokens}
            missing = []
            for hk in SSH_HYBRID_KEX_PREPEND:
                aliases = {hk.lower()}
                if hk.startswith("sntrup761x25519-sha512"):
                    aliases.add("sntrup761x25519-sha512")
                if not (present & aliases):
                    missing.append(hk)
            kept = [t for t in tokens if t.lower() not in _SSH_SHA1_KEX_TOKENS]
            dropped_sha1 = len(kept) != len(tokens) and bool(kept)
            if dropped_sha1:
                tokens = kept
            if missing or dropped_sha1:
                updated = f"{m.group(1)}{prefix_op}{','.join(missing + tokens)}"
                if missing:
                    notes.append(
                        "Prepend hybrid PQ KEX " + ",".join(missing) + " to KexAlgorithms, keeping existing entries as "
                        "fallbacks (mlkem768x25519-sha256 needs OpenSSH >= 9.9: check `ssh -Q kex`, then `sshd -t`)"
                    )
                if dropped_sha1:
                    notes.append("Drop SHA-1 key exchanges from KexAlgorithms (RFC 9142); non-SHA-1 fallbacks are kept")

    # 6C & 6D. OpenSSH Ciphers & MACs (strictly context-gated to SSH files to avoid touching TLS/proxy configs!)
    if is_ssh_file:
        m = _SSH_CIPHERS_DIRECTIVE_RE.match(updated)
        if m:
            rewritten_list, changed_c = _rewrite_ssh_token_list(
                m.group(2),
                _SSH_WEAK_CIPHER_TOKENS,
                ("aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"),
            )
            if changed_c:
                updated = f"{m.group(1)}{rewritten_list}"
                notes.append("Enforce OpenSSH CNSA 2.0 256-bit AEAD ciphers (aes256-gcm@openssh.com, chacha20-poly1305@openssh.com)")
        m = _SSH_MACS_DIRECTIVE_RE.match(updated)
        if m:
            rewritten_list, changed_m = _rewrite_ssh_token_list(
                m.group(2),
                _SSH_WEAK_MAC_TOKENS,
                ("hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"),
            )
            if changed_m:
                updated = f"{m.group(1)}{rewritten_list}"
                notes.append("Enforce OpenSSH Encrypt-then-MAC (hmac-sha2-512-etm@openssh.com, hmac-sha2-256-etm@openssh.com)")

    # 7. Traefik v3 YAML/TOML minVersion: VersionTLS10/11/12 -> VersionTLS13 (preserves quotes, commas, comments)
    m = _TRAEFIK_MIN_VER_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}VersionTLS13{m.group(4)}"
        notes.append("Enforce Traefik TLS 1.3 minimum (VersionTLS13)")

    # 8. Terraform AWS ALB ssl_policy: preserve PQ if already PQ (-PQ -> TLS13-1-3-PQ-2025-09), else FIPS-2023-04!
    m = _AWS_ALB_SSL_POLICY_RE.match(updated)
    if m:
        target_policy = (
            "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"
            if "-pq" in m.group(3).lower()
            else "ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04"
        )
        updated = f"{m.group(1)}{m.group(2)}{target_policy}{m.group(4)}"
        notes.append(f"Upgrade AWS ALB ssl_policy to TLS 1.3-only ({target_policy})")

    # 9. Terraform AWS CloudFront minimum_protocol_version: SSLv3/TLSv1..TLSv1.2_2025 -> TLSv1.3_2025
    m = _AWS_CLOUDFRONT_MIN_PROTO_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}TLSv1.3_2025{m.group(4)}"
        notes.append("Upgrade AWS CloudFront minimum_protocol_version to TLSv1.3_2025 (NSA PP-26-4956 Action 2)")

    # 10. VPN / IPsec Wave B3 directives: enforce IKEv2 + mandatory RFC 8784 PPK
    m = _IKE_KEYEXCHANGE_V1_RE.match(updated)
    if m:
        updated = f"{m.group(1)}ikev2{m.group(3)}"
        notes.append("Upgrade legacy keyexchange=ikev1 to ikev2 (required for RFC 8784 PPK / RFC 9370 ML-KEM)")
    m = _LIBRESWAN_IKEV2_NO_RE.match(updated)
    if m:
        updated = f"{m.group(1)}insist{m.group(3)}"
        notes.append("Enforce Libreswan ikev2=insist (disable IKEv1 fallback)")
    m = _LIBRESWAN_PPK_WEAK_RE.match(updated)
    if m:
        updated = f"{m.group(1)}permit{m.group(3)}"
        notes.append(
            "Enable Libreswan RFC 8784 PPK (ppk=permit); promote to ppk=insist only after every peer confirms a PPK"
        )
    # strongSwan `ppk_required = no` is the permit stage; it is not flipped to `yes` automatically (that is the
    # insist stage and drops peers without a PPK). See docs: configure `ppk_id`, confirm, then set `ppk_required = yes`.
    if is_swanctl_file:
        m = _SWANCTL_VERSION_WEAK_RE.match(updated)
        if m:
            updated = f"{m.group(1)}2{m.group(3)}"
            notes.append("Enforce StrongSwan swanctl.conf IKEv2-only (version = 2)")

    # 11. REX-004 Data-Tier TLS 1.3 & Auth directives (PostgreSQL, Redis/Valkey, Apache Kafka)
    m = _PG_MIN_PROTO_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}TLSv1.3{m.group(4)}"
        notes.append("Enforce PostgreSQL ssl_min_protocol_version = 'TLSv1.3' (REX-004)")
    m = _PG_EMPTY_MIN_PROTO_RW_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}TLSv1.3{m.group(3)}"
        notes.append("Replace empty PostgreSQL ssl_min_protocol_version with 'TLSv1.3' (REX-004)")
    m = _PG_MAX_PROTO_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}TLSv1.3{m.group(4)}"
        notes.append("Enforce PostgreSQL ssl_max_protocol_version = 'TLSv1.3' (REX-004)")
    m = _PG_ECDH_CURVE_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}secp384r1{m.group(4)}"
        notes.append("Upgrade PostgreSQL ssl_ecdh_curve to secp384r1 (REX-004)")
    m = _PG_MD5_PWD_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}scram-sha-256{m.group(4)}"
        notes.append("Upgrade PostgreSQL password_encryption from md5 to scram-sha-256 (REX-004)")
    if is_pg_file:
        m = _PG_SSL_OFF_RW_RE.match(updated)
        if m:
            updated = f"{m.group(1)}{m.group(2)}on{m.group(4)}"
            notes.append("Enable PostgreSQL TLS (ssl = on) (REX-004)")
    if has_redis_tls_port:
        m = _REDIS_CLEARTEXT_PORT_RW_RE.match(updated)
        if m:
            updated = f"{m.group(1)}{m.group(2)}0{m.group(4)}"
            notes.append("Disable Redis/Valkey cleartext TCP listener alongside tls-port (port 0) (REX-004)")
    m = _REDIS_TLS_PROTO_RE.match(updated)
    if m and re.search(r"\b(?:TLSv1(?:\.[012])?|SSLv[23])\b", m.group(3), re.IGNORECASE):
        updated = f"{m.group(1)}{m.group(2)}TLSv1.3{m.group(4)}"
        notes.append("Enforce Redis/Valkey tls-protocols TLSv1.3 only (REX-004)")
    m = _REDIS_EMPTY_TLS_PROTO_RW_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}TLSv1.3{m.group(3)}"
        notes.append("Replace empty Redis/Valkey tls-protocols with TLSv1.3 (REX-004)")
    m = _REDIS_TLS_AUTH_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}yes{m.group(4)}"
        notes.append("Enforce Redis/Valkey mutual TLS (tls-auth-clients yes) (REX-004)")
    m = _REDIS_TLS_REPL_CLUSTER_RW_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}yes{m.group(4)}"
        notes.append("Enforce Redis/Valkey TLS on replication/cluster bus (REX-004)")
    m = _KAFKA_ENABLED_PROTOS_RE.match(updated)
    if m and re.search(r"\b(?:TLSv1(?:\.[012])?|SSLv[23])\b", m.group(3), re.IGNORECASE):
        updated = f"{m.group(1)}{m.group(2)}TLSv1.3{m.group(4)}"
        notes.append("Enforce Kafka ssl.enabled.protocols=TLSv1.3 (REX-004)")
    m = _KAFKA_SSL_PROTO_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}TLSv1.3{m.group(4)}"
        notes.append("Enforce Kafka ssl.protocol=TLSv1.3 (REX-004)")
    m = _KAFKA_HOST_VERIFY_EMPTY_RE.match(updated)
    if m:
        sep_pad = " " if m.group(1).endswith(":") else ""
        updated = f"{m.group(1)}{sep_pad}{m.group(2)}HTTPS{m.group(3)}"
        notes.append("Restore Kafka TLS hostname verification (ssl.endpoint.identification.algorithm=HTTPS) (REX-004)")
    m = _KAFKA_PLAINTEXT_IB_RW_RE.match(updated)
    if m:
        target_ib = "SASL_SSL" if m.group(3).upper().startswith("SASL_") else "SSL"
        updated = f"{m.group(1)}{m.group(2)}{target_ib}{m.group(4)}"
        notes.append(f"Upgrade Kafka inter-broker replication from {m.group(3).upper()} to {target_ib} (REX-004)")
    m = _KAFKA_PROTO_MAP_RW_RE.match(updated)
    if m and re.search(r":(?:PLAINTEXT|SASL_PLAINTEXT)(?:\b|,|$)", m.group(3), re.IGNORECASE):
        new_map = re.sub(r":SASL_PLAINTEXT\b", ":SASL_SSL", m.group(3), flags=re.IGNORECASE)
        new_map = re.sub(r":PLAINTEXT\b", ":SSL", new_map, flags=re.IGNORECASE)
        updated = f"{m.group(1)}{m.group(2)}{new_map}{m.group(4)}"
        notes.append("Upgrade Kafka listener.security.protocol.map cleartext mappings to SSL/SASL_SSL (REX-004)")
    m = _KAFKA_CLIENT_AUTH_NONE_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}required{m.group(4)}"
        notes.append("Enforce Kafka mTLS (ssl.client.auth=required) (REX-004)")

    # 12. REX-006 Top OSS Web/Runtime/Data-Tier TLS 1.3 directives (MySQL/MariaDB, MongoDB, RabbitMQ, Node.js env)
    m = _MYSQL_REQ_SECURE_OFF_RW_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}ON{m.group(4)}"
        notes.append("Enforce MySQL/MariaDB require_secure_transport = ON (REX-006)")
    if is_mysql_file:
        m = _MYSQL_SSL_OFF_RW_RE.match(updated)
        if m:
            updated = f"{m.group(1)}{m.group(2)}ON{m.group(4)}"
            notes.append("Enable MySQL/MariaDB TLS (ssl = ON) (REX-006)")
    m = _MYSQL_SSL_MODE_WEAK_RW_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}VERIFY_IDENTITY{m.group(4)}"
        notes.append("Enforce MySQL/MariaDB client ssl-mode = VERIFY_IDENTITY (REX-006)")
    m = _MYSQL_TLS_VER_RW_RE.match(updated)
    if m and re.search(r"\b(?:TLSv1(?:\.[012])?|SSLv[23])\b", m.group(3), re.IGNORECASE):
        updated = f"{m.group(1)}{m.group(2)}TLSv1.3{m.group(4)}"
        notes.append("Enforce MySQL/MariaDB tls_version = TLSv1.3 only (REX-006)")
    m = _MYSQL_TLS_VER_EMPTY_RW_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}TLSv1.3{m.group(3)}"
        notes.append("Replace empty MySQL/MariaDB tls_version with TLSv1.3 (REX-006)")
    if is_mongo_file:
        m = _MONGO_MODE_WEAK_RW_RE.match(updated)
        if m:
            sep_pad = " " if m.group(1).endswith(":") else ""
            updated = f"{m.group(1)}{sep_pad}{m.group(2)}requireTLS{m.group(4)}"
            notes.append("Enforce MongoDB net.tls.mode: requireTLS (REX-006)")
    m = _MONGO_DISABLED_PROTOS_RW_RE.match(updated)
    if m:
        raw_dp = m.group(3).strip().lower()
        dp_set = {tok.strip() for tok in raw_dp.split(",") if tok.strip()}
        if raw_dp == "none" or not (
            ("tls1_0" in dp_set or "tlsv1.0" in dp_set)
            and ("tls1_1" in dp_set or "tlsv1.1" in dp_set)
            and ("tls1_2" in dp_set or "tlsv1.2" in dp_set)
        ):
            sep_pad = " " if m.group(1).endswith(":") else ""
            updated = f"{m.group(1)}{sep_pad}{m.group(2)}TLS1_0,TLS1_1,TLS1_2{m.group(4)}"
            notes.append("Enforce MongoDB disabledProtocols: TLS1_0,TLS1_1,TLS1_2 (REX-006)")
    m = _MONGO_VERIFY_BYPASS_RW_RE.match(updated)
    if m:
        sep_pad = " " if m.group(1).endswith(":") else ""
        updated = f"{m.group(1)}{sep_pad}{m.group(2)}false{m.group(4)}"
        notes.append("Disable MongoDB TLS verification bypass flag (REX-006)")
    m = _RABBITMQ_VERIFY_NONE_RW_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}verify_peer{m.group(4)}"
        notes.append("Enforce RabbitMQ ssl_options.verify = verify_peer (REX-006)")
    m = _RABBITMQ_NO_PEER_RW_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}true{m.group(4)}"
        notes.append("Enforce RabbitMQ ssl_options.fail_if_no_peer_cert = true (REX-006)")
    if has_rabbitmq_ssl_listener:
        m = _RABBITMQ_TCP_OPEN_RW_RE.match(updated)
        if m:
            updated = f"{m.group(1)}listeners.tcp = none{m.group(3)}"
            notes.append("Disable RabbitMQ cleartext TCP listener alongside TLS (listeners.tcp = none) (REX-006)")
    m = _RABBITMQ_TLS_VER_RW_RE.match(updated)
    if m:
        if has_rabbitmq_tls13:
            updated = f"# {updated.lstrip()} # disabled legacy TLS slot (REX-006)"
            notes.append("Disable duplicate legacy RabbitMQ ssl_options.versions slot (tlsv1.3 already active) (REX-006)")
        else:
            updated = f"{m.group(1)}{m.group(2)}tlsv1.3{m.group(4)}"
            notes.append("Enforce RabbitMQ ssl_options.versions TLS 1.3 only (REX-006)")
    m = _NODE_TLS_REJECT_ENV_RW_RE.match(updated)
    if m:
        sep_pad = " " if m.group(1).endswith(":") else ""
        updated = f"{m.group(1)}{sep_pad}{m.group(2)}1{m.group(4)}"
        notes.append("Restore Node.js TLS verification (NODE_TLS_REJECT_UNAUTHORIZED=1) (REX-006)")

    # 13. Wave B1.2 Enterprise Runtime Configs (Spring Boot/Tomcat, Elasticsearch/OpenSearch, Postfix)
    m = _SPRING_SSL_DISABLED_RW_RE.match(updated)
    if m:
        sep_pad = " " if m.group(1).endswith(":") else ""
        updated = f"{m.group(1)}{sep_pad}{m.group(2)}true{m.group(4)}"
        notes.append("Enable Spring Boot server.ssl.enabled=true (Wave B1.2)")
    m = _SPRING_SSL_ENABLED_PROTO_RW_RE.match(updated)
    if m and _LEGACY_TLS_TOKEN_RW_RE.search(m.group(2)):
        raw_v = m.group(2).strip()
        repl_v = '["TLSv1.3"]' if raw_v.startswith("[") else "TLSv1.3"
        sep_pad = " " if m.group(1).endswith(":") else ""
        updated = f"{m.group(1)}{sep_pad}{repl_v}{m.group(3)}"
        notes.append("Enforce Spring Boot enabled-protocols TLSv1.3 only (Wave B1.2)")
    m = _SPRING_SSL_PROTO_RW_RE.match(updated)
    if m:
        sep_pad = " " if m.group(1).endswith(":") else ""
        updated = f"{m.group(1)}{sep_pad}{m.group(2)}TLS{m.group(4)}"
        notes.append("Upgrade Spring Boot server.ssl.protocol to TLS (with enabled-protocols TLSv1.3) (Wave B1.2)")
    m = _ES_SECURITY_DISABLED_RW_RE.match(updated)
    if m:
        sep_pad = " " if m.group(1).endswith(":") else ""
        updated = f"{m.group(1)}{sep_pad}{m.group(2)}true{m.group(4)}"
        notes.append("Enable Elasticsearch/OpenSearch security module (Wave B1.2)")
    m = _OS_SECURITY_DISABLED_RW_RE.match(updated)
    if m:
        sep_pad = " " if m.group(1).endswith(":") else ""
        updated = f"{m.group(1)}{sep_pad}{m.group(2)}false{m.group(4)}"
        notes.append("Re-enable OpenSearch security plugin (plugins.security.disabled: false) (Wave B1.2)")
    m = _ES_TLS_DISABLED_RW_RE.match(updated)
    if m:
        sep_pad = " " if m.group(1).endswith(":") else ""
        updated = f"{m.group(1)}{sep_pad}{m.group(2)}true{m.group(4)}"
        notes.append("Enable Elasticsearch/OpenSearch HTTP/transport TLS (Wave B1.2)")
    m = _ES_TLS_VERIFY_NONE_RW_RE.match(updated)
    if m:
        sep_pad = " " if m.group(1).endswith(":") else ""
        updated = f"{m.group(1)}{sep_pad}{m.group(2)}full{m.group(4)}"
        notes.append("Enforce Elasticsearch/OpenSearch verification_mode: full (Wave B1.2)")
    m = _OS_HOSTNAME_VERIFY_OFF_RW_RE.match(updated)
    if m:
        sep_pad = " " if m.group(1).endswith(":") else ""
        updated = f"{m.group(1)}{sep_pad}{m.group(2)}true{m.group(4)}"
        notes.append("Enforce OpenSearch transport enforce_hostname_verification: true (Wave B1.2)")
    m = _ES_TLS_PROTO_RW_RE.match(updated)
    if m and _LEGACY_TLS_TOKEN_RW_RE.search(m.group(2)):
        sep_pad = " " if m.group(1).endswith(":") else ""
        updated = f'{m.group(1)}{sep_pad}["TLSv1.3"]{m.group(3)}'
        notes.append('Restrict Elasticsearch/OpenSearch TLS protocols to ["TLSv1.3"] (Wave B1.2)')

    # Nested & multiline YAML Rule 13 rewrites (Spring Boot, Elasticsearch 8.x, OpenSearch 2.x)
    if yaml_line_events:
        tls13_paths = yaml_paths_with_tls13 if yaml_paths_with_tls13 is not None else set()
        for ypath, yval, is_item in yaml_line_events:
            yval_low = yval.strip().strip("\"'").strip().lower()
            if not is_item:
                if ypath in {
                    ("server", "ssl", "enabled"),
                    ("xpack", "security", "enabled"),
                    ("plugins", "security", "enabled"),
                    ("xpack", "security", "http", "ssl", "enabled"),
                    ("xpack", "security", "transport", "ssl", "enabled"),
                    ("plugins", "security", "ssl", "http", "enabled"),
                    ("plugins", "security", "ssl", "transport", "enabled"),
                    ("plugins", "security", "ssl", "http", "enforce_hostname_verification"),
                    ("plugins", "security", "ssl", "transport", "enforce_hostname_verification"),
                } and yval_low == "false":
                    ms = _YAML_SCALAR_FALSE_RW_RE.match(updated)
                    if ms:
                        sep_pad = " " if ms.group(1).endswith(":") else ""
                        updated = f"{ms.group(1)}{sep_pad}{ms.group(2)}true{ms.group(4)}"
                        notes.append(f"Enable {'.'.join(ypath)}: true (Wave B1.2)")
                    elif "{" in updated and "}" in updated:
                        leaf_k = re.escape(ypath[-1])
                        updated = re.sub(
                            rf"((?:['\"]?{leaf_k}['\"]?)\s*:\s*['\"]?)false(['\"]?\b)",
                            r"\1true\2",
                            updated,
                            flags=re.IGNORECASE,
                        )
                        notes.append(f"Enable {'.'.join(ypath)}: true (Wave B1.2)")
                elif ypath == ("plugins", "security", "disabled") and yval_low == "true":
                    ms = _YAML_SCALAR_TRUE_RW_RE.match(updated)
                    if ms:
                        sep_pad = " " if ms.group(1).endswith(":") else ""
                        updated = f"{ms.group(1)}{sep_pad}{ms.group(2)}false{ms.group(4)}"
                        notes.append("Re-enable OpenSearch security plugin (plugins.security.disabled: false) (Wave B1.2)")
                    elif "{" in updated and "}" in updated:
                        updated = re.sub(
                            r"((?:['\"]?disabled['\"]?)\s*:\s*['\"]?)true(['\"]?\b)",
                            r"\1false\2",
                            updated,
                            flags=re.IGNORECASE,
                        )
                        notes.append("Re-enable OpenSearch security plugin (plugins.security.disabled: false) (Wave B1.2)")
                elif ypath in {
                    ("xpack", "security", "http", "ssl", "verification_mode"),
                    ("xpack", "security", "transport", "ssl", "verification_mode"),
                } and yval_low == "none":
                    ms = _YAML_SCALAR_NONE_RW_RE.match(updated)
                    if ms:
                        sep_pad = " " if ms.group(1).endswith(":") else ""
                        updated = f"{ms.group(1)}{sep_pad}{ms.group(2)}full{ms.group(4)}"
                        notes.append(f"Enforce {'.'.join(ypath)}: full (Wave B1.2)")
                    elif "{" in updated and "}" in updated:
                        updated = re.sub(
                            r"((?:['\"]?verification_mode['\"]?)\s*:\s*['\"]?)none(['\"]?\b)",
                            r"\1full\2",
                            updated,
                            flags=re.IGNORECASE,
                        )
                        notes.append(f"Enforce {'.'.join(ypath)}: full (Wave B1.2)")
                elif ypath == ("server", "ssl", "protocol"):
                    ms = _YAML_SCALAR_PROTO_RW_RE.match(updated)
                    if ms:
                        sep_pad = " " if ms.group(1).endswith(":") else ""
                        updated = f"{ms.group(1)}{sep_pad}{ms.group(2)}TLS{ms.group(4)}"
                        notes.append("Upgrade nested server.ssl.protocol to TLS (Wave B1.2)")
                    elif "{" in updated and "}" in updated:
                        updated = re.sub(
                            r"((?:['\"]?protocol['\"]?)\s*:\s*['\"]?)(?:SSL|SSLv[23]|TLSv1\.[012]|TLSv1)(['\"]?\b)",
                            r"\1TLS\2",
                            updated,
                            flags=re.IGNORECASE,
                        )
                        notes.append("Upgrade nested server.ssl.protocol to TLS (Wave B1.2)")
            else:
                is_proto_list_path = (
                    ypath == ("server", "ssl", "enabled-protocols")
                    or (len(ypath) >= 4 and ypath[:3] == ("spring", "ssl", "bundle") and ypath[-1] == "enabled-protocols")
                    or (len(ypath) == 5 and ypath[:2] == ("xpack", "security") and ypath[2] in ("http", "transport") and ypath[3:] == ("ssl", "supported_protocols"))
                    or (len(ypath) == 5 and ypath[:3] == ("plugins", "security", "ssl") and ypath[3] in ("http", "transport") and ypath[4] == "enabled_protocols")
                )
                if is_proto_list_path:
                    ml = _YAML_LIST_LEGACY_PROTO_RW_RE.match(updated)
                    if ml:
                        if ypath in tls13_paths:
                            lead_sp = updated[: len(updated) - len(updated.lstrip())]
                            updated = f"{lead_sp}# {updated.lstrip()} # removed legacy TLS protocol (Wave B1.2)"
                            notes.append(f"Remove legacy protocol from {'.'.join(ypath)} (TLSv1.3 already active) (Wave B1.2)")
                        else:
                            q = ml.group(2)
                            updated = f"{ml.group(1)}{q}TLSv1.3{ml.group(4)}"
                            tls13_paths.add(ypath)
                            notes.append(f"Upgrade {'.'.join(ypath)} list item to TLSv1.3 (Wave B1.2)")

    m = _POSTFIX_TLS_SECURITY_NONE_RW_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}encrypt{m.group(4)}"
        notes.append("Enforce Postfix SMTP/LMTP TLS security level (encrypt) (Wave B1.2)")
    m = _POSTFIX_TLS_PROTOCOLS_RW_RE.match(updated)
    if m and is_postfix_protocol_value_weak(m.group(2)):
        updated = f"{m.group(1)}>=TLSv1.3{m.group(3)}"
        notes.append("Enforce Postfix SMTP/LMTP TLS protocols >=TLSv1.3 (Wave B1.2)")
    m = _POSTFIX_TLS_WEAK_CIPHERS_RW_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}high{m.group(4)}"
        notes.append("Enforce Postfix high-grade SMTP/LMTP TLS ciphers (Wave B1.2)")

    # Rule 14 (Wave B3.2): OpenVPN, Istio/Cilium Mesh mTLS & Cloud Site-to-Site VPN safe dry-run rewrites
    if is_ovpn_file:
        m_ov_ver = re.match(
            r'^(\s*(?:--)?tls-version-min\s+)(["\']?)(?:1\.[012]|TLSv1(?:\.[012])?)\2(\s+or-highest)?(\s*)$',
            updated,
            re.IGNORECASE,
        )
        if m_ov_ver:
            q_ch = m_ov_ver.group(2)
            or_hi = m_ov_ver.group(3) or ""
            updated = f"{m_ov_ver.group(1)}{q_ch}1.3{q_ch}{or_hi}{m_ov_ver.group(4)}"
            notes.append("Enforce OpenVPN tls-version-min 1.3 (Wave B3.2)")
        else:
            m_ov_grp = re.match(
                r'^(\s*(?:--)?(?:ecdh-curve|tls-groups)\s+)(["\']?)([^\s"\']+)\2(\s*)$',
                updated,
                re.IGNORECASE,
            )
            if m_ov_grp:
                q_ch = m_ov_grp.group(2)
                raw_grps = [g.strip() for g in m_ov_grp.group(3).split(":") if g.strip()]
                new_grps: List[str] = []
                seen_grps: set = set()
                grp_changed = False
                for g in raw_grps:
                    if re.fullmatch(r"(?:prime256v1|secp256r1|p-256|secp224r1|secp192r1|prime192v1|x25519)", g, re.IGNORECASE):
                        grp_changed = True
                        if "secp384r1" not in seen_grps:
                            new_grps.append("secp384r1")
                            seen_grps.add("secp384r1")
                    else:
                        if g.lower() not in seen_grps:
                            new_grps.append(g)
                            seen_grps.add(g.lower())
                if grp_changed and new_grps:
                    updated = f"{m_ov_grp.group(1)}{q_ch}{':'.join(new_grps)}{q_ch}{m_ov_grp.group(4)}"
                    notes.append("Upgrade OpenVPN ECDH curve / TLS groups to secp384r1 (Wave B3.2)")
            elif re.match(r'^(\s*(?:--)?auth\s+)(["\']?)(?:MD5|SHA1|SHA224)\2(\s*)$', updated, re.IGNORECASE):
                updated = re.sub(
                    r'^(\s*(?:--)?auth\s+)(["\']?)(?:MD5|SHA1|SHA224)\2(\s*)$',
                    r"\g<1>\g<2>SHA384\g<2>\g<3>",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                notes.append("Upgrade OpenVPN HMAC auth digest to SHA384 (Wave B3.2)")

    if yaml_line_events:
        for ev_path, ev_val, _ev_is_item in yaml_line_events:
            ev_val_low = ev_val.strip().strip("\"'").strip().lower()
            if (
                yaml_doc_kind == "peerauthentication"
                and (
                    ev_path == ("spec", "mtls", "mode")
                    or (len(ev_path) == 4 and ev_path[:2] == ("spec", "portlevelmtls") and ev_path[3] == "mode")
                )
                and ev_val_low in ("permissive", "disable")
            ):
                updated = re.sub(r"\b(?:PERMISSIVE|DISABLE)\b", "STRICT", updated, count=1, flags=re.IGNORECASE)
                notes.append("Enforce Istio PeerAuthentication mTLS mode STRICT (Wave B3.2)")
            elif (
                len(ev_path) >= 2
                and ev_path[-2] in ("meshtls", "meshmtls", "tlsdefaults")
                and ev_path[-1] == "minprotocolversion"
                and ev_val_low in {"tlsv1_0", "tlsv1_1", "tlsv1_2", "tls_auto"}
            ):
                updated = re.sub(
                    r"\b(?:TLSV1_0|TLSV1_1|TLSV1_2|TLS_AUTO)\b",
                    "TLSV1_3",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                notes.append("Enforce Istio MeshConfig minProtocolVersion TLSV1_3 (Wave B3.2)")

    if is_cloud_vpn_tf:
        # Preserve optional leading single-line `/* ... */` comment prefix on Terraform lines
        m_lead_blk = re.match(r"^(\s*(?:/\*.*?\*/\s*)+)(.*)$", updated)
        tf_lead = m_lead_blk.group(1) if m_lead_blk else ""
        tf_body = m_lead_blk.group(2) if m_lead_blk else updated
        # RT-B33-03 & RT-B33-L2-03: Scope AWS & GCP VPN rewrites strictly to matching resource blocks (NEVER `locals`/`module` `""`!)
        if (
            cloud_vpn_res_type in (None, "aws_vpn_connection")
            and re.match(r"^\s*tunnel[12]_ike_versions\s*=\s*\[[^\]]*['\"]ikev1['\"][^\]]*\]\s*$", tf_body, re.IGNORECASE)
        ):
            tf_body = re.sub(
                r"^(\s*tunnel[12]_ike_versions\s*=\s*)\[[^\]]*\]",
                r'\g<1>["ikev2"]',
                tf_body,
                count=1,
                flags=re.IGNORECASE,
            )
            updated = f"{tf_lead}{tf_body}"
            notes.append("Enforce AWS Site-to-Site VPN IKEv2-only tunnel versions (Wave B3.2)")
        elif cloud_vpn_res_type in (None, "google_compute_vpn_tunnel") and re.match(r"^\s*ike_version\s*=\s*1\s*$", tf_body, re.IGNORECASE):
            tf_body = re.sub(r"^(\s*ike_version\s*=\s*)1\b", r"\g<1>2", tf_body, count=1, flags=re.IGNORECASE)
            updated = f"{tf_lead}{tf_body}"
            notes.append("Upgrade GCP Cloud VPN tunnel ike_version to 2 (Wave B3.2)")

    # Rule 15 (Wave B4.2): OpenSSH Client MITM/RSA, Kyverno/Sigstore Admission & Git Signing safe dry-run rewrites
    if is_ssh_file:
        if re.match(r"^\s*StrictHostKeyChecking(?:\s*=\s*|\s+)['\"]?(?:no|off)['\"]?\s*$", updated, re.IGNORECASE):
            updated = re.sub(
                r"^(\s*StrictHostKeyChecking(?:\s*=\s*|\s+))(['\"]?)(?:no|off)\2(\s*)$",
                r"\g<1>\g<2>yes\g<2>\g<3>",
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append("Enforce OpenSSH StrictHostKeyChecking yes (Wave B4.2)")
        elif re.match(r"^\s*ForwardAgent(?:\s*=\s*|\s+)['\"]?yes['\"]?\s*$", updated, re.IGNORECASE):
            updated = re.sub(
                r"^(\s*ForwardAgent(?:\s*=\s*|\s+))(['\"]?)yes\2(\s*)$",
                r"\g<1>\g<2>no\g<2>\g<3>",
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append("Disable OpenSSH ForwardAgent yes (Wave B4.2)")
        else:
            m_rsa_rw = re.match(r"^(\s*RequiredRSASize(?:\s*=\s*|\s+))(['\"]?)(\d+)\2(\s*)$", updated, re.IGNORECASE)
            if m_rsa_rw and int(m_rsa_rw.group(3)) < 3072:
                updated = f"{m_rsa_rw.group(1)}{m_rsa_rw.group(2)}3072{m_rsa_rw.group(2)}{m_rsa_rw.group(4)}"
                notes.append("Enforce OpenSSH RequiredRSASize 3072 minimum (Wave B4.2)")

    if yaml_line_events:
        for ev_path, ev_val, _ev_is_item in yaml_line_events:
            ev_val_low = ev_val.strip().strip("\"'").strip().lower()
            if yaml_doc_kind in ("clusterpolicy", "policy") and yaml_doc_has_verify_images:
                if ev_path == ("spec", "validationfailureaction") and ev_val_low == "audit":
                    updated = re.sub(
                        r"(\bvalidationFailureAction\s*:\s*['\"]?)Audit\b",
                        r"\g<1>Enforce",
                        updated,
                        count=1,
                        flags=re.IGNORECASE,
                    )
                    notes.append("Enforce Kyverno validationFailureAction Enforce (Wave B4.2)")
                elif ev_path == ("spec", "failurepolicy") and ev_val_low == "ignore":
                    updated = re.sub(
                        r"(\bfailurePolicy\s*:\s*['\"]?)Ignore\b",
                        r"\g<1>Fail",
                        updated,
                        count=1,
                        flags=re.IGNORECASE,
                    )
                    notes.append("Enforce Kyverno failurePolicy Fail (Wave B4.2)")
                elif "verifyimages" in ev_path and ev_path[-1] in ("verifydigest", "mutatedigest", "required") and ev_val_low == "false":
                    # HIGH-2: Anchor substitution strictly to the specific YAML key so flow-map sibling keys (e.g. ignoreTlog: false) are NEVER mutated!
                    k_pat = {"verifydigest": "verifyDigest", "mutatedigest": "mutateDigest", "required": "required"}[ev_path[-1]]
                    updated = re.sub(
                        rf"(\b{k_pat}\s*:\s*['\"]?)false\b",
                        r"\g<1>true",
                        updated,
                        count=1,
                        flags=re.IGNORECASE,
                    )
                    notes.append(f"Enforce Kyverno verifyImages {ev_path[-1]}: true (Wave B4.2)")
                elif "verifyimages" in ev_path and ev_path[-1] in ("ignoretlog", "ignoresct") and ev_val_low == "true":
                    k_pat = {"ignoretlog": "ignoreTlog", "ignoresct": "ignoreSCT"}[ev_path[-1]]
                    updated = re.sub(
                        rf"(\b{k_pat}\s*:\s*['\"]?)true\b",
                        r"\g<1>false",
                        updated,
                        count=1,
                        flags=re.IGNORECASE,
                    )
                    notes.append(f"Enforce Kyverno verifyImages {ev_path[-1]}: false (Wave B4.2)")
            elif yaml_doc_kind == "clusterimagepolicy" and ev_path == ("spec", "mode") and ev_val_low == "warn":
                updated = re.sub(
                    r"(\bmode\s*:\s*['\"]?)warn\b",
                    r"\g<1>enforce",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                notes.append("Enforce Sigstore ClusterImagePolicy mode enforce (Wave B4.2)")

    if is_gitconfig_file and git_section:
        if git_section in ("commit", "tag") and re.match(r"^\s*gpgSign\s*=\s*['\"]?(?:false|no|0|off)['\"]?\s*$", updated, re.IGNORECASE):
            updated = re.sub(
                r"^(\s*gpgSign\s*=\s*)(['\"]?)(?:false|no|0|off)\2(\s*)$",
                r"\g<1>\g<2>true\g<2>\g<3>",
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append(f"Enable Git [{git_section}] gpgSign = true (Wave B4.2)")
        elif git_section in ("transfer", "fetch", "receive", "core") and re.match(r"^\s*fsckObjects\s*=\s*['\"]?(?:false|no|0|off)['\"]?\s*$", updated, re.IGNORECASE):
            updated = re.sub(
                r"^(\s*fsckObjects\s*=\s*)(['\"]?)(?:false|no|0|off)\2(\s*)$",
                r"\g<1>\g<2>true\g<2>\g<3>",
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append(f"Enable Git [{git_section}] fsckObjects = true (Wave B4.2)")
        elif git_section == "http" and re.match(r"^\s*sslVerify\s*=\s*['\"]?(?:false|no|0|off)['\"]?\s*$", updated, re.IGNORECASE):
            updated = re.sub(
                r"^(\s*sslVerify\s*=\s*)(['\"]?)(?:false|no|0|off)\2(\s*)$",
                r"\g<1>\g<2>true\g<2>\g<3>",
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append("Enable Git [http] sslVerify = true (Wave B4.2)")

    # Rule 16 (Wave B1.3): Per-resource-scoped GCP SSL Policy, valid-schema Azure AppGw/FrontDoor/Storage & real Kong 3.x safe dry-run rewrites
    if is_gcp_ssl_tf:
        if re.search(r'\bmin_tls_version\s*=\s*"TLS_1_[012]"', updated, re.IGNORECASE):
            updated = re.sub(
                r'(\bmin_tls_version\s*=\s*")TLS_1_[012](")',
                r'\g<1>TLS_1_3\g<2>',
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append('Upgrade GCP SSL policy min_tls_version to "TLS_1_3" (Wave B1.3)')
        elif re.search(r'\bprofile\s*=\s*"(?:COMPATIBLE|MODERN)"', updated, re.IGNORECASE):
            updated = re.sub(
                r'(\bprofile\s*=\s*")(?:COMPATIBLE|MODERN)(")',
                r'\g<1>RESTRICTED\g<2>',
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append('Upgrade GCP SSL policy profile to "RESTRICTED" (Wave B1.3)')

    if is_azure_tls_tf:
        # Emit ONLY valid hashicorp/azurerm enum values (TLSv1_2, TLS12, TLS1_2, AppGwSslPolicy20220101S)
        if re.search(r'\bmin_protocol_version\s*=\s*"TLSv1_[01]"', updated, re.IGNORECASE):
            updated = re.sub(
                r'(\bmin_protocol_version\s*=\s*")TLSv1_[01](")',
                r'\g<1>TLSv1_2\g<2>',
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append('Upgrade Azure AppGw min_protocol_version to valid "TLSv1_2" (Wave B1.3)')
        elif re.search(r'\bminimum_tls_version\s*=\s*"TLS1[01]"', updated, re.IGNORECASE):
            updated = re.sub(
                r'(\bminimum_tls_version\s*=\s*")TLS1[01](")',
                r'\g<1>TLS12\g<2>',
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append('Upgrade Azure Front Door minimum_tls_version to valid "TLS12" (Wave B1.3)')
        elif re.search(r'\bmin_tls_version\s*=\s*"TLS1_[01]"', updated, re.IGNORECASE):
            updated = re.sub(
                r'(\bmin_tls_version\s*=\s*")TLS1_[01](")',
                r'\g<1>TLS1_2\g<2>',
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append('Upgrade Azure Storage min_tls_version to valid "TLS1_2" (Wave B1.3)')
        elif re.search(r'\bpolicy_name\s*=\s*"AppGwSslPolicy(?:20150501|20170401S?|20220101)"', updated, re.IGNORECASE):
            updated = re.sub(
                r'(\bpolicy_name\s*=\s*")AppGwSslPolicy(?:20150501|20170401S?|20220101)(")',
                r'\g<1>AppGwSslPolicy20220101S\g<2>',
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append('Upgrade Azure AppGw predefined policy to "AppGwSslPolicy20220101S" (Wave B1.3)')

    if is_kong_file:
        if re.match(
            r"^\s*(?:(?:nginx_(?:http|proxy|admin)_)?ssl_protocols|lua_ssl_protocols)\s*=\s*.+$",
            updated,
            re.IGNORECASE,
        ) and re.search(r"\b(?:SSLv[23]|TLSv1\.[012]|TLSv1(?![.\d]))\b", updated, re.IGNORECASE):
            updated = re.sub(
                r"^(\s*(?:(?:nginx_(?:http|proxy|admin)_)?ssl_protocols|lua_ssl_protocols)\s*=\s*)(.+)$",
                r"\g<1>TLSv1.3",
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append("Enforce Kong TLSv1.3 only (Wave B1.3)")
        elif re.match(
            r"^\s*(?:nginx_(?:http|proxy|admin)_)?ssl_session_tickets\s*=\s*(?:on|true|1|yes)\s*$",
            updated,
            re.IGNORECASE,
        ):
            updated = re.sub(
                r"^(\s*(?:nginx_(?:http|proxy|admin)_)?ssl_session_tickets\s*=\s*)(?:on|true|1|yes)(\s*)$",
                r"\g<1>off\g<2>",
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append("Disable Kong TLS session tickets (Wave B1.3)")
        elif re.match(r"^\s*lua_ssl_verify_depth\s*=\s*0\s*$", updated, re.IGNORECASE):
            updated = re.sub(
                r"^(\s*lua_ssl_verify_depth\s*=\s*)0(\s*)$",
                r"\g<1>3\g<2>",
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append("Enforce Kong lua_ssl_verify_depth = 3 (Wave B1.3)")
        elif re.match(r"^\s*(?:pg_ssl|pg_ssl_verify)\s*=\s*(?:off|false|0|no)\s*$", updated, re.IGNORECASE):
            updated = re.sub(
                r"^(\s*(?:pg_ssl|pg_ssl_verify)\s*=\s*)(?:off|false|0|no)(\s*)$",
                r"\g<1>on\g<2>",
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append("Enforce Kong PostgreSQL TLS & verification on (Wave B1.3)")
        elif re.match(r"^\s*pg_ssl_version\s*=\s*(?:tlsv1(?:_[012])?|any)\s*$", updated, re.IGNORECASE):
            updated = re.sub(
                r"^(\s*pg_ssl_version\s*=\s*)(?:tlsv1(?:_[012])?|any)(\s*)$",
                r"\g<1>tlsv1_3\g<2>",
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append("Enforce Kong pg_ssl_version = tlsv1_3 (Wave B1.3)")
        elif re.match(r"^\s*ssl_cipher_suite\s*=\s*(?:old|intermediate)\s*$", updated, re.IGNORECASE):
            updated = re.sub(
                r"^(\s*ssl_cipher_suite\s*=\s*)(?:old|intermediate)(\s*)$",
                r"\g<1>modern\g<2>",
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append("Upgrade Kong ssl_cipher_suite = modern (Wave B1.3)")

    # Rule 17 (Wave B2.3): Disable zkVM dev/mock prover overrides (`RISC0_DEV_MODE`, `SP1_PROVER=mock`)
    # Supports `.env`, shell `export`, Dockerfile `ENV`, YAML/TOML, Docker Compose `- KEY=VAL` & `- "KEY=VAL"`, and trailing `; ...`.
    # Matches real `risc0-zkvm`: ONLY `0`, `false`, `no` disable dev mode (`off` is rewritten to `0`!).
    m_r0_compose_q = re.match(
        r"^([ \t]*-[ \t]+)(['\"])RISC0_DEV_MODE=([^\s#;,\"']+)\2([ \t]*)$",
        updated,
        re.IGNORECASE,
    )
    if m_r0_compose_q:
        val_tok = m_r0_compose_q.group(3).lower()
        if val_tok not in ("0", "false", "no"):
            repl_val = "false" if val_tok == "true" else "0"
            updated = f"{m_r0_compose_q.group(1)}{m_r0_compose_q.group(2)}RISC0_DEV_MODE={repl_val}{m_r0_compose_q.group(2)}{m_r0_compose_q.group(4)}"
            notes.append("Disable RISC Zero dev/fake-receipt mode (RISC0_DEV_MODE=0) (Wave B2.3)")
    else:
        m_r0_dev = re.match(
            r"^([ \t]*(?:(?:export|ENV)[ \t]+|-[ \t]+)?['\"]?RISC0_DEV_MODE['\"]?[ \t]*[=:][ \t]*)(['\"]?)([^\s#;,\"']+)\2([ \t]*(?:;.*)?)$",
            updated,
            re.IGNORECASE,
        )
        if not m_r0_dev and is_dockerfile_file:
            m_r0_dev = re.match(
                r"^([ \t]*ENV[ \t]+RISC0_DEV_MODE[ \t]+)(['\"]?)([^\s#;,\"']+)\2([ \t]*)$",
                updated,
                re.IGNORECASE,
            )
        if m_r0_dev:
            val_tok = m_r0_dev.group(3).lower()
            if val_tok not in ("0", "false", "no"):
                repl_val = "false" if val_tok == "true" else "0"
                updated = f"{m_r0_dev.group(1)}{m_r0_dev.group(2)}{repl_val}{m_r0_dev.group(2)}{m_r0_dev.group(4)}"
                notes.append("Disable RISC Zero dev/fake-receipt mode (RISC0_DEV_MODE=0) (Wave B2.3)")

    m_sp1_compose_q = re.match(
        r"^([ \t]*-[ \t]+)(['\"])SP1_PROVER=mock\2([ \t]*)$",
        updated,
        re.IGNORECASE,
    )
    if m_sp1_compose_q:
        updated = f"{m_sp1_compose_q.group(1)}{m_sp1_compose_q.group(2)}SP1_PROVER=cpu{m_sp1_compose_q.group(2)}{m_sp1_compose_q.group(3)}"
        notes.append("Disable SP1 mock prover (SP1_PROVER=cpu) (Wave B2.3)")
    else:
        m_sp1_mock = re.match(
            r"^([ \t]*(?:(?:export|ENV)[ \t]+|-[ \t]+)?['\"]?SP1_PROVER['\"]?[ \t]*[=:][ \t]*)(['\"]?)mock\2([ \t]*(?:;.*)?)$",
            updated,
            re.IGNORECASE,
        )
        if not m_sp1_mock and is_dockerfile_file:
            m_sp1_mock = re.match(
                r"^([ \t]*ENV[ \t]+SP1_PROVER[ \t]+)(['\"]?)mock\2([ \t]*)$",
                updated,
                re.IGNORECASE,
            )
        if m_sp1_mock:
            updated = f"{m_sp1_mock.group(1)}{m_sp1_mock.group(2)}cpu{m_sp1_mock.group(2)}{m_sp1_mock.group(3)}"
            notes.append("Disable SP1 mock prover (SP1_PROVER=cpu) (Wave B2.3)")

    # Rule 18 (Wave B3.3): Per-resource-scoped Azure VPN Gateway IKEv2/ipsec_policy & Linkerd mTLS safe dry-run rewrites
    if is_azure_vpn_tf:
        m_azv_lead = re.match(r"^(\s*(?:/\*.*?\*/\s*)+)(.*)$", updated)
        azv_lead = m_azv_lead.group(1) if m_azv_lead else ""
        azv_body = m_azv_lead.group(2) if m_azv_lead else updated
        if re.match(r'^\s*connection_protocol\s*=\s*"IKEv1"\s*$', azv_body, re.IGNORECASE):
            azv_body = re.sub(r'(\bconnection_protocol\s*=\s*")IKEv1(")', r'\g<1>IKEv2\g<2>', azv_body, count=1, flags=re.IGNORECASE)
            updated = f"{azv_lead}{azv_body}"
            notes.append("Upgrade Azure VPN Gateway connection_protocol to IKEv2 (Wave B3.3)")
        elif re.match(r'^\s*dh_group\s*=\s*"(?:DHGroup24|DHGroup14|DHGroup2048|DHGroup2|DHGroup1|ECP256|None)"\s*$', azv_body, re.IGNORECASE):
            azv_body = re.sub(r'(\bdh_group\s*=\s*")[^"]+(")', r'\g<1>ECP384\g<2>', azv_body, count=1, flags=re.IGNORECASE)
            updated = f"{azv_lead}{azv_body}"
            notes.append("Upgrade Azure VPN Gateway ipsec_policy dh_group to ECP384 (Wave B3.3)")
        elif re.match(r'^\s*pfs_group\s*=\s*"(?:PFS24|PFS14|PFS2048|PFS2|PFS1|PFSMM|ECP256|None)"\s*$', azv_body, re.IGNORECASE):
            azv_body = re.sub(r'(\bpfs_group\s*=\s*")[^"]+(")', r'\g<1>ECP384\g<2>', azv_body, count=1, flags=re.IGNORECASE)
            updated = f"{azv_lead}{azv_body}"
            notes.append("Upgrade Azure VPN Gateway ipsec_policy pfs_group to ECP384 (Wave B3.3)")
        elif re.match(r'^\s*ike_encryption\s*=\s*"(?:DES|DES3|AES128|AES192|GCMAES128|None)"\s*$', azv_body, re.IGNORECASE):
            azv_body = re.sub(r'(\bike_encryption\s*=\s*")[^"]+(")', r'\g<1>GCMAES256\g<2>', azv_body, count=1, flags=re.IGNORECASE)
            updated = f"{azv_lead}{azv_body}"
            notes.append("Upgrade Azure VPN Gateway ipsec_policy ike_encryption to GCMAES256 (Wave B3.3)")
        elif re.match(
            r'^\s*ike_integrity\s*=\s*"(?:MD5|SHA1|GCMAES128|GCMAES192' + (r'|GCMAES256' if az_vpn_sync_p1_sha384 else '') + r')"\s*$',
            azv_body,
            re.IGNORECASE,
        ):
            azv_body = re.sub(r'(\bike_integrity\s*=\s*")[^"]+(")', r'\g<1>SHA384\g<2>', azv_body, count=1, flags=re.IGNORECASE)
            updated = f"{azv_lead}{azv_body}"
            notes.append("Upgrade Azure VPN Gateway ipsec_policy ike_integrity to SHA384 (Wave B3.3)")
        elif (
            (az_vpn_sync_p2_gcm and re.match(r'^\s*ipsec_encryption\s*=\s*"(?!GCMAES256")[^"]+"\s*$', azv_body, re.IGNORECASE))
            or re.match(r'^\s*ipsec_encryption\s*=\s*"(?:DES|DES3|AES128|AES192|GCMAES128|GCMAES192|None)"\s*$', azv_body, re.IGNORECASE)
        ):
            azv_body = re.sub(r'(\bipsec_encryption\s*=\s*")[^"]+(")', r'\g<1>GCMAES256\g<2>', azv_body, count=1, flags=re.IGNORECASE)
            updated = f"{azv_lead}{azv_body}"
            notes.append("Upgrade Azure VPN Gateway ipsec_policy ipsec_encryption to GCMAES256 (GCM symmetry, Wave B3.3)")
        elif (
            (az_vpn_sync_p2_gcm and re.match(r'^\s*ipsec_integrity\s*=\s*"(?!GCMAES256")[^"]+"\s*$', azv_body, re.IGNORECASE))
            or re.match(r'^\s*ipsec_integrity\s*=\s*"(?:MD5|SHA1|GCMAES128|GCMAES192)"\s*$', azv_body, re.IGNORECASE)
        ):
            azv_body = re.sub(r'(\bipsec_integrity\s*=\s*")[^"]+(")', r'\g<1>GCMAES256\g<2>', azv_body, count=1, flags=re.IGNORECASE)
            updated = f"{azv_lead}{azv_body}"
            notes.append("Upgrade Azure VPN Gateway ipsec_policy ipsec_integrity to GCMAES256 (GCM symmetry, Wave B3.3)")

    # RT-B33-07: Gate Linkerd Kubernetes slashed annotation rewrite strictly to YAML files (incl. `audit` mode!)
    if is_yaml_file and re.search(
        r"['\"]?config\.linkerd\.io/default-inbound-policy['\"]?\s*:\s*['\"]?(?:all-unauthenticated|cluster-unauthenticated|audit)['\"]?(?![A-Za-z0-9_-])",
        updated,
        re.IGNORECASE,
    ):
        updated = re.sub(
            r"(['\"]?config\.linkerd\.io/default-inbound-policy['\"]?\s*:\s*['\"]?)(?:all-unauthenticated|cluster-unauthenticated|audit)(['\"]?)(?![A-Za-z0-9_-])",
            r"\g<1>deny\g<2>",
            updated,
            count=1,
            flags=re.IGNORECASE,
        )
        notes.append("Enforce Linkerd default-inbound-policy deny (Wave B3.3)")

    if yaml_line_events:
        for ev_path, ev_val, _ev_is_item in yaml_line_events:
            ev_val_low = ev_val.strip().strip("\"'").strip().lower()
            if (
                len(ev_path) >= 1
                and ev_path[-1] == "defaultinboundpolicy"
                and ev_val_low in ("all-unauthenticated", "cluster-unauthenticated", "audit")
            ):
                updated = re.sub(
                    r"(:\s*['\"]?)(?:all-unauthenticated|cluster-unauthenticated|audit)(['\"]?)(?![A-Za-z0-9_-])",
                    r"\g<1>deny\g<2>",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                notes.append("Enforce Linkerd defaultInboundPolicy deny (Wave B3.3)")
            elif (
                yaml_doc_is_linkerd
                and yaml_doc_kind == "server"
                and ev_path == ("spec", "accesspolicy")
                and ev_val_low in ("all-unauthenticated", "cluster-unauthenticated", "audit")
            ):
                updated = re.sub(
                    r"(\baccessPolicy\s*:\s*['\"]?)(?:all-unauthenticated|cluster-unauthenticated|audit)(['\"]?)(?![A-Za-z0-9_-])",
                    r"\g<1>all-authenticated\g<2>",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                notes.append("Enforce Linkerd Server spec.accessPolicy all-authenticated (Wave B3.3)")
            # Rule 19 (Wave B4.3): Sigstore ClusterImagePolicy fail-closed mode & tlog/SCT enforcement
            elif (
                (yaml_doc_kind == "clusterimagepolicy" or yaml_doc_is_sigstore)
                and ev_path == ("spec", "mode")
                and ev_val_low == "warn"
            ):
                updated = re.sub(
                    r"(\bmode\s*:\s*['\"]?)warn(['\"]?)(?![A-Za-z0-9_-])",
                    r"\g<1>enforce\g<2>",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                notes.append("Enforce Sigstore ClusterImagePolicy spec.mode enforce (Wave B4.3)")
            elif (
                (yaml_doc_kind == "clusterimagepolicy" or yaml_doc_is_sigstore)
                and len(ev_path) >= 1
                and ev_path[-1] in ("insecureignoretlog", "insecureignoresct")
                and ev_val_low in ("true", "yes", "1")
            ):
                updated = re.sub(
                    r"(\b(?:insecureIgnoreTlog|insecureIgnoreSCT)\s*:\s*['\"]?)(?:true|yes|1)(['\"]?)(?![A-Za-z0-9_-])",
                    r"\g<1>false\g<2>",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                notes.append("Disable Sigstore ClusterImagePolicy insecureIgnoreTlog/insecureIgnoreSCT (Wave B4.3)")
            # Rule 19 (Wave B4.3): GitHub Actions `permissions: write-all` -> fail-closed `read-all`
            elif (
                is_gha_workflow_file
                and len(ev_path) >= 1
                and ev_path[-1] == "permissions"
                and ev_val_low == "write-all"
            ):
                updated = re.sub(
                    r"(\bpermissions\s*:\s*['\"]?)write-all(['\"]?)(?![A-Za-z0-9_-])",
                    r"\g<1>read-all\g<2>",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                notes.append("Replace GitHub Actions permissions: write-all with least-privilege read-all (Wave B4.3)")
            # Rule 21 (Wave B6.3): K8s ValidatingAdmissionPolicy `failurePolicy: Ignore` -> `Fail`
            elif (
                yaml_doc_kind == "validatingadmissionpolicy"
                and ev_path == ("spec", "failurepolicy")
                and ev_val_low == "ignore"
            ):
                updated = re.sub(
                    r"(\bfailurePolicy\s*:\s*['\"]?)Ignore(['\"]?)(?![A-Za-z0-9_-])",
                    r"\g<1>Fail\g<2>",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                notes.append("Enforce K8s ValidatingAdmissionPolicy failurePolicy: Fail (Wave B6.3)")
            # Rule 21 (Wave B6.3): OpenTelemetry Collector TLS hardening (strictly inside per-document OTel `tls:` blocks!)
            elif (
                is_otel_file
                and len(ev_path) >= 2
                and ev_path[-2] == "tls"
                and ev_path[-1] in ("insecure", "insecure_skip_verify")
                and ev_val_low in ("true", "yes", "on", "1")
            ):
                updated = re.sub(
                    r"(\b(?:insecure_skip_verify|insecure)\s*:\s*['\"]?)(?:true|yes|on|1)(['\"]?)(?![A-Za-z0-9_-])",
                    r"\g<1>false\g<2>",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                notes.append("Disable OpenTelemetry Collector insecure/insecure_skip_verify TLS bypass (Wave B6.3)")
            elif (
                is_otel_file
                and len(ev_path) >= 2
                and ev_path[-2] == "tls"
                and ev_path[-1] in ("min_version", "max_version")
                and ev_val_low in ("1.0", "1.1", "1.2", "tlsv1.0", "tlsv1.1", "tlsv1.2", "tls1.0", "tls1.1", "tls1.2")
            ):
                m_otv = re.search(
                    r"(\b(?:min_version|max_version)\s*:\s*)(['\"]?)(?:TLSv?|tls)?1\.[012]\2(?![A-Za-z0-9_.-])",
                    updated,
                    re.IGNORECASE,
                )
                if m_otv:
                    q_ot = m_otv.group(2) or '"'
                    updated = updated[: m_otv.start()] + f"{m_otv.group(1)}{q_ot}1.3{q_ot}" + updated[m_otv.end() :]
                    notes.append(f'Upgrade OpenTelemetry Collector tls.{ev_path[-1]} to "1.3" (Wave B6.3)')
            # Rule 22 (Wave B1.4): cert-manager v1 P-384/RSA-3072 atomic key hardening, rotationPolicy & ACME skipTLSVerify
            elif (
                yaml_doc_is_certmgr
                and yaml_doc_kind == "certificate"
                and ev_path == ("spec", "privatekey", "size")
            ):
                if yaml_doc_certmgr_alg == "ecdsa" and ev_val_low in ("224", "256"):
                    updated = re.sub(
                        r"(['\"]?\bsize['\"]?\s*:\s*['\"]?)(?:224|256)(['\"]?)(?![0-9A-Za-z_-])",
                        r"\g<1>384\g<2>",
                        updated,
                        count=1,
                        flags=re.IGNORECASE,
                    )
                    notes.append("Upgrade cert-manager ECDSA Certificate privateKey.size to 384 (Wave B1.4)")
                elif yaml_doc_certmgr_alg in ("", "rsa") and ev_val_low.isdigit() and int(ev_val_low) < 3072:
                    updated = re.sub(
                        r"(['\"]?\bsize['\"]?\s*:\s*['\"]?)\d+(['\"]?)(?![0-9A-Za-z_-])",
                        r"\g<1>3072\g<2>",
                        updated,
                        count=1,
                        flags=re.IGNORECASE,
                    )
                    notes.append("Upgrade cert-manager RSA Certificate privateKey.size to 3072 interim floor (Wave B1.4)")
            elif (
                yaml_doc_is_certmgr
                and yaml_doc_kind == "certificate"
                and ev_path == ("spec", "privatekey", "rotationpolicy")
                and ev_val_low == "never"
            ):
                updated = re.sub(
                    r"(['\"]?\brotationPolicy['\"]?\s*:\s*['\"]?)Never(['\"]?)(?![A-Za-z0-9_-])",
                    r"\g<1>Always\g<2>",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                notes.append("Enforce cert-manager Certificate privateKey.rotationPolicy: Always (Wave B1.4)")
            elif (
                yaml_doc_is_certmgr
                and yaml_doc_kind in ("clusterissuer", "issuer")
                and len(ev_path) >= 2
                and ev_path[-1] == "skiptlsverify"
                and ev_val_low in ("true", "yes", "on", "1")
            ):
                updated = re.sub(
                    r"(['\"]?\bskipTLSVerify['\"]?\s*:\s*['\"]?)(?:true|yes|on|1)(['\"]?)(?![A-Za-z0-9_-])",
                    r"\g<1>false\g<2>",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                notes.append("Disable cert-manager Issuer skipTLSVerify (Wave B1.4)")
            # Rule 22 (Wave B1.4): Kubernetes Gateway API / Envoy Gateway ClientTrafficPolicy & BackendTLSPolicy TLS 1.3
            elif (
                yaml_doc_is_gateway_api
                and "tls" in ev_path[:-1]
                and ev_path[-1] in ("minversion", "maxversion")
                and ev_val_low in ("1.0", "1.1", "1.2", "auto", "tlsv1.0", "tlsv1.1", "tlsv1.2", "tls1.0", "tls1.1", "tls1.2")
            ):
                m_gwv = re.search(
                    r"(['\"]?\b(?:minVersion|maxVersion)['\"]?\s*:\s*)(['\"]?)(?:(?:TLSv?|tls)?1\.[012]|Auto)\2(?![A-Za-z0-9_.-])",
                    updated,
                    re.IGNORECASE,
                )
                if m_gwv:
                    q_gw = m_gwv.group(2) or '"'
                    updated = updated[: m_gwv.start()] + f"{m_gwv.group(1)}{q_gw}1.3{q_gw}" + updated[m_gwv.end() :]
                    notes.append(f'Upgrade Kubernetes Gateway API tls.{ev_path[-1]} to "1.3" (Wave B1.4)')
            elif (
                yaml_doc_is_gateway_api
                and len(ev_path) >= 2
                and ev_path[-1] == "insecureskipverify"
                and ev_val_low in ("true", "yes", "on", "1")
            ):
                updated = re.sub(
                    r"(['\"]?\binsecureSkipVerify['\"]?\s*:\s*['\"]?)(?:true|yes|on|1)(['\"]?)(?![A-Za-z0-9_-])",
                    r"\g<1>false\g<2>",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                notes.append("Disable Kubernetes Gateway API insecureSkipVerify (Wave B1.4)")
            # Rule 22 (Wave B1.4): CNCF etcd control-plane TLS 1.3 & mTLS hardening
            elif (
                yaml_doc_is_etcd
                and ev_path in (("tls-min-version",), ("tls-max-version",))
                and ev_val_low in ("1.0", "1.1", "1.2", "tls1.0", "tls1.1", "tls1.2", "tlsv1.0", "tlsv1.1", "tlsv1.2")
            ):
                m_etv = re.search(
                    r"(['\"]?\b(?:tls-min-version|tls-max-version)['\"]?\s*:\s*)(['\"]?)(?:TLSv?|tls)?1\.[012]\2(?![A-Za-z0-9_.-])",
                    updated,
                    re.IGNORECASE,
                )
                if m_etv:
                    q_et = m_etv.group(2) or '"'
                    updated = updated[: m_etv.start()] + f"{m_etv.group(1)}{q_et}TLS1.3{q_et}" + updated[m_etv.end() :]
                    notes.append(f'Upgrade etcd {ev_path[-1]} to "TLS1.3" (Wave B1.4)')
            elif (
                yaml_doc_is_etcd
                and ev_path in (
                    ("client-transport-security", "client-cert-auth"),
                    ("peer-transport-security", "client-cert-auth"),
                    ("client-cert-auth",),
                    ("peer-client-cert-auth",),
                )
                and ev_val_low in ("false", "no", "off", "0")
            ):
                updated = re.sub(
                    r"(['\"]?\b(?:peer-)?client-cert-auth['\"]?\s*:\s*['\"]?)(?:false|no|off|0)(['\"]?)(?![A-Za-z0-9_-])",
                    r"\g<1>true\g<2>",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                notes.append("Enforce etcd mandatory client-cert-auth: true (Wave B1.4)")
            elif (
                yaml_doc_is_etcd
                and ev_path[-1] in ("auto-tls", "peer-auto-tls")
                and ev_val_low in ("true", "yes", "on", "1")
            ):
                updated = re.sub(
                    r"(['\"]?\b(?:peer-)?auto-tls['\"]?\s*:\s*['\"]?)(?:true|yes|on|1)(['\"]?)(?![A-Za-z0-9_-])",
                    r"\g<1>false\g<2>",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                notes.append("Disable etcd self-signed auto-tls / peer-auto-tls (Wave B1.4)")
            # Rule 24 (Wave B3.4): Cloudflare Tunnel (cloudflared), CNCF Calico & Nebula Mesh safe dry-run rewrites
            # RT-B34-H3 & RT-B34-H5: Always emit unquoted YAML booleans, handle whitespace-in-quotes, add wireguardEnabledV6, and guard notes!
            elif (
                yaml_doc_is_cloudflared
                and not in_yaml_block_scalar
                and len(ev_path) >= 1
                and ev_path[-1] == "notlsverify"
                and (
                    ev_val_low in ("true", "yes", "on", "1")
                    or (
                        len(ev_val.strip()) >= 2
                        and ev_val.strip()[0] in ("'", '"')
                        and ev_val.strip()[-1] == ev_val.strip()[0]
                        and ev_val_low in ("false", "no", "off", "0")
                    )
                )
            ):
                new_u = re.sub(
                    r"(['\"]?\bnoTLSVerify['\"]?\s*:\s*)(?:['\"]\s*(?:true|yes|on|1|false|no|off|0)\s*['\"]|(?:true|yes|on|1))(?![A-Za-z0-9_-])",
                    r"\g<1>false",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                if new_u != updated:
                    updated = new_u
                    notes.append("Disable cloudflared originRequest.noTLSVerify bypass with unquoted boolean false (Wave B3.4)")
            elif (
                yaml_doc_is_calico
                and yaml_doc_kind == "felixconfiguration"
                and not in_yaml_block_scalar
                and ev_path in (("spec", "wireguardenabled"), ("spec", "wireguardenabledv6"))
                and (
                    ev_val_low in ("false", "no", "off", "0")
                    or (
                        len(ev_val.strip()) >= 2
                        and ev_val.strip()[0] in ("'", '"')
                        and ev_val.strip()[-1] == ev_val.strip()[0]
                        and ev_val_low in ("true", "yes", "on", "1")
                    )
                )
            ):
                new_u = re.sub(
                    r"(['\"]?\bwireguardEnabled(?:V6)?['\"]?\s*:\s*)(?:['\"]\s*(?:false|no|off|0|true|yes|on|1)\s*['\"]|(?:false|no|off|0))(?![A-Za-z0-9_-])",
                    r"\g<1>true",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                if new_u != updated:
                    updated = new_u
                    notes.append("Enable Calico FelixConfiguration wireguardEnabled/V6: true (Wave B3.4)")
            elif (
                yaml_doc_is_calico
                and yaml_doc_kind == "felixconfiguration"
                and not in_yaml_block_scalar
                and ev_path == ("spec", "defaultendpointtohostaction")
                and ev_val_low == "accept"
            ):
                new_u = re.sub(
                    r"(['\"]?\bdefaultEndpointToHostAction['\"]?\s*:\s*)(?:(['\"])\s*Accept\s*\2|Accept)(?![A-Za-z0-9_-])",
                    r"\g<1>Drop",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                if new_u != updated:
                    updated = new_u
                    notes.append("Enforce Calico FelixConfiguration defaultEndpointToHostAction: Drop (Wave B3.4)")
            elif (
                yaml_doc_is_nebula
                and not in_yaml_block_scalar
                and ev_path == ("pki", "disconnect_invalid")
                and (
                    ev_val_low in ("false", "no", "off", "0")
                    or (
                        len(ev_val.strip()) >= 2
                        and ev_val.strip()[0] in ("'", '"')
                        and ev_val.strip()[-1] == ev_val.strip()[0]
                        and ev_val_low in ("true", "yes", "on", "1")
                    )
                )
            ):
                new_u = re.sub(
                    r"(['\"]?\bdisconnect_invalid['\"]?\s*:\s*)(?:['\"]\s*(?:false|no|off|0|true|yes|on|1)\s*['\"]|(?:false|no|off|0))(?![A-Za-z0-9_-])",
                    r"\g<1>true",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                if new_u != updated:
                    updated = new_u
                    notes.append("Enable Nebula pki.disconnect_invalid: true (Wave B3.4)")
            elif (
                yaml_doc_is_nebula
                and not in_yaml_block_scalar
                and ev_path == ("firewall", "inbound_action")
                and ev_val_low == "allow"
            ):
                new_u = re.sub(
                    r"(['\"]?\binbound_action['\"]?\s*:\s*)(?:(['\"])\s*allow\s*\2|allow)(?![A-Za-z0-9_-])",
                    r"\g<1>drop",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                if new_u != updated:
                    updated = new_u
                    notes.append("Enforce Nebula firewall.inbound_action: drop (Wave B3.4)")
            # Rule 25 (Wave B4.4): CNCF Dex OIDC, CNCF Argo CD ConfigMaps & CNCF Flux CD OCI/GitRepository safe dry-run rewrites
            elif (
                yaml_doc_is_dex
                and not in_yaml_block_scalar
                and ev_path == ("enablepassworddb",)
                and (
                    ev_val_low in ("true", "yes", "on", "1")
                    or (
                        len(ev_val.strip()) >= 2
                        and ev_val.strip()[0] in ("'", '"')
                        and ev_val.strip()[-1] == ev_val.strip()[0]
                        and ev_val_low in ("false", "no", "off", "0")
                    )
                )
            ):
                new_u = re.sub(
                    r"(['\"]?\benablePasswordDB['\"]?\s*:\s*)(?:['\"]\s*(?:true|yes|on|1|false|no|off|0)\s*['\"]|(?:true|yes|on|1))(?![A-Za-z0-9_-])",
                    r"\g<1>false",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                if new_u != updated:
                    updated = new_u
                    notes.append("Disable CNCF Dex legacy static enablePasswordDB: false (Wave B4.4)")
            elif (
                yaml_doc_is_dex
                and not in_yaml_block_scalar
                and ev_path == ("web", "tlsminversion")
                and (
                    ev_val_low in ("1.0", "1.1", "1.2", "tls1.0", "tls1.1", "tls1.2", "tlsv1.0", "tlsv1.1", "tlsv1.2", "tls1.3", "tlsv1.3")
                    or (ev_val.strip() == "1.3")
                )
            ):
                new_u = re.sub(
                    r"(['\"]?\btlsMinVersion['\"]?\s*:\s*)(?:['\"][^'\"]*['\"]|(?:TLSv?)?1\.[0123])(?![A-Za-z0-9_.-])",
                    r'\g<1>"1.3"',
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                if new_u != updated:
                    updated = new_u
                    notes.append('Upgrade CNCF Dex web.tlsMinVersion to quoted "1.3" (Wave B4.4)')
            elif (
                yaml_doc_is_argocd_cm
                and not in_yaml_block_scalar
                and len(ev_path) >= 2
                and ev_path[0] == "data"
                and ev_path[1:] in (("server", "insecure"), ("accounts", "admin", "enabled"))
                and ev_val_low in ("true", "yes", "on", "1")
            ):
                # K8s ConfigMap `data:` values MUST remain strings (`"false"`)!
                new_u = re.sub(
                    r"(['\"]?\b(?:server\.insecure|accounts\.admin\.enabled)['\"]?\s*:\s*)(?:['\"]\s*(?:true|yes|on|1)\s*['\"]|(?:true|yes|on|1))(?![A-Za-z0-9_-])",
                    r'\g<1>"false"',
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                if new_u != updated:
                    updated = new_u
                    notes.append('Harden Argo CD ConfigMap server.insecure / accounts.admin.enabled to "false" (Wave B4.4)')
            elif (
                yaml_doc_is_argocd_cm
                and not in_yaml_block_scalar
                and len(ev_path) >= 4
                and ev_path[0] == "data"
                and ev_path[1:] in (
                    ("server", "tls", "minversion"),
                    ("reposerver", "tls", "minversion"),
                    ("dexserver", "tls", "minversion"),
                )
                and ev_val_low in ("1.0", "1.1", "1.2", "tls1.0", "tls1.1", "tls1.2", "tlsv1.0", "tlsv1.1", "tlsv1.2")
            ):
                new_u = re.sub(
                    r"(['\"]?\b(?:server|reposerver|dexserver)\.tls\.minversion['\"]?\s*:\s*)(?:['\"][^'\"]*['\"]|(?:TLSv?)?1\.[012])(?![A-Za-z0-9_.-])",
                    r'\g<1>"1.3"',
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                if new_u != updated:
                    updated = new_u
                    notes.append('Upgrade Argo CD ConfigMap TLS minversion to "1.3" (Wave B4.4)')
            elif (
                yaml_doc_is_flux
                and not in_yaml_block_scalar
                and ev_path == ("spec", "insecure")
                and (
                    ev_val_low in ("true", "yes", "on", "1")
                    or (
                        len(ev_val.strip()) >= 2
                        and ev_val.strip()[0] in ("'", '"')
                        and ev_val.strip()[-1] == ev_val.strip()[0]
                        and ev_val_low in ("false", "no", "off", "0")
                    )
                )
            ):
                new_u = re.sub(
                    r"(['\"]?\binsecure['\"]?\s*:\s*)(?:['\"]\s*(?:true|yes|on|1|false|no|off|0)\s*['\"]|(?:true|yes|on|1))(?![A-Za-z0-9_-])",
                    r"\g<1>false",
                    updated,
                    count=1,
                    flags=re.IGNORECASE,
                )
                if new_u != updated:
                    updated = new_u
                    notes.append("Disable Flux CD OCIRepository/GitRepository spec.insecure: false (Wave B4.4)")

    # Rule 19 (Wave B4.3): SPIRE Server/Agent HCL P-384 CA key & bootstrap hardening
    if is_spire_conf:
        if re.match(r'^\s*ca_key_type\s*=\s*"(?:rsa-2048|ec-p256)"\s*$', updated, re.IGNORECASE):
            updated = re.sub(
                r'(\bca_key_type\s*=\s*")(?:rsa-2048|ec-p256)(")',
                r'\g<1>ec-p384\g<2>',
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append('Upgrade SPIRE server ca_key_type to "ec-p384" (Wave B4.3)')
        elif re.match(r"^\s*insecure_bootstrap\s*=\s*true\s*$", updated, re.IGNORECASE):
            updated = re.sub(
                r"(\binsecure_bootstrap\s*=\s*)true\b",
                r"\g<1>false",
                updated,
                count=1,
                flags=re.IGNORECASE,
            )
            notes.append("Disable SPIRE agent insecure_bootstrap (Wave B4.3)")

    # Rule 19 (Wave B4.3): Per-resource atomic HashiCorp Vault PKI P-384 & role guardrails (C1 + M2)
    if vault_pki_res_type in (
        "vault_pki_secret_backend_root_cert",
        "vault_pki_secret_backend_intermediate_cert_request",
        "vault_pki_secret_backend_root_sign_intermediate",
        "vault_pki_secret_backend_role",
    ):
        m_vp_lead = re.match(r"^(\s*(?:/\*.*?\*/\s*)+)(.*)$", updated)
        vp_lead = m_vp_lead.group(1) if m_vp_lead else ""
        vp_body = m_vp_lead.group(2) if m_vp_lead else updated
        if vault_pki_key_mode == "ec_384" and re.match(r'^\s*key_type\s*=\s*"(?:rsa|any)"\s*$', vp_body, re.IGNORECASE):
            vp_body = re.sub(
                r'(\bkey_type\s*=\s*")(?:rsa|any)(")',
                r'\g<1>ec\g<2>',
                vp_body,
                count=1,
                flags=re.IGNORECASE,
            )
            updated = f"{vp_lead}{vp_body}"
            notes.append('Upgrade HashiCorp Vault PKI key_type to "ec" P-384 (Wave B4.3)')
        elif vault_pki_key_mode == "ec_384" and re.match(r"^\s*key_bits\s*=\s*(?!384\b)\d+\s*$", vp_body, re.IGNORECASE):
            vp_body = re.sub(
                r"(\bkey_bits\s*=\s*)\d+\b",
                r"\g<1>384",
                vp_body,
                count=1,
                flags=re.IGNORECASE,
            )
            updated = f"{vp_lead}{vp_body}"
            notes.append("Upgrade HashiCorp Vault PKI key_bits to 384 (Wave B4.3)")
        elif vault_pki_key_mode == "rsa_3072" and re.match(r"^\s*key_bits\s*=\s*(?:224|256|512|1024|2048)\s*$", vp_body, re.IGNORECASE):
            vp_body = re.sub(
                r"(\bkey_bits\s*=\s*)(?:224|256|512|1024|2048)\b",
                r"\g<1>3072",
                vp_body,
                count=1,
                flags=re.IGNORECASE,
            )
            updated = f"{vp_lead}{vp_body}"
            notes.append("Upgrade implicit-RSA HashiCorp Vault PKI key_bits to 3072 interim floor (Wave B4.3)")
        elif re.match(r"^\s*signature_bits\s*=\s*(?:224|256)\s*$", vp_body, re.IGNORECASE):
            vp_body = re.sub(
                r"(\bsignature_bits\s*=\s*)(?:224|256)\b",
                r"\g<1>384",
                vp_body,
                count=1,
                flags=re.IGNORECASE,
            )
            updated = f"{vp_lead}{vp_body}"
            notes.append("Upgrade HashiCorp Vault PKI signature_bits to 384 (Wave B4.3)")
        elif vault_pki_res_type == "vault_pki_secret_backend_role" and re.match(
            r"^\s*allow_any_name\s*=\s*true\s*$", vp_body, re.IGNORECASE
        ):
            vp_body = re.sub(
                r"(\ballow_any_name\s*=\s*)true\b",
                r"\g<1>false",
                vp_body,
                count=1,
                flags=re.IGNORECASE,
            )
            updated = f"{vp_lead}{vp_body}"
            notes.append("Disable HashiCorp Vault PKI role allow_any_name (Wave B4.3)")
        elif vault_pki_res_type == "vault_pki_secret_backend_role" and re.match(
            r"^\s*allow_wildcard_certificates\s*=\s*true\s*$", vp_body, re.IGNORECASE
        ):
            vp_body = re.sub(
                r"(\ballow_wildcard_certificates\s*=\s*)true\b",
                r"\g<1>false",
                vp_body,
                count=1,
                flags=re.IGNORECASE,
            )
            updated = f"{vp_lead}{vp_body}"
            notes.append("Disable HashiCorp Vault PKI role allow_wildcard_certificates (Wave B4.3)")
        elif vault_pki_res_type == "vault_pki_secret_backend_role" and re.match(
            r"^\s*allow_glob_domains\s*=\s*true\s*$", vp_body, re.IGNORECASE
        ):
            vp_body = re.sub(
                r"(\ballow_glob_domains\s*=\s*)true\b",
                r"\g<1>false",
                vp_body,
                count=1,
                flags=re.IGNORECASE,
            )
            updated = f"{vp_lead}{vp_body}"
            notes.append("Disable HashiCorp Vault PKI role allow_glob_domains (Wave B4.3)")

    # Rule 22 (Wave B1.4): Per-resource-scoped Cloudflare Edge TLS 1.3 Strict Terraform rewrites
    if cloudflare_res_type in ("cloudflare_zone_settings_override", "cloudflare_zone_setting"):
        m_cf_lead = re.match(r"^(\s*(?:/\*.*?\*/\s*)+)(.*)$", updated)
        cf_lead = m_cf_lead.group(1) if m_cf_lead else ""
        cf_body = m_cf_lead.group(2) if m_cf_lead else updated
        if cloudflare_res_type == "cloudflare_zone_settings_override":
            if re.match(r'^\s*ssl\s*=\s*"(?:off|flexible|full)"\s*$', cf_body, re.IGNORECASE):
                cf_body = re.sub(r'(\bssl\s*=\s*")(?:off|flexible|full)(")', r'\g<1>strict\g<2>', cf_body, count=1, flags=re.IGNORECASE)
                updated = f"{cf_lead}{cf_body}"
                notes.append('Enforce Cloudflare zone ssl = "strict" (Wave B1.4)')
            elif re.match(r'^\s*min_tls_version\s*=\s*(?:"(?:1\.[012]|TLSv?1\.[012]|)"|1\.[012])\s*$', cf_body, re.IGNORECASE):
                cf_body = re.sub(r'(\bmin_tls_version\s*=\s*)(?:"[^"]*"|1\.[012])', r'\g<1>"1.3"', cf_body, count=1, flags=re.IGNORECASE)
                updated = f"{cf_lead}{cf_body}"
                notes.append('Upgrade Cloudflare min_tls_version to "1.3" (Wave B1.4)')
            elif re.match(r'^\s*tls_1_3\s*=\s*(?:"(?:off|zrt|false|0)"|false|0)\s*$', cf_body, re.IGNORECASE):
                cf_body = re.sub(r'(\btls_1_3\s*=\s*)(?:"[^"]*"|false|0)', r'\g<1>"on"', cf_body, count=1, flags=re.IGNORECASE)
                updated = f"{cf_lead}{cf_body}"
                notes.append('Enable Cloudflare tls_1_3 = "on" (disable off/zrt 0-RTT) (Wave B1.4)')
            elif re.match(r'^\s*(?:always_use_https|tls_client_auth)\s*=\s*(?:"(?:off|false|0)"|false|0)\s*$', cf_body, re.IGNORECASE):
                cf_body = re.sub(r'(\b(?:always_use_https|tls_client_auth)\s*=\s*)(?:"[^"]*"|false|0)', r'\g<1>"on"', cf_body, count=1, flags=re.IGNORECASE)
                updated = f"{cf_lead}{cf_body}"
                notes.append('Enable Cloudflare always_use_https / tls_client_auth = "on" (Wave B1.4)')
        elif cloudflare_res_type == "cloudflare_zone_setting" and cloudflare_setting_id:
            if cloudflare_setting_id == "ssl" and re.match(r'^\s*value\s*=\s*"(?:off|flexible|full)"\s*$', cf_body, re.IGNORECASE):
                cf_body = re.sub(r'(\bvalue\s*=\s*")(?:off|flexible|full)(")', r'\g<1>strict\g<2>', cf_body, count=1, flags=re.IGNORECASE)
                updated = f"{cf_lead}{cf_body}"
                notes.append('Enforce Cloudflare zone_setting ssl = "strict" (Wave B1.4)')
            elif cloudflare_setting_id == "min_tls_version" and re.match(r'^\s*value\s*=\s*(?:"(?:1\.[012]|TLSv?1\.[012]|)"|1\.[012])\s*$', cf_body, re.IGNORECASE):
                cf_body = re.sub(r'(\bvalue\s*=\s*)(?:"[^"]*"|1\.[012])', r'\g<1>"1.3"', cf_body, count=1, flags=re.IGNORECASE)
                updated = f"{cf_lead}{cf_body}"
                notes.append('Upgrade Cloudflare zone_setting min_tls_version to "1.3" (Wave B1.4)')
            elif cloudflare_setting_id == "tls_1_3" and re.match(r'^\s*value\s*=\s*(?:"(?:off|zrt|false|0)"|false|0)\s*$', cf_body, re.IGNORECASE):
                cf_body = re.sub(r'(\bvalue\s*=\s*)(?:"[^"]*"|false|0)', r'\g<1>"on"', cf_body, count=1, flags=re.IGNORECASE)
                updated = f"{cf_lead}{cf_body}"
                notes.append('Enable Cloudflare zone_setting tls_1_3 = "on" (disable off/zrt 0-RTT) (Wave B1.4)')
            elif cloudflare_setting_id in ("always_use_https", "tls_client_auth") and re.match(r'^\s*value\s*=\s*(?:"(?:off|false|0)"|false|0)\s*$', cf_body, re.IGNORECASE):
                cf_body = re.sub(r'(\bvalue\s*=\s*)(?:"[^"]*"|false|0)', r'\g<1>"on"', cf_body, count=1, flags=re.IGNORECASE)
                updated = f"{cf_lead}{cf_body}"
                notes.append(f'Enable Cloudflare zone_setting {cloudflare_setting_id} = "on" (Wave B1.4)')

    # Rule 24 (Wave B3.4): HashiCorp Consul Connect HCL & JSON TLS 1.3 + P-384 mTLS safe dry-run rewrites (RT-B34-C1 & RT-B34-H1)
    if is_consul_hcl:
        m_cs_lead = re.match(r"^(\s*(?:/\*.*?\*/\s*)+)(.*)$", updated)
        cs_lead = m_cs_lead.group(1) if m_cs_lead else ""
        cs_body = m_cs_lead.group(2) if m_cs_lead else updated
        eff_ckt = consul_ca_key_type or "ec"
        if re.match(r'^\s*tls_min_version\s*=\s*"(?:TLSv1_[012]|tls1[012])"\s*$', cs_body, re.IGNORECASE):
            new_b = re.sub(r'(\btls_min_version\s*=\s*")(?:TLSv1_[012]|tls1[012])(")', r'\g<1>TLSv1_3\g<2>', cs_body, count=1, flags=re.IGNORECASE)
            if new_b != cs_body:
                updated = f"{cs_lead}{new_b}"
                notes.append('Upgrade Consul Connect tls_min_version to "TLSv1_3" (Wave B3.4)')
        elif re.match(
            r'^\s*(?:verify_incoming|verify_incoming_rpc|verify_incoming_https|verify_outgoing|verify_server_hostname|encrypt_verify_incoming|encrypt_verify_outgoing)\s*=\s*(?:false|"false")\s*$',
            cs_body,
            re.IGNORECASE,
        ):
            new_b = re.sub(
                r'(\b(?:verify_incoming|verify_incoming_rpc|verify_incoming_https|verify_outgoing|verify_server_hostname|encrypt_verify_incoming|encrypt_verify_outgoing)\s*=\s*)(?:"false"|false\b)',
                r"\g<1>true",
                cs_body,
                count=1,
                flags=re.IGNORECASE,
            )
            if new_b != cs_body:
                updated = f"{cs_lead}{new_b}"
                notes.append("Enforce Consul Connect mTLS/gossip verification = true (Wave B3.4)")
        elif eff_ckt == "ec" and re.match(r"^\s*private_key_bits\s*=\s*(?:224|256)\s*$", cs_body, re.IGNORECASE):
            new_b = re.sub(r"(\bprivate_key_bits\s*=\s*)(?:224|256)\b", r"\g<1>384", cs_body, count=1, flags=re.IGNORECASE)
            if new_b != cs_body:
                updated = f"{cs_lead}{new_b}"
                notes.append("Upgrade Consul Connect EC CA private_key_bits to 384 (Wave B3.4)")
        elif eff_ckt == "rsa" and re.match(r"^\s*private_key_bits\s*=\s*(?:1024|2048)\s*$", cs_body, re.IGNORECASE):
            new_b = re.sub(r"(\bprivate_key_bits\s*=\s*)(?:1024|2048)\b", r"\g<1>3072", cs_body, count=1, flags=re.IGNORECASE)
            if new_b != cs_body:
                updated = f"{cs_lead}{new_b}"
                notes.append("Upgrade Consul Connect RSA CA private_key_bits to 3072 interim floor (Wave B3.4)")

    if is_consul_json:
        # RT-B34-L2-M1: String-aware JSON token walker for Consul JSON (handles compact single-line JSON, mixed-case keys, & skips `node_meta`!)
        eff_ckt_j = consul_ca_key_type or "ec"
        _CJ_BOOL_KEYS_RW = frozenset({
            "verify_incoming",
            "verify_incoming_rpc",
            "verify_incoming_https",
            "verify_outgoing",
            "verify_server_hostname",
            "encrypt_verify_incoming",
            "encrypt_verify_outgoing",
        })
        out_cj: List[str] = []
        pos_c = 0
        n_c = len(updated)
        ch_tls = False
        ch_bool = False
        ch_bits = False
        nm_depth = 0
        pending_nm = False
        while pos_c < n_c:
            ch = updated[pos_c]
            if ch == '"':
                s_start = pos_c
                pos_c += 1
                while pos_c < n_c:
                    if updated[pos_c] == "\\" and pos_c + 1 < n_c:
                        pos_c += 2
                        continue
                    if updated[pos_c] == '"':
                        pos_c += 1
                        break
                    pos_c += 1
                str_tok = updated[s_start:pos_c]
                key_raw = str_tok[1:-1] if len(str_tok) >= 2 and str_tok.endswith('"') else ""
                key_low = key_raw.lower()
                m_col = re.match(r"\s*:\s*", updated[pos_c:])
                if m_col and nm_depth == 0:
                    val_start = pos_c + m_col.end()
                    if key_low == "node_meta":
                        if val_start < n_c and updated[val_start] == "{":
                            pending_nm = True
                    elif key_low == "tls_min_version":
                        m_tv = re.match(r'"(?:TLSv1_[012]|tls1[012])"(?=\s*(?:[,}\]]|$))', updated[val_start:], re.IGNORECASE)
                        if m_tv:
                            out_cj.append(str_tok + updated[pos_c:val_start] + '"TLSv1_3"')
                            pos_c = val_start + m_tv.end()
                            ch_tls = True
                            continue
                    elif key_low in _CJ_BOOL_KEYS_RW:
                        m_bf = re.match(r'(?:"false"|false)(?=\s*(?:[,}\]]|$))', updated[val_start:], re.IGNORECASE)
                        if m_bf:
                            out_cj.append(str_tok + updated[pos_c:val_start] + "true")
                            pos_c = val_start + m_bf.end()
                            ch_bool = True
                            continue
                    elif key_low == "private_key_bits":
                        if eff_ckt_j == "ec":
                            m_kb = re.match(r"(?:224|256)(?=\s*(?:[,}\]]|$))", updated[val_start:])
                            if m_kb:
                                out_cj.append(str_tok + updated[pos_c:val_start] + "384")
                                pos_c = val_start + m_kb.end()
                                ch_bits = True
                                continue
                        elif eff_ckt_j == "rsa":
                            m_kb = re.match(r"(?:1024|2048)(?=\s*(?:[,}\]]|$))", updated[val_start:])
                            if m_kb:
                                out_cj.append(str_tok + updated[pos_c:val_start] + "3072")
                                pos_c = val_start + m_kb.end()
                                ch_bits = True
                                continue
                out_cj.append(str_tok)
            else:
                if ch == "{":
                    if pending_nm:
                        nm_depth = 1
                        pending_nm = False
                    elif nm_depth > 0:
                        nm_depth += 1
                elif ch == "}" and nm_depth > 0:
                    nm_depth -= 1
                out_cj.append(ch)
                pos_c += 1
        if ch_tls or ch_bool or ch_bits:
            updated = "".join(out_cj)
            if ch_tls:
                notes.append('Upgrade Consul JSON tls_min_version to "TLSv1_3" (Wave B3.4)')
            if ch_bool:
                notes.append("Enforce Consul JSON mTLS/gossip verification: true (Wave B3.4)")
            if ch_bits:
                notes.append(
                    "Upgrade Consul JSON EC CA private_key_bits to 384 (Wave B3.4)"
                    if eff_ckt_j == "ec"
                    else "Upgrade Consul JSON RSA CA private_key_bits to 3072 interim floor (Wave B3.4)"
                )

    # Rule 25 (Wave B4.4): Keycloak Realm JSON string-aware token walker (handles compact & multi-line JSON, never mutates string values!)
    if is_keycloak_json:
        out_kc: List[str] = []
        pos_k = 0
        n_k = len(updated)
        kc_ssl = False
        kc_alg = False
        kc_rot = False
        kc_flow = False
        kc_pkce = False
        _KC_ALG_KEYS = frozenset({
            "defaultsignaturealgorithm",
            "id.token.signed.response.alg",
            "access.token.signed.response.alg",
            "user.info.response.signature.alg",
            "userinfo.signed.response.alg",
        })
        while pos_k < n_k:
            ch = updated[pos_k]
            if ch == '"':
                s_start = pos_k
                pos_k += 1
                while pos_k < n_k:
                    if updated[pos_k] == "\\" and pos_k + 1 < n_k:
                        pos_k += 2
                        continue
                    if updated[pos_k] == '"':
                        pos_k += 1
                        break
                    pos_k += 1
                str_tok = updated[s_start:pos_k]
                key_raw = str_tok[1:-1] if len(str_tok) >= 2 and str_tok.endswith('"') else ""
                key_low = key_raw.lower()
                m_col = re.match(r"\s*:\s*", updated[pos_k:])
                if m_col:
                    val_start = pos_k + m_col.end()
                    if key_low == "sslrequired":
                        m_sr = re.match(r'"\s*(?:none|external)\s*"(?=\s*(?:[,}\]]|$))', updated[val_start:], re.IGNORECASE)
                        if m_sr:
                            out_kc.append(str_tok + updated[pos_k:val_start] + '"all"')
                            pos_k = val_start + m_sr.end()
                            kc_ssl = True
                            continue
                    elif key_low in _KC_ALG_KEYS:
                        m_al = re.match(r'"\s*(?:RS256|ES256|HS256|PS256|HS384|HS512|none)\s*"(?=\s*(?:[,}\]]|$))', updated[val_start:], re.IGNORECASE)
                        if m_al:
                            out_kc.append(str_tok + updated[pos_k:val_start] + '"ES384"')
                            pos_k = val_start + m_al.end()
                            kc_alg = True
                            continue
                    elif key_low == "revokerefreshtoken":
                        m_rr = re.match(r"false(?=\s*(?:[,}\]]|$))", updated[val_start:])
                        if m_rr:
                            out_kc.append(str_tok + updated[pos_k:val_start] + "true")
                            pos_k = val_start + m_rr.end()
                            kc_rot = True
                            continue
                    elif key_low in ("implicitflowenabled", "directaccessgrantsenabled"):
                        m_fl = re.match(r"true(?=\s*(?:[,}\]]|$))", updated[val_start:])
                        if m_fl:
                            out_kc.append(str_tok + updated[pos_k:val_start] + "false")
                            pos_k = val_start + m_fl.end()
                            kc_flow = True
                            continue
                    elif key_low == "pkce.code.challenge.method":
                        m_pk = re.match(r'"\s*plain\s*"(?=\s*(?:[,}\]]|$))', updated[val_start:], re.IGNORECASE)
                        if m_pk:
                            out_kc.append(str_tok + updated[pos_k:val_start] + '"S256"')
                            pos_k = val_start + m_pk.end()
                            kc_pkce = True
                            continue
                out_kc.append(str_tok)
            else:
                out_kc.append(ch)
                pos_k += 1
        if kc_ssl or kc_alg or kc_rot or kc_flow or kc_pkce:
            updated = "".join(out_kc)
            if kc_ssl:
                notes.append('Enforce Keycloak realm sslRequired: "all" (Wave B4.4)')
            if kc_alg:
                notes.append('Upgrade Keycloak OIDC JWS signing algorithm to "ES384" (Wave B4.4)')
            if kc_rot:
                notes.append("Enable Keycloak revokeRefreshToken: true rotation (Wave B4.4)")
            if kc_flow:
                notes.append("Disable Keycloak legacy implicit/ROPC grants (Wave B4.4)")
            if kc_pkce:
                notes.append('Upgrade Keycloak PKCE challenge method from "plain" to "S256" (Wave B4.4)')

    # Rule 26 (Wave B5.4): Multi-Cloud KMS/HSM Terraform & Bitcoin Miniscript wrapper safe dry-run diffs
    if kms_res_type == "aws_kms_key":
        m_aks = re.match(r'^(\s*(?:customer_master_key_spec|key_spec)\s*=\s*)"(?:ECC_NIST_P256|RSA_2048)"(\s*)$', updated, re.IGNORECASE)
        if m_aks:
            updated = f'{m_aks.group(1)}"ECC_NIST_P384"{m_aks.group(2)}'
            notes.append('Upgrade AWS KMS key spec to "ECC_NIST_P384" (Wave B5.4)')
        m_akd = re.match(r"^(\s*deletion_window_in_days\s*=\s*)([0-9]+)(\s*)$", updated, re.IGNORECASE)
        if m_akd and int(m_akd.group(2)) < 30:
            updated = f"{m_akd.group(1)}30{m_akd.group(3)}"
            notes.append("Raise AWS KMS deletion_window_in_days to 30 (Wave B5.4)")
    elif kms_res_type == "google_kms_crypto_key":
        m_gka = re.match(r'^(\s*algorithm\s*=\s*)"(?:EC_SIGN_P256_SHA256|RSA_SIGN_PSS_2048_SHA256|RSA_SIGN_PKCS1_2048_SHA256)"(\s*)$', updated, re.IGNORECASE)
        if m_gka:
            updated = f'{m_gka.group(1)}"EC_SIGN_P384_SHA384"{m_gka.group(2)}'
            notes.append('Upgrade GCP Cloud KMS signing algorithm to "EC_SIGN_P384_SHA384" (Wave B5.4)')
        m_gkp = re.match(r'^(\s*protection_level\s*=\s*)"SOFTWARE"(\s*)$', updated, re.IGNORECASE)
        if m_gkp:
            updated = f'{m_gkp.group(1)}"HSM"{m_gkp.group(2)}'
            notes.append('Upgrade GCP Cloud KMS protection_level to "HSM" (Wave B5.4)')
    elif kms_res_type == "azurerm_key_vault_key":
        m_akt = re.match(r'^(\s*key_type\s*=\s*)"(EC|RSA)"(\s*)$', updated, re.IGNORECASE)
        if m_akt:
            updated = f'{m_akt.group(1)}"{m_akt.group(2).upper()}-HSM"{m_akt.group(3)}'
            notes.append(f'Upgrade Azure Key Vault key_type to "{m_akt.group(2).upper()}-HSM" (Wave B5.4)')
        m_akc = re.match(r'^(\s*curve\s*=\s*)"P-?256"(\s*)$', updated, re.IGNORECASE)
        if m_akc:
            updated = f'{m_akc.group(1)}"P-384"{m_akc.group(2)}'
            notes.append('Upgrade Azure Key Vault curve to "P-384" (Wave B5.4)')
        m_ake = re.match(r"^(\s*exportable\s*=\s*)true(\s*)$", updated, re.IGNORECASE)
        if m_ake:
            updated = f"{m_ake.group(1)}false{m_ake.group(2)}"
            notes.append("Enforce Azure Key Vault key exportable = false (Wave B5.4)")
    elif kms_res_type == "azurerm_key_vault":
        m_app = re.match(r"^(\s*purge_protection_enabled\s*=\s*)false(\s*)$", updated, re.IGNORECASE)
        if m_app:
            updated = f"{m_app.group(1)}true{m_app.group(2)}"
            notes.append("Enable Azure Key Vault purge_protection_enabled = true (Wave B5.4)")
        m_asd = re.match(r"^(\s*soft_delete_retention_days\s*=\s*)([0-9]+)(\s*)$", updated, re.IGNORECASE)
        if m_asd and int(m_asd.group(2)) < 30:
            updated = f"{m_asd.group(1)}90{m_asd.group(3)}"
            notes.append("Raise Azure Key Vault soft_delete_retention_days to 90 (Wave B5.4)")
    if is_b54_custody_policy_file and not is_json_file and not in_yaml_block_scalar:
        m_msw = re.match(r'^(\s*["\']?descriptor_wrapper["\']?\s*:\s*)(?:"(?:tr|taproot)"|\'(?:tr|taproot)\'|tr|taproot)(\s*)$', updated, re.IGNORECASE)
        if m_msw:
            updated = f'{m_msw.group(1)}"wsh"{m_msw.group(2)}'
            notes.append('Migrate Bitcoin Miniscript descriptor_wrapper from Taproot to "wsh" (Wave B5.4)')

    # Rule 20, 21, 23 & 26 (Wave B5.3 / B6.3 / B2.4 / B5.4): Custody, Governance & ZK Rollup/FRI/KZG Policy safe dry-run boolean guardrails
    # Strictly string-aware for JSON (never mutates JSON string values!) and line-anchored for YAML!
    if is_custody_policy_file or is_gov_b63_policy_file or is_zk_b24_policy_file or is_b54_custody_policy_file:
        _CUSTODY_SET_FALSE_KEYS = (
            frozenset({
                "key_extractable",
                "allow_raw_hash_blind_signing",
                "allow_delegatecall",
                "allow_blind_eth_sign",
                "allow_unlimited_erc20_approvals",
            }) if is_custody_policy_file else frozenset()
        ) | (
            frozenset({
                "tls-allow-any-client",
                "allow-raw-blind-signing",
            }) if is_b54_custody_policy_file else frozenset()
        )
        _CUSTODY_SET_TRUE_KEYS = (
            frozenset({
                "post_sign_self_verify_required",
                "forbid_p2tr_and_p2pk_outputs",
                "require_change_output_verification",
                "mandatory_hedged_rfc6979_and_post_sign_verify",
                "require_identifiable_abort",
                "require_paillier_blum_and_no_small_factors_zkp",
                "forbid_single_vendor_colocated_shares",
                "forbid_eip7702_delegated_owners",
                "require_full_utxo_verification",
                "require_bip32_derivation_origin",
                "require_zero_private_key_export",
                "key_sensitive",
                "require_contract_only_safe",
                "require_eip712_domain_chain_id_binding",
            }) if is_custody_policy_file else frozenset()
        ) | (
            frozenset({
                "forbid_taproot_keypath",
                "require_bip388_wallet_policy_registration",
                "require_hardened_derivation_paths",
                "require_distinct_hardware_vendors",
                "require_csv_relative_timelock",
                "forbid_address_reuse",
                "forbid_non_standard_miniscript",
                "slashing-protection-enabled",
                "require_domain_chain_id",
                "require_non_zero_verifying_contract",
                "forbid_unlimited_approvals",
                "forbid_blind_eth_sign",
                "forbid_set_approval_for_all",
                "forbid_delegatecall_typed_data",
                "forbid_eip7702_authorization_signing",
                "require_spender_allowlist",
            }) if is_b54_custody_policy_file else frozenset()
        ) | (
            frozenset({
                "forbid_unsigned_envelopes",
                "require_rekor_tlog_inclusion",
                "require_subject_sha256_digest",
                "require_signed_cbom_attestation",
                "forbid_unverified_waivers",
            }) if is_gov_b63_policy_file else frozenset()
        ) | (
            frozenset({
                "forbid_pairing_snark_wrapper",
                "require_domain_separation_tag",
                "absorb_vk_and_public_inputs_first",
                "forbid_unabsorbed_public_inputs",
                "forbid_legacy_or_truncated_hash",
                "require_multi_prover_diversity",
                "forbid_single_pairing_settlement",
                "require_onchain_vk_hash_pinning",
                "forbid_instant_admin_verifier_upgrade",
                "forbid_legacy_pairing_ceremony",
                "require_ceremony_transcript_verification",
                "require_da_hash_commitment_dual_anchor",
            }) if is_zk_b24_policy_file else frozenset()
        )
        if is_json_file:
            # Walk JSON tokens on the line so string VALUES like `"notes": "Never set allow_delegatecall: true"` are NEVER mutated!
            out_chunks: List[str] = []
            pos_j = 0
            n_j = len(updated)
            changed_f = False
            changed_t = False
            while pos_j < n_j:
                ch = updated[pos_j]
                if ch == '"':
                    # Parse full double-quoted JSON string literal
                    s_start = pos_j
                    pos_j += 1
                    while pos_j < n_j:
                        if updated[pos_j] == "\\" and pos_j + 1 < n_j:
                            pos_j += 2
                            continue
                        if updated[pos_j] == '"':
                            pos_j += 1
                            break
                        pos_j += 1
                    str_tok = updated[s_start:pos_j]
                    key_raw = str_tok[1:-1] if len(str_tok) >= 2 and str_tok.endswith('"') else ""
                    key_low = key_raw.lower()
                    # Check if this quoted string is a JSON object property key (followed by optional whitespace + `:`)
                    m_colon = re.match(r"\s*:\s*", updated[pos_j:])
                    if m_colon and (key_low in _CUSTODY_SET_FALSE_KEYS or key_low in _CUSTODY_SET_TRUE_KEYS):
                        val_start = pos_j + m_colon.end()
                        if key_low in _CUSTODY_SET_FALSE_KEYS:
                            m_bool = re.match(r"true(?=\s*(?:[,}\]]|$))", updated[val_start:])
                            if m_bool:
                                out_chunks.append(str_tok + updated[pos_j:val_start] + "false")
                                pos_j = val_start + m_bool.end()
                                changed_f = True
                                continue
                        else:
                            m_bool = re.match(r"false(?=\s*(?:[,}\]]|$))", updated[val_start:])
                            if m_bool:
                                out_chunks.append(str_tok + updated[pos_j:val_start] + "true")
                                pos_j = val_start + m_bool.end()
                                changed_t = True
                                continue
                    out_chunks.append(str_tok)
                else:
                    out_chunks.append(ch)
                    pos_j += 1
            if changed_f or changed_t:
                updated = "".join(out_chunks)
                _pol_tag = (
                    "EIP-712/custody policy (Wave B5.4)"
                    if is_b54_custody_policy_file
                    else ("ZK/FRI/Rollup/KZG policy (Wave B2.4)" if is_zk_b24_policy_file else "custody/governance policy (Wave B5.3/B6.3)")
                )
                if changed_f:
                    notes.append(f"Harden {_pol_tag} guardrail to fail-closed false")
                if changed_t:
                    notes.append(f"Harden {_pol_tag} guardrail to fail-closed true")
        elif not in_yaml_block_scalar:
            # YAML: strictly line-start anchored & outside `|`/`>` block scalars so doc prose is NEVER mutated!
            _pol_tag = (
                "Miniscript/Web3Signer custody policy (Wave B5.4)"
                if is_b54_custody_policy_file
                else ("ZK/FRI/Rollup/KZG policy (Wave B2.4)" if is_zk_b24_policy_file else "custody/governance policy (Wave B5.3/B6.3)")
            )
            if _CUSTODY_SET_FALSE_KEYS:
                _cf_pat = "|".join(re.escape(k) for k in sorted(_CUSTODY_SET_FALSE_KEYS))
                _cf_yaml = re.compile(
                    r'^(\s*(?:-\s+)?(?:"(?:' + _cf_pat + r')"|\'(?:' + _cf_pat + r')\'|(?:' + _cf_pat + r'))\s*:\s*)(?:true|yes|on)(\s*)$',
                    re.IGNORECASE,
                )
                m_cfy = _cf_yaml.match(updated)
            else:
                m_cfy = None
            if m_cfy:
                updated = f"{m_cfy.group(1)}false{m_cfy.group(2)}"
                notes.append(f"Harden {_pol_tag} guardrail to fail-closed false")
            elif _CUSTODY_SET_TRUE_KEYS:
                _ct_pat = "|".join(re.escape(k) for k in sorted(_CUSTODY_SET_TRUE_KEYS))
                _ct_yaml = re.compile(
                    r'^(\s*(?:-\s+)?(?:"(?:' + _ct_pat + r')"|\'(?:' + _ct_pat + r')\'|(?:' + _ct_pat + r'))\s*:\s*)(?:false|no|off)(\s*)$',
                    re.IGNORECASE,
                )
                m_cty = _ct_yaml.match(updated)
                if m_cty:
                    updated = f"{m_cty.group(1)}true{m_cty.group(2)}"
                    notes.append(f"Harden {_pol_tag} guardrail to fail-closed true")

    return f"{updated}{trail_ws}{comment}{eol}", notes


_RULE_TO_STANDARD_FALLBACK: Dict[str, str] = {
    "chrome164-p256-ca-distrust": "p-256",
    "tls-legacy-protocol": "tlsv1.2",
    "data-tier-tls-or-auth-weak": "tlsv1.2",
    "oss-runtime-tls-weak": "tlsv1.2",
    "enterprise-runtime-tls-weak": "tlsv1.2",
    "cloud-gateway-or-dotnet-tls-weak": "tlsv1.2",
    "edge-certmgr-gateway-etcd-weak": "cloudflare-ssl-not-strict",
    "enterprise-tls-verification-disabled": "tlsv1.2",
    "enterprise-cleartext-channel": "tlsv1.2",
    "ibm-mq-tls-weak": "tlsv1.2",
    "api-gateway-jwt-mtls-weak": "hs256",
    **MESH_DB_KMS_STANDARD_FALLBACK,
    "crypto-forbidden-symmetric-cipher": "aes-256-ecb",
    "ecc-p256-standalone": "p-256",
    "ecc-binary-or-legacy-curve": "p-192",
    "ecc-25519-standalone": "x25519",
    "ecc-bn254-pairing-critical": "bn254",
    "ecc-bls12-381-pairing": "bls12-381",
    "bn254-precompile-ecpairing": "bn254",
    "bn254-precompile-ecadd-ecmul": "bn254",
    "bn254-curve-identifier": "bn254",
    "bn254-zk-toolchain-default": "bn254",
    "bn254-snark-wrapped-stark": "bn254",
    "bn254-hardcoded-field-prime": "bn254",
    "zkvm-bn254-wrapper-downgrade": "bn254",
    "zkvm-dev-mode-or-weak-fri": "risc0-dev-mode",
    "zkvm-stark-wrapper-or-devmode": "bn254",
    "zk-fri-fiatshamir-rollup-weak": "zk-fiat-shamir-unabsorbed-inputs",
    "crypto-deprecated-dh-ike": "modp2048",
    "vpn-wireguard-missing-psk": "wireguard-no-psk",
    "vpn-openvpn-weak-crypto": "openvpn-cbc",
    "mesh-mtls-permissive-or-weak": "istio-mtls-permissive",
    "cloud-vpn-weak-ike": "aws-vpn-ikev1",
    "ztna-or-linkerd-policy-weak": "linkerd-unauthenticated-inbound",
    "ztna-mesh-cni-encryption-weak": "consul-mtls-verify-disabled",
    "jwt-unsafe-alg-policy": "jwt-none",
    "jwt-legacy-256-alg": "rs256",
    "ssh-legacy-cipher-or-mac": "ssh-legacy-cipher-or-mac",
    "ssh-client-mitm-or-weak-policy": "ssh-strict-host-key-checking-disabled",
    "supplychain-unpinned-crypto-action": "unpinned-crypto-action",
    "supplychain-cosign-missing-secondary-kms": "cosign-keyless-only",
    "supplychain-container-policy-weak": "kyverno-verify-images-audit-only",
    "ci-oidc-supplychain-policy-weak": "gha-permissions-write-all",
    "idp-gitops-signing-policy-weak": "keycloak-ssl-required-none",
    "workload-identity-pki-weak": "spire-weak-ca-key-type",
    "git-signing-policy-weak": "git-commit-signing-disabled",
    "crypto-weak-hash": "sha-1",
    "sec-hardcoded-private-key": "compromised-private-key",
    "ecc-secp256k1-standalone": "secp256k1",
    "sec-btc-extended-privkey": "compromised-private-key",
    "custody-eip7702-or-descriptor-weak": "secp256k1",
    "custody-psbt-hsm-mpc-weak": "secp256k1",
    "custody-kms-signer-eip712-weak": "secp256k1",
    "governance-cbom-policy-weak": "cbom-policy-fail-open",
    "governance-admission-otel-weak": "k8s-vap-failure-policy-ignore",
}


def _match_finding_to_standard(finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Resolve a scanner finding to its worst-case Plan B standard algorithm (never first-match-wins)."""
    rid = str(finding.get("rule_id", "") or "")
    if rid == "sec-hardcoded-private-key":
        return match_standard_algorithm("compromised-private-key")
    if rid == "jwt-unsafe-alg-policy":
        return match_standard_algorithm("jwt-none")
    if rid == "ssh-legacy-cipher-or-mac":
        return match_standard_algorithm("ssh-legacy-cipher-or-mac")
    if rid in ("supplychain-unpinned-crypto-action", "supplychain-cosign-missing-secondary-kms"):
        return match_standard_algorithm("unpinned-crypto-action")
    raw_tok = str(finding.get("matched_token", "") or "").strip()
    tokens: List[str] = []
    if raw_tok:
        tokens.append(raw_tok)
        for part in re.split(r"[\s,/():;]+", raw_tok):
            if part:
                tokens.append(part)
    worst, _all_hits = match_worst_case_standards(tokens)
    if worst is not None:
        return worst
    fallback = _RULE_TO_STANDARD_FALLBACK.get(rid)
    return match_standard_algorithm(fallback) if fallback else None


STRONGSWAN_59_TEMPLATE = "patches/industry_plan_b/b3_vpn_ipsec/strongswan_rfc8784_ppk_swanctl.conf"
STRONGSWAN_60_TEMPLATE = "patches/industry_plan_b/b3_vpn_ipsec/strongswan6_mlkem_ppk_swanctl.conf"
_STRONGSWAN_VER_RE = re.compile(r"\b(\d+)\.(\d+)(?:\.(\d+))?\b")


def _parse_semver_tuple(raw: Optional[str]) -> Optional[Tuple[int, int, int]]:
    if not isinstance(raw, str) or not raw.strip():
        return None
    m = _STRONGSWAN_VER_RE.search(raw.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or "0"))


def detect_strongswan_version(swanctl_bin: Optional[str] = None) -> Optional[Tuple[int, int, int]]:
    """Safely detect local strongSwan version via `swanctl --version` (filtering relative PATH entries)."""
    import os as _os
    import shutil as _shutil

    if swanctl_bin is None:
        raw_path = _os.environ.get("PATH", "")
        safe_path = _os.pathsep.join(
            seg for seg in raw_path.split(_os.pathsep) if seg and _os.path.isabs(seg)
        )
        swanctl_bin = _shutil.which("swanctl", path=safe_path)
    if not swanctl_bin:
        return None
    try:
        proc = subprocess.run(
            [swanctl_bin, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.0,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    out = ((proc.stdout or "") + "\n" + (proc.stderr or ""))[:4096]
    return _parse_semver_tuple(out)


def select_strongswan_template(
    ike_version_hint: Optional[str] = None,
    detected_version: Optional[Tuple[int, int, int]] = None,
) -> Dict[str, Any]:
    """Option B planner rule: pick strongSwan 6.0+ ML-KEM+PPK template only when >= 6.0 is confirmed,
    otherwise fall back safely to the 5.9 LTS-compatible PPK template (never discards connections on 5.9.x)."""
    source = "fallback_default_5_9"
    ver: Optional[Tuple[int, int, int]] = None
    if ike_version_hint is not None:
        ver = _parse_semver_tuple(ike_version_hint)
        source = "ike_version_hint" if ver is not None else "invalid_hint_fallback_5_9"
    elif detected_version is not None:
        ver = detected_version
        source = "detected_swanctl"

    if ver is not None and ver[0] >= 6:
        return {
            "template": STRONGSWAN_60_TEMPLATE,
            "version_tier": "strongswan-6.0+",
            "resolved_version": f"{ver[0]}.{ver[1]}.{ver[2]}",
            "source": source,
            "mlkem_active": True,
            "ppk_required": True,
            "note": "strongSwan >= 6.0 confirmed: RFC 9370 ke1_mlkem1024 + mandatory RFC 8784 PPK (syntax per strongSwan 6.0 docs; validate with `swanctl --load-conns`).",
        }
    return {
        "template": STRONGSWAN_59_TEMPLATE,
        "version_tier": "strongswan-5.9-lts",
        "resolved_version": f"{ver[0]}.{ver[1]}.{ver[2]}" if ver is not None else "unknown",
        "source": source,
        "mlkem_active": False,
        "ppk_required": True,
        "note": "Safe 5.9 LTS default (Ubuntu 24.04 / Debian 12 / RHEL 9): ecp384 + mandatory RFC 8784 PPK (no `ke1_` token). Upgrade to `strongswan6_mlkem_ppk_swanctl.conf` once on strongSwan >= 6.0.",
    }


def generate_industry_remediation_plan(
    target_dir: Path,
    custody_manifest: Optional[Path] = None,
    ike_version_hint: Optional[str] = None,
    precomputed_cfg_audit: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Scan any repository and produce a prioritized Plan B (B1–B5) remediation plan + safe dry-run diffs.

    Strictly READ-ONLY: never modifies files in `target_dir`.
    """
    if not target_dir.exists() or not target_dir.is_dir():
        raise ValueError(f"target_dir does not exist or is not a directory: {target_dir}")

    detected_swan = detect_strongswan_version() if ike_version_hint is None else None
    strongswan_selection = select_strongswan_template(
        ike_version_hint=ike_version_hint,
        detected_version=detected_swan,
    )

    cfg_rep = precomputed_cfg_audit if precomputed_cfg_audit is not None else audit_config_directory(target_dir)
    bn_rep = audit_bn254_directory(target_dir)

    workstream_hits: Dict[str, Dict[str, Any]] = {
        "B1": {"workstream": "B1", "priority": "P0", "domain": "WebPKI / TLS / Proxies", "findings": 0, "p0_findings": 0, "p1_findings": 0, "actions": set()},
        "B2": {"workstream": "B2", "priority": "P0", "domain": "BN254 / ZK Bridges", "findings": 0, "p0_findings": 0, "p1_findings": 0, "actions": set()},
        "B3": {"workstream": "B3", "priority": "P1", "domain": "VPN / IPsec / WireGuard PSK-PPK", "findings": 0, "p0_findings": 0, "p1_findings": 0, "actions": set()},
        "B4": {"workstream": "B4", "priority": "P1", "domain": "SSH / JWT / Code Signing", "findings": 0, "p0_findings": 0, "p1_findings": 0, "actions": set()},
        "B5": {"workstream": "B5", "priority": "P1", "domain": "secp256k1 Custody (Zero Hardfork)", "findings": 0, "p0_findings": 0, "p1_findings": 0, "actions": set()},
    }
    std_match_agg: Dict[str, Dict[str, Any]] = {}

    def _record_std_match(std_hit: Optional[Dict[str, Any]], token_hint: str) -> None:
        if std_hit is None:
            return
        cname = std_hit["canonical_name"]
        entry = std_match_agg.get(cname)
        if entry is None:
            entry = {
                "canonical_name": cname,
                "category": std_hit["category"],
                "plan_b_workstream": std_hit["plan_b_workstream"],
                "priority": std_hit["priority"],
                "current_status": std_hit["current_status"],
                "classical_security_bits": std_hit["classical_security_bits"],
                "quantum_resistant_or_hndl_safe": std_hit["quantum_resistant_or_hndl_safe"],
                "occurrences": 0,
                "matched_tokens": [],
                "plan_b_quick_match": std_hit["plan_b_quick_match"],
                "long_term_pqc_target": std_hit["long_term_pqc_target"],
                "patch_kit_artifacts": list(std_hit["patch_kit_artifacts"]),
            }
            std_match_agg[cname] = entry
        entry["occurrences"] += 1
        if token_hint and token_hint not in entry["matched_tokens"] and len(entry["matched_tokens"]) < 8:
            entry["matched_tokens"].append(token_hint)

    for f in list(cfg_rep.get("findings", [])) + list(bn_rep.get("findings", [])):
        rid = str(f.get("rule_id", ""))
        std_hit = _match_finding_to_standard(f)
        ws, rule_prio, action = _RULE_TO_WORKSTREAM.get(rid, ("B4", "P1", str(f.get("remediation") or "Remediate cryptographic finding")))
        effective_prio = rule_prio
        # Align workstream & priority with the matched standard when actionable (prevents B1/B3/B4 & P0/P1 drift)
        if std_hit is not None and std_hit["plan_b_workstream"] in workstream_hits:
            ws = std_hit["plan_b_workstream"]
            effective_prio = std_hit["priority"]
            action = std_hit["plan_b_quick_match"]
        if std_hit is None or std_hit["priority"] in ("P0", "P1"):
            workstream_hits[ws]["findings"] += 1
            if effective_prio == "P0":
                workstream_hits[ws]["p0_findings"] += 1
            else:
                workstream_hits[ws]["p1_findings"] += 1
        workstream_hits[ws]["actions"].add(action)
        _record_std_match(std_hit, str(f.get("matched_token") or rid))

    custody_plan: Optional[Dict[str, Any]] = None
    if custody_manifest is not None:
        # LOW-2: Invoke audit_secp256k1_custody_file directly so ancestor-symlink checks run before any file stat
        try:
            cust_rep = audit_secp256k1_custody_file(custody_manifest)
        except FileNotFoundError as exc:
            raise ValueError(f"custody_manifest not found: {custody_manifest}") from exc
        exposed = [a for a in cust_rep.get("accounts", []) if a.get("pubkey_exposed_on_chain")]
        # HIGH-3: Include ALL CRITICAL/HIGH actionable custody accounts (incl. misconfigured SAFE_COMMIT_REVEAL/SAFE_MULTISIG!)
        actionable = list(cust_rep.get("immediate_sweep_queue", []))
        workstream_hits["B5"]["findings"] += len(actionable)
        workstream_hits["B5"]["p1_findings"] += len(actionable)
        if actionable:
            workstream_hits["B5"]["actions"].add(
                "Day-1 sweep of exposed P2PK/P2TR/reused accounts & harden misconfigured Safe/CommitReveal vaults to hash-hidden P2WPKH/P2MR + standalone CommitRevealCustodyVault"
            )
            for _ in actionable:
                _record_std_match(match_standard_algorithm("secp256k1"), "secp256k1-custody-action-required")
        custody_plan = {
            "accounts_total": len(cust_rep.get("accounts", [])),
            "exposed_accounts": len(exposed),
            "actionable_accounts": len(actionable),
            "exposed_usd": cust_rep.get("exposed_balance_usd", 0.0),
            "readiness_summary": cust_rep.get("readiness_summary", {}),
            "immediate_sweep_queue": [
                {
                    "chain": a.get("chain"),
                    "address": a.get("address"),
                    "type": a.get("script_or_account_type"),
                    "rule_id": a.get("rule_id"),
                    "balance_usd": a.get("balance_usd"),
                    "risk_level": a.get("risk_level"),
                }
                for a in actionable
            ],
        }

    # Generate safe dry-run unified diffs on scannable config files (never mutating disk!)
    ignore_dirs = {".git", ".venv", "__pycache__", "node_modules", "target", ".pytest_cache"}
    config_exts = {
        ".conf", ".cfg", ".cnf", ".cf", ".ini", ".ovpn", ".gitconfig", ".yaml", ".yml", ".toml", ".tf", ".hcl",
        ".caddyfile", ".nginx", ".properties", ".env", ".sh", ".go", ".rs",
    }
    config_names = {"caddyfile", "sshd_config", "ssh_config", ".env", "dockerfile", ".gitconfig", "gitconfig", ".gitlab-ci.yml"}
    root_resolved = target_dir.resolve()
    dry_run_diffs: List[Dict[str, Any]] = []

    for path in sorted(target_dir.rglob("*")):
        rel = path.relative_to(target_dir)
        if any(part in ignore_dirs for part in rel.parts):
            continue
        # Unconditional containment check blocks file AND directory symlink escapes (L2)
        try:
            path.resolve().relative_to(root_resolved)
        except (ValueError, OSError, RuntimeError):
            continue
        if not path.is_file():
            continue
        pname_l = path.name.lower()
        is_json_file = path.suffix.lower() == ".json"
        if (
            path.suffix.lower() not in config_exts
            and not is_json_file
            and pname_l not in config_names
            and not pname_l.startswith((".env.", "dockerfile."))
            and not (pname_l == "config" and path.parent.name.lower() in {".ssh", "ssh"})
        ):
            continue
        try:
            orig_lines = path.read_text(encoding="utf-8", errors="ignore").splitlines(keepends=True)
        except OSError:
            continue

        full_orig = "".join(orig_lines)
        # RT-B53-10: Strip YAML comments before checking custody policy markers so `# timelock_delay_seconds` comments never trigger Rule 20!
        custody_probe_text = full_orig if is_json_file else "\n".join(_split_line_and_comment(ln, is_properties=False)[0] for ln in orig_lines)
        is_custody_policy_file = (
            path.suffix.lower() in {".yaml", ".yml", ".json"}
            and bool(
                re.search(
                    r"\b(?:BitcoinPsbtSigningPolicy|HsmCustodySignerPolicy|MpcThresholdCustodyPolicy|eth_safe_timelock_guard_policy|psbt_version_min|allowed_sighash_types|ecdsa_nonce_mode|post_sign_self_verify_required|require_paillier_blum_and_no_small_factors_zkp|forbid_eip7702_delegated_owners|allow_blind_eth_sign|timelock_delay_seconds|require_full_utxo_verification|require_zero_private_key_export)\b",
                    custody_probe_text,
                )
            )
        )
        is_gov_b63_policy_file = (
            path.suffix.lower() in {".yaml", ".yml", ".json"}
            and bool(
                re.search(
                    r"\b(?:in_toto_cbom_attestation_policy|CryptoComplianceControlMatrix|allowed_dsse_signature_algs|forbid_unsigned_envelopes|require_rekor_tlog_inclusion|require_subject_sha256_digest|require_signed_cbom_attestation|forbid_unverified_waivers|max_attestation_age_hours|max_waiver_duration_days)\b",
                    custody_probe_text,
                )
            )
        )
        is_zk_b24_policy_file = (
            path.suffix.lower() in {".yaml", ".yml", ".json"}
            and bool(
                re.search(
                    r"\b(?:Plonky3FriWhirSecurityPolicy|FiatShamirTranscriptPolicy|ZkRollupSettlementGatePolicy|eip4844_kzg_da_pqc_transition_policy|log_blowup_min|num_queries_min|pow_grinding_bits_min|extension_field_bits_min|min_conjectured_bits|min_proven_johnson_bits|forbid_pairing_snark_wrapper|require_domain_separation_tag|absorb_vk_and_public_inputs_first|forbid_unabsorbed_public_inputs|forbid_legacy_or_truncated_hash|sponge_capacity_bits_min|hash_function_allowlist|require_multi_prover_diversity|min_independent_prover_families|forbid_single_pairing_settlement|require_onchain_vk_hash_pinning|forbid_instant_admin_verifier_upgrade|challenge_window_seconds_min|require_timelock_verifier_upgrade_seconds_min|forbid_legacy_pairing_ceremony|require_ceremony_transcript_verification|require_da_hash_commitment_dual_anchor|max_blob_finality_trust_window_days)\b",
                    custody_probe_text,
                )
            )
        )
        is_consul_json_probe = (
            is_json_file
            and bool(
                re.search(
                    r'"(?:connect|ca_provider|ca_config|internal_rpc|encrypt_verify_incoming|encrypt_verify_outgoing|tls_min_version|verify_server_hostname|verify_incoming|verify_incoming_rpc|verify_incoming_https|verify_outgoing|tls)"\s*:',
                    custody_probe_text,
                    re.IGNORECASE,
                )
            )
        )
        is_keycloak_json_probe = (
            is_json_file
            and bool(re.search(r'"realm"\s*:', custody_probe_text, re.IGNORECASE))
            and bool(
                re.search(
                    r'"(?:sslRequired|defaultSignatureAlgorithm|accessTokenLifespan|revokeRefreshToken|implicitFlowEnabled|directAccessGrantsEnabled|pkce\.code\.challenge\.method|clients)"\s*:',
                    custody_probe_text,
                    re.IGNORECASE,
                )
            )
        )
        is_b54_custody_policy_file = (
            path.suffix.lower() in {".yaml", ".yml", ".json"}
            and bool(
                re.search(
                    r"(?:BitcoinMiniscriptVaultPolicy|socrateai\.eip712_permit2_signing_policy/v1|forbid_taproot_keypath|require_bip388_wallet_policy_registration|min_recovery_timelock_blocks|bip48_derivation_template|slashing-protection-enabled|tls-allow-any-client|allow-raw-blind-signing|require_domain_chain_id|forbid_unlimited_approvals|forbid_blind_eth_sign|forbid_set_approval_for_all|forbid_delegatecall_typed_data|forbid_eip7702_authorization_signing)",
                    custody_probe_text,
                    re.IGNORECASE,
                )
            )
        )
        # Keep `.json` scoped strictly to Wave B5.3/B5.4 custody, Wave B6.3 governance, Wave B2.4 ZK DA, Wave B3.4 Consul & Wave B4.4 Keycloak JSON configs!
        if is_json_file and not (is_custody_policy_file or is_b54_custody_policy_file or is_gov_b63_policy_file or is_zk_b24_policy_file or is_consul_json_probe or is_keycloak_json_probe):
            continue
        is_swanctl = path.name.lower() == "swanctl.conf" or (
            bool(re.search(r"\bconnections\s*\{", full_orig, re.IGNORECASE))
            and bool(re.search(r"\b(?:proposals|esp_proposals|ike_proposals|ppk_required|ppk_id)\s*=", full_orig, re.IGNORECASE))
        )
        rel_parts_lower = [p.lower() for p in rel.parts]
        has_ssh_rel_part = any(
            part in {".ssh", "ssh", "sshd", "sshd_config.d", "ssh_config.d"} or "sshd" in part
            for part in rel_parts_lower[:-1]
        ) or path.name.lower().startswith(("sshd", "ssh_config", "ssh-"))
        is_ssh = (
            path.name.lower() in {"sshd_config", "ssh_config"}
            or (pname_l == "config" and path.parent.name.lower() in {".ssh", "ssh"})
            or (
                path.suffix.lower() in {".conf", ".cfg"}
                and (
                    has_ssh_rel_part
                    or "@openssh.com" in full_orig.lower()
                    or bool(
                        re.search(
                            r"^\s*(?:KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms|TrustedUserCAKeys|AuthorizedKeysFile|PermitRootLogin|StrictHostKeyChecking|UserKnownHostsFile|GlobalKnownHostsFile|ForwardAgent|RequiredRSASize)(?:\s*=\s*|\s+)",
                            full_orig,
                            re.IGNORECASE | re.MULTILINE,
                        )
                    )
                )
            )
        )
        is_props = path.suffix.lower() == ".properties"
        full_active_rw = "\n".join(_split_line_and_comment(ln, is_properties=is_props)[0] for ln in orig_lines)
        is_pg = (
            "postgres" in path.name.lower()
            or bool(
                re.search(
                    r"\b(?:ssl_min_protocol_version|ssl_max_protocol_version|ssl_ecdh_curve|ssl_cert_file|password_encryption|shared_buffers|postgresql)\b",
                    full_active_rw,
                    re.IGNORECASE,
                )
            )
        )
        has_redis_tls_port = bool(_REDIS_TLS_PORT_ACTIVE_RE.search(full_active_rw))
        is_mongo = (
            "mongo" in pname_l
            or bool(_MONGO_CTX_ACTIVE_RE.search(full_active_rw))
            or (bool(_MONGO_NET_KEY_ACTIVE_RE.search(full_active_rw)) and bool(_MONGO_TLS_KEY_ACTIVE_RE.search(full_active_rw)))
        )
        is_mysql = (
            pname_l in {"my.cnf", "my.ini"}
            or "mysql" in pname_l
            or "mariadb" in pname_l
            or bool(_MYSQL_CTX_ACTIVE_RE.search(full_active_rw))
        )
        has_rabbitmq_tls13 = bool(_RABBITMQ_TLS13_PRESENT_RE.search(full_active_rw))
        has_rabbitmq_ssl_listener = bool(_RABBITMQ_SSL_LISTENER_ACTIVE_RE.search(full_active_rw))
        is_go_file = path.suffix.lower() == ".go"
        is_rust_file = path.suffix.lower() == ".rs"
        is_dockerfile_file = pname_l == "dockerfile" or pname_l.startswith("dockerfile.")
        is_sp1_rust_file = False
        rust_pattern_lines: set = set()
        c_spans_by_idx: Optional[List[List[Tuple[int, int]]]] = None
        if is_go_file or is_rust_file:
            no_eol_lines = [ln.rstrip("\r\n") for ln in orig_lines]
            c_masked_lines, c_spans_by_idx = _scan_c_style_lines(
                no_eol_lines,
                mask_strings=True,
                is_go=is_go_file,
                is_rust=is_rust_file,
            )
            if is_rust_file:
                is_sp1_rust_file = bool(
                    re.search(
                        r"(?<![A-Za-z0-9_])(?:sp1_sdk|sp1_prover|ProverClient|CpuProver|NetworkProver|EnvProver|SP1Stdin|SP1ProofWithPublicValues|SP1ProvingKey|SP1VerifyingKey)(?![A-Za-z0-9_])",
                        "\n".join(c_masked_lines),
                    )
                )
                # MEDIUM-3: Detect multiline Rust `match` arms (`SP1ProofMode::Groth16\n | ... =>`) and multiline `[` denylist arrays
                bracket_depth = 0
                n_ml = len(c_masked_lines)
                for r_i, r_ln in enumerate(c_masked_lines):
                    r_strip = r_ln.strip()
                    if bracket_depth > 0:
                        rust_pattern_lines.add(r_i)
                    bracket_depth += r_ln.count("[") - r_ln.count("]")
                    if bracket_depth < 0:
                        bracket_depth = 0
                    if r_strip and re.search(r"\bSP1ProofMode\s*::\s*(?:Groth16|Plonk)\b", r_strip):
                        # Look ahead across subsequent non-empty masked lines for `|` or `=>` before `;`
                        for r_j in range(r_i + 1, min(n_ml, r_i + 6)):
                            nxt_s = c_masked_lines[r_j].strip()
                            if not nxt_s:
                                continue
                            if nxt_s.startswith("|") or ("=>" in nxt_s and (";" not in nxt_s or nxt_s.index("=>") < nxt_s.index(";"))):
                                rust_pattern_lines.add(r_i)
                            break
                        # Bare enum variant line (e.g. inside match arm or array) without assignment/call/return
                        if not re.search(r"[=;(]|\breturn\b", r_strip):
                            rust_pattern_lines.add(r_i)
        yaml_events_by_lineno: Dict[int, List[Tuple[Tuple[str, ...], str, bool]]] = {}
        yaml_paths_with_tls13: set = set()
        yaml_doc_kind_by_lineno: Dict[int, str] = {}
        yaml_doc_has_vi_by_lineno: Dict[int, bool] = {}
        yaml_doc_is_linkerd_by_lineno: Dict[int, bool] = {}
        yaml_doc_is_sigstore_by_lineno: Dict[int, bool] = {}
        yaml_doc_is_gha_by_lineno: Dict[int, bool] = {}
        yaml_doc_is_otel_by_lineno: Dict[int, bool] = {}
        yaml_doc_is_certmgr_by_lineno: Dict[int, bool] = {}
        yaml_doc_certmgr_alg_by_lineno: Dict[int, str] = {}
        yaml_doc_is_gateway_api_by_lineno: Dict[int, bool] = {}
        yaml_doc_is_etcd_by_lineno: Dict[int, bool] = {}
        yaml_doc_is_cloudflared_by_lineno: Dict[int, bool] = {}
        yaml_doc_is_calico_by_lineno: Dict[int, bool] = {}
        yaml_doc_is_nebula_by_lineno: Dict[int, bool] = {}
        yaml_doc_is_dex_by_lineno: Dict[int, bool] = {}
        yaml_doc_is_argocd_cm_by_lineno: Dict[int, bool] = {}
        yaml_doc_is_flux_by_lineno: Dict[int, bool] = {}
        yaml_doc_is_b54_by_lineno: Dict[int, bool] = {}
        yaml_block_scalar_lines: set = set()
        if path.suffix.lower() in {".yml", ".yaml"}:
            active_for_yaml = [
                (idx + 1, _split_line_and_comment(ln, is_properties=False)[0])
                for idx, ln in enumerate(orig_lines)
            ]
            # RT-B24-H5: Identify YAML block-scalar (`|` / `>`) body lines so prose inside annotations/docs is NEVER mutated!
            bs_indent: Optional[int] = None
            for ln_no, ln_act in active_for_yaml:
                stripped_bs = ln_act.strip()
                if bs_indent is not None:
                    if not stripped_bs:
                        yaml_block_scalar_lines.add(ln_no)
                        continue
                    cur_ind_bs = len(ln_act) - len(ln_act.lstrip(" \t"))
                    if cur_ind_bs > bs_indent:
                        yaml_block_scalar_lines.add(ln_no)
                        continue
                    bs_indent = None
                if re.match(r"^\s*[^:#]+:\s*[|>](?:[+-]\d*|\d+[+-]?)?\s*$", ln_act):
                    bs_indent = len(ln_act) - len(ln_act.lstrip(" \t"))
            # Split per YAML document (`---` / `...`) so `kind:` never leaks across documents
            doc_slices: List[List[Tuple[int, str]]] = []
            cur_doc: List[Tuple[int, str]] = []
            for ln_no, ln_act in active_for_yaml:
                if ln_act.strip() in ("---", "..."):
                    if cur_doc:
                        doc_slices.append(cur_doc)
                        cur_doc = []
                    continue
                cur_doc.append((ln_no, ln_act))
            if cur_doc:
                doc_slices.append(cur_doc)
            for doc_slice in doc_slices:
                doc_evs = iter_yaml_key_path_events(doc_slice)
                doc_kind = ""
                doc_has_vi = False
                doc_is_linkerd = False
                doc_is_sigstore = False
                doc_is_certmgr = False
                doc_certmgr_alg = ""
                doc_is_gateway_api = False
                doc_is_calico = False
                doc_is_flux = False
                doc_meta_name = ""
                doc_has_k8s_meta = False
                for _el, ep, ev, _ei in doc_evs:
                    if ep == ("kind",):
                        doc_kind = ev.strip().strip("\"'").strip().lower()
                        doc_has_k8s_meta = True
                    elif ep == ("metadata", "name"):
                        doc_meta_name = ev.strip().strip("\"'").strip().lower()
                    elif ep == ("apiversion",):
                        doc_has_k8s_meta = True
                        api_l = ev.strip().strip("\"'").strip().lower()
                        if api_l.startswith("policy.linkerd.io/"):
                            doc_is_linkerd = True
                        if "policy.sigstore.dev" in api_l:
                            doc_is_sigstore = True
                        if api_l.startswith("cert-manager.io/"):
                            doc_is_certmgr = True
                        if "gateway.networking.k8s.io/" in api_l or "gateway.envoyproxy.io/" in api_l:
                            doc_is_gateway_api = True
                        if "projectcalico.org/" in api_l:
                            doc_is_calico = True
                        if "source.toolkit.fluxcd.io/" in api_l:
                            doc_is_flux = True
                    elif ep == ("spec", "privatekey", "algorithm"):
                        doc_certmgr_alg = ev.strip().strip("\"'").strip().lower()
                    if "verifyimages" in ep:
                        doc_has_vi = True
                # H1: Strictly require column-0 top-level `on:` (incl. quoted `"on":`/`'on':`) and `jobs:`, and exclude K8s manifests!
                doc_text_rw = "\n".join(a for _, a in doc_slice)
                doc_is_gha = (
                    "gitlab" not in pname_l
                    and not doc_has_k8s_meta
                    and bool(re.search(r"^['\"]?on['\"]?\s*:", doc_text_rw, re.IGNORECASE | re.MULTILINE))
                    and bool(re.search(r"^['\"]?jobs['\"]?\s*:", doc_text_rw, re.IGNORECASE | re.MULTILINE))
                )
                doc_is_otel = (
                    bool(re.search(r"^\s*(?:receivers|exporters)\s*:", doc_text_rw, re.IGNORECASE | re.MULTILINE))
                    and bool(re.search(r"\b(?:pipelines|otlp|otelcol)\b", doc_text_rw, re.IGNORECASE))
                )
                doc_is_etcd = (
                    not doc_has_k8s_meta
                    and bool(
                        re.search(
                            r"^\s*(?:client-transport-security|peer-transport-security|listen-client-urls|listen-peer-urls|advertise-client-urls|initial-advertise-peer-urls|initial-cluster|peer-auto-tls|peer-client-cert-auth)\s*:",
                            doc_text_rw,
                            re.IGNORECASE | re.MULTILINE,
                        )
                    )
                )
                has_cf_t_rw = bool(re.search(r"^\s*['\"]?tunnel['\"]?\s*:", doc_text_rw, re.IGNORECASE | re.MULTILINE))
                has_cf_ing_rw = bool(re.search(r"^\s*['\"]?ingress['\"]?\s*:", doc_text_rw, re.IGNORECASE | re.MULTILINE))
                has_cf_or_rw = bool(re.search(r"^\s*['\"]?originRequest['\"]?\s*:", doc_text_rw, re.IGNORECASE | re.MULTILINE))
                has_cf_aux_rw = bool(
                    re.search(
                        r"^\s*(?:-\s+)?['\"]?(?:credentials-file|noTLSVerify|service|hostname|originServerName|caPool)['\"]?\s*:",
                        doc_text_rw,
                        re.IGNORECASE | re.MULTILINE,
                    )
                )
                has_cf_ing_items_rw = any(
                    ep in (("ingress", "service"), ("ingress", "notlsverify"))
                    or (len(ep) >= 2 and ep[0] == "ingress" and ep[1] == "originrequest")
                    for _, ep, _, _ in doc_evs
                )
                doc_is_cloudflared = (
                    not doc_has_k8s_meta
                    and (
                        (has_cf_t_rw and (has_cf_ing_rw or has_cf_or_rw or has_cf_aux_rw))
                        or (has_cf_or_rw and (has_cf_ing_rw or has_cf_aux_rw))
                        or (has_cf_ing_rw and has_cf_ing_items_rw)
                    )
                )
                doc_is_nebula = (
                    not doc_has_k8s_meta
                    and bool(re.search(r"^\s*['\"]?pki['\"]?\s*:", doc_text_rw, re.IGNORECASE | re.MULTILINE))
                    and bool(re.search(r"^\s*['\"]?(?:lighthouse|punchy|tun|listen|firewall)['\"]?\s*:", doc_text_rw, re.IGNORECASE | re.MULTILINE))
                )
                doc_is_dex = (
                    not doc_has_k8s_meta
                    and bool(re.search(r"^\s*['\"]?issuer['\"]?\s*:", doc_text_rw, re.IGNORECASE | re.MULTILINE))
                    and bool(re.search(r"^\s*['\"]?(?:web|oauth2|expiry|enablePasswordDB|staticClients|connectors)['\"]?\s*:", doc_text_rw, re.IGNORECASE | re.MULTILINE))
                )
                doc_is_argocd_cm = (
                    doc_kind == "configmap"
                    and (
                        doc_meta_name in ("argocd-cmd-params-cm", "argocd-cm")
                        or ("argocd" in doc_meta_name)
                    )
                )
                doc_is_flux_repo = doc_is_flux and doc_kind in ("ocirepository", "gitrepository", "helmrepository", "bucket")
                doc_is_b54 = (
                    doc_kind == "bitcoinminiscriptvaultpolicy"
                    or bool(
                        re.search(
                            r"^\s*['\"]?(?:forbid_taproot_keypath|require_bip388_wallet_policy_registration|min_recovery_timelock_blocks|bip48_derivation_template|slashing-protection-enabled|tls-allow-any-client|allow-raw-blind-signing|slashing-protection-db-url|tls-known-clients-file)['\"]?\s*:",
                            doc_text_rw,
                            re.IGNORECASE | re.MULTILINE,
                        )
                    )
                )
                for ev_lineno, ev_path, ev_val, ev_is_item in doc_evs:
                    yaml_events_by_lineno.setdefault(ev_lineno, []).append((ev_path, ev_val, ev_is_item))
                    yaml_doc_kind_by_lineno[ev_lineno] = doc_kind
                    yaml_doc_has_vi_by_lineno[ev_lineno] = doc_has_vi
                    yaml_doc_is_linkerd_by_lineno[ev_lineno] = doc_is_linkerd
                    yaml_doc_is_sigstore_by_lineno[ev_lineno] = doc_is_sigstore
                    yaml_doc_is_gha_by_lineno[ev_lineno] = doc_is_gha
                    yaml_doc_is_otel_by_lineno[ev_lineno] = doc_is_otel
                    yaml_doc_is_certmgr_by_lineno[ev_lineno] = doc_is_certmgr
                    yaml_doc_certmgr_alg_by_lineno[ev_lineno] = doc_certmgr_alg
                    yaml_doc_is_gateway_api_by_lineno[ev_lineno] = doc_is_gateway_api
                    yaml_doc_is_etcd_by_lineno[ev_lineno] = doc_is_etcd
                    yaml_doc_is_cloudflared_by_lineno[ev_lineno] = doc_is_cloudflared
                    yaml_doc_is_calico_by_lineno[ev_lineno] = doc_is_calico
                    yaml_doc_is_nebula_by_lineno[ev_lineno] = doc_is_nebula
                    yaml_doc_is_dex_by_lineno[ev_lineno] = doc_is_dex
                    yaml_doc_is_argocd_cm_by_lineno[ev_lineno] = doc_is_argocd_cm
                    yaml_doc_is_flux_by_lineno[ev_lineno] = doc_is_flux_repo
                    yaml_doc_is_b54_by_lineno[ev_lineno] = doc_is_b54
                    if ev_is_item and ev_val.strip().strip("\"'").strip().lower() == "tlsv1.3":
                        yaml_paths_with_tls13.add(ev_path)
        is_ovpn_file = (
            path.suffix.lower() == ".ovpn"
            or (
                path.suffix.lower() in {".conf", ".cfg"}
                and bool(
                    re.search(
                        r"^\s*(?:--)?(?:tls-crypt|tls-crypt-v2|tls-auth|tls-version-min|data-ciphers|ecdh-curve|tls-groups|remote-cert-tls|tls-server|tls-client)\b",
                        full_active_rw,
                        re.IGNORECASE | re.MULTILINE,
                    )
                )
            )
        )
        hcl_skip_lines: set = set()
        hcl_res_by_lineno: Dict[int, str] = {}
        az_vpn_sync_p2_gcm_lines: set = set()
        az_vpn_sync_p1_sha384_lines: set = set()
        vault_pki_key_mode_by_lineno: Dict[int, str] = {}
        cf_setting_id_by_lineno: Dict[int, str] = {}
        is_spire_conf = False
        spire_skip_lines: set = set()
        is_consul_hcl = False
        is_consul_json = False
        is_keycloak_json = False
        consul_ca_key_type = ""
        if path.suffix.lower() in {".conf", ".hcl"}:
            # H4: Strip HCL /* ... */ comments, // comments, and <<EOF heredocs BEFORE checking SPIRE/Consul context or rewriting!
            spire_parsed_rw = strip_hcl_comments_and_heredocs(orig_lines)
            spire_active_rw = "\n".join(c for _, c, sk in spire_parsed_rw if not sk and c)
            is_tf_hcl_rw = bool(re.search(r'\b(?:resource|data|provider|module)\s+"', spire_active_rw))
            is_spire_conf = (
                (
                    bool(re.search(r"\b(?:server|agent)\s*\{", spire_active_rw, re.IGNORECASE))
                    and bool(
                        re.search(
                            r"\b(?:trust_domain|ca_key_type|default_x509_svid_ttl|default_jwt_svid_ttl|default_svid_ttl|NodeAttestor|WorkloadAttestor)\b",
                            spire_active_rw,
                        )
                    )
                )
                or (
                    bool(re.search(r"\bagent\s*\{", spire_active_rw, re.IGNORECASE))
                    and bool(re.search(r"\binsecure_bootstrap\s*=", spire_active_rw, re.IGNORECASE))
                )
            )
            # RT-B34-H1: Exclude Terraform/Terragrunt HCL and remove broken trailing `\b` after `{`/`=`!
            is_consul_hcl = (
                not is_spire_conf
                and not is_tf_hcl_rw
                and (
                    bool(
                        re.search(
                            r"\b(?:connect\s*(?:=\s*)?\{|ca_provider\s*=|ca_config\s*(?:=\s*)?\{|internal_rpc\s*(?:=\s*)?\{|encrypt_verify_incoming\s*=|encrypt_verify_outgoing\s*=|tls_min_version\s*=)",
                            spire_active_rw,
                            re.IGNORECASE,
                        )
                    )
                    or (
                        bool(re.search(r"\btls\s*(?:=\s*)?\{", spire_active_rw, re.IGNORECASE))
                        and bool(re.search(r"\b(?:verify_incoming|verify_outgoing|verify_server_hostname|tls_min_version|datacenter)\s*=", spire_active_rw, re.IGNORECASE))
                    )
                )
            )
            if is_consul_hcl:
                m_ckt = re.search(r'\bprivate_key_type\s*=\s*"([^"]+)"', spire_active_rw, re.IGNORECASE)
                consul_ca_key_type = m_ckt.group(1).strip().lower() if m_ckt else "ec"
            if is_spire_conf or is_consul_hcl:
                nm_hcl_depth = 0
                for ln_sp, code_sp, skip_sp in spire_parsed_rw:
                    if skip_sp or not code_sp:
                        spire_skip_lines.add(ln_sp)
                        continue
                    # RT-B34-L2-M1: Never mutate Consul `node_meta` metadata blocks!
                    if is_consul_hcl:
                        if nm_hcl_depth > 0:
                            spire_skip_lines.add(ln_sp)
                            nm_hcl_depth += hcl_brace_delta(code_sp)
                            if nm_hcl_depth < 0:
                                nm_hcl_depth = 0
                        elif re.search(r"\bnode_meta\s*(?:=\s*)?\{", code_sp, re.IGNORECASE):
                            spire_skip_lines.add(ln_sp)
                            nm_hcl_depth = max(0, hcl_brace_delta(code_sp))
        elif path.suffix.lower() == ".json":
            try:
                _cj_rw_obj = json.loads("".join(orig_lines))
            except json.JSONDecodeError:
                _cj_rw_obj = None
            if isinstance(_cj_rw_obj, dict):
                _cjk = {str(k).lower(): v for k, v in _cj_rw_obj.items()}
                _cjk_v_cnt = sum(
                    1
                    for k in ("verify_incoming", "verify_incoming_rpc", "verify_incoming_https", "verify_outgoing")
                    if k in _cjk
                )
                _cjk_has_meta = any(
                    k in _cjk
                    for k in ("datacenter", "data_dir", "encrypt", "ca_file", "cert_file", "key_file", "server", "bootstrap_expect", "node_name")
                )
                is_consul_json = (
                    any(k in _cjk for k in ("encrypt_verify_incoming", "encrypt_verify_outgoing", "tls_min_version", "verify_server_hostname"))
                    or (_cjk_v_cnt >= 2)
                    or (_cjk_v_cnt >= 1 and _cjk_has_meta)
                    or (isinstance(_cjk.get("connect"), dict) and any(k in {str(x).lower() for x in _cjk["connect"]} for k in ("enabled", "ca_provider", "ca_config")))
                    or (isinstance(_cjk.get("tls"), dict) and any(k in {str(x).lower() for x in _cjk["tls"]} for k in ("defaults", "internal_rpc", "https", "grpc")))
                )
                if is_consul_json:
                    # RT-B34-L2-M1: Case-insensitive nested `connect.ca_config.private_key_type` lookup + multi-line `node_meta` skip!
                    _conn_low = {str(k).lower(): v for k, v in _cjk["connect"].items()} if isinstance(_cjk.get("connect"), dict) else {}
                    _cac_raw = _conn_low.get("ca_config")
                    _cac_low = {str(k).lower(): v for k, v in _cac_raw.items()} if isinstance(_cac_raw, dict) else {}
                    _pkt_v = _cac_low.get("private_key_type")
                    consul_ca_key_type = _pkt_v.strip().lower() if isinstance(_pkt_v, str) and _pkt_v.strip() else "ec"
                    nm_j_depth = 0
                    for j_ln_idx, j_raw_ln in enumerate(orig_lines, start=1):
                        if nm_j_depth > 0:
                            spire_skip_lines.add(j_ln_idx)
                            nm_j_depth += hcl_brace_delta(j_raw_ln)
                            if nm_j_depth < 0:
                                nm_j_depth = 0
                        elif re.search(r'"node_meta"\s*:\s*\{', j_raw_ln, re.IGNORECASE) and not re.search(r'"(?:tls_min_version|verify_incoming|verify_outgoing|private_key_bits)"\s*:.*"node_meta"', j_raw_ln, re.IGNORECASE):
                            # Only skip entire line if `node_meta` opens across multiple lines (single-line compact JSON handled by token walker!)
                            d_nm = hcl_brace_delta(j_raw_ln)
                            if d_nm > 0 and not re.match(r"^\s*\{.*\}\s*$", j_raw_ln):
                                spire_skip_lines.add(j_ln_idx)
                                nm_j_depth = d_nm
                is_keycloak_json = (
                    isinstance(_cjk.get("realm"), str)
                    and any(
                        k in _cjk
                        for k in (
                            "sslrequired",
                            "defaultsignaturealgorithm",
                            "accesstokenlifespan",
                            "revokerefreshtoken",
                            "clients",
                            "bruteforceprotected",
                            "identityproviders",
                        )
                    )
                )
            elif isinstance(_cj_rw_obj, list):
                # RT-B44-C3: Support Keycloak multi-realm JSON export arrays!
                for _el_kc in _cj_rw_obj:
                    if not isinstance(_el_kc, dict):
                        continue
                    _el_k = {str(k).lower(): v for k, v in _el_kc.items()}
                    if isinstance(_el_k.get("realm"), str) and any(
                        k in _el_k
                        for k in (
                            "sslrequired",
                            "defaultsignaturealgorithm",
                            "accesstokenlifespan",
                            "revokerefreshtoken",
                            "clients",
                            "bruteforceprotected",
                            "identityproviders",
                        )
                    ):
                        is_keycloak_json = True
                        break
        if path.suffix.lower() in {".tf", ".hcl"}:
            hcl_parsed = strip_hcl_comments_and_heredocs(orig_lines)
            hcl_active_text = "\n".join(code_h for _ln_h, code_h, _skip_h in hcl_parsed if code_h)
            is_cloud_vpn_tf = bool(
                re.search(
                    r"\b(?:aws_vpn_connection|azurerm_virtual_network_gateway_connection|google_compute_vpn_tunnel)\b",
                    hcl_active_text,
                )
            )
            cur_hcl_res = ""
            cur_hcl_depth = 0
            cur_hcl_seen_open = False
            in_ipsec_pol = False
            ipsec_pol_depth = 0
            ipsec_pol_lines: List[int] = []
            ipsec_p2_enc = ""
            ipsec_p2_int = ""
            ipsec_p1_enc = ""
            _VAULT_PKI_RES_TYPES = {
                "vault_pki_secret_backend_root_cert",
                "vault_pki_secret_backend_intermediate_cert_request",
                "vault_pki_secret_backend_root_sign_intermediate",
                "vault_pki_secret_backend_role",
            }
            vp_lines: List[int] = []
            vp_key_type = ""
            vp_key_bits: Optional[int] = None
            vp_kt_standalone = False
            vp_kb_standalone = False
            cf_lines: List[int] = []
            cf_sid = ""

            def _flush_cf_setting() -> None:
                nonlocal cf_lines, cf_sid
                if cf_lines and cf_sid:
                    for c_ln in cf_lines:
                        cf_setting_id_by_lineno[c_ln] = cf_sid
                cf_lines = []
                cf_sid = ""

            def _flush_vault_pki() -> None:
                nonlocal vp_lines, vp_key_type, vp_key_bits, vp_kt_standalone, vp_kb_standalone
                if vp_lines:
                    kt = vp_key_type.lower()
                    # C1 + L2-M1: Atomic Terraform key consistency:
                    # - Upgrade to `ec` + `384` ONLY when both attributes can actually be rewritten standalone
                    #   (or `key_type` is already `"ec"` and `key_bits` is standalone), so we NEVER emit illegal
                    #   RSA-384, illegal EC-4096, or `key_type = "ec"` with omitted P-256 default!
                    # - When `key_type` is omitted (implicit RSA) and standalone `key_bits <= 2048`, upgrade to `3072`.
                    mode = ""
                    if kt == "ec" and vp_kb_standalone and vp_key_bits is not None and vp_key_bits <= 256:
                        mode = "ec_384"
                    elif kt == "rsa" and vp_kt_standalone and vp_kb_standalone and vp_key_bits is not None and vp_key_bits <= 2048:
                        mode = "ec_384"
                    elif kt == "any" and vp_kt_standalone and vp_kb_standalone and vp_key_bits is not None:
                        mode = "ec_384"
                    elif kt == "" and vp_kb_standalone and vp_key_bits is not None and vp_key_bits <= 2048:
                        mode = "rsa_3072"
                    if mode:
                        for v_ln in vp_lines:
                            vault_pki_key_mode_by_lineno[v_ln] = mode
                vp_lines = []
                vp_key_type = ""
                vp_key_bits = None
                vp_kt_standalone = False
                vp_kb_standalone = False

            def _flush_ipsec_pol() -> None:
                nonlocal in_ipsec_pol, ipsec_pol_depth, ipsec_pol_lines, ipsec_p2_enc, ipsec_p2_int, ipsec_p1_enc
                weak_p2_enc = ipsec_p2_enc in {"des", "des3", "aes128", "aes192", "gcmaes128", "gcmaes192", "none"}
                weak_p2_int = ipsec_p2_int in {"md5", "sha1", "gcmaes128", "gcmaes192"}
                gcm_mismatch = (ipsec_p2_enc.startswith("gcmaes") != ipsec_p2_int.startswith("gcmaes")) and bool(ipsec_p2_enc and ipsec_p2_int)
                if weak_p2_enc or weak_p2_int or gcm_mismatch:
                    az_vpn_sync_p2_gcm_lines.update(ipsec_pol_lines)
                if ipsec_p1_enc in {"des", "des3", "aes128", "aes192", "gcmaes128", "gcmaes256", "none"}:
                    az_vpn_sync_p1_sha384_lines.update(ipsec_pol_lines)
                in_ipsec_pol = False
                ipsec_pol_depth = 0
                ipsec_pol_lines = []
                ipsec_p2_enc = ""
                ipsec_p2_int = ""
                ipsec_p1_enc = ""

            for ln_h, code_h, skip_h in hcl_parsed:
                if skip_h or not code_h:
                    hcl_skip_lines.add(ln_h)
                    continue
                if not cur_hcl_res:
                    m_hr = re.search(r'\bresource\s+"([A-Za-z0-9_]+)"\s+"[^"]*"', code_h)
                    if m_hr:
                        cur_hcl_res = m_hr.group(1)
                        cur_hcl_depth = hcl_brace_delta(code_h)
                        cur_hcl_seen_open = hcl_has_unquoted_open_brace(code_h)
                        hcl_res_by_lineno[ln_h] = cur_hcl_res
                        if cur_hcl_res in _VAULT_PKI_RES_TYPES:
                            vp_lines = [ln_h]
                            vp_kt_standalone = False
                            vp_kb_standalone = False
                            m_vkt = re.search(r'\bkey_type\s*=\s*"([^"]+)"', code_h, re.IGNORECASE)
                            if m_vkt:
                                vp_key_type = m_vkt.group(1).strip()
                            m_vkb = re.search(r"\bkey_bits\s*=\s*(\d+)\b", code_h, re.IGNORECASE)
                            if m_vkb:
                                vp_key_bits = int(m_vkb.group(1))
                        if cur_hcl_res == "cloudflare_zone_setting":
                            cf_lines = [ln_h]
                            cf_sid = ""
                            m_cfs = re.search(r'\bsetting_id\s*=\s*"([^"]+)"', code_h, re.IGNORECASE)
                            if m_cfs:
                                cf_sid = m_cfs.group(1).strip().lower()
                        if cur_hcl_seen_open and cur_hcl_depth <= 0:
                            if cur_hcl_res in _VAULT_PKI_RES_TYPES:
                                _flush_vault_pki()
                            if cur_hcl_res == "cloudflare_zone_setting":
                                _flush_cf_setting()
                            cur_hcl_res = ""
                            cur_hcl_seen_open = False
                else:
                    hcl_res_by_lineno[ln_h] = cur_hcl_res
                    if cur_hcl_res == "cloudflare_zone_setting":
                        # RT-B14-H1: Strictly bind depth-1 top-level lines (never mutate nested block `value`!)
                        if cur_hcl_depth == 1 and not hcl_has_unquoted_open_brace(code_h):
                            cf_lines.append(ln_h)
                            m_cfs = re.search(r'\bsetting_id\s*=\s*"([^"]+)"', code_h, re.IGNORECASE)
                            if m_cfs:
                                cf_sid = m_cfs.group(1).strip().lower()
                    if cur_hcl_res in _VAULT_PKI_RES_TYPES:
                        vp_lines.append(ln_h)
                        if cur_hcl_depth == 1:
                            m_vkt = re.search(r'\bkey_type\s*=\s*"([^"]+)"', code_h, re.IGNORECASE)
                            if m_vkt:
                                vp_key_type = m_vkt.group(1).strip()
                                vp_kt_standalone = bool(re.match(r'^\s*key_type\s*=\s*"[^"]+"\s*$', code_h, re.IGNORECASE))
                            m_vkb = re.search(r"\bkey_bits\s*=\s*(\d+)\b", code_h, re.IGNORECASE)
                            if m_vkb:
                                vp_key_bits = int(m_vkb.group(1))
                                vp_kb_standalone = bool(re.match(r"^\s*key_bits\s*=\s*\d+\s*$", code_h, re.IGNORECASE))
                    if cur_hcl_res == "azurerm_virtual_network_gateway_connection":
                        if not in_ipsec_pol and re.search(r'(?:\bipsec_policy\s*\{|\bdynamic\s+"ipsec_policy"\s*\{)', code_h):
                            in_ipsec_pol = True
                            ipsec_pol_depth = hcl_brace_delta(code_h)
                            ipsec_pol_lines = [ln_h]
                            if ipsec_pol_depth <= 0:
                                _flush_ipsec_pol()
                        elif in_ipsec_pol:
                            ipsec_pol_lines.append(ln_h)
                            m_p2e = re.search(r'\bipsec_encryption\s*=\s*"([^"]+)"', code_h, re.IGNORECASE)
                            if m_p2e:
                                ipsec_p2_enc = m_p2e.group(1).strip().lower()
                            m_p2i = re.search(r'\bipsec_integrity\s*=\s*"([^"]+)"', code_h, re.IGNORECASE)
                            if m_p2i:
                                ipsec_p2_int = m_p2i.group(1).strip().lower()
                            m_p1e = re.search(r'\bike_encryption\s*=\s*"([^"]+)"', code_h, re.IGNORECASE)
                            if m_p1e:
                                ipsec_p1_enc = m_p1e.group(1).strip().lower()
                            ipsec_pol_depth += hcl_brace_delta(code_h)
                            if ipsec_pol_depth <= 0:
                                _flush_ipsec_pol()
                    if hcl_has_unquoted_open_brace(code_h):
                        cur_hcl_seen_open = True
                    cur_hcl_depth += hcl_brace_delta(code_h)
                    if cur_hcl_seen_open and cur_hcl_depth <= 0:
                        if in_ipsec_pol:
                            _flush_ipsec_pol()
                        if cur_hcl_res in _VAULT_PKI_RES_TYPES:
                            _flush_vault_pki()
                        if cur_hcl_res == "cloudflare_zone_setting":
                            _flush_cf_setting()
                        cur_hcl_res = ""
                        cur_hcl_seen_open = False
            if in_ipsec_pol:
                _flush_ipsec_pol()
            if vp_lines:
                _flush_vault_pki()
            if cf_lines:
                _flush_cf_setting()
        else:
            is_cloud_vpn_tf = False
        is_kong_file = (
            path.suffix.lower() in {".conf", ".cfg"}
            and (
                "kong" in pname_l
                or bool(
                    re.search(
                        r"\b(?:nginx_(?:http|proxy|admin)_ssl_|lua_ssl_protocols|lua_ssl_verify_depth|admin_ssl_cert|proxy_listen|pg_ssl_verify|pg_ssl_version)\b",
                        full_active_rw,
                    )
                )
            )
        )
        is_gitconfig_file = (
            path.suffix.lower() == ".gitconfig"
            or pname_l in {".gitconfig", "gitconfig"}
            or (
                path.suffix.lower() in {".conf", ".cfg", ".ini"}
                and (
                    bool(
                        re.search(
                            r"^\s*\[(?:commit|tag|gpg(?:\s+\"[^\"]+\")?|transfer|fetch|receive)\]\s*$",
                            full_active_rw,
                            re.IGNORECASE | re.MULTILINE,
                        )
                    )
                    or (
                        bool(re.search(r"^\s*\[http(?:\s+\"[^\"]+\")?\]\s*$", full_active_rw, re.IGNORECASE | re.MULTILINE))
                        and bool(re.search(r"\bsslverify\s*=", full_active_rw, re.IGNORECASE))
                    )
                )
            )
        )
        new_lines: List[str] = []
        applied_notes: List[str] = []
        cur_git_sec = ""
        for idx, line in enumerate(orig_lines):
            if is_gitconfig_file:
                g_code, _gc, _ge = _split_line_and_comment(line, is_properties=False, is_ovpn=True)
                m_gs = re.match(r"^\s*\[\s*([A-Za-z0-9_-]+)(?:\s+\"[^\"]*\")?\s*\]\s*$", g_code)
                if m_gs:
                    cur_git_sec = m_gs.group(1).lower()
            line_hcl_res = hcl_res_by_lineno.get(idx + 1, "")
            line_is_gcp_ssl = line_hcl_res in {"google_compute_ssl_policy", "google_compute_region_ssl_policy"}
            line_is_azure_tls = line_hcl_res.startswith("azurerm_")
            line_is_azure_vpn = line_hcl_res == "azurerm_virtual_network_gateway_connection"
            if (is_cloud_vpn_tf or path.suffix.lower() in {".tf", ".hcl"}) and (idx + 1) in hcl_skip_lines:
                new_lines.append(line)
                continue
            if (is_spire_conf or is_consul_hcl or is_consul_json) and (idx + 1) in spire_skip_lines:
                new_lines.append(line)
                continue
            rewritten, line_notes = _rewrite_config_line_safely(
                line,
                is_swanctl_file=is_swanctl,
                is_ssh_file=is_ssh,
                is_pg_file=is_pg,
                has_redis_tls_port=has_redis_tls_port,
                is_properties_file=is_props,
                is_mongo_file=is_mongo,
                is_mysql_file=is_mysql,
                has_rabbitmq_tls13=has_rabbitmq_tls13,
                has_rabbitmq_ssl_listener=has_rabbitmq_ssl_listener,
                is_go_file=is_go_file,
                is_rust_file=is_rust_file,
                c_code_spans=(c_spans_by_idx[idx] if c_spans_by_idx is not None else None),
                yaml_line_events=yaml_events_by_lineno.get(idx + 1),
                yaml_paths_with_tls13=yaml_paths_with_tls13,
                yaml_doc_kind=yaml_doc_kind_by_lineno.get(idx + 1, ""),
                yaml_doc_has_verify_images=yaml_doc_has_vi_by_lineno.get(idx + 1, False),
                is_ovpn_file=is_ovpn_file,
                is_cloud_vpn_tf=is_cloud_vpn_tf,
                is_gitconfig_file=is_gitconfig_file,
                git_section=cur_git_sec,
                is_gcp_ssl_tf=line_is_gcp_ssl,
                is_azure_tls_tf=line_is_azure_tls,
                is_kong_file=is_kong_file,
                is_sp1_rust_file=is_sp1_rust_file,
                is_rust_pattern_or_denylist=(idx in rust_pattern_lines),
                is_dockerfile_file=is_dockerfile_file,
                is_azure_vpn_tf=line_is_azure_vpn,
                az_vpn_sync_p2_gcm=((idx + 1) in az_vpn_sync_p2_gcm_lines),
                az_vpn_sync_p1_sha384=((idx + 1) in az_vpn_sync_p1_sha384_lines),
                cloud_vpn_res_type=line_hcl_res,
                is_yaml_file=(path.suffix.lower() in {".yml", ".yaml"}),
                yaml_doc_is_linkerd=yaml_doc_is_linkerd_by_lineno.get(idx + 1, False),
                yaml_doc_is_sigstore=yaml_doc_is_sigstore_by_lineno.get(idx + 1, False),
                is_gha_workflow_file=yaml_doc_is_gha_by_lineno.get(idx + 1, False),
                is_spire_conf=is_spire_conf,
                vault_pki_res_type=line_hcl_res,
                vault_pki_key_mode=vault_pki_key_mode_by_lineno.get(idx + 1, ""),
                is_custody_policy_file=is_custody_policy_file,
                is_json_file=is_json_file,
                is_otel_file=yaml_doc_is_otel_by_lineno.get(idx + 1, False),
                is_gov_b63_policy_file=is_gov_b63_policy_file,
                is_zk_b24_policy_file=is_zk_b24_policy_file,
                in_yaml_block_scalar=((idx + 1) in yaml_block_scalar_lines),
                cloudflare_res_type=line_hcl_res,
                cloudflare_setting_id=cf_setting_id_by_lineno.get(idx + 1, ""),
                yaml_doc_is_certmgr=yaml_doc_is_certmgr_by_lineno.get(idx + 1, False),
                yaml_doc_certmgr_alg=yaml_doc_certmgr_alg_by_lineno.get(idx + 1, ""),
                yaml_doc_is_gateway_api=yaml_doc_is_gateway_api_by_lineno.get(idx + 1, False),
                yaml_doc_is_etcd=yaml_doc_is_etcd_by_lineno.get(idx + 1, False),
                is_consul_hcl=is_consul_hcl,
                is_consul_json=is_consul_json,
                consul_ca_key_type=consul_ca_key_type,
                yaml_doc_is_cloudflared=yaml_doc_is_cloudflared_by_lineno.get(idx + 1, False),
                yaml_doc_is_calico=yaml_doc_is_calico_by_lineno.get(idx + 1, False),
                yaml_doc_is_nebula=yaml_doc_is_nebula_by_lineno.get(idx + 1, False),
                is_keycloak_json=is_keycloak_json,
                yaml_doc_is_dex=yaml_doc_is_dex_by_lineno.get(idx + 1, False),
                yaml_doc_is_argocd_cm=yaml_doc_is_argocd_cm_by_lineno.get(idx + 1, False),
                yaml_doc_is_flux=yaml_doc_is_flux_by_lineno.get(idx + 1, False),
                kms_res_type=line_hcl_res,
                is_b54_custody_policy_file=(
                    is_b54_custody_policy_file if is_json_file else yaml_doc_is_b54_by_lineno.get(idx + 1, False)
                ),
            )
            new_lines.append(rewritten)
            for n in line_notes:
                if n not in applied_notes:
                    applied_notes.append(n)

        if new_lines != orig_lines:
            rel_posix = rel.as_posix()
            diff_text = "".join(
                difflib.unified_diff(
                    orig_lines,
                    new_lines,
                    fromfile=f"a/{rel_posix}",
                    tofile=f"b/{rel_posix}",
                )
            )
            dry_run_diffs.append({
                "file": rel_posix,
                "changes_summary": applied_notes,
                "unified_diff": diff_text,
            })

    workstreams_out = []
    for k in ("B1", "B2", "B3", "B4", "B5"):
        item = workstream_hits[k]
        effective_ws_prio = "P0" if item["p0_findings"] > 0 else ("P1" if item["p1_findings"] > 0 else item["priority"])
        workstreams_out.append({
            "workstream": item["workstream"],
            "priority": effective_ws_prio,
            "domain": item["domain"],
            "findings": item["findings"],
            "p0_findings": item["p0_findings"],
            "p1_findings": item["p1_findings"],
            "status": "ACTION_REQUIRED" if item["findings"] > 0 else "CLEAN",
            "recommended_actions": sorted(item["actions"]),
        })

    std_matches_sorted = sorted(
        std_match_agg.values(),
        key=risk_precedence_key,
    )

    return {
        "plan": "SocrateAI-CryptoShield-Industry-Plan-B",
        "version": "1.3.0-planner-recommendations",
        "mode": "DRY_RUN_READ_ONLY",
        "target_dir": target_dir.name,
        "total_findings": sum(w["findings"] for w in workstreams_out),
        "p0_findings": sum(w["p0_findings"] for w in workstreams_out),
        "p1_findings": sum(w["p1_findings"] for w in workstreams_out),
        "workstreams": workstreams_out,
        "standard_algorithm_matches": std_matches_sorted,
        "strongswan_template_selection": strongswan_selection,
        "dry_run_patch_diffs_count": len(dry_run_diffs),
        "dry_run_patch_diffs": dry_run_diffs,
        "custody_migration_plan": custody_plan,
    }


# ---------------------------------------------------------------------------
# Read-Only Authorized Live TLS Endpoint & Chrome 164 CA Chain Auditor
# ---------------------------------------------------------------------------

_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$")


def _validate_host_and_connect(host: str, port: int) -> Tuple[str, bool]:
    """Validate host as IPv4, IPv6 (raw or bracketed), or RFC 1123 hostname. Returns `(connect_arg, is_ip)`."""
    if not isinstance(host, str) or not host or host.startswith("-"):
        raise ValueError(f"Invalid host identifier: {host!r}")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Port must be an integer in 1..65535, got {port!r}")

    bare = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
    if "%" in bare:
        raise ValueError(f"IPv6 scope/zone identifiers are not permitted: {host!r}")
    try:
        ip_obj = ipaddress.ip_address(bare)
        if ip_obj.version == 6:
            return f"[{ip_obj.compressed}]:{port}", True
        return f"{ip_obj.compressed}:{port}", True
    except ValueError:
        pass

    if not _HOSTNAME_RE.match(host):
        raise ValueError(f"Invalid RFC 1123 hostname or IP address: {host!r}")
    return f"{host}:{port}", False


def audit_live_tls_endpoint(
    host: str,
    port: int = 443,
    servername: Optional[str] = None,
    timeout_sec: float = 8.0,
) -> Dict[str, Any]:
    """Audit an explicitly authorized TLS endpoint's live handshake, TLS 1.2 rejection & X.509 chain.

    Hardened against certificate-DN spoofing (parses strictly after certificate chain & inside
    `SSL-Session:`), supports IPv4/IPv6/hostnames cleanly, and runs a negative `-tls1_2 -no_tls1_3`
    probe to verify true TLS 1.3 enforcement (NSA PP-26-4956 Action 2). Read-only inspection only.
    """
    connect_target, is_ip = _validate_host_and_connect(host, port)
    sni: Optional[str] = None
    if servername is not None:
        if not isinstance(servername, str) or not _HOSTNAME_RE.match(servername):
            raise ValueError(f"Invalid SNI servername: {servername!r}")
        sni = servername
    elif not is_ip:
        sni = host

    base_cmd = ["openssl", "s_client", "-connect", connect_target]
    if sni is not None:
        base_cmd.extend(["-servername", sni])

    # 1. Primary handshake & full presented X.509 certificate chain probe
    proc = subprocess.run(base_cmd + ["-showcerts"], input="", capture_output=True, text=True, timeout=timeout_sec)
    combined = proc.stdout + "\n" + proc.stderr

    pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", combined, flags=re.DOTALL)
    if not pems:
        raise RuntimeError(f"Failed to retrieve X.509 certificate chain from {connect_target}")

    # Parse ONLY after the last certificate block so attacker CN/OU DNs CANNOT spoof Protocol/Temp Key! (C2)
    last_cert_end = combined.rfind("-----END CERTIFICATE-----")
    post_certs = combined[last_cert_end + len("-----END CERTIFICATE-----") :]

    sess_idx = post_certs.rfind("SSL-Session:")
    session_block = post_certs[sess_idx:] if sess_idx != -1 else ""

    proto_m = re.search(r"(?m)^\s*Protocol\s*:\s*([^\s,\r\n]+)", session_block) or re.search(
        r"(?m)^New,\s*(TLSv[0-9.]+),\s*Cipher\s+is\s+([^\s,\r\n]+)", post_certs
    )
    cipher_m = re.search(r"(?m)^\s*Cipher\s*:\s*([^\s,\r\n]+)", session_block) or re.search(
        r"(?m)^New,\s*TLSv[0-9.]+,\s*Cipher\s+is\s+([^\s,\r\n]+)", post_certs
    )
    # OpenSSL < 3.5 prints "Server Temp Key:", OpenSSL >= 3.5 prints "Peer Temp Key:" and, for
    # TLS 1.3, may print "Negotiated TLS1.3 group:" instead. Accept all three line-anchored forms.
    kex_m = re.search(
        r"(?m)^(?:Server Temp Key|Peer Temp Key|Negotiated TLS1\.3 group):\s*([^\r\n]+)", post_certs
    )

    protocol = proto_m.group(1) if proto_m else "UNKNOWN"
    cipher = cipher_m.group(1) if cipher_m else "UNKNOWN"
    server_temp_key = kex_m.group(1).strip() if kex_m else "UNKNOWN"

    # 2. Negative probe: attempt legacy TLS 1.2-only handshake (`-tls1_2`) -> MUST be rejected (H3)
    tls12_proc = subprocess.run(
        base_cmd + ["-tls1_2"],
        input="",
        capture_output=True,
        text=True,
        timeout=timeout_sec,
    )
    t12_out = tls12_proc.stdout + "\n" + tls12_proc.stderr
    t12_sess_idx = t12_out.rfind("SSL-Session:")
    t12_sess = t12_out[t12_sess_idx:] if t12_sess_idx != -1 else ""
    t12_proto_m = re.search(r"(?m)^\s*Protocol\s*:\s*([^\s,\r\n]+)", t12_sess)
    t12_cipher_m = re.search(r"(?m)^\s*Cipher\s*:\s*([^\s,\r\n]+)", t12_sess)
    t12_sess_ok = bool(
        t12_proto_m
        and t12_proto_m.group(1) == "TLSv1.2"
        and t12_cipher_m
        and t12_cipher_m.group(1) not in ("0000", "(NONE)", "NONE")
    )
    tls12_accepted = bool(
        t12_sess_ok
        or re.search(r"(?m)^New,\s*TLSv1\.2,\s*Cipher\s+is\s+(?!\(NONE\))\S+", t12_out)
    )
    tls12_rejected = not tls12_accepted

    with tempfile.TemporaryDirectory(prefix="socrate_live_tls_") as td:
        chain_file = Path(td) / "presented_chain.pem"
        chain_file.write_text("\n".join(pems) + "\n", encoding="utf-8")
        pem_audit = audit_pem_chain(chain_file)

    tls13_negotiated = protocol == "TLSv1.3"
    tls13_enforced = tls13_negotiated and tls12_rejected
    kex_upper = server_temp_key.upper()
    kex_p384_or_hybrid = any(tok in kex_upper for tok in ("SECP384R1", "P-384", "SECP521R1", "P-521", "MLKEM"))

    return {
        "epistemic_tag": "OFFICIAL_POLICY",
        "target": connect_target,
        "sni": sni,
        "negotiated_protocol": protocol,
        "negotiated_cipher": cipher,
        "server_temp_key": server_temp_key,
        "tls13_negotiated": tls13_negotiated,
        "tls12_rejected": tls12_rejected,
        "tls13_enforced": tls13_enforced,
        "kex_pp26_4956_compliant": kex_p384_or_hybrid,
        "presented_certs_count": len(pems),
        "chrome_164_mar2027_compliant": bool(pem_audit["chrome_164_mar2027_compliant"]),
        "nsa_pp26_4956_interim_compliant": bool(
            pem_audit["nsa_pp26_4956_interim_compliant"] and tls13_enforced and kex_p384_or_hybrid
        ),
        "pem_audit": pem_audit,
    }
