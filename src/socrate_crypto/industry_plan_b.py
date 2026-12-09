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
from typing import Any, Dict, List, Optional, Tuple

from .bn254_migration import audit_bn254_directory
from .secp256k1_custody import audit_secp256k1_custody_manifest
from .standard_matcher import (
    match_standard_algorithm,
    match_worst_case_standards,
    risk_precedence_key,
)
from .tls_pki_auditor import audit_config_directory, audit_pem_chain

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

HAPROXY_P384_TLS13_CFG = """# Plan B [P0.1] — HAProxy 3.x TLS 1.3 + RFC 10024 Hybrid Key Exchange (compatible profile)
# Key exchange: X25519MLKEM768 is offered FIRST; X25519/secp384r1/prime256v1 stay as fallbacks.
# Version gate: X25519MLKEM768 needs HAProxy linked against OpenSSL >= 3.5 (check `haproxy -vv | grep -i openssl`);
# validate with `haproxy -c -f /etc/haproxy/haproxy.cfg` (unknown group names fail the check).
# TLS 1.2 stays enabled with forward-secret AEAD suites only (ECDHE + AES-GCM / ChaCha20-Poly1305).
# Strict TLS 1.3-only variant: `ssl-min-ver TLSv1.3`, once client telemetry shows no TLS 1.2 handshakes.
global
    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets
    ssl-default-bind-ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
    ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
    ssl-default-bind-curves X25519MLKEM768:X25519:secp384r1:prime256v1
    ssl-default-server-options ssl-min-ver TLSv1.2 no-tls-tickets
    ssl-default-server-ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
    ssl-default-server-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
    ssl-default-server-curves X25519MLKEM768:X25519:secp384r1:prime256v1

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
'''

JWT_ES384_HS384_GUARD_MJS = """// Plan B [P1.2] — Zero-Dependency Fail-Closed JWT Policy & HMAC Guard (Node.js 20+ ESM)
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

function validateStructureAndClaims(token, allowedAlgs, expectedIss, expectedAud, nowSec) {
  if (typeof token !== "string") throw new Error("Token must be a string");
  if (typeof expectedIss !== "string" || !expectedIss.trim()) throw new Error("expectedIss must be a non-empty string");
  if (typeof expectedAud !== "string" || !expectedAud.trim()) throw new Error("expectedAud must be a non-empty string");

  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => !p)) throw new Error("Malformed compact JWS token");

  const header = JSON.parse(b64urlDecodeStrict(parts[0]).toString("utf8"));
  const claims = JSON.parse(b64urlDecodeStrict(parts[1]).toString("utf8"));
  const sigBytes = b64urlDecodeStrict(parts[2]);
  if (!isPlainObject(header) || !isPlainObject(claims)) {
    throw new Error("JWT header and claims must be plain JSON objects");
  }
  if (typeof header.alg !== "string" || !allowedAlgs.has(header.alg)) {
    throw new Error(`Disallowed JWT alg '${header.alg}'; required one of ${[...allowedAlgs].join(",")}`);
  }
  if ("crit" in header) throw new Error("Unsupported crit header rejected fail-closed");

  const now = nowSec ?? Math.floor(Date.now() / 1000);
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
  echo "  2) ssh-keygen -t ecdsa -b 384 -f /etc/ssh/ssh_host_ecdsa_key -N ''"
  echo "  3) step ssh certificate --host --kty EC --crv P-384 --not-after 720h host.internal /etc/ssh/ssh_host_ecdsa_key.pub"
  echo "  4) step ssh certificate --kty EC --crv P-384 --not-after 8h alice@example.com id_ecdsa_p384"
  echo "  5) Configure /etc/ssh/sshd_config:"
  echo "       HostKey /etc/ssh/ssh_host_ecdsa_key"
  echo "       HostCertificate /etc/ssh/ssh_host_ecdsa_key-cert.pub"
  echo "       TrustedUserCAKeys /etc/ssh/ssh_user_key.pub"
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

# ---------------------------------------------------------------------------
# Industry Patch Kit Generator (`patches/industry_plan_b/`)
# ---------------------------------------------------------------------------

def generate_industry_plan_b_kit(out_dir: Path) -> Dict[str, Any]:
    """Write all general-industry Plan B (Workstreams B1–B5) drop-in templates to `out_dir`."""
    files_map: Dict[str, str] = {
        "b1_webpki_proxies/Caddyfile.p384_tls13": CADDY_P384_TLS13_CADDYFILE,
        "b1_webpki_proxies/haproxy_p384_tls13.cfg": HAPROXY_P384_TLS13_CFG,
        "b1_webpki_proxies/envoy_p384_tls13.yaml": ENVOY_P384_TLS13_YAML,
        "b1_webpki_proxies/apache_p384_tls13.conf": APACHE_P384_TLS13_CONF,
        "b1_webpki_proxies/k8s_ingress_p384_tls13.yaml": K8S_INGRESS_P384_TLS13_YAML,
        "b1_webpki_proxies/traefik_p384_tls13.yaml": TRAEFIK_P384_TLS13_YAML,
        "b1_webpki_proxies/aws_alb_tls13_pq_policy.tf": AWS_ALB_TLS13_PQ_POLICY_TF,
        "b1_webpki_proxies/aws_cloudfront_tls13_policy.tf": AWS_CLOUDFRONT_TLS13_POLICY_TF,
        "b1_webpki_proxies/openssl35_rfc10024_hybrid.cnf": OPENSSL35_RFC10024_HYBRID_CNF,
        "b2_bn254_zk/gnark_bls12_381_migration.go": GNARK_BLS12_381_MIGRATION_GO,
        "b2_bn254_zk/StarkBridgeSettlementAdapter.sol": STARK_VERIFIER_BRIDGE_ADAPTER_SOL,
        "b2_bn254_zk/circom_to_bls12_381_or_stark.sh": CIRCOM_TO_BLS12_381_OR_STARK_SH,
        "b3_vpn_ipsec/libreswan_rfc8784_ppk.conf": LIBRESWAN_RFC8784_PPK_CONF,
        "b3_vpn_ipsec/wireguard_psk_rotator.sh": WIREGUARD_PSK_ROTATOR_SH,
        "b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py": JWT_ES384_HS384_GUARD_PY,
        "b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.mjs": JWT_ES384_HS384_GUARD_MJS,
        "b4_ssh_jwt_supplychain/step_ssh_p384_ca.sh": STEP_SSH_P384_CA_SH,
        "b4_ssh_jwt_supplychain/cosign_dual_sign_workflow.yml": COSIGN_DUAL_SIGN_WORKFLOW_YML,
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
        "kit_version": "1.6.0-planner-recommendations",
        "scope": "Plan B General Industry Quick-Win Non-PQC & Hybrid Protection Suite (Workstreams B1-B5)",
        "epistemic_basis": "OFFICIAL_POLICY (Chrome 164 Mar 15 2027, NSA PP-26-4956, NIST IR 8547, RFC 8784, RFC 10024, EIP-2537)",
        "workstreams": {
            "B1_P0_WebPKI_Proxies": [
                "Caddy", "HAProxy", "Envoy", "Apache HTTPD",
                "Kubernetes ingress-nginx ConfigMap + cert-manager",
                "Traefik v3", "AWS ALB Terraform TLS 1.3 + ACM P-384",
                "AWS CloudFront Terraform TLSv1.3_2025 + ACM P-384",
                "OpenSSL 3.5+ RFC 10024 PQ/T Hybrid System Config",
            ],
            "B2_P0_BN254_ZK": [
                "gnark BLS12-381 EIP-2537",
                "Hash-Based STARK Settlement Adapter",
                "Circom/snarkjs/Arkworks -> BLS12-381 / STARK Dry-Run Exit Helper",
            ],
            "B3_P1_VPN_IPsec": ["Libreswan RFC 8784 PPK (permit, then insist)", "WireGuard Coordinated PSK Rotator"],
            "B4_P1_SSH_JWT_SupplyChain": ["Python staged ES384/PS384/ML-DSA + single-verifier HS384 Guard", "Node.js staged ES384/PS384/ML-DSA + single-verifier HS384 Guard", "step-ssh SSH CA (P-384 or RSA-4096)", "Cosign Fail-Closed Dual-Sign Workflow"],
            "B5_P1_secp256k1_Custody": ["Offline Custody Sweep & Safe/EIP-7702 Planner (CLI industry-plan)"],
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
# IKE/IPsec proposal directives (Libreswan `ike=`/`esp=`, strongSwan swanctl `proposals`/`esp_proposals`/`ah_proposals`).
# Anchored at line start or right after `{`/`;`, so nested swanctl blocks (`children { net { esp_proposals = ... } }`)
# are rewritten exactly like top-level `proposals`, while prose such as `description: esp = ...` is not.
_IKE_PROPOSAL_RE = re.compile(
    r"((?:^|[{;])\s*(?:ike|esp|proposals|esp_proposals|ah_proposals)\s*[=:]\s*)([^\s{}#]+)",
    re.IGNORECASE,
)
# MODP <= 2048 (incl. RFC 5114 groups 22-24 as strongSwan names them) and Libreswan dhN aliases.
_IKE_WEAK_MODP_RE = re.compile(r"\bmodp(?:768|1024|1536|2048)(?:s160|s224|s256)?\b", re.IGNORECASE)
_IKE_WEAK_DH_ALIAS_RE = re.compile(r"(?<![A-Za-z0-9])dh(?:1|2|5|14|22|23|24)(?![0-9A-Za-z])", re.IGNORECASE)
_TLS_FFDHE2048_RE = re.compile(r"\bffdhe2048\b", re.IGNORECASE)
_SSH_KEX_DIRECTIVE_RE = re.compile(r"^(\s*KexAlgorithms\s+)(.+)$", re.IGNORECASE)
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
    r"^(\s*(?:HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms)\s+)(.+)$",
    re.IGNORECASE,
)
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

# Complete 100% coverage of CONFIG_AUDIT_RULES (tls_pki_auditor) + BN254 rules (bn254_migration)
_RULE_TO_WORKSTREAM: Dict[str, Tuple[str, str, str]] = {
    # B1 [P0] WebPKI / TLS / Curves / Forbidden Symmetric
    "chrome164-p256-ca-distrust": ("B1", "P0", "Re-chain CA/intermediate before Mar 15, 2027: RSA-3072/4096 as the non-ECC WebPKI hedge, P-384 (e.g. Let's Encrypt E-series) only where CNSA 1.0 compliance requires it; internal CAs: ML-DSA/SLH-DSA"),
    "tls-legacy-protocol": ("B1", "P0", "Remove TLS <= 1.1; enable TLS 1.3 with X25519MLKEM768 first using a B1 proxy/CDN template (nginx/Caddy/HAProxy/Envoy/Apache/K8s/Traefik/AWS ALB/CloudFront/OpenSSL 3.5+); keep TLS 1.2 forward-secret AEAD until client telemetry allows TLS 1.3-only"),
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
    "bn254-zk-toolchain-default": ("B2", "P0", "Recompile snarkjs/Circom/ZoKrates circuit onto --prime bls12381 (EIP-2537) or hash-based STARK/FRI"),
    "bn254-hardcoded-field-prime": ("B2", "P0", "Eliminate hardcoded BN254 field modulus; recompile onto BLS12-381 or hash-based STARK"),
    # B3 [P1] VPN / IKE / DH
    "crypto-deprecated-dh-ike": ("B3", "P1", "Strip IKE groups 22-24 & MODP<=2048/ffdhe2048 (MODP-3072+ fallback, not ECP-384); add RFC 9370 ML-KEM + RFC 8784 PPK (permit, then insist) / WireGuard PSK; SSH: ssh-rsa -> rsa-sha2-512,rsa-sha2-256"),
    # B4 [P1] SSH / JWT / Hash / Keys
    "crypto-weak-hash": ("B4", "P1", "Upgrade MD5/SHA-1 to SHA-384/SHA-512 (CNSA 2.0)"),
    "sec-hardcoded-private-key": ("B4", "P1", "Revoke exposed key immediately; move signing to KMS/HSM/step-ca/Cosign"),
    # B5 [P1] secp256k1 Custody
    "ecc-secp256k1-standalone": ("B5", "P1", "Audit on-chain key exposure & adopt hash-hidden P2WPKH/unspent EOAs + CommitRevealCustodyVault"),
}


def _split_line_and_comment(raw_line: str) -> Tuple[str, str, str]:
    """Split a line into `(code_part, comment_part, eol)` preserving inline `#` or HCL `//` comments outside quotes and CRLF/LF."""
    if raw_line.endswith("\r\n"):
        body, eol = raw_line[:-2], "\r\n"
    elif raw_line.endswith("\n"):
        body, eol = raw_line[:-1], "\n"
    else:
        body, eol = raw_line, ""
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
            if ch == "#":
                return body[:i], body[i:], eol
            if ch == "/" and i + 1 < len(body) and body[i + 1] == "/" and (i == 0 or body[i - 1] != ":"):
                return body[:i], body[i:], eol
            if ch == "/" and i + 1 < len(body) and body[i + 1] == "*":
                end_idx = body.find("*/", i + 2)
                if end_idx != -1 and not body[end_idx + 2 :].strip():
                    return body[:i], body[i:], eol
    return body, "", eol


def _rewrite_config_line_safely(raw_line: str) -> Tuple[str, List[str]]:
    """Apply conservative, directive-anchored Plan B rewrites preserving comments, CRLF, and unrelated flags."""
    code, comment, eol = _split_line_and_comment(raw_line)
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
        val2 = _IKE_WEAK_MODP_RE.sub("modp3072", val)
        val2 = _IKE_WEAK_DH_ALIAS_RE.sub("dh15", val2)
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
            if missing:
                updated = f"{m.group(1)}{prefix_op}{','.join(missing + tokens)}"
                notes.append(
                    "Prepend hybrid PQ KEX " + ",".join(missing) + " to KexAlgorithms, keeping existing entries as "
                    "fallbacks (mlkem768x25519-sha256 needs OpenSSH >= 9.9: check `ssh -Q kex`, then `sshd -t`)"
                )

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

    # 9. Terraform AWS CloudFront minimum_protocol_version: SSLv3/TLSv1..TLSv1.2_2021 -> TLSv1.3_2025
    m = _AWS_CLOUDFRONT_MIN_PROTO_RE.match(updated)
    if m:
        updated = f"{m.group(1)}{m.group(2)}TLSv1.3_2025{m.group(4)}"
        notes.append("Upgrade AWS CloudFront minimum_protocol_version to TLSv1.3_2025 (NSA PP-26-4956 Action 2)")

    return f"{updated}{trail_ws}{comment}{eol}", notes


_RULE_TO_STANDARD_FALLBACK: Dict[str, str] = {
    "chrome164-p256-ca-distrust": "p-256",
    "tls-legacy-protocol": "tlsv1.2",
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
    "bn254-hardcoded-field-prime": "bn254",
    "crypto-deprecated-dh-ike": "modp2048",
    "crypto-weak-hash": "sha-1",
    "sec-hardcoded-private-key": "compromised-private-key",
    "ecc-secp256k1-standalone": "secp256k1",
}


def _match_finding_to_standard(finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Resolve a scanner finding to its worst-case Plan B standard algorithm (never first-match-wins)."""
    rid = str(finding.get("rule_id", "") or "")
    if rid == "sec-hardcoded-private-key":
        return match_standard_algorithm("compromised-private-key")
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


def generate_industry_remediation_plan(
    target_dir: Path,
    custody_manifest: Optional[Path] = None,
) -> Dict[str, Any]:
    """Scan any repository and produce a prioritized Plan B (B1–B5) remediation plan + safe dry-run diffs.

    Strictly READ-ONLY: never modifies files in `target_dir`.
    """
    if not target_dir.exists() or not target_dir.is_dir():
        raise ValueError(f"target_dir does not exist or is not a directory: {target_dir}")

    cfg_rep = audit_config_directory(target_dir)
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
        if not custody_manifest.is_file():
            raise ValueError(f"custody_manifest not found: {custody_manifest}")
        raw_cust = json.loads(custody_manifest.read_text(encoding="utf-8"))
        cust_rep = audit_secp256k1_custody_manifest(raw_cust)
        exposed = [a for a in cust_rep.get("accounts", []) if a.get("pubkey_exposed_on_chain")]
        workstream_hits["B5"]["findings"] += len(exposed)
        workstream_hits["B5"]["p1_findings"] += len(exposed)
        if exposed:
            workstream_hits["B5"]["actions"].add(
                "Day-1 sweep of exposed P2PK/P2TR/reused accounts to fresh hash-hidden P2WPKH/EOAs + CommitRevealCustodyVault"
            )
            for _ in exposed:
                _record_std_match(match_standard_algorithm("secp256k1"), "secp256k1-exposed-pubkey")
        custody_plan = {
            "accounts_total": len(cust_rep.get("accounts", [])),
            "exposed_accounts": len(exposed),
            "exposed_usd": cust_rep.get("total_exposed_usd", 0.0),
            "immediate_sweep_queue": [
                {
                    "chain": a.get("chain"),
                    "address": a.get("address"),
                    "type": a.get("script_or_account_type"),
                    "balance_usd": a.get("balance_usd"),
                    "risk_level": a.get("risk_level"),
                }
                for a in exposed
            ],
        }

    # Generate safe dry-run unified diffs on scannable config files (never mutating disk!)
    ignore_dirs = {".git", ".venv", "__pycache__", "node_modules", "target", ".pytest_cache"}
    config_exts = {".conf", ".cfg", ".cnf", ".ini", ".yaml", ".yml", ".toml", ".tf", ".caddyfile", ".nginx"}
    config_names = {"caddyfile", "sshd_config", "ssh_config"}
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
        if path.suffix.lower() not in config_exts and path.name.lower() not in config_names:
            continue
        try:
            orig_lines = path.read_text(encoding="utf-8", errors="ignore").splitlines(keepends=True)
        except OSError:
            continue

        new_lines: List[str] = []
        applied_notes: List[str] = []
        for line in orig_lines:
            rewritten, line_notes = _rewrite_config_line_safely(line)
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
