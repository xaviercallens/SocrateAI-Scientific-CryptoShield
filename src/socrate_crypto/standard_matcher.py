"""Standard Cryptographic Algorithm Matcher & Plan B Migration Matrix (`v1.2.0`).

Provides deterministic, collision-free, fail-closed matching from standard cryptographic
identifiers (algorithm names, ASN.1 OIDs, IANA TLS NamedGroups/cipher suites, IKEv2 DH
groups, JWS `alg`, OpenSSH tokens, and native CycloneDX 1.6 CBOM assets) to:
  1. Exact **Plan B Workstream (`B1`–`B5` or `COMPLIANT`) & Priority (`P0`/`P1`/`INTERIM_OK`/`COMPLIANT_PQC`)**
  2. Exact **Plan B Quick-Win Non-PQC / Symmetric Interim Match** (deployable in hours–days)
  3. Exact **Long-Term Standardized PQC / Hybrid Target** (`FIPS 203/204/205`, `RFC 10024`, `SP 800-208`, STARK)
  4. Exact **Drop-In Patch Artifacts** inside `patches/wave1/`, `patches/wave2/`, `patches/wave3/`,
     and `patches/industry_plan_b/`.

Security invariants enforced fail-closed:
  - Composite tokens/fields NEVER use first-match-wins: all matched standards are collected
    and resolved by worst-case risk precedence (`P0` > `P1` > `INTERIM_OK` > `COMPLIANT_PQC`).
  - Compromised/deactivated `related-crypto-material` (e.g., hardcoded private keys) ALWAYS
    fails closed as `B4`/`P0`/`FORBIDDEN` without tokenizing filepath fragments.
  - Strict CycloneDX 1.6 schema checks reject malformed or empty CBOMs fail-closed.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

VALID_WORKSTREAMS = frozenset({"B1", "B2", "B3", "B4", "B5", "COMPLIANT"})
MAX_QUERY_LENGTH = 256

_PRIORITY_RANK: Dict[str, int] = {
    "P0": 0,
    "P1": 1,
    "INTERIM_OK": 2,
    "COMPLIANT_PQC": 3,
}

_STATUS_RANK: Dict[str, int] = {
    "FORBIDDEN": 0,
    "DEPRECATED_DEADLINE": 1,
    "AT_RISK_HNDL": 2,
    "INTERIM_OK": 3,
    "COMMERCIAL_PQC_COMPLIANT": 4,
    "CNSA_2_0_COMPLIANT": 5,
}


@dataclass(frozen=True)
class StandardAlgorithmMatch:
    """Authoritative standard cryptographic algorithm profile & Plan B migration match."""

    canonical_name: str
    category: str  # WebPKI/TLS | Pairing/ZK | VPN/IKE | SSH/JWT/Signing | Custody | Symmetric/Hash | PQC/Hybrid
    aliases: Tuple[str, ...]
    standard_ids: Dict[str, str]
    epistemic_tag: str  # OFFICIAL_POLICY | PEER_REVIEWED
    plan_b_workstream: str  # B1 | B2 | B3 | B4 | B5 | COMPLIANT
    priority: str  # P0 | P1 | INTERIM_OK | COMPLIANT_PQC
    current_status: str  # FORBIDDEN | DEPRECATED_DEADLINE | AT_RISK_HNDL | INTERIM_OK | COMMERCIAL_PQC_COMPLIANT | CNSA_2_0_COMPLIANT
    classical_security_bits: float
    quantum_resistant_or_hndl_safe: bool
    plan_b_quick_match: str
    long_term_pqc_target: str
    patch_kit_artifacts: Tuple[str, ...]
    rationale: str


STANDARD_ALGORITHM_CATALOG: Tuple[StandardAlgorithmMatch, ...] = (
    # ------------------------------------------------------------------
    # B1 [P0/P1] WebPKI / TLS / Legacy ECC, RSA & Symmetric Ciphers
    # ------------------------------------------------------------------
    StandardAlgorithmMatch(
        canonical_name="RSA-1024-3DES-RC4-LEGACY",
        category="WebPKI/TLS",
        aliases=(
            "rsa-512", "rsa512", "rsa-1024", "rsa1024", "rsa-1536", "rsa1536",
            "dsa-1024", "dsa1024",
            "3des", "3des_ede_cbc", "des-ede3", "des-ede3-cbc", "des-cbc3-sha", "triple-des", "triple_des",
            "tls_rsa_with_3des_ede_cbc_sha",
            "rc4", "rc4-128", "rc4-sha", "rc4-md5", "arc4", "tls_rsa_with_rc4_128_sha",
        ),
        standard_ids={
            "standards": "NIST SP 800-131A Rev 2 Disallowed; RFC 7465 (Prohibiting RC4); SWEET32 (3DES)",
            "policy": "NSA PP-26-4956 Action 2 / NIST Disallowed",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B1",
        priority="P0",
        current_status="FORBIDDEN",
        classical_security_bits=80.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Remove immediately -> AES-256-GCM + NIST-P384 / RSA-3072+ on TLS 1.3",
        long_term_pqc_target="AES-256-GCM + ML-KEM-1024 (FIPS 203) + ML-DSA-87 (FIPS 204)",
        patch_kit_artifacts=(
            "patches/industry_plan_b/b1_webpki_proxies/haproxy_p384_tls13.cfg",
            "patches/industry_plan_b/b1_webpki_proxies/apache_p384_tls13.conf",
            "patches/industry_plan_b/b1_webpki_proxies/openssl35_rfc10024_hybrid.cnf",
        ),
        rationale="Disallowed 80-bit/64-bit-block legacy cryptography exposed to practical factorization, SWEET32, and RC4 bias attacks.",
    ),
    StandardAlgorithmMatch(
        canonical_name="LEGACY-ECC-SUB256",
        category="WebPKI/TLS",
        aliases=(
            "p-192", "p192", "secp192r1", "prime192v1", "prime239v1",
            "p-224", "p224", "secp224r1",
            "k-233", "k233", "sect233k1", "b-233", "b233", "sect233r1",
            "0x0013", "0x0015", "group25", "dh25", "group26", "dh26",
            "1.2.840.10045.3.1.1", "1.3.132.0.33", "1.3.132.0.26", "1.3.132.0.27",
        ),
        standard_ids={
            "tls_groups": "0x0013 (P-192), 0x0015 (P-224)",
            "ike_dh_groups": "25 (ECP-192), 26 (ECP-224)",
            "policy": "NIST SP 800-186 Deprecated; NSA PP-26-4956 Action 2 Forbidden",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B1",
        priority="P0",
        current_status="FORBIDDEN",
        classical_security_bits=95.8,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Remove immediately -> NIST-P384 (secp384r1) + TLS 1.3 + runux-crypto-fw edge drop",
        long_term_pqc_target="ML-KEM-1024 (FIPS 203) + ML-DSA-87 (FIPS 204)",
        patch_kit_artifacts=(
            "patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs",
            "patches/wave1/p0_webpki_tls/nginx_p384_tls13.conf",
        ),
        rationale="Sub-128-bit classical security (<2^112) and Weil-descent exposure on binary K-233/B-233 curves; forbidden by NIST SP 800-186 & NSA PP-26-4956.",
    ),
    StandardAlgorithmMatch(
        canonical_name="TLS-LEGACY-1.0-1.2",
        category="WebPKI/TLS",
        aliases=(
            "tlsv1.0", "tlsv1.1", "tlsv1.2", "tls1.0", "tls1.1", "tls1.2",
            "tls-1.0", "tls-1.1", "tls-1.2", "sslv3",
            "tlsv1_2016", "tlsv1.1_2016", "tlsv1.2_2018", "tlsv1.2_2019", "tlsv1.2_2021", "tlsv1.2_2025",
            "0x0300", "0x0301", "0x0302", "0x0303",
            "tls_ecdhe_rsa_with_aes_256_gcm_sha384", "0xc030",
            "tls_ecdhe_ecdsa_with_aes_256_gcm_sha384", "0xc02c",
            "tls_ecdhe_rsa_with_aes_128_gcm_sha256", "0xc02f",
            "tls_ecdhe_ecdsa_with_aes_128_gcm_sha256", "0xc02b",
            "ssl=off", "pg-password-encryption-md5", "pg-hba-cleartext-host",
            "pg-hba-weak-auth", "pg-empty-min-tls-protocol",
            "tls-auth-clients=no", "redis-cleartext-port-with-tls",
            "redis-implicit-cleartext-port", "redis-empty-tls-protocols",
            "redis-tls-repl-or-cluster-off", "kafka-empty-hostname-verification",
            "kafka-plaintext-interbroker", "kafka-plaintext-listener",
            "kafka-plaintext-protocol-map", "kafka-client-auth-none",
            "php-curl-verify-disabled", "php-pdo-verify-disabled",
            "php-stream-verify-disabled", "php-tls-legacy-version",
            "mysql-cleartext-transport", "mongodb-tls-not-required",
            "mongodb-legacy-tls-enabled", "mongodb-tls-verify-bypass",
            "mongodb-uri-tls-bypass", "rabbitmq-tls-verify-none",
            "rabbitmq-mtls-disabled", "rabbitmq-cleartext-listener",
            "rabbitmq-implicit-cleartext-listener",
            "nodejs-tls-reject-unauthorized-false", "nodejs-tls-legacy-method",
            "python-ssl-verify-disabled", "python-tls-legacy-version",
            "go-tls-insecure-skip-verify", "go-tls-legacy-version",
            "rust-tls-danger-accept-invalid", "rust-rustls-dangerous-verifier", "rust-tls-legacy-version",
            "java-tls-hostname-verify-disabled", "java-sslcontext-legacy-protocol",
            "spring-boot-ssl-disabled", "spring-boot-tls-legacy-protocol",
            "elasticsearch-security-disabled", "elasticsearch-tls-disabled",
            "elasticsearch-tls-verify-none", "elasticsearch-tls-legacy-protocol",
            "postfix-tls-disabled", "postfix-tls-legacy-protocol", "postfix-tls-weak-ciphers",
            "gcp-ssl-policy-legacy-tls", "gcp-ssl-policy-weak-profile",
            "azure-tls-policy-legacy", "kong-tls-legacy-protocol",
            "kong-tls-session-tickets-on", "kong-tls-verify-disabled",
            "dotnet-tls-verify-disabled", "dotnet-tls-revocation-disabled",
            "dotnet-tls-legacy-protocol", "cloud-gateway-or-dotnet-tls-weak",
            "edge-certmgr-gateway-etcd-weak",
            "cloudflare-ssl-not-strict", "cloudflare-tls-legacy-version", "cloudflare-tls13-or-https-disabled",
            "gateway-api-tls-legacy-version", "gateway-api-insecure-skip-verify",
            "etcd-client-cert-auth-disabled", "etcd-auto-tls-enabled",
            "etcd-tls-legacy-min-version", "etcd-cleartext-http-listener",
            "certmgr-issuer-skip-tls-verify", "certmgr-issuer-cleartext-http", "certmgr-no-key-rotation",
        ),
        standard_ids={
            "rfc": "RFC 5246 (TLS 1.2) / RFC 8996 (Deprecating TLS 1.0/1.1)",
            "tls_ciphers": "0xC02B, 0xC02C, 0xC02F, 0xC030 (TLS 1.2 ECDHE suites)",
            "policy": "NSA PP-26-4956 Action 2 (Disable TLS < 1.3)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B1",
        priority="P0",
        current_status="FORBIDDEN",
        classical_security_bits=112.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="TLS 1.3 (RFC 8446, 0x0304) with TLS_AES_256_GCM_SHA384 + secp384r1",
        long_term_pqc_target="TLS 1.3 + RFC 10024 PQ/T Hybrid (X25519MLKEM768 / SecP384r1MLKEM1024)",
        patch_kit_artifacts=(
            "patches/industry_plan_b/b1_webpki_proxies/haproxy_p384_tls13.cfg",
            "patches/industry_plan_b/b1_webpki_proxies/k8s_ingress_p384_tls13.yaml",
            "patches/industry_plan_b/b1_webpki_proxies/traefik_p384_tls13.yaml",
            "patches/industry_plan_b/b1_webpki_proxies/aws_alb_tls13_pq_policy.tf",
            "patches/industry_plan_b/b1_webpki_proxies/aws_cloudfront_tls13_policy.tf",
            "patches/industry_plan_b/b1_webpki_proxies/gcp_cloud_lb_tls13_policy.tf",
            "patches/industry_plan_b/b1_webpki_proxies/azure_app_gateway_tls13_policy.tf",
            "patches/industry_plan_b/b1_webpki_proxies/kong_gateway_tls13_p384.conf",
            "patches/industry_plan_b/b1_webpki_proxies/dotnet_kestrel_tls13_p384.cs",
            "patches/industry_plan_b/b1_webpki_proxies/openssl35_rfc10024_hybrid.cnf",
            "patches/industry_plan_b/b1_webpki_proxies/postgresql_p384_tls13.conf",
            "patches/industry_plan_b/b1_webpki_proxies/redis_valkey_p384_tls13.conf",
            "patches/industry_plan_b/b1_webpki_proxies/kafka_broker_p384_tls13.properties",
            "patches/industry_plan_b/b1_webpki_proxies/php_tls13_p384_hardened.php",
            "patches/industry_plan_b/b1_webpki_proxies/mysql_mariadb_p384_tls13.cnf",
            "patches/industry_plan_b/b1_webpki_proxies/mongodb_p384_tls13.yaml",
            "patches/industry_plan_b/b1_webpki_proxies/rabbitmq_p384_tls13.conf",
            "patches/industry_plan_b/b1_webpki_proxies/nodejs_tls13_p384_server.mjs",
            "patches/industry_plan_b/b1_webpki_proxies/gunicorn_uvicorn_tls13_p384.py",
            "patches/industry_plan_b/b1_webpki_proxies/spring_boot_tomcat_tls13_p384.yml",
            "patches/industry_plan_b/b1_webpki_proxies/go_tls13_p384_hybrid_server.go",
            "patches/industry_plan_b/b1_webpki_proxies/rustls_pqc_p384_server.rs",
            "patches/industry_plan_b/b1_webpki_proxies/elasticsearch_opensearch_tls13_p384.yml",
            "patches/industry_plan_b/b1_webpki_proxies/postfix_smtp_tls13_p384.cf",
            "patches/industry_plan_b/b1_webpki_proxies/cloudflare_edge_tls13_policy.tf",
            "patches/industry_plan_b/b1_webpki_proxies/k8s_cert_manager_p384_issuer.yaml",
            "patches/industry_plan_b/b1_webpki_proxies/k8s_gateway_api_tls13_policy.yaml",
            "patches/industry_plan_b/b1_webpki_proxies/etcd_tls13_p384_cluster.yaml",
            "patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs",
        ),
        rationale="TLS <= 1.2 blocks RFC 10024 PQ/T hybrid key agreement and exposes legacy cipher-suite downgrade surfaces.",
    ),
    StandardAlgorithmMatch(
        canonical_name="NIST-P256",
        category="WebPKI/TLS",
        aliases=(
            "p-256", "p256", "secp256r1", "prime256v1", "nistp256",
            "1.2.840.10045.3.1.7", "0x0017", "ike-group-19", "group19", "dh19", "ecp256",
            "ecdsa-p256", "ecdsa-with-sha256", "1.2.840.10045.4.3.2",
            "certmgr-weak-key-params",
        ),
        standard_ids={
            "oid": "1.2.840.10045.3.1.7",
            "tls_group": "0x0017 (secp256r1)",
            "ike_dh_group": "19 (ECP-256)",
            "policy": "Chrome 164 CA Distrust (Mar 15, 2027); NSA PP-26-4956 Action 3/6",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B1",
        priority="P0",
        current_status="DEPRECATED_DEADLINE",
        classical_security_bits=127.8,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="NIST-P384 (secp384r1 / ecdsa-with-SHA384) + TLS 1.3 (Let's Encrypt E5/E6 -> ISRG Root X2/X1)",
        long_term_pqc_target="RFC 10024 X25519MLKEM768 (0x11EC) / SecP384r1MLKEM1024 (0x11ED) + ML-DSA-87 (FIPS 204)",
        patch_kit_artifacts=(
            "patches/wave1/p0_webpki_tls/nginx_p384_tls13.conf",
            "patches/industry_plan_b/b1_webpki_proxies/Caddyfile.p384_tls13",
            "patches/industry_plan_b/b1_webpki_proxies/haproxy_p384_tls13.cfg",
            "patches/industry_plan_b/b1_webpki_proxies/envoy_p384_tls13.yaml",
            "patches/industry_plan_b/b1_webpki_proxies/k8s_ingress_p384_tls13.yaml",
            "patches/industry_plan_b/b1_webpki_proxies/k8s_cert_manager_p384_issuer.yaml",
        ),
        rationale="Chrome 164 hard-blocks P-256 WebPKI CA chains on Mar 15, 2027; [PEER_REVIEWED: Chevignard ePrint 2026/280 lowers logical qubits to 1,193].",
    ),
    StandardAlgorithmMatch(
        canonical_name="RSA-2048",
        category="WebPKI/TLS",
        aliases=("rsa-2048", "rsa2048", "dsa-2048", "dsa2048", "rsa-2048-pkcs1"),
        standard_ids={
            "standards": "NIST SP 800-57 / RFC 8017 (2048-bit modulus)",
            "policy": "NSA PP-26-4956 Action 3 (requires RSA >= 3072 interim); NIST IR 8547 (deprecated > 2030)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B1",
        priority="P0",
        current_status="DEPRECATED_DEADLINE",
        classical_security_bits=112.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="NIST-P384 (ecdsa-with-SHA384) or RSA-3072/4096 (verified >=3072b modulus) + TLS 1.3",
        long_term_pqc_target="ML-DSA-87 (FIPS 204) / SLH-DSA (FIPS 205) + RFC 10024 Hybrid TLS",
        patch_kit_artifacts=(
            "patches/wave1/p0_webpki_tls/cert_manager_p384_issuer.yaml",
            "patches/industry_plan_b/b1_webpki_proxies/apache_p384_tls13.conf",
        ),
        rationale="112-bit classical NFS margin below CNSA 2.0 / PP-26-4956 Action 3 (RSA >= 3072 interim floor); [PEER_REVIEWED: Gidney 2025 <1M physical qubits].",
    ),
    StandardAlgorithmMatch(
        canonical_name="BRAINPOOL-P256",
        category="WebPKI/TLS",
        aliases=("brainpoolp256r1", "brainpoolp256t1", "0x001a", "0x001f", "group28", "1.3.36.3.3.2.8.1.1.7"),
        standard_ids={
            "oid": "1.3.36.3.3.2.8.1.1.7 (brainpoolP256r1)",
            "tls_groups": "0x001A (RFC 7027), 0x001F (RFC 8734 TLS 1.3)",
            "ike_dh_group": "28",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B1",
        priority="P1",
        current_status="DEPRECATED_DEADLINE",
        classical_security_bits=127.8,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Migrate TLS/WebPKI to NIST-P384 (secp384r1) + TLS 1.3",
        long_term_pqc_target="RFC 10024 SecP384r1MLKEM1024 (0x11ED) / FrodoKEM-ML-KEM Hybrid + ML-DSA-87",
        patch_kit_artifacts=(
            "patches/wave1/p0_webpki_tls/nginx_p384_tls13.conf",
            "patches/industry_plan_b/b1_webpki_proxies/envoy_p384_tls13.yaml",
        ),
        rationale="Unsupported by Chrome/WebPKI TLS 1.3 and shares 128-bit classical / Shor exposure with 256-bit curves.",
    ),
    StandardAlgorithmMatch(
        canonical_name="BRAINPOOL-P384-P512",
        category="WebPKI/TLS",
        aliases=(
            "brainpoolp384r1", "brainpoolp512r1",
            "0x001b", "0x001c", "0x0020", "0x0021", "group29", "group30",
            "1.3.36.3.3.2.8.1.1.11", "1.3.36.3.3.2.8.1.1.13",
        ),
        standard_ids={
            "oids": "1.3.36.3.3.2.8.1.1.11 (BP-384), .13 (BP-512)",
            "tls_groups": "0x001B/0x001C (RFC 7027), 0x0020/0x0021 (RFC 8734)",
            "ike_dh_groups": "29, 30",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B1",
        priority="P1",
        current_status="DEPRECATED_DEADLINE",
        classical_security_bits=191.8,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Use NIST-P384 for public WebPKI TLS 1.3; retain BP-384/512 only where BSI TR-02102 mandates it + add PQC hybrid",
        long_term_pqc_target="RFC 10024 SecP384r1MLKEM1024 (0x11ED) / FrodoKEM-ML-KEM Hybrid + ML-DSA-87",
        patch_kit_artifacts=("patches/industry_plan_b/b1_webpki_proxies/envoy_p384_tls13.yaml",),
        rationale="Strong 192b/256b classical margin, but excluded from Chrome/WebPKI TLS 1.3 and exposed to quantum HNDL without PQC hybrid.",
    ),
    StandardAlgorithmMatch(
        canonical_name="AES-ECB-FORBIDDEN",
        category="Symmetric/Hash",
        aliases=("aes-128-ecb", "aes-192-ecb", "aes-256-ecb", "aes128-ecb", "aes256-ecb", "aes/ecb", "mode_ecb", "evp_aes_256_ecb"),
        standard_ids={
            "standards": "NIST SP 800-38A (ECB leaks identical plaintext blocks; non-CPA-secure)",
            "policy": "Forbidden for confidentiality across TLS/IPsec/enterprise data",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B1",
        priority="P0",
        current_status="FORBIDDEN",
        classical_security_bits=0.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Replace ECB immediately -> AES-256-GCM (AEAD with unique 96-bit nonce)",
        long_term_pqc_target="AES-256-GCM (FIPS 197 + SP 800-38D)",
        patch_kit_artifacts=(
            "patches/industry_plan_b/b1_webpki_proxies/haproxy_p384_tls13.cfg",
            "patches/industry_plan_b/b1_webpki_proxies/openssl35_rfc10024_hybrid.cnf",
        ),
        rationale="ECB mode leaks plaintext block equality and provides zero IND-CPA confidentiality or authenticity.",
    ),
    StandardAlgorithmMatch(
        canonical_name="AES-CBC-LEGACY",
        category="Symmetric/Hash",
        aliases=("aes-128-cbc", "aes-192-cbc", "aes-256-cbc", "aes128-cbc", "aes256-cbc"),
        standard_ids={
            "standards": "TLS 1.2 CBC padding-oracle surface (Lucky13 / POODLE); removed from TLS 1.3 (RFC 8446)",
            "policy": "Deprecated in favor of authenticated AEAD (AES-256-GCM)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B1",
        priority="P1",
        current_status="DEPRECATED_DEADLINE",
        classical_security_bits=128.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Migrate non-AEAD CBC suites to AES-256-GCM (TLS 1.3 / IKEv2 AEAD)",
        long_term_pqc_target="AES-256-GCM (CNSA 2.0 AEAD standard)",
        patch_kit_artifacts=("patches/industry_plan_b/b1_webpki_proxies/haproxy_p384_tls13.cfg",),
        rationale="Unauthenticated CBC modes expose padding-oracle side channels and are excluded from TLS 1.3 & CNSA 2.0 AEAD profiles.",
    ),
    StandardAlgorithmMatch(
        canonical_name="AES-128-GCM",
        category="Symmetric/Hash",
        aliases=("aes-128-gcm", "aes128-gcm", "aes-128", "tls_aes_128_gcm_sha256", "0x1301"),
        standard_ids={
            "tls_cipher": "0x1301 (TLS_AES_128_GCM_SHA256)",
            "policy": "Commercial TLS 1.3 OK; below NSA CNSA 2.0 256-bit symmetric mandate",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B1",
        priority="P1",
        current_status="AT_RISK_HNDL",
        classical_security_bits=128.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Upgrade cipher preference to AES-256-GCM (TLS_AES_256_GCM_SHA384, 0x1302) for CNSA 2.0 alignment",
        long_term_pqc_target="AES-256-GCM (FIPS 197 + SP 800-38D) + SHA-384/512",
        patch_kit_artifacts=("patches/industry_plan_b/b1_webpki_proxies/haproxy_p384_tls13.cfg",),
        rationale="CNSA 2.0 mandates 256-bit symmetric keys (`AES-256`) for long-term quantum Grover safety margin.",
    ),
    # ------------------------------------------------------------------
    # B2 [P0] BN254 Pairing-Friendly ZK Curve
    # ------------------------------------------------------------------
    StandardAlgorithmMatch(
        canonical_name="BN254",
        category="Pairing/ZK",
        aliases=(
            "bn254", "bn_254", "alt_bn128", "altbn128", "bn128", "optimized_bn128", "bn256", "bn_256",
            "ark_bn254", "ark-bn254", "py_ecc.bn128", "py_ecc.optimized_bn128",
            "snarkjs-groth16", "snarkjs.groth16", "snarkjs-plonk", "snarkjs.plonk", "snarkjs.fflonk",
            "halo2curves::bn256", "ultrahonkbackend", "ultraplonkbackend", "barretenbergbackend",
            "barretenbergsync", "barretenbergverifier", "@aztec/bb.js",
            "sp1verifiergroth16", "sp1verifierplonk", "sp1verifiergateway",
            "risczerogroth16verifier", "risczeroverifierrouter",
            "ultrahonkverifier", "honkverifier", "ultraverifier", "baseultraverifier",
            "noir-nargo-bn254", "bn254-snark-wrapped-stark",
            "sp1-groth16", "sp1-plonk", "sp1proofmode::groth16", "sp1proofmode::plonk",
            "sp1proof::groth16", "sp1proof::plonk",
            "sp1_verifier::groth16verifier", "sp1_verifier::plonkverifier",
            "risc0-groth16", "proveropts::groth16", "innerreceipt::groth16",
            "receiptkind::groth16", "groth16receipt", "stark_to_snark",
            "verify_groth16_proof_bn254", "verify_ultra_keccak_honk_proof",
            "verify_ultra_starknet_honk_proof", "igroth16verifierbn254",
            "bn254_pairing", "garaga-bn254",
            "evm-0x06", "evm-0x07", "evm-0x08", "ecpairing-0x08",
        ),
        standard_ids={
            "evm_precompiles": "0x06 (ecAdd), 0x07 (ecMul), 0x08 (ecPairing) — EIP-196/197",
            "paper": "Botrel ePrint 2026/2831 (STNFS = 95.4 bits)",
        },
        epistemic_tag="PEER_REVIEWED",
        plan_b_workstream="B2",
        priority="P0",
        current_status="FORBIDDEN",
        classical_security_bits=95.4,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Deploy 25-bucket rolling BN254TimelockGuard.sol -> recompile onto EIP-2537 BLS12-381 (0x0b..0x11, 120.4b) or native hash-based STARK",
        long_term_pqc_target="Hash-Based STARK / FRI Verifier (SP1 Compressed / RISC0 Succinct / Plonky3 / Cairo Stwo — zero pairing assumption)",
        patch_kit_artifacts=(
            "patches/wave2/p0_bn254_migration/BN254TimelockGuard.sol",
            "patches/wave2/p0_bn254_migration/EIP2537BLS12381Verifier.sol",
            "patches/industry_plan_b/b2_bn254_zk/gnark_bls12_381_migration.go",
            "patches/industry_plan_b/b2_bn254_zk/StarkBridgeSettlementAdapter.sol",
            "patches/industry_plan_b/b2_bn254_zk/circom_to_bls12_381_or_stark.sh",
            "patches/industry_plan_b/b2_bn254_zk/eip2537_bls12_381_groth16_verifier.sol",
            "patches/industry_plan_b/b2_bn254_zk/halo2_kzg_to_fri_stark_migration.rs",
            "patches/industry_plan_b/b2_bn254_zk/zk_bridge_circuit_breaker_policy.yaml",
            "patches/industry_plan_b/b2_bn254_zk/sp1_hash_stark_prover_policy.rs",
            "patches/industry_plan_b/b2_bn254_zk/risc0_stark_verifier_policy.rs",
            "patches/industry_plan_b/b2_bn254_zk/noir_barretenberg_migration_policy.yaml",
            "patches/industry_plan_b/b2_bn254_zk/cairo_stwo_stark_settlement_verifier.cairo",
            "patches/industry_plan_b/b2_bn254_zk/plonky3_fri_whir_security_policy.yaml",
            "patches/industry_plan_b/b2_bn254_zk/fiat_shamir_transcript_hardening_policy.yaml",
            "patches/industry_plan_b/b2_bn254_zk/zk_rollup_proof_aggregation_gate.yaml",
            "patches/industry_plan_b/b2_bn254_zk/eip4844_kzg_da_pqc_transition_policy.json",
        ),
        rationale="#1 highest-risk deployed elliptic curve (88.0/100 CRITICAL): 95.4-bit classical STNFS margin per Botrel ePrint 2026/2831.",
    ),
    StandardAlgorithmMatch(
        canonical_name="ZKVM-DEV-MODE-OR-WEAK-FRI",
        category="Pairing/ZK",
        aliases=(
            "risc0-dev-mode", "sp1-prover-mock", "zkvm-dev-mode", "zkvm-fake-receipt",
            "fri-weak-security-floor", "innerreceipt::fake", "fakereceipt",
            "proverclient::mock", "devmodeprover",
            "zk-fri-fiatshamir-rollup-weak", "zk-fri-weak-blowup-or-queries",
            "zk-fiat-shamir-unabsorbed-inputs", "zk-fiat-shamir-weak-hash",
            "zk-rollup-instant-verifier-upgrade", "zk-rollup-single-prover-or-timelock",
            "zk-kzg-da-ceremony-weak", "groth16-vk-gamma-equals-delta",
            "groth16-vk-degenerate-point", "groth16-vk-ic-length-mismatch",
            "groth16-vk-duplicate-ic",
        ),
        standard_ids={
            "cwe": "CWE-345 (Insufficient Verification of Data Authenticity)",
            "policy": "Plan B Wave B2.3 Fail-Closed STARK Receipt & >=100-bit FRI Soundness Floor",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B2",
        priority="P0",
        current_status="FORBIDDEN",
        classical_security_bits=0.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Disable RISC0_DEV_MODE / SP1_PROVER=mock / FakeReceipt immediately and enforce >=100-bit FRI soundness floor",
        long_term_pqc_target="Fail-Closed Native Hash-Based STARK / FRI Verification (SP1 Compressed / RISC0 Succinct / Cairo Stwo >=100b FRI)",
        patch_kit_artifacts=(
            "patches/industry_plan_b/b2_bn254_zk/sp1_hash_stark_prover_policy.rs",
            "patches/industry_plan_b/b2_bn254_zk/risc0_stark_verifier_policy.rs",
            "patches/industry_plan_b/b2_bn254_zk/noir_barretenberg_migration_policy.yaml",
            "patches/industry_plan_b/b2_bn254_zk/plonky3_fri_whir_security_policy.yaml",
            "patches/industry_plan_b/b2_bn254_zk/fiat_shamir_transcript_hardening_policy.yaml",
            "patches/industry_plan_b/b2_bn254_zk/zk_rollup_proof_aggregation_gate.yaml",
            "patches/industry_plan_b/b2_bn254_zk/eip4844_kzg_da_pqc_transition_policy.json",
        ),
        rationale="Dev/mock prover flags (RISC0_DEV_MODE, SP1_PROVER=mock, FakeReceipt) bypass cryptographic proof verification completely (0-bit soundness); sub-100-bit FRI parameters weaken STARK collision/query soundness.",
    ),
    # ------------------------------------------------------------------
    # B3 [P0/P1] VPN, WireGuard & Legacy DH / IKEv2 Groups
    # ------------------------------------------------------------------
    StandardAlgorithmMatch(
        canonical_name="LEGACY-DH-IKE-GROUPS-FORBIDDEN",
        category="VPN/IKE",
        aliases=(
            "modp768", "modp1024", "modp1024s160", "modp2048s224", "modp2048s256",
            "ecp192", "ecp224", "ikev1", "keyexchange=ikev1",
            "ikev2=no", "ikev2=never", "ikev2=permit", "ikev2=propose",
            "ppk=no", "ppk=never", "ppk=permit",
            "ppk_required=no", "ppk_required=false", "ppk_required=0",
            "version=1", "version=0",
            "group1", "group2", "group5", "group22", "group23", "group24",
            "dh1", "dh2", "dh5", "dh22", "dh23", "dh24",
            "ike-group-22", "ike-group-23", "ike-group-24",
            "aws-vpn-ikev1", "aws-vpn-ikev1-enabled", "aws-vpn-weak-dh-group",
            "aws-vpn-weak-encryption", "aws-vpn-weak-integrity", "aws-vpn-default-weak-tunnel-options",
            "gcp-vpn-ikev1-enabled", "gcp-vpn-hardcoded-shared-secret",
            "azure-vpn-ikev1-enabled", "azure-vpn-weak-ipsec-policy",
            "azure-vpn-missing-ipsec-policy", "azure-vpn-hardcoded-shared-key",
            "openvpn-cbc", "openvpn-cipher-none", "openvpn-weak-data-cipher",
            "openvpn-weak-auth-digest", "openvpn-ncp-disabled", "openvpn-static-dh-params",
            "openvpn-weak-tls-ciphersuite", "openvpn-client-cert-disabled",
            "ztna-mesh-cni-encryption-weak",
            "consul-tls-legacy-version", "consul-mtls-verify-disabled", "consul-weak-ca-key",
            "cloudflared-no-tls-verify-enabled", "cloudflared-cleartext-origin",
            "calico-wireguard-disabled", "calico-endpoint-to-host-accept",
            "nebula-disconnect-invalid-disabled", "nebula-firewall-inbound-allow",
            "nebula-firewall-wildcard-inbound", "nebula-weak-cipher",
        ),
        standard_ids={
            "ike_dh_groups": "1 (768b), 2 (1024b), 5 (1536b), 22, 23, 24",
            "policy": "NSA PP-26-4956 Action 2 (Explicitly forbids IKE Groups 22-24 & MODP <= 1024)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B3",
        priority="P0",
        current_status="FORBIDDEN",
        classical_security_bits=66.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Remove immediately -> IKEv2 ECP-384 (Group 20) or MODP-4096 (Group 16) + Mandatory RFC 8784 256-bit PPK / OpenVPN TLS 1.3 + tls-crypt-v2 / Consul P-384 mTLS, cloudflared strict TLS, Calico WireGuard & Nebula default-drop",
        long_term_pqc_target="IKEv2 RFC 9370 Intermediate Exchange (ML-KEM-1024) + RFC 8784 Mandatory 256-bit PPK",
        patch_kit_artifacts=(
            "patches/wave1/p1_vpn_psk_ppk/strongswan_rfc8784_ppk.conf",
            "patches/industry_plan_b/b3_vpn_ipsec/libreswan_rfc8784_ppk.conf",
            "patches/industry_plan_b/b3_vpn_ipsec/strongswan_rfc8784_ppk_swanctl.conf",
            "patches/industry_plan_b/b3_vpn_ipsec/openvpn_tls13_p384_tls_crypt_v2.conf",
            "patches/industry_plan_b/b3_vpn_ipsec/aws_site_to_site_vpn_ikev2_p384.tf",
            "patches/industry_plan_b/b3_vpn_ipsec/gcp_ha_vpn_ikev2_p384.tf",
            "patches/industry_plan_b/b3_vpn_ipsec/azure_vpn_gateway_ikev2_p384.tf",
            "patches/industry_plan_b/b3_vpn_ipsec/consul_connect_mtls_p384.hcl",
            "patches/industry_plan_b/b3_vpn_ipsec/cloudflared_tunnel_tls13_ztna.yaml",
            "patches/industry_plan_b/b3_vpn_ipsec/calico_wireguard_encryption_policy.yaml",
            "patches/industry_plan_b/b3_vpn_ipsec/nebula_mesh_p384_overlay.yaml",
            "patches/wave3/runux_kernel/src/esp_rfc8784_ppk.rs",
        ),
        rationale="Explicitly banned under NSA PP-26-4956 Action 2; MODP-768/1024 are breakable (Logjam) and Groups 22–24 have small-subgroup weaknesses.",
    ),
    StandardAlgorithmMatch(
        canonical_name="MODP-1536-2048-FFDHE2048",
        category="VPN/IKE",
        aliases=("modp1536", "modp2048", "ffdhe2048", "0x0100", "group14", "dh14"),
        standard_ids={
            "tls_group": "0x0100 (ffdhe2048)",
            "ike_dh_group": "14 (MODP-2048)",
            "policy": "NSA PP-26-4956 Action 2/3 (below 3072/4096-bit FFDH interim floor)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B3",
        priority="P1",
        current_status="DEPRECATED_DEADLINE",
        classical_security_bits=112.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Upgrade to IKEv2 ECP-384 (Group 20) or MODP-4096 (Group 16) + Mandatory RFC 8784 256-bit PPK",
        long_term_pqc_target="IKEv2 RFC 9370 (ML-KEM-1024) + RFC 8784 Mandatory 256-bit PPK",
        patch_kit_artifacts=(
            "patches/wave1/p1_vpn_psk_ppk/strongswan_rfc8784_ppk.conf",
            "patches/industry_plan_b/b3_vpn_ipsec/libreswan_rfc8784_ppk.conf",
            "patches/industry_plan_b/b3_vpn_ipsec/strongswan_rfc8784_ppk_swanctl.conf",
        ),
        rationale="2048-bit finite-field DH provides <= 112-bit classical NFS margin, below NSA PP-26-4956 / CNSA 2.0 floors.",
    ),
    StandardAlgorithmMatch(
        canonical_name="Curve25519-X25519",
        category="VPN/IKE",
        aliases=(
            "x25519", "curve25519", "1.3.101.110", "0x001d", "ike-group-31", "group31", "dh31",
            "wireguard-no-psk", "wireguard-peer-missing-psk",
            "openvpn-tls-version-legacy", "openvpn-weak-ecdh-curve",
            "openvpn-legacy-tls-auth", "openvpn-missing-tls-crypt-v2",
            "istio-mtls-permissive", "istio-mtls-permissive-or-disabled",
            "istio-destination-tls-disabled", "istio-mesh-tls-legacy-protocol",
            "istio-mesh-weak-ecdh-curve",
            "cilium-encryption-disabled", "cilium-strictmode-disabled", "cilium-node-encryption-disabled",
            "linkerd-unauthenticated-inbound", "linkerd-wildcard-meshtls",
            "linkerd-empty-authz", "linkerd-network-only-authz", "linkerd-p256-identity-issuer",
            "tailscale-danger-all", "tailscale-wildcard-acl",
            "tailscale-disable-key-expiry", "tailscale-ssh-root-accept",
        ),
        standard_ids={
            "oid": "1.3.101.110 (id-X25519)",
            "tls_group": "0x001D (x25519)",
            "ike_dh_group": "31 (Curve25519)",
            "rfc": "RFC 7748",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B3",
        priority="P1",
        current_status="AT_RISK_HNDL",
        classical_security_bits=126.3,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="WireGuard 256-bit PresharedKey / Rosenpass PSK sidecar (VPN); OpenVPN tls-crypt-v2; Istio/Linkerd STRICT P-384 mTLS; Tailscale least-privilege ACLs & key expiry",
        long_term_pqc_target="RFC 10024 X25519MLKEM768 (0x11EC) / ML-KEM-1024 (FIPS 203) + 256-bit Symmetric PSK/PPK",
        patch_kit_artifacts=(
            "patches/wave1/p1_vpn_psk_ppk/wireguard_psk_patch.sh",
            "patches/wave1/p1_vpn_psk_ppk/rosenpass_sidecar.toml",
            "patches/industry_plan_b/b3_vpn_ipsec/wireguard_hardened_psk.conf",
            "patches/industry_plan_b/b3_vpn_ipsec/wireguard_psk_rotator.sh",
            "patches/industry_plan_b/b3_vpn_ipsec/rosenpass_wireguard_hybrid.toml",
            "patches/industry_plan_b/b3_vpn_ipsec/openvpn_tls13_p384_tls_crypt_v2.conf",
            "patches/industry_plan_b/b3_vpn_ipsec/istio_cilium_mesh_mtls_p384.yaml",
            "patches/industry_plan_b/b3_vpn_ipsec/linkerd_mtls_p384_policy.yaml",
            "patches/industry_plan_b/b3_vpn_ipsec/tailscale_headscale_ztna_acl.json",
        ),
        rationale="Strong classical 126.3b ECDH, but standalone X25519 is exposed to HNDL; adding WireGuard 256-bit PSK provides an immediate 256b symmetric floor at ~0% CPU.",
    ),
    StandardAlgorithmMatch(
        canonical_name="Curve448-X448",
        category="VPN/IKE",
        aliases=("x448", "curve448", "1.3.101.111", "0x001e", "group32", "dh32"),
        standard_ids={
            "oid": "1.3.101.111 (id-X448)",
            "tls_group": "0x001E (x448)",
            "ike_dh_group": "32 (Curve448)",
            "rfc": "RFC 7748",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B3",
        priority="P1",
        current_status="AT_RISK_HNDL",
        classical_security_bits=222.8,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Pair standalone X448 ECDH with RFC 8784 PPK / 256-bit PSK or switch TLS 1.3 KEX to RFC 10024 ML-KEM hybrid",
        long_term_pqc_target="ML-KEM-1024 (FIPS 203) + RFC 10024 SecP384r1MLKEM1024 (0x11ED)",
        patch_kit_artifacts=(
            "patches/wave1/p0_webpki_tls/nginx_p384_tls13.conf",
            "patches/industry_plan_b/b3_vpn_ipsec/libreswan_rfc8784_ppk.conf",
        ),
        rationale="446-bit prime subgroup (222.8b classical Pollard-rho), but standalone ECDH is exposed to quantum HNDL and excluded from NSA PP-26-4956 / CNSA 2.0.",
    ),
    # ------------------------------------------------------------------
    # B4 [P0/P1] SSH, JWT / OIDC, Weak Hashes & Compromised Key Material
    # ------------------------------------------------------------------
    StandardAlgorithmMatch(
        canonical_name="COMPROMISED-PRIVATE-KEY-MATERIAL",
        category="SSH/JWT/Signing",
        aliases=("compromised-private-key", "hardcoded-private-key"),
        standard_ids={
            "cyclonedx": "cryptoProperties.relatedCryptoMaterialProperties.state=compromised",
            "policy": "Immediate Key Revocation & HSM/KMS Migration",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B4",
        priority="P0",
        current_status="FORBIDDEN",
        classical_security_bits=0.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Revoke exposed private key immediately; rotate onto HSM/KMS, step-ca P-384 short-lived certs, or Cosign OIDC",
        long_term_pqc_target="HSM-backed ML-DSA-87 / SLH-DSA / Cosign keyless OIDC signing",
        patch_kit_artifacts=(
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/step_ssh_p384_ca.sh",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/cosign_dual_sign_workflow.yml",
        ),
        rationale="Hardcoded or compromised private-key material reduces authentication security to 0 bits regardless of curve or key length.",
    ),
    StandardAlgorithmMatch(
        canonical_name="JWT-ALG-NONE",
        category="SSH/JWT/Signing",
        aliases=("jwt-none", "alg-none", "alg:none", "verify_signature=false"),
        standard_ids={
            "rfc": "RFC 8725 §3.1 (JWT Best Current Practices — Prohibit 'none')",
            "jws_alg": "none",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B4",
        priority="P0",
        current_status="FORBIDDEN",
        classical_security_bits=0.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Fail-closed reject 'none' & inline jwk/jku/x5u/x5c -> enforce ES384 / PS384 (verified >=3072b) or HS384 (>=48B) / HS512 (>=64B) with TTL <= 15 min",
        long_term_pqc_target="ML-DSA-87 (COSE/JOSE PQC) or internal symmetric HS384/HS512 with short TTL",
        patch_kit_artifacts=(
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.mjs",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/oidc_jwks_es384_policy.yaml",
        ),
        rationale="Unauthenticated `alg: none` JWT bypass provides 0 bits of integrity and permits arbitrary token forgery.",
    ),
    StandardAlgorithmMatch(
        canonical_name="WEAK-HASH-SHA1-MD5",
        category="Symmetric/Hash",
        aliases=(
            "md5", "sha1", "sha-1", "hmac-sha1",
            "1.2.840.113549.2.5", "1.3.14.3.2.26",
            "sha1withrsaencryption", "ecdsa-with-sha1",
            "1.2.840.10045.4.1", "1.2.840.113549.1.1.5", "1.2.840.113549.1.1.4",
        ),
        standard_ids={
            "oids": "1.2.840.113549.2.5 (MD5), 1.3.14.3.2.26 (SHA-1), 1.2.840.10045.4.1 (ecdsa-with-SHA1)",
            "policy": "FIPS 180-4 / CNSA 2.0 Forbidden",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B4",
        priority="P0",
        current_status="FORBIDDEN",
        classical_security_bits=63.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Remove immediately -> SHA-384 / SHA-512 (CNSA 2.0) or SHA3-384/512",
        long_term_pqc_target="SHA-384 / SHA-512 (FIPS 180-4 CNSA 2.0 >= 192b quantum resistance)",
        patch_kit_artifacts=(
            "patches/wave1/p1_ssh_jwt_signing/sshd_p384_hardened.conf",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py",
        ),
        rationale="Practical chosen-prefix collisions exist on MD5 & SHA-1; CNSA 2.0 strictly forbids both.",
    ),
    StandardAlgorithmMatch(
        canonical_name="SSH-SHA1-DSA-FORBIDDEN",
        category="SSH/JWT/Signing",
        aliases=(
            "ssh-rsa", "ssh-dss", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha1", "diffie-hellman-group-exchange-sha256",
            "hmac-sha1-etm@openssh.com", "umac-64@openssh.com",
        ),
        standard_ids={
            "ssh_tokens": "ssh-rsa (SHA-1), ssh-dss (DSA-1024 + SHA-1), DH-GEX",
            "rfc": "RFC 8332 (Deprecates SHA-1 ssh-rsa) / OpenSSH Disabled / CVE-2023-48795",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B4",
        priority="P0",
        current_status="FORBIDDEN",
        classical_security_bits=63.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Disable ssh-rsa/ssh-dss/DH-GEX immediately -> ecdsa-sha2-nistp384 + 8h step-ssh certs + mlkem768x25519-sha256 KEX + ETM MACs",
        long_term_pqc_target="OpenSSH mlkem768x25519-sha256 KEX + ML-DSA-87 SSH certificates",
        patch_kit_artifacts=(
            "patches/wave1/p1_ssh_jwt_signing/sshd_p384_hardened.conf",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/sshd_pqc_hybrid_p384.conf",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/step_ssh_p384_ca.sh",
        ),
        rationale="Relies on broken SHA-1 signatures (`ssh-rsa`), 1024-bit DSA (`ssh-dss`), or weak DH-GEX/non-ETM MACs; forbidden by OpenSSH & NSA PP-26-4956.",
    ),
    StandardAlgorithmMatch(
        canonical_name="JWS-ES256-HS256-RS256",
        category="SSH/JWT/Signing",
        aliases=("es256", "hs256", "rs256", "ps256", "jwt-es256", "jwt-hs256", "vault-jwt-weak-alg"),
        standard_ids={
            "rfc": "RFC 7518 (JWA)",
            "jws_alg": "ES256 / HS256 / RS256 / PS256",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B4",
        priority="P1",
        current_status="DEPRECATED_DEADLINE",
        classical_security_bits=112.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="ES384 / PS384 (verified RSA >= 3072b) for public JWKS, or HS384 (>=48B) / HS512 (>=64B) internal + TTL <= 15 min",
        long_term_pqc_target="ML-DSA-65/87 (COSE/JOSE PQC drafts) or internal symmetric HS384/HS512 with short TTL",
        patch_kit_artifacts=(
            "patches/wave1/p1_ssh_jwt_signing/jwt_es384_hs384_policy.json",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.mjs",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/oidc_jwks_es384_policy.yaml",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/hashicorp_vault_pki_p384_oidc.tf",
        ),
        rationale="Replaces P-256 (`ES256`) and SHA-256/RSA-2048 (`RS256`/`PS256`) JWT profiles with fail-closed ES384/HS384/HS512 and <= 900s TTL.",
    ),
    StandardAlgorithmMatch(
        canonical_name="SSH-ED25519-ECDSA256",
        category="SSH/JWT/Signing",
        aliases=(
            "ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com", "ed25519", "1.3.101.112", "eddsa",
            "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "curve25519-sha256", "curve25519-sha256@libssh.org",
        ),
        standard_ids={
            "oid": "1.3.101.112 (id-Ed25519)",
            "ssh_tokens": "ecdsa-sha2-nistp256, ssh-ed25519, curve25519-sha256",
            "policy": "NSA PP-26-4956 Action 1/4",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B4",
        priority="P1",
        current_status="DEPRECATED_DEADLINE",
        classical_security_bits=126.3,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="ecdsa-sha2-nistp384 + 8h short-lived step-ssh certs + mlkem768x25519-sha256 / sntrup761x25519-sha512 KEX",
        long_term_pqc_target="OpenSSH mlkem768x25519-sha256 KEX + ML-DSA-87 SSH certificates + Cosign dual-sign",
        patch_kit_artifacts=(
            "patches/wave1/p1_ssh_jwt_signing/sshd_p384_hardened.conf",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/sshd_pqc_hybrid_p384.conf",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/step_ssh_p384_ca.sh",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/cosign_dual_sign_workflow.yml",
        ),
        rationale="Replaces static 256-bit host/user signing keys & standalone Curve25519 KEX with P-384 short-lived certificates and hybrid post-quantum SSH KEX.",
    ),
    StandardAlgorithmMatch(
        canonical_name="SSH-LEGACY-CIPHER-MAC",
        category="SSH/JWT/Signing",
        aliases=(
            "ssh-legacy-cipher-or-mac", "aes128-ctr", "aes192-ctr", "aes128-gcm@openssh.com",
            "blowfish-cbc", "cast128-cbc", "arcfour", "arcfour128", "arcfour256",
            "hmac-sha2-256", "hmac-sha2-512", "hmac-md5-etm@openssh.com",
            "hmac-sha1-96-etm@openssh.com", "umac-128@openssh.com",
            "ssh-strict-host-key-checking-disabled", "ssh-known-hosts-dev-null",
            "ssh-forward-agent-enabled", "ssh-weak-rsa-size",
            "ssh-legacy-hostkey-or-pubkey-alg", "ssh-cli-mitm-bypass",
        ),
        standard_ids={
            "ssh_tokens": "OpenSSH CBC/CTR/128-bit ciphers, non-ETM/SHA-1/MD5 MACs & MITM client options",
            "policy": "OpenSSH / CVE-2023-48795 Terrapin / CNSA 2.0 (Plan B B4)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B4",
        priority="P1",
        current_status="DEPRECATED_DEADLINE",
        classical_security_bits=112.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Enforce OpenSSH 256-bit AEAD ciphers, ETM MACs, StrictHostKeyChecking yes, ForwardAgent no & P-384/ML-KEM-768 KEX",
        long_term_pqc_target="OpenSSH mlkem768x25519-sha256 KEX + AES-256-GCM AEAD + ETM MACs",
        patch_kit_artifacts=(
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/sshd_pqc_hybrid_p384.conf",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/ssh_client_pqc_hybrid_p384.conf",
            "patches/wave1/p1_ssh_jwt_signing/sshd_p384_hardened.conf",
        ),
        rationale="Eliminates OpenSSH CBC/128-bit ciphers and non-ETM/Terrapin-exposed MACs (CVE-2023-48795) in favor of CNSA 2.0 256-bit AEAD & ETM.",
    ),
    StandardAlgorithmMatch(
        canonical_name="SUPPLYCHAIN-UNPINNED-SIGNING",
        category="SSH/JWT/Signing",
        aliases=(
            "unpinned-crypto-action", "cosign-keyless-only", "supplychain-unpinned-crypto-action",
            "kyverno-verify-images-audit-only", "kyverno-failure-policy-ignore",
            "kyverno-cosign-verification-weakened", "kyverno-cosign-wildcard-identity",
            "sigstore-policy-warn-only", "sigstore-static-allow-all", "sigstore-wildcard-identity",
            "sigstore-insecure-ignore-tlog",
            "gha-permissions-write-all", "gha-pull-request-target-pwn-request",
            "gha-cosign-unsafe-tlog-or-wildcard", "gha-unpinned-cloud-oidc-action",
            "spire-weak-ca-key-type", "spire-insecure-bootstrap", "spire-excessive-svid-ttl",
            "vault-pki-weak-key", "vault-pki-overpermissive-role", "vault-jwt-oidc-unbounded-role",
            "gitlab-ci-unpinned-crypto-image", "gitlab-ci-unpinned-include",
            "git-commit-signing-disabled", "git-fsck-objects-disabled",
            "git-http-sslverify-disabled", "gpg-weak-digest-algo", "gpg-weak-cipher-algo",
            "cbom-policy-fail-open", "opa-cbom-default-allow", "k8s-cbom-audit-privileged",
            "governance-cbom-policy-weak", "cbom-drift-regression",
            "governance-admission-otel-weak", "k8s-vap-failure-policy-ignore", "k8s-vap-audit-only",
            "otel-tls-insecure-enabled", "otel-tls-legacy-min-version",
            "intoto-weak-dsse-alg", "intoto-unsigned-or-no-tlog", "intoto-unsigned-envelopes-allowed",
            "compliance-unverified-waivers-or-stale",
            "idp-gitops-signing-policy-weak",
            "keycloak-ssl-required-none", "keycloak-ssl-not-all", "keycloak-weak-signature-alg",
            "keycloak-excessive-token-ttl", "keycloak-refresh-rotation-disabled",
            "keycloak-implicit-or-ropc-enabled", "keycloak-weak-pkce-plain",
            "dex-cleartext-http-issuer", "dex-tls-legacy-version",
            "dex-implicit-flow-enabled", "dex-static-password-db-enabled",
            "argocd-server-insecure-cleartext", "argocd-tls-legacy-version",
            "argocd-admin-account-enabled", "argocd-wildcard-source-repo", "argocd-missing-signature-keys",
            "flux-oci-insecure-registry", "flux-oci-missing-verify",
        ),
        standard_ids={
            "policy": "SLSA v1.0 / Plan B B4 & B6 Supply-Chain Pinning, Git SSH P-384 Signing, IdP/GitOps Hardening, CBOM Drift Gate & OPA/SARIF Governance",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B4",
        priority="P1",
        current_status="DEPRECATED_DEADLINE",
        classical_security_bits=0.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Pin GitHub/GitLab signing jobs to immutable SHAs/digests, enforce Kyverno dual verifyImages (OIDC + P-384 KMS), Git SSH P-384 signing, Keycloak ES384/Dex/ArgoCD/Flux verification, and fail-closed CBOM drift / OPA / SARIF gates",
        long_term_pqc_target="SLSA v1.0 SHA-pinned pipelines + Sigstore OIDC + ML-DSA-87 / P-384 HSM dual signing + automated CBOM PQC governance",
        patch_kit_artifacts=(
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/cosign_dual_sign_workflow.yml",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/gitlab_ci_cosign_p384_dual_sign.yml",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/kyverno_cosign_dual_verify_policy.yaml",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/git_ssh_p384_signing.gitconfig",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/github_actions_slsa_pqc_provenance.yml",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/spiffe_spire_server_p384.conf",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/hashicorp_vault_pki_p384_oidc.tf",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/sigstore_policy_controller_p384.yaml",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/keycloak_realm_es384_oidc.json",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/dex_oidc_es384_config.yaml",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/argocd_gitops_signature_policy.yaml",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/flux_notation_oci_verify_policy.yaml",
            "patches/industry_plan_b/b6_cbom_siem_governance/opa_cbom_pqc_gate.rego",
            "patches/industry_plan_b/b6_cbom_siem_governance/github_actions_cbom_diff_sarif.yml",
            "patches/industry_plan_b/b6_cbom_siem_governance/k8s_cronjob_cbom_fleet_audit.yaml",
            "patches/industry_plan_b/b6_cbom_siem_governance/k8s_validating_admission_cbom_cel.yaml",
            "patches/industry_plan_b/b6_cbom_siem_governance/in_toto_cbom_attestation_policy.json",
            "patches/industry_plan_b/b6_cbom_siem_governance/otel_collector_cryptoshield_pipeline.yaml",
            "patches/industry_plan_b/b6_cbom_siem_governance/compliance_control_matrix_cnsa2_dora_pci4.yaml",
        ),
        rationale="Mutable tags (@v3/@main/unpinned docker://) and keyless-only signing without secondary HSM/KMS key pinning expose release pipelines to silent supply-chain hijack.",
    ),
    StandardAlgorithmMatch(
        canonical_name="Ed448-SIGNATURE",
        category="SSH/JWT/Signing",
        aliases=("ed448", "ssh-ed448", "1.3.101.113"),
        standard_ids={
            "oid": "1.3.101.113 (id-Ed448)",
            "rfc": "RFC 8032",
            "policy": "Excluded from Chrome WebPKI CA chains & NSA PP-26-4956 / CNSA 2.0",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="B4",
        priority="P1",
        current_status="DEPRECATED_DEADLINE",
        classical_security_bits=222.8,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Use NIST-P384 (ecdsa-with-SHA384) for WebPKI/PP-26-4956 interim compliance + short-lived certs",
        long_term_pqc_target="ML-DSA-87 (FIPS 204) / SLH-DSA (FIPS 205)",
        patch_kit_artifacts=(
            "patches/wave1/p0_webpki_tls/cert_manager_p384_issuer.yaml",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/step_ssh_p384_ca.sh",
        ),
        rationale="446-bit subgroup (222.8b classical), but Ed448 is not permitted for Chrome WebPKI CAs or NSA PP-26-4956 / CNSA 2.0 signing.",
    ),
    # ------------------------------------------------------------------
    # B5 [P1] secp256k1 Bitcoin & Ethereum Custody (Zero L1 Hardfork)
    # ------------------------------------------------------------------
    StandardAlgorithmMatch(
        canonical_name="secp256k1",
        category="Custody",
        aliases=(
            "secp256k1", "1.3.132.0.10", "0x0016", "es256k",
            "koblitz-256", "p2pk", "p2tr", "p2mr", "bip-360", "bip-380", "eip-7702", "erc-4337",
            "bitcoin-ecdsa", "ethereum-ecdsa",
            "btc-descriptor-p2pk-or-combo", "btc-descriptor-taproot-exposed",
            "eth-eip7702-delegation-custody-risk", "custody-policy-guardrail-weak",
            "custody-eip7702-or-descriptor-weak", "sec-btc-extended-privkey",
            "custody-psbt-hsm-mpc-weak", "psbt-non-all-sighash", "psbt-missing-utxo-verification",
            "psbt-missing-bip32-derivation", "psbt-excessive-fee-or-invalid-value", "psbt-xprv-leak",
            "btc-psbt-taproot-exposed", "btc-psbt-p2pk-raw-pubkey-exposed",
            "hsm-key-extractable-enabled", "hsm-blind-signing-enabled", "hsm-unhedged-ecdsa-nonce",
            "hsm-missing-post-sign-verify", "hsm-fips-level-weak",
            "safe-delegatecall-enabled", "safe-blind-eth-sign-enabled", "safe-unlimited-erc20-approval",
            "safe-timelock-too-short", "safe-threshold-too-low",
            "mpc-legacy-gg18-gg20-bitforge", "mpc-missing-zkp-or-abort", "mpc-colocated-shares-or-low-t",
        ),
        standard_ids={
            "oid": "1.3.132.0.10",
            "tls_group": "0x0016 (secp256k1, deprecated in TLS 1.3)",
            "jws_alg": "ES256K (RFC 8812)",
            "paper": "Google QAI arXiv:2603.28846 (480k physical qubits); GLV endomorphism",
        },
        epistemic_tag="PEER_REVIEWED",
        plan_b_workstream="B5",
        priority="P1",
        current_status="AT_RISK_HNDL",
        classical_security_bits=127.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Zero address reuse (hash-hidden P2WPKH/P2WSH/BIP-360 P2MR; avoid P2TR & EIP-7702 cold EOAs) + standalone CommitRevealCustodyVault.sol + ERC-4337 CommitRevealCustodyGuard + FIPS 186-5 Hedged ECDSA",
        long_term_pqc_target="Bitcoin BIP-360 (P2MR) + Post-Quantum L1/AA Signature Verification (ERC-4337 / Safe ML-DSA/SLH-DSA)",
        patch_kit_artifacts=(
            "patches/wave2/p1_secp256k1_custody/CommitRevealCustodyVault.sol",
            "patches/wave2/p1_secp256k1_custody/secp256k1_custody_policy.json",
            "patches/industry_plan_b/b5_secp256k1_custody/btc_bip360_p2mr_readiness_checklist.yaml",
            "patches/industry_plan_b/b5_secp256k1_custody/safe_multisig_commit_reveal_policy.json",
            "patches/industry_plan_b/b5_secp256k1_custody/secp256k1_custody_sweep_dryrun.sh",
            "patches/industry_plan_b/b5_secp256k1_custody/btc_wsh_multisig_descriptor_policy.yaml",
            "patches/industry_plan_b/b5_secp256k1_custody/eth_erc4337_commit_reveal_guard.sol",
            "patches/industry_plan_b/b5_secp256k1_custody/eip7702_delegation_blocklist_policy.yaml",
            "patches/industry_plan_b/b5_secp256k1_custody/btc_psbt_airgap_signing_policy.yaml",
            "patches/industry_plan_b/b5_secp256k1_custody/hsm_pkcs11_hedged_ecdsa_policy.yaml",
            "patches/industry_plan_b/b5_secp256k1_custody/eth_safe_timelock_guard_policy.json",
            "patches/industry_plan_b/b5_secp256k1_custody/mpc_threshold_ecdsa_custody_policy.yaml",
        ),
        rationale="Exposed on-chain public keys face quantum recovery, while partial-nonce timing leaks (HNP lattice attacks) and single-fault glitches on pure deterministic RFC 6979 recover private keys; mandate FIPS 186-5 Hedged ECDSA + post-sign self-verify + hash-hidden keys.",
    ),
    # ------------------------------------------------------------------
    # COMPLIANT — Approved Interim Stopgaps (INTERIM_OK)
    # ------------------------------------------------------------------
    StandardAlgorithmMatch(
        canonical_name="TLS-1.3",
        category="WebPKI/TLS",
        aliases=("tlsv1.3", "tls1.3", "tls-1.3", "0x0304", "rfc8446"),
        standard_ids={
            "rfc": "IETF RFC 8446 (TLS 1.3)",
            "policy": "NSA PP-26-4956 Action 2 Required Protocol Floor",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="INTERIM_OK",
        current_status="INTERIM_OK",
        classical_security_bits=192.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Required transport protocol floor; pair with AES-256-GCM + RFC 10024 ML-KEM hybrid KEX for HNDL protection",
        long_term_pqc_target="TLS 1.3 + RFC 10024 SecP384r1MLKEM1024 (0x11ED) + ML-DSA-87",
        patch_kit_artifacts=(
            "patches/wave1/p0_webpki_tls/nginx_p384_tls13.conf",
            "patches/industry_plan_b/b1_webpki_proxies/postgresql_p384_tls13.conf",
            "patches/industry_plan_b/b1_webpki_proxies/redis_valkey_p384_tls13.conf",
            "patches/industry_plan_b/b1_webpki_proxies/kafka_broker_p384_tls13.properties",
            "patches/industry_plan_b/b1_webpki_proxies/php_tls13_p384_hardened.php",
            "patches/industry_plan_b/b1_webpki_proxies/mysql_mariadb_p384_tls13.cnf",
            "patches/industry_plan_b/b1_webpki_proxies/mongodb_p384_tls13.yaml",
            "patches/industry_plan_b/b1_webpki_proxies/rabbitmq_p384_tls13.conf",
            "patches/industry_plan_b/b1_webpki_proxies/nodejs_tls13_p384_server.mjs",
            "patches/industry_plan_b/b1_webpki_proxies/gunicorn_uvicorn_tls13_p384.py",
        ),
        rationale="Enforces ephemeral PFS and enables RFC 10024 PQ/T hybrid key exchange; HNDL safety depends on selected key-share group.",
    ),
    StandardAlgorithmMatch(
        canonical_name="BLS12-381",
        category="Pairing/ZK",
        aliases=("bls12-381", "bls12_381", "eip-2537", "eip2537", "evm-0x0b", "evm-0x0f"),
        standard_ids={
            "evm_precompiles": "0x0b..0x11 (Ethereum Pectra EIP-2537)",
            "paper": "Botrel ePrint 2026/2831 (STNFS = 120.4 bits)",
        },
        epistemic_tag="PEER_REVIEWED",
        plan_b_workstream="COMPLIANT",
        priority="INTERIM_OK",
        current_status="INTERIM_OK",
        classical_security_bits=120.4,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Acceptable interim bridge off BN254 (+25b STNFS via EIP-2537); pair with withdrawal rate-limits for high TVL",
        long_term_pqc_target="Hash-Based STARK / FRI (SP1 / Plonky3) & Post-Quantum Consensus Signatures (SLH-DSA / leanXMSS)",
        patch_kit_artifacts=(
            "patches/wave2/p0_bn254_migration/EIP2537BLS12381Verifier.sol",
            "patches/industry_plan_b/b2_bn254_zk/StarkBridgeSettlementAdapter.sol",
        ),
        rationale="+25 bits classical STNFS over BN254 (120.4b vs 95.4b), but still a pairing curve with a 255-bit subgroup requiring long-term STARK exit.",
    ),
    StandardAlgorithmMatch(
        canonical_name="NIST-P384",
        category="WebPKI/TLS",
        aliases=(
            "p-384", "p384", "secp384r1", "nistp384", "es384", "1.3.132.0.34",
            "0x0018", "group20", "dh20", "ecp384", "ecdsa-with-sha384", "ecdsa-sha2-nistp384",
        ),
        standard_ids={
            "oid": "1.3.132.0.34",
            "tls_group": "0x0018 (secp384r1)",
            "ike_dh_group": "20 (ECP-384)",
            "jws_alg": "ES384 (FIPS 186-5 Hedged ECDSA)",
            "policy": "NSA PP-26-4956 Action 3 Interim OK; Chrome 164 Compliant; FIPS 186-5 Hedged ECDSA",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="INTERIM_OK",
        current_status="INTERIM_OK",
        classical_security_bits=191.8,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Interim compliant (192b Pollard-rho; [HYPOTHETICAL_STRESS_TEST: 128b even under r/3]); mandate FIPS 186-5 Hedged ECDSA (RFC 6979 + fresh CSPRNG entropy + constant-time ladder + post-sign self-verify) + RFC 10024 hybrid KEX",
        long_term_pqc_target="SecP384r1MLKEM1024 (0x11ED) + ML-DSA-87 (FIPS 204) before NIST IR 8547 2030 deprecation",
        patch_kit_artifacts=(
            "patches/wave1/p0_webpki_tls/nginx_p384_tls13.conf",
            "patches/industry_plan_b/b1_webpki_proxies/postgresql_p384_tls13.conf",
            "patches/industry_plan_b/b1_webpki_proxies/redis_valkey_p384_tls13.conf",
            "patches/industry_plan_b/b1_webpki_proxies/kafka_broker_p384_tls13.properties",
            "patches/industry_plan_b/b1_webpki_proxies/php_tls13_p384_hardened.php",
            "patches/industry_plan_b/b1_webpki_proxies/mysql_mariadb_p384_tls13.cnf",
            "patches/industry_plan_b/b1_webpki_proxies/mongodb_p384_tls13.yaml",
            "patches/industry_plan_b/b1_webpki_proxies/rabbitmq_p384_tls13.conf",
            "patches/industry_plan_b/b1_webpki_proxies/nodejs_tls13_p384_server.mjs",
            "patches/industry_plan_b/b1_webpki_proxies/gunicorn_uvicorn_tls13_p384.py",
        ),
        rationale="Approved NSA PP-26-4956 & Chrome 164 interim bridge. Signing MUST enforce FIPS 186-5 Hedged ECDSA (RFC 6979 + fresh CSPRNG + constant-time ladder + post-sign self-verify) to defeat both partial-nonce HNP lattice attacks and single-fault glitches on pure deterministic RFC 6979.",
    ),
    StandardAlgorithmMatch(
        canonical_name="NIST-P521",
        category="WebPKI/TLS",
        aliases=(
            "p-521", "p521", "secp521r1", "nistp521", "es512", "1.3.132.0.35",
            "0x0019", "group21", "dh21", "ecp521", "ecdsa-sha2-nistp521",
        ),
        standard_ids={
            "oid": "1.3.132.0.35",
            "tls_group": "0x0019 (secp521r1)",
            "ike_dh_group": "21 (ECP-521)",
            "policy": "NSA PP-26-4956 Action 3 Interim OK",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="INTERIM_OK",
        current_status="INTERIM_OK",
        classical_security_bits=260.3,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Interim compliant (260b classical margin); add RFC 10024 ML-KEM hybrid for HNDL",
        long_term_pqc_target="ML-KEM-1024 (FIPS 203) + ML-DSA-87 (FIPS 204)",
        patch_kit_artifacts=("patches/industry_plan_b/b1_webpki_proxies/haproxy_p384_tls13.cfg",),
        rationale="Highest classical prime-curve margin (260.3 bits); interim compliant while transitioning to FIPS 203/204.",
    ),
    StandardAlgorithmMatch(
        canonical_name="RSA-3072-4096",
        category="WebPKI/TLS",
        aliases=("rsa-3072", "rsa3072", "rsa-4096", "rsa4096", "modp4096", "group16", "dh16"),
        standard_ids={
            "ike_dh_group": "16 (MODP-4096)",
            "policy": "NSA PP-26-4956 Action 3 Interim Floor (Explicitly verified >= 3072-bit RSA / >= 4096-bit MODP)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="INTERIM_OK",
        current_status="INTERIM_OK",
        classical_security_bits=128.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Acceptable interim floor when modulus >= 3072b is verified; prefer P-384 and pair KEX with RFC 10024/8784",
        long_term_pqc_target="ML-DSA-87 (FIPS 204) / SLH-DSA (FIPS 205)",
        patch_kit_artifacts=("patches/wave1/p1_ssh_jwt_signing/sshd_p384_hardened.conf",),
        rationale="Meets NSA PP-26-4956 Action 3 interim floor (>=3072-bit RSA / >=4096-bit MODP) while migrating to CNSA 2.0 PQC.",
    ),
    StandardAlgorithmMatch(
        canonical_name="SHA-256",
        category="Symmetric/Hash",
        aliases=("sha-256", "sha256", "2.16.840.1.101.3.4.2.1", "sha3-256"),
        standard_ids={
            "oid": "2.16.840.1.101.3.4.2.1 (id-sha256)",
            "policy": "FIPS 180-4 Approved; below NSA CNSA 2.0 SHA-384/SHA-512 floor",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="INTERIM_OK",
        current_status="INTERIM_OK",
        classical_security_bits=128.0,
        quantum_resistant_or_hndl_safe=False,
        plan_b_quick_match="Acceptable for commercial integrity/hashing; upgrade to SHA-384/SHA-512 for CNSA 2.0 compliance",
        long_term_pqc_target="SHA-384 / SHA-512 (CNSA 2.0 >= 192b quantum security floor)",
        patch_kit_artifacts=("patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py",),
        rationale="128-bit classical collision resistance remains sound commercially, while CNSA 2.0 mandates SHA-384/SHA-512 for >=192-bit quantum margin.",
    ),
    # ------------------------------------------------------------------
    # COMPLIANT — Commercial PQC / Symmetric-Safe (COMPLIANT_PQC)
    # ------------------------------------------------------------------
    StandardAlgorithmMatch(
        canonical_name="CHACHA20-POLY1305",
        category="Symmetric/Hash",
        aliases=("chacha20-poly1305", "tls_chacha20_poly1305_sha256", "0x1303"),
        standard_ids={
            "tls_cipher": "0x1303 (TLS_CHACHA20_POLY1305_SHA256)",
            "rfc": "RFC 8439 (Commercial 256-bit AEAD; NOT on NSA CNSA 2.0 list)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="COMPLIANT_PQC",
        current_status="COMMERCIAL_PQC_COMPLIANT",
        classical_security_bits=256.0,
        quantum_resistant_or_hndl_safe=True,
        plan_b_quick_match="Commercial 256-bit AEAD safe against Grover; prefer AES-256-GCM (0x1302) for strict CNSA 2.0 / FIPS 140-3",
        long_term_pqc_target="AES-256-GCM + SHA-384 (CNSA 2.0) or ChaCha20-Poly1305 (commercial)",
        patch_kit_artifacts=("patches/industry_plan_b/b1_webpki_proxies/haproxy_p384_tls13.cfg",),
        rationale="256-bit symmetric commercial AEAD; excluded from CNSA 2.0 which mandates AES-256-GCM + SHA-384.",
    ),
    StandardAlgorithmMatch(
        canonical_name="AES-256-GCM-SIV",
        category="Symmetric/Hash",
        aliases=(
            "aes-256-gcm-siv", "aes256-gcm-siv", "aes-256-gcmsiv",
            "rfc8452", "rfc-8452", "aead_aes_256_gcm_siv", "aes_256_gcm_siv",
        ),
        standard_ids={
            "rfc": "IETF RFC 8452 (AES-GCM-SIV: Nonce-Misuse-Resistant Authenticated Encryption)",
            "policy": "Commercial PQC Compliant 256-bit AEAD for VM/Container/Snapshot Hosts (Use AES-256-GCM where strict CNSA 2.0 is mandated)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="COMPLIANT_PQC",
        current_status="COMMERCIAL_PQC_COMPLIANT",
        classical_security_bits=256.0,
        quantum_resistant_or_hndl_safe=True,
        plan_b_quick_match="Nonce-misuse-resistant 256-bit AEAD (RFC 8452) defeating GCM Forbidden Attack on VM/container snapshot rollback; still rotate keys post-restore",
        long_term_pqc_target="AES-256-GCM-SIV (RFC 8452 snapshot-safe AEAD) or CNSA 2.0 AES-256-GCM with HSM-enforced unique nonces",
        patch_kit_artifacts=(
            "patches/wave3/runux_kernel/src/esp_rfc8784_ppk.rs",
            "patches/industry_plan_b/b1_webpki_proxies/openssl35_rfc10024_hybrid.cnf",
        ),
        rationale="Synthetic-IV (SIV) derives authentication tag and counter key from both nonce and plaintext, preventing universal GF(2^128) GHASH-key recovery under accidental VM snapshot nonce reuse while preserving 256-bit Grover safety.",
    ),
    StandardAlgorithmMatch(
        canonical_name="SHA3-384-512",
        category="Symmetric/Hash",
        aliases=("sha3-384", "sha3-512"),
        standard_ids={
            "standards": "NIST FIPS 202 (Commercial PQC-safe hash; CNSA 2.0 specifies FIPS 180-4 SHA-384/512)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="COMPLIANT_PQC",
        current_status="COMMERCIAL_PQC_COMPLIANT",
        classical_security_bits=192.0,
        quantum_resistant_or_hndl_safe=True,
        plan_b_quick_match="FIPS 202 quantum-safe >=192b hash; use FIPS 180-4 SHA-384/SHA-512 when strict CNSA 2.0 is required",
        long_term_pqc_target="SHA-384 / SHA-512 (CNSA 2.0) or SHA3-384 / SHA3-512 (NIST FIPS 202)",
        patch_kit_artifacts=("patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py",),
        rationale="Provides >= 192-bit quantum collision/preimage security under NIST FIPS 202 (distinct from CNSA 2.0 SHA-2 mandate).",
    ),
    StandardAlgorithmMatch(
        canonical_name="ROSENPASS-HYBRID-PSK",
        category="VPN/IKE",
        aliases=("rosenpass",),
        standard_ids={
            "protocol": "Rosenpass (Classic McEliece + Kyber/ML-KEM -> WireGuard 256-bit PSK)",
            "policy": "Commercial Post-Quantum VPN Sidecar (Non-CNSA 2.0)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="COMPLIANT_PQC",
        current_status="COMMERCIAL_PQC_COMPLIANT",
        classical_security_bits=256.0,
        quantum_resistant_or_hndl_safe=True,
        plan_b_quick_match="Continuously rotates 256-bit WireGuard PSKs using post-quantum Classic McEliece + ML-KEM",
        long_term_pqc_target="Rosenpass PQ-PSK (commercial) or IKEv2 RFC 9370 ML-KEM-1024 + RFC 8784 PPK (CNSA 2.0)",
        patch_kit_artifacts=(
            "patches/wave1/p1_vpn_psk_ppk/rosenpass_sidecar.toml",
            "patches/industry_plan_b/b3_vpn_ipsec/rosenpass_wireguard_hybrid.toml",
        ),
        rationale="Defense-in-depth post-quantum PSK rotation for WireGuard; commercial PQC solution (Classic McEliece is non-CNSA).",
    ),
    StandardAlgorithmMatch(
        canonical_name="OPENSSH-HYBRID-PQC-KEX",
        category="SSH/JWT/Signing",
        aliases=("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"),
        standard_ids={
            "ssh_kex": "mlkem768x25519-sha256 (OpenSSH 9.9+), sntrup761x25519-sha512",
            "policy": "Commercial OpenSSH Post-Quantum Hybrid Key Exchange",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="COMPLIANT_PQC",
        current_status="COMMERCIAL_PQC_COMPLIANT",
        classical_security_bits=192.0,
        quantum_resistant_or_hndl_safe=True,
        plan_b_quick_match="Closes SSH HNDL immediately; combine with ecdsa-sha2-nistp384 short-lived step-ssh certificates",
        long_term_pqc_target="OpenSSH ML-KEM-1024 hybrid KEX + ML-DSA-87 SSH certificates",
        patch_kit_artifacts=("patches/wave1/p1_ssh_jwt_signing/sshd_p384_hardened.conf",),
        rationale="Protects SSH session confidentiality against quantum HNDL today across OpenSSH 9.x/10.x.",
    ),
    StandardAlgorithmMatch(
        canonical_name="RFC10024-X25519MLKEM768",
        category="PQC/Hybrid",
        aliases=("x25519mlkem768", "0x11ec", "secp256r1mlkem768", "0x11eb", "mlkem768", "ml-kem-768", "0x0201", "fips-203-768"),
        standard_ids={
            "tls_group": "0x11EC (X25519MLKEM768), 0x11EB (SecP256r1MLKEM768)",
            "rfc": "IETF RFC 10024 (PQ/T Hybrid TLS 1.3) + NIST FIPS 203 Category 3",
            "policy": "Commercial PQC Compliant (Upgrade to SecP384r1MLKEM1024 for NSA CNSA 2.0 Cat 5)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="COMPLIANT_PQC",
        current_status="COMMERCIAL_PQC_COMPLIANT",
        classical_security_bits=192.0,
        quantum_resistant_or_hndl_safe=True,
        plan_b_quick_match="Production commercial web PQ/T hybrid KEX (upgrade to SecP384r1MLKEM1024 / 0x11ED for NSS/CNSA 2.0)",
        long_term_pqc_target="ML-KEM-768 (commercial) or ML-KEM-1024 (CNSA 2.0 FIPS 203) + ML-DSA-87 (FIPS 204)",
        patch_kit_artifacts=(
            "patches/wave1/p0_webpki_tls/nginx_p384_tls13.conf",
            "patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs",
        ),
        rationale="Standardized IETF RFC 10024 Category 3 hybrid key exchange closing HNDL commercially; CNSA 2.0 requires ML-KEM-1024 (Cat 5).",
    ),
    StandardAlgorithmMatch(
        canonical_name="NIST-PQC-CAT1-CAT3",
        category="PQC/Hybrid",
        aliases=("ml-kem-512", "mlkem512", "0x0200", "ml-dsa-44", "mldsa44", "ml-dsa-65", "mldsa65"),
        standard_ids={
            "standards": "NIST FIPS 203 (ML-KEM-512 Cat 1) / FIPS 204 (ML-DSA-44/65 Cat 2/3)",
            "policy": "Commercial NIST PQC (Below NSA CNSA 2.0 Category 5 ML-KEM-1024 / ML-DSA-87)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="COMPLIANT_PQC",
        current_status="COMMERCIAL_PQC_COMPLIANT",
        classical_security_bits=128.0,
        quantum_resistant_or_hndl_safe=True,
        plan_b_quick_match="Valid commercial NIST PQC parameter set; upgrade to ML-KEM-1024 & ML-DSA-87 for CNSA 2.0",
        long_term_pqc_target="ML-KEM-1024 (FIPS 203) + ML-DSA-87 (FIPS 204) for NSS/CNSA 2.0",
        patch_kit_artifacts=("patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs",),
        rationale="Standardized NIST FIPS 203/204 lower-category parameter sets; compliant commercially but excluded from CNSA 2.0 Cat 5.",
    ),
    StandardAlgorithmMatch(
        canonical_name="SLH-DSA-FIPS205",
        category="PQC/Hybrid",
        aliases=("slh-dsa", "slh-dsa-sha2-256s", "slh-dsa-shake-256f", "sphincs+"),
        standard_ids={
            "standards": "NIST FIPS 205 (Stateless Hash-Based Digital Signature Standard)",
            "policy": "Commercial NIST PQC Standard (Not on NSA CNSA 2.0 list; CNSA 2.0 uses ML-DSA-87 + LMS/XMSS)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="COMPLIANT_PQC",
        current_status="COMMERCIAL_PQC_COMPLIANT",
        classical_security_bits=256.0,
        quantum_resistant_or_hndl_safe=True,
        plan_b_quick_match="Conservative stateless hash-based signature (zero lattice assumptions); use ML-DSA-87 or LMS/XMSS if CNSA 2.0 mandated",
        long_term_pqc_target="SLH-DSA (FIPS 205) / ML-DSA-87 (FIPS 204)",
        patch_kit_artifacts=("patches/industry_plan_b/b4_ssh_jwt_supplychain/cosign_dual_sign_workflow.yml",),
        rationale="Stateless hash-based FIPS 205 signature resilient to lattice breakthroughs; commercially standardized outside CNSA 2.0.",
    ),
    # ------------------------------------------------------------------
    # COMPLIANT — Full NSA CNSA 2.0 Target Algorithms (CNSA_2_0_COMPLIANT)
    # ------------------------------------------------------------------
    StandardAlgorithmMatch(
        canonical_name="SHA-384-512",
        category="Symmetric/Hash",
        aliases=(
            "sha-384", "sha384", "sha-512", "sha512",
            "2.16.840.1.101.3.4.2.2", "2.16.840.1.101.3.4.2.3",
        ),
        standard_ids={
            "oids": "2.16.840.1.101.3.4.2.2 (SHA-384), 2.16.840.1.101.3.4.2.3 (SHA-512)",
            "policy": "NSA CNSA 2.0 Compliant (FIPS 180-4)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="COMPLIANT_PQC",
        current_status="CNSA_2_0_COMPLIANT",
        classical_security_bits=192.0,
        quantum_resistant_or_hndl_safe=True,
        plan_b_quick_match="Already CNSA 2.0 compliant — no hash migration required",
        long_term_pqc_target="SHA-384 / SHA-512 (FIPS 180-4 CNSA 2.0)",
        patch_kit_artifacts=("patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py",),
        rationale="Meets NSA CNSA 2.0 >= 192-bit quantum-safe hash standard.",
    ),
    StandardAlgorithmMatch(
        canonical_name="JWS-HS384-HS512",
        category="SSH/JWT/Signing",
        aliases=("hs384", "hs512"),
        standard_ids={
            "rfc": "RFC 7518 (HMAC-SHA-384 / HMAC-SHA-512)",
            "policy": "Plan B B4 Single-Issuer / Same-Trust-Domain Internal Token Guard ONLY (>=48B HS384, >=64B HS512, TTL <= 15m; use ES384/ML-DSA-87 across services)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="COMPLIANT_PQC",
        current_status="CNSA_2_0_COMPLIANT",
        classical_security_bits=192.0,
        quantum_resistant_or_hndl_safe=True,
        plan_b_quick_match="Restrict strictly to single-issuer / same-trust-domain internal tokens (>=48B/64B secret, zero external verifier blast radius); mandate asymmetric ES384 (Hedged) whenever multiple verifier microservices exist",
        long_term_pqc_target="Single-issuer internal HS384/HS512 ONLY, or asymmetric ML-DSA-87 (FIPS 204) / Hedged ES384 for multi-service verifiers",
        patch_kit_artifacts=(
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py",
            "patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.mjs",
        ),
        rationale="Uses CNSA 2.0 SHA-384/512 symmetric MACs immune to Shor, but any compromised verifier holding the shared secret can forge arbitrary tokens; restrict to single-issuer / same-trust-domain internal tokens and mandate ES384 (Hedged) or ML-DSA-87 for multi-service verification.",
    ),
    StandardAlgorithmMatch(
        canonical_name="AES-256-GCM",
        category="Symmetric/Hash",
        aliases=("aes-256-gcm", "aes256-gcm", "aes_gcm_c256", "tls_aes_256_gcm_sha384", "0x1302", "encr_aes_gcm_16_256"),
        standard_ids={
            "tls_cipher": "0x1302 (TLS_AES_256_GCM_SHA384)",
            "ike_encr": "AES-256-GCM (256-bit key + 4B salt)",
            "policy": "NSA CNSA 2.0 Compliant (FIPS 197 + SP 800-38D — strictly unique nonces required)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="COMPLIANT_PQC",
        current_status="CNSA_2_0_COMPLIANT",
        classical_security_bits=256.0,
        quantum_resistant_or_hndl_safe=True,
        plan_b_quick_match="CNSA 2.0 compliant ONLY with strict nonce uniqueness; warn against VM/container snapshot nonce reuse (Forbidden Attack) — use AES-256-GCM-SIV (RFC 8452) or enforce post-restore key rotation on snapshot-capable hosts",
        long_term_pqc_target="AES-256-GCM (strictly unique nonces / post-restore key rotation) or AES-256-GCM-SIV (RFC 8452) on snapshot-capable hosts",
        patch_kit_artifacts=("patches/wave3/runux_kernel/src/esp_rfc8784_ppk.rs",),
        rationale="Full 256-bit symmetric AEAD security against Grover, but a single nonce reuse under VM/container snapshot rollback leaks the GF(2^128) GHASH key (Forbidden Attack) enabling universal forgery; use AES-256-GCM-SIV (RFC 8452) or strict post-restore key rotation on snapshot-capable hosts.",
    ),
    StandardAlgorithmMatch(
        canonical_name="RFC8784-PPK-AND-WG-PSK-256",
        category="VPN/IKE",
        aliases=("rfc8784", "rfc-8784", "ppk", "use_ppk", "wg-psk", "presharedkey"),
        standard_ids={
            "rfc": "IETF RFC 8784 (IKEv2 PPK) / WireGuard Noise 256-bit PSK",
            "policy": "NSA PP-26-4956 & CNSA 2.0 Symmetric Quantum-Resistant HNDL Floor",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="COMPLIANT_PQC",
        current_status="CNSA_2_0_COMPLIANT",
        classical_security_bits=256.0,
        quantum_resistant_or_hndl_safe=True,
        plan_b_quick_match="Already meets Plan B highest-ROI HNDL defense (rotate >=256-bit keys periodically)",
        long_term_pqc_target="Combine with IKEv2 RFC 9370 ML-KEM-1024 + RFC 8784 Mandatory 256-bit PPK",
        patch_kit_artifacts=(
            "patches/industry_plan_b/b3_vpn_ipsec/libreswan_rfc8784_ppk.conf",
            "patches/industry_plan_b/b3_vpn_ipsec/wireguard_psk_rotator.sh",
            "patches/wave3/runux_kernel/src/esp_rfc8784_ppk.rs",
        ),
        rationale="256-bit symmetric key mixing neutralizes HNDL immediately with ~0% CPU overhead.",
    ),
    StandardAlgorithmMatch(
        canonical_name="STATEFUL-HASH-SIG-LMS-XMSS",
        category="PQC/Hybrid",
        aliases=("lms", "hss", "xmss", "xmssmt", "sp-800-208", "rfc8554", "rfc8391"),
        standard_ids={
            "standards": "NIST SP 800-208; IETF RFC 8554 (LMS/HSS); RFC 8391 (XMSS)",
            "policy": "NSA CNSA 2.0 Compliant for Firmware & Software Signing (Hardware HSM/TPM Monotonic State Counter Required)",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="COMPLIANT_PQC",
        current_status="CNSA_2_0_COMPLIANT",
        classical_security_bits=256.0,
        quantum_resistant_or_hndl_safe=True,
        plan_b_quick_match="Mandate hardware HSM/TPM monotonic state counter (NEVER VM/container disk state, as WOTS+ leaf reuse breaks security) or migrate to stateless SLH-DSA / ML-DSA-87",
        long_term_pqc_target="LMS/XMSS strictly inside HSM/TPM monotonic-counter hardware, or stateless SLH-DSA (FIPS 205) / ML-DSA-87 (FIPS 204)",
        patch_kit_artifacts=("patches/industry_plan_b/b4_ssh_jwt_supplychain/cosign_dual_sign_workflow.yml",),
        rationale="Hash-based WOTS+ one-time leaves suffer catastrophic forgery after even a single VM/container snapshot rollback reuses a leaf index; require hardware HSM/TPM monotonic counter isolation or stateless SLH-DSA / ML-DSA-87.",
    ),
    StandardAlgorithmMatch(
        canonical_name="CNSA2-MLKEM1024-MLDSA87",
        category="PQC/Hybrid",
        aliases=(
            "secp384r1mlkem1024", "0x11ed",
            "ml-kem-1024", "mlkem1024", "0x0202", "2.16.840.1.101.3.4.4.3",
            "ml-dsa-87", "mldsa87", "2.16.840.1.101.3.4.3.19",
        ),
        standard_ids={
            "oids": "2.16.840.1.101.3.4.4.3 (ML-KEM-1024), 2.16.840.1.101.3.4.3.19 (ML-DSA-87)",
            "tls_group": "0x11ED (SecP384r1MLKEM1024), 0x0202 (MLKEM1024)",
            "policy": "NSA CNSA 2.0 / NIST FIPS 203 & 204 Category 5 Target State",
        },
        epistemic_tag="OFFICIAL_POLICY",
        plan_b_workstream="COMPLIANT",
        priority="COMPLIANT_PQC",
        current_status="CNSA_2_0_COMPLIANT",
        classical_security_bits=256.0,
        quantum_resistant_or_hndl_safe=True,
        plan_b_quick_match="Target CNSA 2.0 / NIST FIPS 203 & 204 Category 5 end-state — no migration required",
        long_term_pqc_target="ML-KEM-1024 (FIPS 203) + ML-DSA-87 (FIPS 204)",
        patch_kit_artifacts=("patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs",),
        rationale="Meets full NSA CNSA 2.0 Category 5 post-quantum confidentiality and authentication mandates.",
    ),
)

_NORM_RE = re.compile(r"[^a-z0-9.]+")


def _norm_key(token: str) -> str:
    return _NORM_RE.sub("-", token.strip().lower()).strip("-")


def _validate_catalog_invariants() -> None:
    """Enforce internal consistency across every catalog entry at module load time."""
    seen_names = set()
    for e in STANDARD_ALGORITHM_CATALOG:
        if e.canonical_name in seen_names:
            raise ValueError(f"Duplicate canonical_name: {e.canonical_name}")
        seen_names.add(e.canonical_name)
        if e.plan_b_workstream not in VALID_WORKSTREAMS:
            raise ValueError(f"Invalid workstream {e.plan_b_workstream} in {e.canonical_name}")
        if e.priority not in _PRIORITY_RANK or e.current_status not in _STATUS_RANK:
            raise ValueError(f"Invalid priority/status in {e.canonical_name}")
        if e.current_status == "FORBIDDEN" and e.priority != "P0":
            raise ValueError(f"FORBIDDEN entry {e.canonical_name} must have priority='P0'")
        if e.priority in ("P0", "P1"):
            if e.plan_b_workstream == "COMPLIANT":
                raise ValueError(f"Actionable entry {e.canonical_name} cannot use workstream COMPLIANT")
            if e.current_status in ("INTERIM_OK", "COMMERCIAL_PQC_COMPLIANT", "CNSA_2_0_COMPLIANT"):
                raise ValueError(f"Actionable entry {e.canonical_name} cannot have compliant status {e.current_status}")
        else:
            if e.plan_b_workstream != "COMPLIANT":
                raise ValueError(f"Compliant/Interim entry {e.canonical_name} must use workstream COMPLIANT")
            if e.current_status not in ("INTERIM_OK", "COMMERCIAL_PQC_COMPLIANT", "CNSA_2_0_COMPLIANT"):
                raise ValueError(f"Compliant/Interim entry {e.canonical_name} has non-compliant status {e.current_status}")
        if e.priority == "COMPLIANT_PQC" and not e.quantum_resistant_or_hndl_safe:
            raise ValueError(f"COMPLIANT_PQC entry {e.canonical_name} must set quantum_resistant_or_hndl_safe=True")


def _build_alias_index() -> Dict[str, StandardAlgorithmMatch]:
    _validate_catalog_invariants()
    idx: Dict[str, StandardAlgorithmMatch] = {}
    for entry in STANDARD_ALGORITHM_CATALOG:
        for raw in (entry.canonical_name,) + entry.aliases:
            for form in (
                raw.strip().lower(),
                _norm_key(raw),
                raw.strip().lower().replace("-", "").replace("_", ""),
            ):
                if not form:
                    continue
                existing = idx.get(form)
                if existing is not None and existing.canonical_name != entry.canonical_name:
                    raise ValueError(
                        f"Alias collision on {form!r}: {existing.canonical_name} vs {entry.canonical_name}"
                    )
                idx[form] = entry
    return idx


_ALIAS_INDEX: Dict[str, StandardAlgorithmMatch] = _build_alias_index()


def risk_precedence_key(entry: Dict[str, Any]) -> Tuple[int, int, float, str]:
    """Worst-case sort key (smaller tuple = higher cryptographic risk)."""
    return (
        _PRIORITY_RANK.get(str(entry.get("priority", "")), 9),
        _STATUS_RANK.get(str(entry.get("current_status", "")), 9),
        float(entry.get("classical_security_bits", 999.0)),
        str(entry.get("canonical_name", "")),
    )


def match_standard_algorithm(query: str) -> Optional[Dict[str, Any]]:
    """Deterministically match an algorithm name, OID, TLS/IKE hex/group, JWS alg, or SSH token to Plan B."""
    if not isinstance(query, str) or not query.strip() or len(query) > MAX_QUERY_LENGTH:
        return None
    q_low = query.strip().lower()
    candidates = (q_low, _norm_key(q_low), q_low.replace("-", "").replace("_", ""))
    for key in candidates:
        hit = _ALIAS_INDEX.get(key)
        if hit is not None:
            out = asdict(hit)
            out["matched_query"] = query
            out["matched_standard"] = hit.canonical_name
            return out
    return None


def match_worst_case_standards(tokens: Sequence[str]) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """Match all tokens without first-match-wins bias and return `(worst_case_match, all_unique_matches)`."""
    by_name: Dict[str, Dict[str, Any]] = {}
    for tok in tokens:
        if not isinstance(tok, str) or not tok.strip():
            continue
        hit = match_standard_algorithm(tok)
        if hit is not None:
            by_name.setdefault(hit["canonical_name"], hit)
    if not by_name:
        return None, []
    ordered = sorted(by_name.values(), key=risk_precedence_key)
    return ordered[0], ordered


def _extract_tokens_from_string(value: str, *, field_name: str = "field") -> List[str]:
    cleaned = value.strip()
    if not cleaned:
        return []
    if len(cleaned) > 1024:
        raise ValueError(f"CBOM {field_name} exceeds maximum safe token length (1024 chars)")
    toks = [cleaned]
    for part in re.split(r"[\s,/():;]+", cleaned):
        if part:
            toks.append(part)
    return toks


def match_cbom_to_plan_b(cbom_doc: Dict[str, Any]) -> Dict[str, Any]:
    """Fail-closed match of every `cryptographic-asset` in a CycloneDX 1.6 CBOM against Plan B targets."""
    if not isinstance(cbom_doc, dict):
        raise ValueError("Invalid CycloneDX CBOM document (expected JSON object)")
    if cbom_doc.get("bomFormat") != "CycloneDX":
        raise ValueError("Invalid CycloneDX CBOM document (bomFormat must be 'CycloneDX')")
    spec_ver = cbom_doc.get("specVersion")
    if not isinstance(spec_ver, str) or not spec_ver.strip():
        raise ValueError("Invalid CycloneDX CBOM document (missing non-empty 'specVersion')")
    components = cbom_doc.get("components")
    if not isinstance(components, list):
        raise ValueError("Invalid CycloneDX CBOM document (missing 'components' list)")

    matched_assets: List[Dict[str, Any]] = []
    unmapped_assets: List[str] = []
    counts = {"P0": 0, "P1": 0, "INTERIM_OK": 0, "COMPLIANT_PQC": 0, "UNMAPPED": 0}
    scanned_crypto_assets = 0
    non_crypto_skipped = 0

    for idx, comp in enumerate(components):
        if not isinstance(comp, dict):
            raise ValueError(f"Malformed CBOM component at index {idx}: expected JSON object")

        comp_type = comp.get("type")
        if comp_type is not None and not isinstance(comp_type, str):
            raise ValueError(f"Malformed CBOM component type at index {idx}: expected string")
        cp = comp.get("cryptoProperties")
        if cp is not None and not isinstance(cp, dict):
            raise ValueError(f"Malformed cryptoProperties at component index {idx}: expected JSON object")

        # In valid mixed SBOM+CBOM documents, skip non-crypto components (libraries/applications) cleanly (case-insensitive)
        if comp_type is not None and comp_type.strip().lower() != "cryptographic-asset" and cp is None:
            non_crypto_skipped += 1
            continue
        scanned_crypto_assets += 1

        cp_dict = cp if isinstance(cp, dict) else {}
        algo_props = cp_dict.get("algorithmProperties")
        if algo_props is not None and not isinstance(algo_props, dict):
            raise ValueError(f"Malformed algorithmProperties at component index {idx}")
        algo_dict = algo_props if isinstance(algo_props, dict) else {}

        rcmp = cp_dict.get("relatedCryptoMaterialProperties")
        if rcmp is not None and not isinstance(rcmp, dict):
            raise ValueError(f"Malformed relatedCryptoMaterialProperties at component index {idx}")
        rcmp_dict = rcmp if isinstance(rcmp, dict) else {}

        proto_props = cp_dict.get("protocolProperties")
        if proto_props is not None and not isinstance(proto_props, dict):
            raise ValueError(f"Malformed protocolProperties at component index {idx}")
        proto_dict = proto_props if isinstance(proto_props, dict) else {}

        raw_props = comp.get("properties")
        if raw_props is not None and not isinstance(raw_props, list):
            raise ValueError(f"Malformed properties list at component index {idx}")

        prop_map: Dict[str, str] = {}
        extra_tokens: List[str] = []
        for prop in raw_props or []:
            if not isinstance(prop, dict):
                raise ValueError(f"Malformed property item at component index {idx}")
            pname = prop.get("name")
            pval = prop.get("value")
            if isinstance(pname, str) and isinstance(pval, str):
                prop_map[pname] = pval.strip()
                if pname in ("socrate:matched_token", "socrate:algorithm") and pval.strip():
                    extra_tokens.append(pval.strip())

        # CRITICAL GUARD (Findings 2 & L2-3): Compromised / deactivated key material MUST fail closed immediately
        # even if `assetType` is omitted, BEFORE tokenizing component names (which may contain directory paths).
        asset_type = str(cp_dict.get("assetType", "") or "").lower()
        mat_state = str(rcmp_dict.get("state", "") or "").lower()
        mat_type = str(rcmp_dict.get("type", "") or "").lower()
        if (
            (asset_type == "related-crypto-material" or bool(rcmp_dict))
            and (
                mat_state in ("compromised", "deactivated")
                or (mat_type == "private-key" and prop_map.get("socrate:severity") == "CRITICAL")
            )
        ):
            worst_hit = match_standard_algorithm("compromised-private-key")
            assert worst_hit is not None
            all_hits = [worst_hit]
        else:
            probe_tokens: List[str] = []
            comp_name = comp.get("name") if isinstance(comp.get("name"), str) else ""

            # 1. Explicit OID, curve, and synthesized parameterSetIdentifier (native CycloneDX 1.6)
            for fname, field in (("oid", cp_dict.get("oid")), ("curve", algo_dict.get("curve"))):
                if isinstance(field, str) and field.strip():
                    probe_tokens.extend(_extract_tokens_from_string(field, field_name=fname))

            param_set = algo_dict.get("parameterSetIdentifier")
            mode = algo_dict.get("mode")
            if param_set is not None and not isinstance(param_set, str):
                raise ValueError(f"Malformed parameterSetIdentifier at component index {idx}")
            if mode is not None and not isinstance(mode, str):
                raise ValueError(f"Malformed mode at component index {idx}")
            if isinstance(param_set, str) and param_set.strip():
                if len(param_set.strip()) > 256:
                    raise ValueError("CBOM parameterSetIdentifier exceeds maximum safe length (256 chars)")
                ps = param_set.strip()
                probe_tokens.append(ps)
                if comp_name.strip():
                    if len(comp_name.strip()) > 1024:
                        raise ValueError("CBOM name exceeds maximum safe token length (1024 chars)")
                    base = comp_name.strip().split()[0]
                    if isinstance(mode, str) and mode.strip():
                        if len(mode.strip()) > 64:
                            raise ValueError("CBOM mode exceeds maximum safe length (64 chars)")
                        # Emit ONLY mode-qualified token (never strip ECB/CBC into mode-less AES-256!)
                        probe_tokens.append(f"{base}-{ps}-{mode.strip()}")
                    else:
                        probe_tokens.append(f"{base}-{ps}")

            # 2. Native CycloneDX 1.6 protocolProperties (TLS version + strictly validated cipherSuites)
            p_type = proto_dict.get("type")
            p_ver = proto_dict.get("version")
            if isinstance(p_type, str) and isinstance(p_ver, str) and p_type.strip() and p_ver.strip():
                if len(p_type.strip()) > 64 or len(p_ver.strip()) > 64:
                    raise ValueError("CBOM protocolProperties type/version exceeds maximum safe length")
                probe_tokens.append(f"{p_type.strip()}v{p_ver.strip()}")
                probe_tokens.append(f"{p_type.strip()}-{p_ver.strip()}")
            c_suites = proto_dict.get("cipherSuites")
            if c_suites is not None:
                if not isinstance(c_suites, list):
                    raise ValueError(f"Malformed protocolProperties.cipherSuites at component index {idx}")
                for cs in c_suites:
                    if not isinstance(cs, dict):
                        raise ValueError(f"Malformed cipherSuite item at component index {idx}")
                    cs_name = cs.get("name")
                    if cs_name is not None:
                        if not isinstance(cs_name, str):
                            raise ValueError(f"Malformed cipherSuite.name at component index {idx}")
                        probe_tokens.extend(_extract_tokens_from_string(cs_name, field_name="cipherSuite.name"))
                    cs_ids = cs.get("identifiers")
                    if cs_ids is not None:
                        if not isinstance(cs_ids, list):
                            raise ValueError(f"Malformed cipherSuite.identifiers at component index {idx}")
                        for cid in cs_ids:
                            if not isinstance(cid, str):
                                raise ValueError(f"Malformed cipherSuite.identifier at component index {idx}")
                            probe_tokens.extend(_extract_tokens_from_string(cid, field_name="cipherSuite.identifier"))

            # 3. Component name & SocrateAI matched_token properties (evaluated ALL together — never first-match-wins!)
            if comp_name.strip():
                probe_tokens.extend(_extract_tokens_from_string(comp_name, field_name="name"))
            for et in extra_tokens:
                probe_tokens.extend(_extract_tokens_from_string(et, field_name="matched_token"))

            worst_hit, all_hits = match_worst_case_standards(probe_tokens)

        if worst_hit is not None:
            prio = worst_hit["priority"]
            counts[prio] = counts.get(prio, 0) + 1
            matched_assets.append({
                "cbom_component": comp.get("name", "unknown"),
                "bom_ref": comp.get("bom-ref", ""),
                "matched_standard": worst_hit["canonical_name"],
                "all_matched_standards": [h["canonical_name"] for h in all_hits],
                "plan_b_workstream": worst_hit["plan_b_workstream"],
                "priority": prio,
                "current_status": worst_hit["current_status"],
                "quantum_resistant_or_hndl_safe": worst_hit["quantum_resistant_or_hndl_safe"],
                "plan_b_quick_match": worst_hit["plan_b_quick_match"],
                "long_term_pqc_target": worst_hit["long_term_pqc_target"],
                "patch_kit_artifacts": list(worst_hit["patch_kit_artifacts"]),
            })
        else:
            counts["UNMAPPED"] += 1
            unmapped_assets.append(str(comp.get("name", "unknown")))

    empty_cbom_warning = scanned_crypto_assets == 0
    return {
        "matcher": "SocrateAI-Standard-Crypto-PlanB-Matcher",
        "version": "1.2.0",
        "components_scanned": scanned_crypto_assets,
        "non_crypto_components_skipped": non_crypto_skipped,
        "matched_count": len(matched_assets),
        "unmapped_count": len(unmapped_assets),
        "empty_cbom_warning": empty_cbom_warning,
        "priority_counts": counts,
        "action_required": empty_cbom_warning or (counts["P0"] + counts["P1"] + counts["UNMAPPED"]) > 0,
        "matches": matched_assets,
        "unmapped_components": unmapped_assets,
    }


def propose_standard_migration_matrix(workstream: Optional[str] = None) -> List[Dict[str, Any]]:
    """Return the complete Plan B standard algorithm matching & migration matrix (optionally filtered by B1..B5/COMPLIANT)."""
    ws_filter: Optional[str] = None
    if workstream is not None:
        if not isinstance(workstream, str) or not workstream.strip():
            raise ValueError("workstream must be a non-empty string in {B1, B2, B3, B4, B5, COMPLIANT}")
        ws_filter = workstream.strip().upper()
        if ws_filter not in VALID_WORKSTREAMS:
            raise ValueError(
                f"Invalid workstream {workstream!r}; expected one of {sorted(VALID_WORKSTREAMS)}"
            )
    out: List[Dict[str, Any]] = []
    for entry in STANDARD_ALGORITHM_CATALOG:
        if ws_filter and entry.plan_b_workstream != ws_filter:
            continue
        out.append(asdict(entry))
    return out


def standard_matrix_to_markdown(entries: Sequence[Dict[str, Any]]) -> str:
    """Render the Plan B standard algorithm matching matrix as a clean Markdown table with explicit Epistemic tier."""
    lines = [
        "| Workstream | Priority | Standard Algorithm | Epistemic | Status | Classical (b) | QR/HNDL-Safe? | Plan B Quick Match (Non-PQC / Symmetric) | Long-Term PQC Target |",
        "| :---: | :---: | :--- | :---: | :--- | ---: | :---: | :--- | :--- |",
    ]
    for e in entries:
        lines.append(
            f"| `{e['plan_b_workstream']}` | **{e['priority']}** | `{e['canonical_name']}` | `{e['epistemic_tag']}` "
            f"| `{e['current_status']}` | {e['classical_security_bits']:.1f} "
            f"| {'YES' if e['quantum_resistant_or_hndl_safe'] else 'NO'} "
            f"| {e['plan_b_quick_match']} | {e['long_term_pqc_target']} |"
        )
    return "\n".join(lines)
