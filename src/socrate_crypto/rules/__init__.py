"""Modular rule-family package for SocrateAI CryptoShield (Roadmap Direction 4).

Separates X.509 PKI auditing, binary/ASN.1 secret inspection, enterprise-estate rules,
and service-mesh / database / Cloud KMS rules into focused, independently testable modules
while keeping full backward-compatible re-exports in `socrate_crypto.tls_pki_auditor`.
"""

from __future__ import annotations

from ..enterprise_estate_rules import ENTERPRISE_RULE_WORKSTREAMS, scan_enterprise_estate
from ..estate_mesh_db_rules import (
    MESH_DB_KMS_RULE_WORKSTREAMS,
    MESH_DB_KMS_STANDARD_FALLBACK,
    scan_mesh_db_kms_estate,
)
from ..rule_catalog import RuleRecord
from .binary_secrets import (
    _MAX_BINARY_INSPECT_BYTES,
    _bip39_verdict,
    _decode_base32_private_key,
    _decode_headerless_b64_private_key,
    _decode_hex_der_private_key,
    _detect_binary_key_container,
    _find_der_key_container,
    _gunzip_bounded,
    _mask_secret_token,
    _pkcs12_bag_summary,
    _shannon_entropy,
    _sniff_text,
)
from .ai_crypto_supplychain import (
    AI_CRYPTO_SUPPLYCHAIN_RULE_ID,
    AI_CRYPTO_SUPPLYCHAIN_WORKSTREAMS,
    scan_ai_crypto_supplychain,
)
from .apple_silicon_dmp import (
    APPLE_SILICON_DMP_RULE_ID,
    APPLE_SILICON_DMP_WORKSTREAMS,
    scan_apple_silicon_dmp_advisory,
)
from .pki_x509 import (
    AuditFinding,
    CertSummary,
    audit_live_upstream_tls_cert,
    audit_pem_chain,
)

__all__ = [
    "AuditFinding",
    "CertSummary",
    "RuleRecord",
    "audit_pem_chain",
    "audit_live_upstream_tls_cert",
    "ENTERPRISE_RULE_WORKSTREAMS",
    "scan_enterprise_estate",
    "MESH_DB_KMS_RULE_WORKSTREAMS",
    "MESH_DB_KMS_STANDARD_FALLBACK",
    "scan_mesh_db_kms_estate",
    "AI_CRYPTO_SUPPLYCHAIN_RULE_ID",
    "AI_CRYPTO_SUPPLYCHAIN_WORKSTREAMS",
    "scan_ai_crypto_supplychain",
    "APPLE_SILICON_DMP_RULE_ID",
    "APPLE_SILICON_DMP_WORKSTREAMS",
    "scan_apple_silicon_dmp_advisory",
    "_MAX_BINARY_INSPECT_BYTES",
    "_shannon_entropy",
    "_detect_binary_key_container",
    "_pkcs12_bag_summary",
    "_find_der_key_container",
    "_sniff_text",
    "_gunzip_bounded",
    "_decode_hex_der_private_key",
    "_decode_base32_private_key",
    "_bip39_verdict",
    "_mask_secret_token",
    "_decode_headerless_b64_private_key",
]
