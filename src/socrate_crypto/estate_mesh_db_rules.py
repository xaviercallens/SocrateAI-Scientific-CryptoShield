"""Modular estate rules: Service-Mesh mTLS (Istio/Linkerd), Database TLS (PostgreSQL/MySQL),
and Cloud KMS / HSM key policies (Terraform & Pulumi).

Structured as a standalone rule-family module with declarative metadata (Roadmap Direction 4 & 7)
so contributors can add or audit rules without reading the full scanner engine.
"""

from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional, Sequence, Tuple

MESH_DB_KMS_RULE_WORKSTREAMS: Dict[str, Tuple[str, str, str]] = {
    "service-mesh-mtls-weak": (
        "B1",
        "P0",
        "Enforce Istio PeerAuthentication `mtls.mode: STRICT`, DestinationRule `tls.mode: ISTIO_MUTUAL`, and Linkerd authenticated policies (never `PERMISSIVE`, `DISABLE`, or `all-unauthenticated`).",
    ),
    "database-server-tls-weak": (
        "B1",
        "P1",
        "Enforce PostgreSQL `ssl = on` + `ssl_min_protocol_version = 'TLSv1.3'` and MySQL/MariaDB `require_secure_transport = ON` + `tls_version = TLSv1.3`.",
    ),
    "cloud-kms-hsm-policy-weak": (
        "B5",
        "P1",
        "Enable automatic KMS key rotation (`enable_key_rotation = true` / `enableKeyRotation: true`), scope KMS IAM principals strictly (never `Principal: '*'` with `kms:*`), and upgrade RSA-2048/P-256 KMS keys to RSA>=3072/P-384 or PQC.",
    ),
}

MESH_DB_KMS_STANDARD_FALLBACK: Dict[str, str] = {
    "service-mesh-mtls-weak": "tlsv1.2",
    "database-server-tls-weak": "tlsv1.2",
    "cloud-kms-hsm-policy-weak": "p-256",
}

# -- Istio & Linkerd service-mesh mTLS
_YAML_KIND_RE = re.compile(r"^\s*kind\s*:\s*['\"]?([A-Za-z0-9_.-]+)['\"]?\s*$")
_ISTIO_MTLS_MODE_RE = re.compile(r"^\s*mode\s*:\s*['\"]?(PERMISSIVE|DISABLE)['\"]?\s*$", re.IGNORECASE)
_ISTIO_TLS_DISABLE_RE = re.compile(r"^\s*mode\s*:\s*['\"]?DISABLE['\"]?\s*$", re.IGNORECASE)
_LINKERD_UNAUTH_POLICY_RE = re.compile(
    r"\b(?:accessPolicy|defaultInboundPolicy)\s*:\s*['\"]?all-unauthenticated['\"]?",
    re.IGNORECASE,
)
_LINKERD_UNAUTH_BLOCK_RE = re.compile(r"^\s*unauthenticated\s*:\s*\{\s*\}\s*$")

# -- PostgreSQL & MySQL/MariaDB server TLS
_PG_SSL_OFF_RE = re.compile(r"^\s*ssl\s*[:=]\s*['\"]?(?:off|false|0)['\"]?\s*$", re.IGNORECASE)
_PG_RDS_FORCE_SSL_OFF_RE = re.compile(
    r"\brds\.force_ssl\b[^\n]{0,40}[:=]\s*['\"]?(?:0|off|false)['\"]?",
    re.IGNORECASE,
)
_PG_SSL_MIN_PROTO_RE = re.compile(
    r"\bssl_min_protocol_version\b\s*[:=]\s*['\"]?(SSLv[23]|TLSv1(?:\.[012])?)(?![.\d])['\"]?",
    re.IGNORECASE,
)
_PG_TF_PARAM_NAME_RE = re.compile(
    r"""^\s*name\s*=\s*["'](ssl|rds\.force_ssl|ssl_min_protocol_version|require_secure_transport|tls_version)["']""",
    re.IGNORECASE,
)
_PG_TF_PARAM_VAL_RE = re.compile(r"""^\s*value\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_MYSQL_REQ_SECURE_OFF_RE = re.compile(
    r"\brequire_secure_transport\b\s*[:=]\s*['\"]?(?:off|false|0)['\"]?",
    re.IGNORECASE,
)
_MYSQL_TLS_VER_LEGACY_RE = re.compile(
    r"\btls_version\b\s*[:=]\s*['\"]?[^'\"\n]*\b(TLSv1(?:\.0|\.1)?)(?![.\d])",
    re.IGNORECASE,
)

# -- Cloud KMS / HSM policies in Terraform & Pulumi
_TF_ROTATION_FALSE_RE = re.compile(r"^\s*enable_key_rotation\s*=\s*false\b", re.IGNORECASE)
_TF_GCP_KMS_ROTATION_RE = re.compile(
    r"""^\s*rotation_period\s*=\s*['"](\d+(?:\.\d+)?)s['"]""",
    re.IGNORECASE,
)
_TF_GCP_KMS_PURPOSE_RE = re.compile(
    r"""^\s*purpose\s*=\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)
_GCP_KMS_MAX_ROTATION_SECONDS = 31536000  # 365 days
_GCP_KMS_SYMMETRIC_PURPOSES = frozenset({"ENCRYPT_DECRYPT", "RAW_ENCRYPT_DECRYPT"})
_PULUMI_KMS_CTX_RE = re.compile(
    r"\b(?:kms\.Key|kms\.CryptoKey|keyvault\.Key|aws\.kms|gcp\.kms|azure[_-]native[.:]keyvault|@pulumi/aws|pulumi_aws|pulumi_gcp|pulumi_azure)\b",
    re.IGNORECASE,
)
_PULUMI_ROTATION_FALSE_RE = re.compile(
    r"\b(?:enableKeyRotation|enable_key_rotation)\s*[:=]\s*(?:false|False)\b"
)
_PULUMI_KMS_SPEC_WEAK_RE = re.compile(
    r"""\b(?:customerMasterKeySpec|customer_master_key_spec|keySpec|key_spec|algorithm)\s*[:=]\s*['"](RSA_2048|ECC_NIST_P256|EC_SIGN_P256_SHA256|RSA_SIGN_PSS_2048_SHA256|RSA_SIGN_PKCS1_2048_SHA256)['"]""",
    re.IGNORECASE,
)
_PULUMI_KV_WEAK_SIZE_RE = re.compile(r"\b(?:keySize|key_size)\s*[:=]\s*(1024|2048)\b")
_PULUMI_KV_WEAK_CURVE_RE = re.compile(r"""\b(?:curveName|curve_name|curve)\s*[:=]\s*['"](P-256|P-256K)['"]""", re.IGNORECASE)
_KMS_WILDCARD_PRINCIPAL_RE = re.compile(
    r"""["']Principal["']\s*:\s*(?:["']\*["']|\{\s*["']AWS["']\s*:\s*["']\*["']\s*\})""",
    re.IGNORECASE,
)
_KMS_WILDCARD_ACTION_RE = re.compile(r"""["']kms:\*["']""", re.IGNORECASE)
_KMS_EFFECT_ALLOW_RE = re.compile(r"""["']Effect["']\s*:\s*["']Allow["']""", re.IGNORECASE)


def scan_mesh_db_kms_estate(
    rel: str,
    name_lower: str,
    ext_lower: str,
    active_lines: Sequence[Tuple[int, str]],
    add: Callable[..., None],
    already_flagged_db_lines: Optional[Sequence[int]] = None,
    already_flagged_mesh_lines: Optional[Sequence[int]] = None,
) -> None:
    """Scan a single file's comment-stripped active lines for Service-Mesh mTLS, DB TLS, and KMS/Pulumi policies."""
    if not active_lines:
        return
    skip_db_lines = set(already_flagged_db_lines or ())
    skip_mesh_lines = set(already_flagged_mesh_lines or ())

    def emit(rule_id: str, severity: str, standard: str, lineno: int, summary: str, token: str) -> None:
        add(
            rule_id=rule_id,
            severity=severity,
            standard=standard,
            location=f"{rel}:{lineno}",
            summary=summary,
            remediation=MESH_DB_KMS_RULE_WORKSTREAMS[rule_id][2],
            matched_token=token,
        )

    joined = "\n".join(a for _, a in active_lines)
    joined_lower = joined.lower()

    is_yaml = ext_lower in {".yml", ".yaml"}
    is_tf = ext_lower in {".tf", ".hcl", ".tfvars"}
    is_json = ext_lower == ".json"
    is_db_conf = (
        name_lower in {"postgresql.conf", "my.cnf", "mysqld.cnf", "mariadb.cnf"}
        or ext_lower in {".conf", ".cnf", ".ini", ".yml", ".yaml", ".tf", ".hcl", ".json", ".properties"}
    )
    is_pg_context = (
        "postgres" in name_lower
        or "pg_" in name_lower
        or "ssl_min_protocol_version" in joined_lower
        or "rds.force_ssl" in joined_lower
        or "shared_buffers" in joined_lower
        or "max_connections" in joined_lower
    )
    is_linkerd_yaml = is_yaml and (
        "linkerd.io" in joined_lower
        or "defaultinboundpolicy" in joined_lower
        or "accesspolicy:" in joined_lower
        or "serverauthorization" in joined_lower
    )
    is_pulumi_code = (
        ext_lower in {".ts", ".js", ".py", ".go", ".cs", ".yaml", ".yml"}
        and bool(_PULUMI_KMS_CTX_RE.search(joined))
    )

    # Track YAML multi-document kind (`---`) and Istio `tls:` sub-block
    current_kind = ""
    in_istio_tls_block = False
    istio_tls_ind = -1
    # Track Terraform parameter blocks (`name = ...` / `value = ...`), `aws_kms_key`, and `google_kms_crypto_key`
    tf_resource = ""
    pending_tf_param_name = ""
    pending_tf_param_line = 0
    gcp_kms_block: Optional[Dict[str, object]] = None
    kms_wildcard_principal_line = 0
    kms_has_wildcard_action = False
    kms_has_allow_effect = False

    def flush_gcp_kms_block() -> None:
        nonlocal gcp_kms_block
        if gcp_kms_block is None:
            return
        purpose = str(gcp_kms_block["purpose"]).upper()
        if purpose in _GCP_KMS_SYMMETRIC_PURPOSES:
            if not gcp_kms_block["rotation_found"]:
                emit(
                    "cloud-kms-hsm-policy-weak",
                    "MEDIUM",
                    "GCP Cloud KMS Best Practices / NIST SP 800-57",
                    int(gcp_kms_block["start_line"]),
                    "Terraform `google_kms_crypto_key` symmetric key omits `rotation_period` (automatic key rotation disabled; set <= 31536000s / 365d).",
                    "tf-gcp-kms-rotation-missing",
                )
            else:
                rot_secs = float(gcp_kms_block["rotation_secs"])
                if rot_secs > _GCP_KMS_MAX_ROTATION_SECONDS:
                    emit(
                        "cloud-kms-hsm-policy-weak",
                        "MEDIUM",
                        "GCP Cloud KMS Best Practices / NIST SP 800-57",
                        int(gcp_kms_block["rotation_line"]),
                        f"Terraform `google_kms_crypto_key` sets `rotation_period = \"{gcp_kms_block['rotation_raw']}\"` (> 365 days / 31536000s).",
                        "tf-gcp-kms-rotation-too-long",
                    )
        gcp_kms_block = None

    for lineno, act in active_lines:
        s = act.strip()
        if not s:
            continue

        # -- Service-Mesh mTLS: Istio & Linkerd
        if is_yaml:
            if s == "---":
                current_kind = ""
                in_istio_tls_block = False
                istio_tls_ind = -1
                continue
            ind = len(act) - len(act.lstrip(" "))
            if in_istio_tls_block and ind <= istio_tls_ind:
                in_istio_tls_block = False
                istio_tls_ind = -1
            km = _YAML_KIND_RE.match(act)
            if km:
                current_kind = km.group(1)
                in_istio_tls_block = False
                istio_tls_ind = -1
            if current_kind == "PeerAuthentication" and lineno not in skip_mesh_lines:
                mm = _ISTIO_MTLS_MODE_RE.match(act)
                if mm:
                    mode_u = mm.group(1).upper()
                    sev = "CRITICAL" if mode_u == "DISABLE" else "HIGH"
                    emit(
                        "service-mesh-mtls-weak",
                        sev,
                        "Istio PeerAuthentication / NIST SP 800-204A / NSA Zero Trust",
                        lineno,
                        f"Istio `PeerAuthentication` sets `mtls.mode: {mode_u}` (allows cleartext mesh traffic; enforce `STRICT`).",
                        f"istio-peerauth-mtls-{mode_u.lower()}",
                    )
            elif current_kind == "DestinationRule":
                if re.match(r"^\s*tls\s*:\s*$", act):
                    in_istio_tls_block = True
                    istio_tls_ind = ind
                elif in_istio_tls_block and lineno not in skip_mesh_lines and _ISTIO_TLS_DISABLE_RE.match(act):
                    emit(
                        "service-mesh-mtls-weak",
                        "CRITICAL",
                        "Istio DestinationRule / NIST SP 800-204A",
                        lineno,
                        "Istio `DestinationRule` sets `trafficPolicy.tls.mode: DISABLE` (sends cleartext upstream; use `ISTIO_MUTUAL`).",
                        "istio-destrule-tls-disable",
                    )

            if is_linkerd_yaml and lineno not in skip_mesh_lines:
                if _LINKERD_UNAUTH_POLICY_RE.search(act):
                    emit(
                        "service-mesh-mtls-weak",
                        "HIGH",
                        "Linkerd Policy / NIST SP 800-204A / Zero Trust mTLS",
                        lineno,
                        "Linkerd policy allows `all-unauthenticated` traffic (bypassing mesh mTLS identity verification).",
                        "linkerd-unauthenticated-policy",
                    )
                elif current_kind in {"AuthorizationPolicy", "ServerAuthorization"} and _LINKERD_UNAUTH_BLOCK_RE.match(act):
                    emit(
                        "service-mesh-mtls-weak",
                        "HIGH",
                        "Linkerd Policy / NIST SP 800-204A / Zero Trust mTLS",
                        lineno,
                        f"Linkerd `{current_kind}` sets `unauthenticated: {{}}` (accepts unauthenticated non-mTLS clients).",
                        "linkerd-unauthenticated-allow",
                    )

        # -- Database Server TLS: PostgreSQL & MySQL / MariaDB
        if is_db_conf and lineno not in skip_db_lines:
            if is_pg_context and _PG_SSL_OFF_RE.match(act):
                emit(
                    "database-server-tls-weak",
                    "CRITICAL",
                    "PostgreSQL TLS Hardening / NSA PP-26-4956 / PCI DSS 4.0",
                    lineno,
                    "PostgreSQL disables server TLS (`ssl = off`).",
                    "postgres-ssl-disabled",
                )
            if _PG_RDS_FORCE_SSL_OFF_RE.search(act):
                emit(
                    "database-server-tls-weak",
                    "CRITICAL",
                    "PostgreSQL RDS TLS Hardening / PCI DSS 4.0",
                    lineno,
                    "PostgreSQL parameter `rds.force_ssl` is disabled (`0` / `off`).",
                    "postgres-ssl-disabled",
                )
            m_pg_min = _PG_SSL_MIN_PROTO_RE.search(act)
            if m_pg_min:
                ver = m_pg_min.group(1)
                sev = "MEDIUM" if ver.lower() == "tlsv1.2" else "HIGH"
                emit(
                    "database-server-tls-weak",
                    sev,
                    "PostgreSQL TLS Hardening / RFC 8996 / NSA PP-26-4956",
                    lineno,
                    f"PostgreSQL `ssl_min_protocol_version` allows `{ver}` (raise to `'TLSv1.3'`).",
                    f"postgres-tls-min-{ver.lower()}",
                )
            if _MYSQL_REQ_SECURE_OFF_RE.search(act):
                emit(
                    "database-server-tls-weak",
                    "HIGH",
                    "MySQL/MariaDB TLS Hardening / PCI DSS 4.0",
                    lineno,
                    "MySQL/MariaDB sets `require_secure_transport = OFF` (permits cleartext client connections).",
                    "mysql-require-secure-transport-off",
                )
            m_my_tls = _MYSQL_TLS_VER_LEGACY_RE.search(act)
            if m_my_tls:
                emit(
                    "database-server-tls-weak",
                    "HIGH",
                    "MySQL/MariaDB TLS Hardening / RFC 8996",
                    lineno,
                    f"MySQL/MariaDB `tls_version` enables deprecated protocol `{m_my_tls.group(1)}` (restrict to `TLSv1.3`).",
                    f"mysql-tls-version-{m_my_tls.group(1).lower()}",
                )

        # -- Terraform DB parameter blocks & AWS/GCP KMS key policies
        if is_tf:
            rm = re.match(r'^\s*resource\s+"([^"]+)"', act)
            if rm:
                flush_gcp_kms_block()
                tf_resource = rm.group(1)
                pending_tf_param_name = ""
                if tf_resource == "google_kms_crypto_key":
                    gcp_kms_block = {
                        "start_line": lineno,
                        "depth": act.count("{") - act.count("}"),
                        "purpose": "ENCRYPT_DECRYPT",
                        "rotation_found": False,
                        "rotation_line": 0,
                        "rotation_secs": 0.0,
                        "rotation_raw": "",
                    }
                    if int(gcp_kms_block["depth"]) <= 0 and "{" in act:
                        flush_gcp_kms_block()
            elif gcp_kms_block is not None:
                m_gcp_purpose = _TF_GCP_KMS_PURPOSE_RE.match(act)
                if m_gcp_purpose:
                    gcp_kms_block["purpose"] = m_gcp_purpose.group(1).strip().upper()
                m_gcp_rot = _TF_GCP_KMS_ROTATION_RE.match(act)
                if m_gcp_rot:
                    gcp_kms_block["rotation_found"] = True
                    gcp_kms_block["rotation_line"] = lineno
                    gcp_kms_block["rotation_secs"] = float(m_gcp_rot.group(1))
                    gcp_kms_block["rotation_raw"] = f"{m_gcp_rot.group(1)}s"
                gcp_kms_block["depth"] = int(gcp_kms_block["depth"]) + act.count("{") - act.count("}")
                if int(gcp_kms_block["depth"]) <= 0:
                    flush_gcp_kms_block()
            pm_n = _PG_TF_PARAM_NAME_RE.match(act)
            if pm_n:
                pending_tf_param_name = pm_n.group(1).lower()
                pending_tf_param_line = lineno
            elif pending_tf_param_name:
                pm_v = _PG_TF_PARAM_VAL_RE.match(act)
                if pm_v:
                    pval = pm_v.group(1).strip()
                    pl = pval.lower()
                    if pending_tf_param_name in {"ssl", "rds.force_ssl"} and pl in {"0", "off", "false"}:
                        emit(
                            "database-server-tls-weak",
                            "CRITICAL",
                            "PostgreSQL Terraform Parameter Group / PCI DSS 4.0",
                            pending_tf_param_line,
                            f"Terraform DB parameter `{pending_tf_param_name} = \"{pval}\"` disables mandatory TLS.",
                            "postgres-ssl-disabled",
                        )
                    elif pending_tf_param_name == "ssl_min_protocol_version" and pl in {"sslv3", "tlsv1", "tlsv1.0", "tlsv1.1", "tlsv1.2"}:
                        sev = "MEDIUM" if pl == "tlsv1.2" else "HIGH"
                        emit(
                            "database-server-tls-weak",
                            sev,
                            "PostgreSQL Terraform Parameter Group / RFC 8996",
                            pending_tf_param_line,
                            f"Terraform DB parameter `ssl_min_protocol_version = \"{pval}\"` allows protocol below TLS 1.3.",
                            f"postgres-tls-min-{pl}",
                        )
                    elif pending_tf_param_name == "require_secure_transport" and pl in {"0", "off", "false"}:
                        emit(
                            "database-server-tls-weak",
                            "HIGH",
                            "MySQL Terraform Parameter Group / PCI DSS 4.0",
                            pending_tf_param_line,
                            "Terraform DB parameter `require_secure_transport` is disabled.",
                            "mysql-require-secure-transport-off",
                        )
                    elif pending_tf_param_name == "tls_version" and re.search(r"\bTLSv1(?:\.0|\.1)?(?![.\d])", pval, re.IGNORECASE):
                        emit(
                            "database-server-tls-weak",
                            "HIGH",
                            "MySQL Terraform Parameter Group / RFC 8996",
                            pending_tf_param_line,
                            f"Terraform DB parameter `tls_version = \"{pval}\"` enables deprecated TLS < 1.2.",
                            "mysql-tls-version-legacy",
                        )
                    pending_tf_param_name = ""

            if tf_resource == "aws_kms_key" and _TF_ROTATION_FALSE_RE.match(act):
                emit(
                    "cloud-kms-hsm-policy-weak",
                    "MEDIUM",
                    "AWS KMS Best Practices / NIST SP 800-57",
                    lineno,
                    "Terraform `aws_kms_key` sets `enable_key_rotation = false` (automatic annual key rotation disabled).",
                    "tf-kms-rotation-disabled",
                )

        # Wildcard KMS IAM policy in Terraform or JSON policy documents
        if is_tf or is_json:
            if _KMS_WILDCARD_PRINCIPAL_RE.search(act):
                kms_wildcard_principal_line = lineno
            if _KMS_WILDCARD_ACTION_RE.search(act):
                kms_has_wildcard_action = True
            if _KMS_EFFECT_ALLOW_RE.search(act):
                kms_has_allow_effect = True

        # -- Pulumi Cloud KMS / KeyVault policies
        if is_pulumi_code:
            if _PULUMI_ROTATION_FALSE_RE.search(act):
                emit(
                    "cloud-kms-hsm-policy-weak",
                    "MEDIUM",
                    "Pulumi Cloud KMS / NIST SP 800-57",
                    lineno,
                    "Pulumi KMS key disables automatic key rotation (`enableKeyRotation: false`).",
                    "pulumi-kms-rotation-disabled",
                )
            m_ps = _PULUMI_KMS_SPEC_WEAK_RE.search(act)
            if m_ps:
                emit(
                    "cloud-kms-hsm-policy-weak",
                    "MEDIUM",
                    "Pulumi Cloud KMS / NSA PP-26-4956 / NIST IR 8547",
                    lineno,
                    f"Pulumi KMS key configures quantum-vulnerable/below-floor spec `{m_ps.group(1)}`.",
                    f"pulumi-kms-{m_ps.group(1).lower()}",
                )
            m_pks = _PULUMI_KV_WEAK_SIZE_RE.search(act)
            if m_pks:
                sev_s = "HIGH" if int(m_pks.group(1)) < 2048 else "MEDIUM"
                emit(
                    "cloud-kms-hsm-policy-weak",
                    sev_s,
                    "Pulumi KeyVault / NSA PP-26-4956 (RSA >= 3072)",
                    lineno,
                    f"Pulumi KeyVault key configures `{m_pks.group(1)}`-bit RSA key (below 3072-bit floor).",
                    f"pulumi-keyvault-rsa-{m_pks.group(1)}",
                )
            m_pkc = _PULUMI_KV_WEAK_CURVE_RE.search(act)
            if m_pkc:
                emit(
                    "cloud-kms-hsm-policy-weak",
                    "MEDIUM",
                    "Pulumi KeyVault / CNSA 2.0 (P-384) / NIST IR 8547",
                    lineno,
                    f"Pulumi KeyVault key uses `{m_pkc.group(1)}` (below CNSA 2.0 P-384 floor).",
                    f"pulumi-keyvault-{m_pkc.group(1).lower()}",
                )

    flush_gcp_kms_block()

    if kms_wildcard_principal_line and kms_has_wildcard_action and kms_has_allow_effect:
        emit(
            "cloud-kms-hsm-policy-weak",
            "CRITICAL",
            "AWS KMS Policy Hardening / Least Privilege",
            kms_wildcard_principal_line,
            'KMS key policy grants `"Action": "kms:*"` to wildcard `"Principal": "*"` / `{"AWS": "*"}` (unrestricted public key access!).',
            "kms-policy-wildcard-principal",
        )
