"""Declarative Rule Catalog and `--explain <rule>` engine for SocrateAI CryptoShield.

Provides a single declarative `RuleRecord` schema (id, family, severity, standard, file types,
trigger explanation, remediation, false-positive guidance, suppressibility, and drop-in templates)
so users can run `socrate-crypto explain <rule_id>` or `socrate-crypto quick-protect --explain <rule_id>`
to understand why a line matched and how to fix or safely suppress it.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Tuple


@dataclass(frozen=True)
class RuleRecord:
    """Declarative metadata for a CryptoShield detection rule."""

    rule_id: str
    family: str
    severity: str
    standard: str
    file_types: Tuple[str, ...]
    summary: str
    why_matched: str
    remediation: str
    suppressible: bool
    false_positive_notes: str
    reference: str
    templates: Tuple[str, ...] = ()


# Rich curated explanations for high-frequency OSS, enterprise, PKI, and new estate rules.
CURATED_RULE_RECORDS: Dict[str, RuleRecord] = {
    "crypto-weak-hash": RuleRecord(
        rule_id="crypto-weak-hash",
        family="hash",
        severity="MEDIUM",
        standard="CNSA 2.0 / FIPS 180-4",
        file_types=(".py", ".js", ".ts", ".java", ".cs", ".go", ".rs", ".conf", ".yaml"),
        summary="Weak hash algorithm (MD5/SHA-1) detected in cryptographic context.",
        why_matched=(
            "Matched an active code or config reference to MD5/SHA-1 cryptographic APIs "
            "(e.g. `hashlib.sha1`, `hashlib.md5`, `hashlib.new('sha1')`, `createHash('sha1')`, "
            "`MessageDigest.getInstance('SHA-1')`, `MD5.Create`, `hmac-sha1`). "
            "Python PEP 257 / Sphinx docstrings and `#` / `//` comments are masked automatically."
        ),
        remediation=(
            "Migrate cryptographic digests/HMACs to SHA-384 or SHA-512 (CNSA 2.0), or SHA-256 minimum "
            "for non-NSS applications. For non-cryptographic checksums in Python 3.9+, pass "
            "`usedforsecurity=False` and document the suppression if required."
        ),
        suppressible=True,
        false_positive_notes=(
            "Legacy cookie/cache compatibility (e.g. Flask `itsdangerous` default SHA-1) or non-security "
            "ETags/cache keys may legitimately reference SHA-1/MD5. Baseline them with `--write-baseline` "
            "or suppress a single reviewed line with `# cryptoshield: ignore[crypto-weak-hash] reason=...`."
        ),
        reference="https://csrc.nist.gov/publications/detail/fips/180/4/final",
        templates=(),
    ),
    "tls-legacy-protocol": RuleRecord(
        rule_id="tls-legacy-protocol",
        family="tls",
        severity="HIGH",
        standard="RFC 8996 / NSA PP-26-4956 Action 2",
        file_types=(".conf", ".cfg", ".yaml", ".yml", ".json", ".tf", ".hcl", ".properties", ".xml"),
        summary="Deprecated TLS/SSL protocol version (< TLS 1.3 or SSLv3/TLS 1.0/1.1) enabled.",
        why_matched=(
            "Matched an active proxy, runtime, or server directive permitting SSLv3, TLSv1.0, TLSv1.1, "
            "or TLSv1.2 where TLS 1.3 is required (excluding explicit negation syntax such as Postfix `!TLSv1`)."
        ),
        remediation=(
            "Set minimum TLS protocol to TLSv1.3 (`ssl_protocols TLSv1.3;` in Nginx, `protocols tls1.3` in Caddy, "
            "`MinVersion: tls.VersionTLS13` in Go) and prefer hybrid ML-KEM key exchange (`X25519MLKEM768`)."
        ),
        suppressible=True,
        false_positive_notes=(
            "Origin configs that intentionally keep TLS 1.2 for legacy clients can be baselined while migrating."
        ),
        reference="https://datatracker.ietf.org/doc/html/rfc8996",
        templates=(
            "patches/industry_plan_b/b1_webpki_proxies/nginx_p384_tls13.conf",
            "patches/industry_plan_b/b1_webpki_proxies/Caddyfile.p384_tls13",
        ),
    ),
    "ecc-p256-standalone": RuleRecord(
        rule_id="ecc-p256-standalone",
        family="ecc",
        severity="HIGH",
        standard="CNSA 2.0 / NIST IR 8547 / Chrome 164",
        file_types=(".conf", ".yaml", ".yml", ".tf", ".json", ".py", ".go", ".rs", ".java"),
        summary="Standalone P-256 / prime256v1 / secp256r1 curve configured without hybrid PQC.",
        why_matched=(
            "Matched an active curve/group directive naming `P-256`, `prime256v1`, or `secp256r1` "
            "outside a hybrid ML-KEM group."
        ),
        remediation=(
            "For key exchange, prioritize hybrid ML-KEM (`X25519MLKEM768` or `SecP384r1MLKEM1024`). "
            "For WebPKI CA/leaf signing, diversify away from P-256 using RSA-3072/4096 (interim hedge) "
            "or P-384 where CNSA 1.0 compliance requires it, then ML-DSA/SLH-DSA."
        ),
        suppressible=True,
        false_positive_notes=(
            "Classical fallback lists that already put `X25519MLKEM768` first may keep `X25519:P-384` for browser compatibility."
        ),
        reference="docs/THREAT_MODEL.md",
        templates=(
            "patches/industry_plan_b/b1_webpki_proxies/nginx_p384_tls13.conf",
            "patches/industry_plan_b/b1_webpki_proxies/haproxy_p384_tls13.cfg",
        ),
    ),
    "chrome164-p256-ca-distrust": RuleRecord(
        rule_id="chrome164-p256-ca-distrust",
        family="pki",
        severity="CRITICAL",
        standard="Google Chrome 164 CA Policy / NSA PP-26-4956",
        file_types=(".pem", ".crt", ".cer", ".der", ".yaml", ".yml", ".p12", ".pfx", ".jks"),
        summary="X.509 CA or certificate chain uses a P-256 (prime256v1) public key.",
        why_matched=(
            "Parsed an X.509 certificate (from a PEM/DER file, Kubernetes/OpenShift base64 Secret/caBundle, "
            "or PKCS#12/JKS keystore) whose public key OID is `prime256v1` (P-256)."
        ),
        remediation=(
            "Re-issue CA and leaf certificates with RSA-3072/4096 (interim WebPKI hedge) or P-384 (CNSA 1.0), "
            "and plan migration to ML-DSA/SLH-DSA where supported."
        ),
        suppressible=True,
        false_positive_notes=(
            "Self-generated test fixtures in `tests/` can be excluded in `.cryptoshieldignore` with justification."
        ),
        reference="docs/THREAT_MODEL.md",
        templates=("patches/industry_plan_b/b1_webpki_proxies/certmanager_p384_issuer.yaml",),
    ),
    "pp26-4956-rsa-below-3072": RuleRecord(
        rule_id="pp26-4956-rsa-below-3072",
        family="pki",
        severity="HIGH",
        standard="NIST SP 800-131A Rev 2 / NIST IR 8547 / NSA PP-26-4956",
        file_types=(".pem", ".crt", ".cer", ".der", ".yaml", ".yml", ".p12", ".pfx", ".jks"),
        summary="X.509 certificate uses an RSA modulus smaller than 3072 bits (e.g., RSA-1024 or RSA-2048).",
        why_matched=(
            "Parsed an X.509 certificate from disk, K8s manifest, or Java keystore with an RSA key size < 3072 bits."
        ),
        remediation="Re-issue the certificate with RSA-3072/4096 or P-384 (CNSA 1.0) / ML-DSA.",
        suppressible=True,
        false_positive_notes="Legacy third-party trust anchors inside default trust bundles can be baselined during rotation.",
        reference="https://csrc.nist.gov/pubs/ir/8547/ipd",
        templates=(),
    ),
    "sec-hardcoded-private-key": RuleRecord(
        rule_id="sec-hardcoded-private-key",
        family="secrets",
        severity="CRITICAL",
        standard="OWASP / Secret Hygiene",
        file_types=("*",),
        summary="Hardcoded PEM private key block detected in source or config.",
        why_matched="Detected a `-----BEGIN ... PRIVATE KEY-----` header in raw file contents (comments and docstrings are NOT exempted).",
        remediation="Remove the private key from version control, rotate/revoke it immediately, and load keys from HSM/KMS/Vault at runtime.",
        suppressible=False,
        false_positive_notes="Non-suppressible by design (`sec-*` findings cannot be baselined or inline-ignored). Generate throwaway test keys dynamically inside unit tests instead of committing PEM keys.",
        reference="docs/THREAT_MODEL.md",
        templates=(),
    ),
    "sec-raw-hex-private-key": RuleRecord(
        rule_id="sec-raw-hex-private-key",
        family="secrets",
        severity="CRITICAL",
        standard="OWASP / Secret Hygiene (Scenario #7)",
        file_types=("*",),
        summary="High-entropy raw hex private key or secret material detected.",
        why_matched="Detected a 64/96/128-character hex literal with Shannon entropy >= 3.2 adjacent to a secret/key identifier (excluding explicit public digest / seed contexts).",
        remediation="Move secrets to a secrets manager / environment variable and rotate exposed keys immediately.",
        suppressible=False,
        false_positive_notes="Documentation examples showing `SECRET_KEY = '<64 hex chars>'` trigger this rule; use clearly low-entropy placeholders (e.g. `replace-me-with-32-byte-secret`) or exclude `docs/` in `.cryptoshieldignore`.",
        reference="docs/SMALL_TEAMS.md",
        templates=(),
    ),
    "ibm-mq-tls-weak": RuleRecord(
        rule_id="ibm-mq-tls-weak",
        family="enterprise",
        severity="HIGH",
        standard="IBM MQ TLS 1.3 / RFC 8446 / PCI DSS 4.0",
        file_types=(".mqsc", ".conf", ".cfg", ".txt"),
        summary="IBM MQ channel disables mutual TLS (`SSLCAUTH(OPTIONAL)`) or configures non-PFS/legacy `SSLCIPH`.",
        why_matched="Matched `SSLCAUTH(OPTIONAL)`, non-PFS `SSLCIPH(TLS_RSA_WITH_...)`, or legacy CBC/SHA-1/NULL/RC4 CipherSpecs in MQSC channel definitions.",
        remediation="Enforce `SSLCAUTH(REQUIRED)` and `SSLCIPH(ANY_TLS13_OR_HIGHER)` or `TLS_AES_256_GCM_SHA384` on all MQ channels.",
        suppressible=True,
        false_positive_notes="None expected on valid MQSC channel definitions.",
        reference="https://www.ibm.com/docs/en/ibm-mq",
        templates=(),
    ),
    "api-gateway-jwt-mtls-weak": RuleRecord(
        rule_id="api-gateway-jwt-mtls-weak",
        family="enterprise",
        severity="HIGH",
        standard="RFC 8725 / RFC 6125 / API Gateway Hardening",
        file_types=(".xml", ".tf", ".yaml", ".yml"),
        summary="Enterprise API gateway (Apigee, Azure APIM, or Kong) configures weak JWT verification or disabled TLS/mTLS.",
        why_matched=(
            "Matched Apigee `<VerifyJWT>`/`<SSLInfo>` weak algorithm/validation flags, Azure APIM "
            "`<validate-jwt>` unsigned/non-expiring tokens or `azurerm_api_management_backend` disabled cert checks, "
            "or Kong `jwt`/`mtls-auth` missing `exp` in `claims_to_verify`, `skip_consumer_lookup: true`, or unpaired `anonymous:`."
        ),
        remediation=(
            "Require signed, expiring JWTs (`ES384`/`PS384`, `exp` in Kong `claims_to_verify`), enable upstream TLS cert validation "
            "and mTLS (`ClientAuthEnabled=true`, `validate_certificate_chain=true`), and pair Kong `anonymous:` with an `acl` plugin when intentional."
        ),
        suppressible=True,
        false_positive_notes="Kong `anonymous:` is automatically suppressed when paired with an `acl` plugin in the same `plugins:` scope.",
        reference="https://datatracker.ietf.org/doc/html/rfc8725",
        templates=("patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py",),
    ),
    "service-mesh-mtls-weak": RuleRecord(
        rule_id="service-mesh-mtls-weak",
        family="mesh",
        severity="HIGH",
        standard="NIST SP 800-204A / Istio & Linkerd Zero Trust mTLS",
        file_types=(".yaml", ".yml"),
        summary="Service mesh (Istio or Linkerd) disables or downgrades mTLS enforcement.",
        why_matched=(
            "Matched Istio `PeerAuthentication` with `mtls.mode: PERMISSIVE` or `DISABLE`, "
            "Istio `DestinationRule` with `tls.mode: DISABLE`, or Linkerd `all-unauthenticated` / `unauthenticated: {}`."
        ),
        remediation="Set Istio `PeerAuthentication` to `mtls.mode: STRICT`, `DestinationRule` to `ISTIO_MUTUAL`, and Linkerd policies to `all-authenticated` / `meshTLS`.",
        suppressible=True,
        false_positive_notes="Migration namespaces temporarily in `PERMISSIVE` mode can be baselined until sidecar rollout completes.",
        reference="https://csrc.nist.gov/pubs/sp/800/204/a/final",
        templates=(),
    ),
    "database-server-tls-weak": RuleRecord(
        rule_id="database-server-tls-weak",
        family="database",
        severity="HIGH",
        standard="PCI DSS 4.0 / RFC 8996 / PostgreSQL & MySQL TLS Hardening",
        file_types=(".conf", ".cnf", ".tf", ".hcl", ".yaml", ".yml", ".json"),
        summary="Database server (PostgreSQL or MySQL/MariaDB) disables TLS or allows protocol versions below TLS 1.3.",
        why_matched=(
            "Matched PostgreSQL `ssl = off` / `rds.force_ssl = 0` / `ssl_min_protocol_version` < `TLSv1.3`, "
            "or MySQL/MariaDB `require_secure_transport = OFF` / legacy `tls_version` (in config files or Terraform parameter groups)."
        ),
        remediation="Enable `ssl = on` and `ssl_min_protocol_version = 'TLSv1.3'` on PostgreSQL, and `require_secure_transport = ON` + `tls_version = TLSv1.3` on MySQL/MariaDB.",
        suppressible=True,
        false_positive_notes="Local development Docker Compose overrides can be excluded via `.cryptoshieldignore` if strictly non-production.",
        reference="https://www.postgresql.org/docs/current/ssl-tcp.html",
        templates=(),
    ),
    "cloud-kms-hsm-policy-weak": RuleRecord(
        rule_id="cloud-kms-hsm-policy-weak",
        family="kms",
        severity="MEDIUM",
        standard="NIST SP 800-57 / AWS KMS / Pulumi Cloud KMS Best Practices",
        file_types=(".tf", ".hcl", ".json", ".ts", ".js", ".py", ".go", ".yaml", ".yml"),
        summary="Cloud KMS / HSM policy disables rotation, allows wildcard `Principal: '*'` + `kms:*`, or uses below-floor RSA-2048/P-256 specs.",
        why_matched=(
            "Matched Terraform `aws_kms_key` `enable_key_rotation = false`, wildcard KMS key policy granting `kms:*` to `*`, "
            "or Pulumi KMS/KeyVault resources disabling rotation or specifying `RSA_2048`/`P-256`."
        ),
        remediation="Set `enable_key_rotation = true` / `enableKeyRotation: true`, scope KMS IAM principals to explicit account/role ARNs, and use RSA>=3072/P-384 or PQC where supported.",
        suppressible=True,
        false_positive_notes="Asymmetric AWS KMS keys do not support automatic rotation; baseline or suppress rotation findings specifically on asymmetric keys.",
        reference="https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final",
        templates=(),
    ),
    "sec-oci-private-key-in-layer": RuleRecord(
        rule_id="sec-oci-private-key-in-layer",
        family="secrets",
        severity="CRITICAL",
        standard="CWE-321 / CIS Docker Benchmark / NSA PP-26-4956",
        file_types=(".tar", ".tar.gz", ".pem", ".key"),
        summary="Private key material is baked into an effective OCI/Docker container image layer.",
        why_matched=(
            "Matched a PEM private key header (`-----BEGIN ... PRIVATE KEY-----`) in the effective "
            "filesystem state of an OCI or Docker-save image after applying layer whiteouts."
        ),
        remediation=(
            "Remove the private key from the Dockerfile/build context, purge it from image layers, "
            "inject keys at runtime via mounted secrets/KMS/Vault, and rotate the exposed key immediately."
        ),
        suppressible=False,
        false_positive_notes="Non-suppressible secret rule: rotate and remove leaked private key material from container images.",
        reference="docs/THREAT_MODEL.md",
        templates=(),
    ),
    "supplychain-unverified-ai-crypto-dep": RuleRecord(
        rule_id="supplychain-unverified-ai-crypto-dep",
        family="supplychain",
        severity="HIGH",
        standard="CWE-327 / Symbolic Software Dec 2026 Audit / FIPS 140-3",
        file_types=("Cargo.toml", "pyproject.toml", "requirements.txt", "package.json", "go.mod", "CMakeLists.txt", "Dockerfile"),
        summary="Unverified experimental or AI-generated cryptographic dependency referenced in build manifest.",
        why_matched=(
            "Matched an experimental or AI-generated cryptographic research dump (e.g., `anthropics/crypto-notes`, "
            "`fastpq`, `shannonkem`, `sylvanite`, `faest-prime`, `ekem-000028`) in an active dependency manifest. "
            "Per the Dec 23, 2026 Verification Facade audit, a 'proved in Lean' badge does not guarantee hardware "
            "constant-time execution (Apple M2 GoFetch DMP / AMD Zen 5 Hertzbleed) or FIPS 140-3 conformance."
        ),
        remediation=(
            "Replace with audited production cryptographic libraries (OpenSSL 3.5+, BoringSSL, AWS-LC, liboqs, "
            "or RustCrypto `ml-kem` + `aes-gcm-siv`) and validate constant-time behavior on target hardware."
        ),
        suppressible=True,
        false_positive_notes=(
            "Only intended for research/benchmark harnesses explicitly isolated from production builds; "
            "audited libraries (`openssl`, `boringssl`, `liboqs`, `ml-kem`, `ring`, `rustls`, `cryptography`) never match."
        ),
        reference="docs/SOUNDNESS_SCOPE.md",
        templates=(),
    ),
    "pqc-mlkem-apple-silicon-dmp-advisory": RuleRecord(
        rule_id="pqc-mlkem-apple-silicon-dmp-advisory",
        family="pqc-hardware",
        severity="MEDIUM",
        standard="GoFetch DMP / Symbolic Software Dec 2026 Audit / FIPS 203",
        file_types=(".yml", ".yaml", ".toml", ".conf", ".json", "Dockerfile"),
        summary="Apple Silicon (macOS ARM64) target paired with ML-KEM without an explicit GoFetch DMP mitigation note.",
        why_matched=(
            "Matched an Apple Silicon / macOS ARM64 target (`macos-14`/`macos-15`/`aarch64-apple-darwin`) in the same "
            "deployment manifest as ML-KEM/Kyber without referencing Apple CryptoKit or DMP blinding. "
            "Empirical measurements (`000003/bench/dmp`) show GoFetch DMP persists on Apple M2 even under DIT."
        ),
        remediation=(
            "Use audited OpenSSL 3.5+ / BoringSSL / Apple CryptoKit hardened against GoFetch DMP on Apple Silicon "
            "and avoid co-locating untrusted code with long-lived ML-KEM decapsulation keys."
        ),
        suppressible=True,
        false_positive_notes="Only triggers when both Apple Silicon ARM64 and ML-KEM appear in the same config without a DMP/CryptoKit note; Linux x86-64 manifests stay silent.",
        reference="docs/SOUNDNESS_SCOPE.md",
        templates=(),
    ),
}


def _collect_all_rule_records() -> Dict[str, RuleRecord]:
    """Merge curated rule records with live scanner rule tables so every rule ID is explainable."""
    from .enterprise_estate_rules import ENTERPRISE_RULE_WORKSTREAMS
    from .estate_mesh_db_rules import MESH_DB_KMS_RULE_WORKSTREAMS
    from .industry_plan_b import _RULE_TO_WORKSTREAM
    from .tls_pki_auditor import CONFIG_AUDIT_RULES, EXTRA_SECRET_RULES

    records: Dict[str, RuleRecord] = dict(CURATED_RULE_RECORDS)

    for rule_id, sev, std, _rx, summary, remediation in (*CONFIG_AUDIT_RULES, *EXTRA_SECRET_RULES):
        if rule_id in records:
            continue
        is_sec = rule_id.startswith("sec-")
        records[rule_id] = RuleRecord(
            rule_id=rule_id,
            family="secrets" if is_sec else rule_id.split("-", 1)[0],
            severity=sev,
            standard=std,
            file_types=("*",),
            summary=summary,
            why_matched=f"Matched active configuration/source pattern for `{rule_id}` ({std}).",
            remediation=remediation,
            suppressible=not is_sec,
            false_positive_notes=(
                "Non-suppressible secret rule: rotate/remove secret material instead of baselining."
                if is_sec
                else "Review matched line; baseline legacy findings with `--write-baseline` or add an inline suppression with justification."
            ),
            reference="docs/THREAT_MODEL.md",
            templates=(),
        )

    for mapping, family in (
        (ENTERPRISE_RULE_WORKSTREAMS, "enterprise"),
        (MESH_DB_KMS_RULE_WORKSTREAMS, "estate"),
        (_RULE_TO_WORKSTREAM, "planb"),
    ):
        for rule_id, (ws, prio, rem) in mapping.items():
            if rule_id in records:
                continue
            is_sec = rule_id.startswith("sec-")
            records[rule_id] = RuleRecord(
                rule_id=rule_id,
                family="secrets" if is_sec else family,
                severity="CRITICAL" if is_sec else ("HIGH" if prio == "P0" else "MEDIUM"),
                standard=f"Plan B Workstream {ws} ({prio})",
                file_types=("*",),
                summary=rem,
                why_matched=f"Triggered by rule `{rule_id}` under Plan B workstream {ws} ({prio}).",
                remediation=rem,
                suppressible=not is_sec,
                false_positive_notes=(
                    "Non-suppressible secret rule."
                    if is_sec
                    else "If verified benign (e.g. intentional test fixture), baseline or suppress with `# cryptoshield: ignore`."
                ),
                reference="docs/THREAT_MODEL.md",
                templates=(),
            )

    return records


def list_rule_ids() -> List[str]:
    """Return sorted list of all explainable rule IDs."""
    return sorted(_collect_all_rule_records().keys())


def get_rule_record(rule_id: str) -> Optional[RuleRecord]:
    """Look up declarative metadata for `rule_id` (case-insensitive fallback)."""
    records = _collect_all_rule_records()
    if rule_id in records:
        return records[rule_id]
    lower = rule_id.strip().lower()
    for k, rec in records.items():
        if k.lower() == lower:
            return rec
    return None


def render_rule_explanation(rule_id: str, *, fmt: str = "text") -> str:
    """Render a clear explanation of `rule_id` in `text` (Markdown) or `json` format."""
    rec = get_rule_record(rule_id)
    if rec is None:
        available = list_rule_ids()
        close = [r for r in available if rule_id.lower() in r.lower()][:8]
        hint = f" Similar rules: {', '.join(close)}" if close else f" Run `socrate-crypto explain --list` ({len(available)} rules)."
        raise KeyError(f"Unknown rule_id: {rule_id!r}.{hint}")

    if fmt == "json":
        payload = asdict(rec)
        payload["suppression_syntax"] = (
            "NON_SUPPRESSIBLE (sec-* findings always fail closed)"
            if not rec.suppressible
            else f"# cryptoshield: ignore[{rec.rule_id}] reason=<ticket-or-justification>"
        )
        return json.dumps(payload, indent=2) + "\n"

    lines = [
        f"# Rule: `{rec.rule_id}`",
        "",
        f"- **Family:** `{rec.family}`",
        f"- **Default Severity:** `{rec.severity}`",
        f"- **Standard / Policy:** {rec.standard}",
        f"- **Typical File Types:** `{', '.join(rec.file_types)}`",
        f"- **Suppressible / Baselineable:** `{'yes' if rec.suppressible else 'NO (fail-closed secret)'}`",
        "",
        "## Why This Rule Matched",
        rec.why_matched,
        "",
        "## How To Fix",
        rec.remediation,
    ]
    if rec.templates:
        lines.extend(["", "## Drop-In Hardened Templates"])
        for t in rec.templates:
            lines.append(f"- `{t}`")
    lines.extend([
        "",
        "## False-Positive Guidance & Suppression",
        rec.false_positive_notes,
        "",
    ])
    if rec.suppressible:
        lines.extend([
            "```text",
            f"# Inline suppression (single reviewed line):",
            f"# cryptoshield: ignore[{rec.rule_id}] reason=TICKET-123 reviewed benign",
            "",
            "# Or accept existing legacy findings and fail only on NEW regressions:",
            "socrate-crypto quick-protect --dir . --write-baseline .cryptoshield-baseline.json",
            "```",
        ])
    else:
        lines.append("**Not suppressible:** `sec-*` findings are never accepted by `--baseline` or `.cryptoshieldignore` — rotate and remove the secret.")
    lines.extend(["", f"**Reference:** {rec.reference}", ""])
    return "\n".join(lines)
