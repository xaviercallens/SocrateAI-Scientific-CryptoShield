"""Defensive TLS/PKI & Cryptographic Configuration Auditor (Hardened Loop 1).

Audits X.509 PEM certificate chains (strict allowlist via system OpenSSL) and repository
source/config files against:
- NSA Cybersecurity Advisory PP-26-4956 (Dec 2, 2026): Strict allowlist for interim roots
  (P-384, P-521, RSA >= 3072, ML-DSA, SLH-DSA); flags all other curves, explicit EC params,
  DSA, EdDSA, pairings, RSA < 3072, RSA-PSS SHA-1, deprecated DH/IKE groups, and TLS < 1.3.
- Google Chrome 164 Policy (Mar 15, 2027 00:00:00 UTC): Rejects P-256 and non-allowlisted CA
  keys across roots, intermediates, v1 implicit self-signed roots, and chain issuers.
- NSA CNSA 2.0 & NIST IR 8547 (Oct 27, 2026) post-quantum migration baselines.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class AuditFinding:
    """Single structured compliance or cryptographic risk finding."""

    rule_id: str
    severity: str  # CRITICAL | HIGH | MEDIUM | INFO
    standard: str
    location: str
    summary: str
    remediation: str
    matched_token: str = ""


@dataclass(frozen=True)
class CertSummary:
    """Parsed metadata for a single X.509 certificate in a PEM chain."""

    position: int
    subject: str
    issuer: str
    is_ca: bool
    key_algorithm: str
    curve_or_bits: str
    signature_algorithm: str
    x509_version: int


# All config regexes are compiled with re.IGNORECASE for evasion resistance.
# Tuple: (rule_id, severity, standard, pattern, summary, remediation)
CONFIG_AUDIT_RULES: Sequence[Tuple[str, str, str, str, str, str]] = (
    (
        "ecc-bn254-pairing-critical",
        "CRITICAL",
        "NSA PP-26-4956 / Botrel ePrint 2026/2831",
        r"\b(?:bn254|bn_254|bn256|bn_256|ark[-_]bn254|alt[-_]?bn128|optimized_bn128|bn128|ecAdd|ecMul|ecPairing)\b",
        "BN254 / alt_bn128 / bn256 / ark_bn254 pairing curve detected (STNFS 2^95.4 scalar ops; ~60-78b effective warning).",
        "Migrate zk-SNARK circuits and contracts off BN254 to EIP-2537 BLS12-381 or hash-based STARK verifiers.",
    ),
    (
        "ecc-p256-standalone",
        "HIGH",
        "NSA PP-26-4956 / Chrome 164 (Mar 15, 2027)",
        r"\b(?:prime256v1|secp256r1|nistp256|p-?256|ecp256|es256|curvep256|ec256|ec_prime256v1|ec_secp256r1|brainpoolp256[rt]1|1\.2\.840\.10045\.3\.1\.7)\b",
        "256-bit elliptic curve (P-256/BrainpoolP256/CurveP256/EC_prime256v1) referenced; excluded by NSA PP-26-4956 & Chrome 164 CA policy.",
        "Replace CA keys with P-384 / RSA-3072+ before Mar 15, 2027; adopt RFC 10024 hybrids and ML-DSA-87.",
    ),
    (
        "ecc-25519-standalone",
        "HIGH",
        "NSA PP-26-4956 / NIST IR 8547",
        r"\b(?:ed25519|x25519|curve25519|ed448|eddsa)\b(?!mlkem)",
        "Standalone Curve25519/Ed25519/X25519/EdDSA detected (flagged by NSA PP-26-4956).",
        "For key exchange, upgrade to RFC 10024 hybrid `X25519MLKEM768`; for signatures, plan ML-DSA migration.",
    ),
    (
        "ecc-bls12-381-pairing",
        "HIGH",
        "NSA PP-26-4956 / Botrel ePrint 2026/2831",
        r"\b(?:bls12[-_]?381)\b",
        "BLS12-381 pairing curve detected (255-bit prime subgroup r; STNFS 2^120.4 scalar ops).",
        "Track consensus/signature migration to post-quantum hash-based (leanXMSS / SLH-DSA) or ML-DSA.",
    ),
    (
        "ecc-secp256k1-standalone",
        "HIGH",
        "arXiv:2603.28846 / NSA PP-26-4956",
        r"\b(?:secp256k1|k-?256|es256k)\b",
        "secp256k1 curve detected (GLV endomorphism + <500k physical qubits in minutes under arXiv:2603.28846).",
        "Enforce hash-hidden keys (zero address reuse), RFC 6979, and post-quantum signature roadmap.",
    ),
    (
        "ecc-binary-or-legacy-curve",
        "CRITICAL",
        "NIST SP 800-186 / NSA PP-26-4956",
        r"\b(?:secp192[kr]1|prime192v[123]|p-?192|secp224[kr]1|p-?224|sect233[kr]1|k-?233|b-?233|prime239v[123])\b",
        "Deprecated legacy or binary elliptic curve (<256-bit or Weil-descent exposed) detected.",
        "Immediately remove and migrate to CNSA 2.0 (ML-KEM-1024 / ML-DSA-87) or P-384 interim bridge.",
    ),
    (
        "crypto-deprecated-dh-ike",
        "HIGH",
        "NSA PP-26-4956 Action 2",
        r"\b(?:modp(?:768|1024|1536|2048)|ffdhe2048|dh_group_(?:1|2|5|14|2[234])|group(?:1|2|5|14|2[234])|diffie-hellman-group(?:1|2|5|14)-sha\d+|diffie-hellman-group-exchange-sha1|ssh-dss|ssh-rsa)\b",
        "Deprecated Diffie-Hellman / IKE group or legacy SSH RSA/DSA algorithm detected.",
        "Disable deprecated DH/IKE/SSH algorithms; enforce TLS 1.3 / ECP-384 / MODP-4096 / rsa-sha2-512.",
    ),
    (
        "tls-legacy-protocol",
        "HIGH",
        "NSA PP-26-4956 Action 2",
        r"\b(?:tlsv1\.[012](?!\d)|tlsv1(?!\.\d)|tlsv1(?:\.[012])?_\d{4}|sslv[23]|protocol_tlsv1(?:_[12])?|VersionTLS1[012]|ELBSecurityPolicy-(?:201[1-6]-\d{2}|FS-2018-06|(?:TLS|FS)-1-[012]-[A-Za-z0-9-]+|TLS13-1-[012]-[A-Za-z0-9-]+))\b",
        "Legacy TLS/SSL protocol (< TLS 1.3, Traefik VersionTLS10-12, AWS ALB TLS<=1.2, or CloudFront TLSv1.2_2025/older) configured; blocks RFC 10024 PQ hybrid key agreement.",
        "Enforce TLS 1.3 minimum (`VersionTLS13`, `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`, CloudFront `TLSv1.3_2025`, or OpenSSL 3.5+ `MinProtocol = TLSv1.3`).",
    ),
    (
        "crypto-forbidden-symmetric-cipher",
        "CRITICAL",
        "NIST SP 800-131A Rev 2 / RFC 7465 / CNSA 2.0",
        r"(?<![A-Za-z0-9!])(?<![:,\s]-)(?:aes[-_/]?(?:128|192|256)?[-_/]?ecb|mode_ecb|des[-_]?ede3(?:[-_]?cbc)?|des[-_]?cbc3(?:[-_]?sha)?|3des(?:_ede_cbc)?|triple[-_]?des|rc4(?:[-_]?(?:128|sha|md5))?|arc4)(?![A-Za-z0-9])",
        "Forbidden non-AEAD or broken symmetric cipher (AES-ECB, 3DES/DES-EDE3/DES-CBC3, or RC4/ARC4) detected.",
        "Replace immediately with authenticated AES-256-GCM (FIPS 197 + SP 800-38D) or ChaCha20-Poly1305 on TLS 1.3.",
    ),
    (
        "crypto-weak-hash",
        "MEDIUM",
        "CNSA 2.0 / FIPS 180-4",
        r"\b(?:hashlib\.md5|hashlib\.sha1|hashlib\.new\(['\"](?:md5|sha1)['\"]\)|createHash\(['\"](?:md5|sha1)['\"]\)|sha1WithRSAEncryption|ecdsa-with-SHA1|hmac-sha1)\b",
        "Weak hash algorithm (MD5/SHA-1) detected in cryptographic context.",
        "Use SHA-384 or SHA-512 (CNSA 2.0) or SHA-256 minimum for non-NSS applications.",
    ),
    (
        "sec-hardcoded-private-key",
        "CRITICAL",
        "OWASP / omer-metin Cybersecurity Validations",
        r"-----BEGIN (?:EC |RSA |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
        "Hardcoded private key material detected in file.",
        "Remove private key from source control, rotate immediately, and use HSM/KMS or secrets vault.",
    ),
)

SCANNABLE_EXTENSIONS = {
    ".py", ".go", ".ts", ".tsx", ".js", ".jsx", ".rs", ".sol", ".java", ".c", ".cpp", ".h",
    ".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".json", ".toml", ".tf", ".nginx",
    ".env", ".sh",
}

SCANNABLE_BASENAMES = {
    "sshd_config", "ssh_config", "Dockerfile", "swanctl.conf", "openssl.cnf",
}


def _split_pem_blocks(pem_text: str) -> List[str]:
    # L2-M1 fix: Support CERTIFICATE, TRUSTED CERTIFICATE, and X509 CERTIFICATE PEM headers.
    return re.findall(
        r"-----BEGIN (?:TRUSTED |X509 )?CERTIFICATE-----.*?-----END (?:TRUSTED |X509 )?CERTIFICATE-----",
        pem_text,
        flags=re.S,
    )


def _strip_line_comment(line: str) -> str:
    """Strip full-line AND inline `#` / `//` comments outside quoted strings and URLs (`://`)."""
    stripped = line.lstrip()
    if stripped.startswith(("#", "//", "/*", "*")):
        return ""
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and (in_single or in_double) and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "#":
                return line[:i]
            if ch == "/" and i + 1 < n and line[i + 1] == "/":
                # Preserve URLs like https://...
                if i == 0 or line[i - 1] != ":":
                    return line[:i]
        i += 1
    return line


def _parse_single_cert_openssl(pem_block: str, position: int) -> CertSummary:
    """Parse one X.509 PEM certificate safely using local OpenSSL."""
    proc = subprocess.run(
        ["openssl", "x509", "-noout", "-text"],
        input=pem_block,
        capture_output=True,
        text=True,
        check=True,
    )
    txt = proc.stdout

    def grab(pattern: str, default: str = "unknown") -> str:
        m = re.search(pattern, txt)
        return m.group(1).strip() if m else default

    ver_str = grab(r"Version:\s*(\d+)", "3")
    x509_ver = int(ver_str) if ver_str.isdigit() else 3
    subject = grab(r"Subject:\s*(.+)")
    issuer = grab(r"Issuer:\s*(.+)")
    sig_alg = grab(r"Signature Algorithm:\s*(.+)")
    pub_alg = grab(r"Public Key Algorithm:\s*(.+)")

    # H2 fix: When Signature Algorithm is rsassaPss, capture Hash Algorithm & Mask Algorithm!
    if "rsassapss" in sig_alg.lower():
        pss_hash = grab(r"Hash Algorithm:\s*([^\n]+)", "sha1 (default)")
        sig_alg = f"{sig_alg} ({pss_hash})"

    # C2 fix: Parse CA:TRUE strictly inside the X509v3 Basic Constraints extension block,
    # NEVER across Subject/CN! Also detect explicit Key Usage: Certificate Sign and v1 roots.
    bc_match = re.search(
        r"X509v3 Basic Constraints:(?:\s*critical)?\s*\n\s*([^\n]+)",
        txt,
    )
    bc_val = bc_match.group(1).strip() if bc_match else ""
    ku_match = re.search(
        r"X509v3 Key Usage:(?:\s*critical)?\s*\n\s*([^\n]+)",
        txt,
    )
    ku_val = ku_match.group(1).strip() if ku_match else ""

    if bc_val:
        is_ca = "CA:TRUE" in bc_val
    else:
        # X.509 v1 or missing Basic Constraints: self-signed cert or Key Usage Certificate Sign => treat as CA!
        is_ca = (subject == issuer and subject != "unknown") or ("Certificate Sign" in ku_val)

    curve_or_bits = "unknown"
    pub_up = pub_alg.upper()
    if "ID-ECPUBLICKEY" in pub_up or "EC" in pub_up:
        nist_name = grab(r"NIST CURVE:\s*([^\s]+)", "")
        asn1_oid = grab(r"ASN1 OID:\s*([^\s]+)", "")
        bits = grab(r"Public-Key:\s*\((\d+)\s*bit\)", "")
        if nist_name:
            curve_or_bits = nist_name
        elif asn1_oid:
            curve_or_bits = asn1_oid
        elif bits:
            curve_or_bits = f"EC-explicit-{bits}"
        else:
            curve_or_bits = "EC-unknown"
    elif "RSAENCRYPTION" in pub_up or "RSA" in pub_up:
        bits = grab(r"Public-Key:\s*\((\d+)\s*bit\)", "0")
        curve_or_bits = f"RSA-{bits}"
    elif "DSAENCRYPTION" in pub_up or pub_up == "DSA":
        bits = grab(r"Public-Key:\s*\((\d+)\s*bit\)", "0")
        curve_or_bits = f"DSA-{bits}"
    elif "ED25519" in pub_up:
        curve_or_bits = "Ed25519"
    elif "ED448" in pub_up:
        curve_or_bits = "Ed448"
    elif "ML-DSA" in pub_up or "DILITHIUM" in pub_up or "SLH-DSA" in pub_up:
        curve_or_bits = pub_alg

    return CertSummary(
        position=position,
        subject=subject,
        issuer=issuer,
        is_ca=is_ca,
        key_algorithm=pub_alg,
        curve_or_bits=curve_or_bits,
        signature_algorithm=sig_alg,
        x509_version=x509_ver,
    )


def _classify_cert_key(curve_or_bits: str) -> Tuple[str, Optional[int]]:
    """Classify parsed cert key into strict allowlist vs disallowed buckets."""
    c_low = curve_or_bits.lower()
    if any(tok in c_low for tok in ("p-384", "secp384r1", "p-521", "secp521r1")):
        return ("ALLOWED_ECC_INTERIM", 384 if "384" in c_low else 521)
    if any(tok in c_low for tok in ("ml-dsa", "dilithium", "slh-dsa")):
        return ("ALLOWED_PQC", None)
    if c_low.startswith("rsa-"):
        bits = int(c_low.split("-")[1]) if c_low.split("-")[1].isdigit() else 0
        return ("ALLOWED_RSA_INTERIM" if bits >= 3072 else "WEAK_RSA", bits)
    if any(tok in c_low for tok in ("p-256", "prime256v1", "secp256r1")):
        return ("P256", 256)
    if "ed25519" in c_low or "ed448" in c_low:
        return ("EDDSA", 255 if "25519" in c_low else 448)
    if c_low.startswith("dsa-"):
        bits = int(c_low.split("-")[1]) if c_low.split("-")[1].isdigit() else 0
        return ("DSA", bits)
    return ("DISALLOWED_OR_UNKNOWN", None)


def audit_pem_chain(pem_path: Path) -> Dict[str, object]:
    """Audit an X.509 PEM certificate chain using a strict allowlist (Chrome 164 & NSA PP-26-4956)."""
    pem_text = pem_path.read_text(encoding="utf-8")
    blocks = _split_pem_blocks(pem_text)
    if not blocks:
        raise ValueError(f"No PEM CERTIFICATE blocks found in {pem_path}")

    raw_certs = [_parse_single_cert_openssl(blk, idx) for idx, blk in enumerate(blocks)]
    # L2-H1 fix: Promote ANY certificate that issued a different certificate in the chain,
    # regardless of ordering (handles leaf-first, root-first, or intermediate-first chains).
    certs: List[CertSummary] = []
    for c in raw_certs:
        issued_another = (
            c.subject != "unknown"
            and any(other.position != c.position and other.issuer == c.subject for other in raw_certs)
        )
        promoted_ca = c.is_ca or issued_another
        certs.append(
            CertSummary(
                position=c.position,
                subject=c.subject,
                issuer=c.issuer,
                is_ca=promoted_ca,
                key_algorithm=c.key_algorithm,
                curve_or_bits=c.curve_or_bits,
                signature_algorithm=c.signature_algorithm,
                x509_version=c.x509_version,
            )
        )

    findings: List[AuditFinding] = []
    per_cert_chrome_ok: Dict[int, bool] = {}
    per_cert_pp26_ok: Dict[int, bool] = {}

    for cert in certs:
        loc = f"{pem_path.name}[cert#{cert.position}:{cert.subject}]"
        key_class, bits = _classify_cert_key(cert.curve_or_bits)
        cert_findings: List[AuditFinding] = []

        # 1. Key algorithm allowlist checks (C1 fix: fail-closed on P-224, P-192, secp256k1, EC-explicit, DSA, unknown!)
        if key_class == "P256":
            if cert.is_ca:
                cert_findings.append(
                    AuditFinding(
                        rule_id="chrome164-p256-ca-distrust",
                        severity="CRITICAL",
                        standard="Google Chrome 164 (Mar 15, 2027 00:00 UTC) / NSA PP-26-4956",
                        location=loc,
                        summary="CA certificate uses ECDSA P-256 key; Chrome 164 blocks this chain on Mar 15, 2027.",
                        remediation="Re-chain to a P-384 or RSA >= 3072 CA before Mar 15, 2027, and plan ML-DSA CA transition.",
                        matched_token=cert.curve_or_bits,
                    )
                )
            else:
                cert_findings.append(
                    AuditFinding(
                        rule_id="pp26-4956-p256-leaf",
                        severity="HIGH",
                        standard="NSA PP-26-4956 Action 1 / Chrome 164 Guidance",
                        location=loc,
                        summary="Leaf certificate uses ECDSA P-256 (flagged by NSA PP-26-4956; Chrome strongly advises migrating).",
                        remediation="Rotate leaf key to P-384 / RSA-3072+ as interim step and prepare ML-DSA-87 certificates.",
                        matched_token=cert.curve_or_bits,
                    )
                )
        elif key_class == "EDDSA":
            cert_findings.append(
                AuditFinding(
                    rule_id="pp26-4956-eddsa-flagged",
                    severity="CRITICAL" if cert.is_ca else "HIGH",
                    standard="NSA PP-26-4956 Action 1",
                    location=loc,
                    summary=f"Certificate uses {cert.curve_or_bits} (EdDSA is explicitly flagged as non-CNSA).",
                    remediation="Use P-384/RSA-3072+ interim roots for NSS compatibility and migrate to ML-DSA-87.",
                    matched_token=cert.curve_or_bits,
                )
            )
        elif key_class == "WEAK_RSA":
            cert_findings.append(
                AuditFinding(
                    rule_id="pp26-4956-rsa-below-3072",
                    severity="CRITICAL" if cert.is_ca else "HIGH",
                    standard="NSA PP-26-4956 Action 3 / CNSA 1.0",
                    location=loc,
                    summary=f"RSA-{bits} key is below the NSA PP-26-4956 Action 3 baseline of RSA-3072.",
                    remediation="Upgrade to RSA-3072/4096 or P-384 interim root, then transition to ML-DSA-87.",
                    matched_token=cert.curve_or_bits,
                )
            )
        elif key_class == "DSA":
            cert_findings.append(
                AuditFinding(
                    rule_id="pp26-4956-dsa-disallowed",
                    severity="CRITICAL",
                    standard="NSA PP-26-4956 Action 1 / Chrome Root Policy",
                    location=loc,
                    summary=f"Certificate uses disallowed DSA key ({cert.curve_or_bits}).",
                    remediation="Immediately replace DSA certificate with P-384 / RSA-3072+ interim or ML-DSA-87.",
                    matched_token=cert.curve_or_bits,
                )
            )
        elif key_class == "DISALLOWED_OR_UNKNOWN":
            cert_findings.append(
                AuditFinding(
                    rule_id="pp26-4956-unapproved-key-curve",
                    severity="CRITICAL" if cert.is_ca else "HIGH",
                    standard="NSA PP-26-4956 Action 1 / Chrome 164 Allowlist",
                    location=loc,
                    summary=(
                        f"Certificate uses unapproved/weak/explicit key `{cert.curve_or_bits}` "
                        f"({cert.key_algorithm}) outside strict allowlist (P-384, P-521, RSA>=3072, ML-DSA)."
                    ),
                    remediation="Replace with P-384 / RSA-3072+ interim key or CNSA 2.0 ML-DSA-87.",
                    matched_token=cert.curve_or_bits,
                )
            )
        elif key_class in ("ALLOWED_ECC_INTERIM", "ALLOWED_RSA_INTERIM"):
            cert_findings.append(
                AuditFinding(
                    rule_id="nist-ir8547-classical-stopgap",
                    severity="INFO",
                    standard="NIST IR 8547 (Oct 27, 2026) / CNSA 2.0",
                    location=loc,
                    summary=f"Certificate key ({cert.curve_or_bits}) is acceptable as an interim stopgap only (deprecated >2030, disallowed >2035).",
                    remediation="Stand up parallel ML-DSA-87 / CNSA 2.0 PKI roots per NSA PP-26-4956 Action 3.",
                    matched_token=cert.curve_or_bits,
                )
            )

        # 2. Weak signature hash check (including RSA-PSS SHA-1 — H2 fix!)
        if re.search(r"sha1|md5", cert.signature_algorithm, re.I):
            cert_findings.append(
                AuditFinding(
                    rule_id="cert-weak-sig-hash",
                    severity="CRITICAL",
                    standard="CNSA 2.0 / WebPKI Baseline",
                    location=loc,
                    summary=f"Certificate signed with weak hash algorithm: {cert.signature_algorithm}.",
                    remediation="Re-issue certificate using SHA-384 / SHA-512 or ML-DSA.",
                    matched_token=cert.signature_algorithm,
                )
            )

        findings.extend(cert_findings)
        # L2-H3 fix: Chrome 164 / Root Program fails on ANY CA with P-256, EdDSA, DSA,
        # RSA < 2048, explicit/unapproved curves, or any cert with SHA-1/MD5 signature.
        ca_rsa_below_2048 = cert.is_ca and key_class == "WEAK_RSA" and (bits is None or bits < 2048)
        per_cert_chrome_ok[cert.position] = not (
            ca_rsa_below_2048
            or any(
                (cert.is_ca and f.rule_id in (
                    "chrome164-p256-ca-distrust",
                    "pp26-4956-eddsa-flagged",
                    "pp26-4956-dsa-disallowed",
                    "pp26-4956-unapproved-key-curve",
                ))
                or f.rule_id == "cert-weak-sig-hash"
                for f in cert_findings
            )
        )
        per_cert_pp26_ok[cert.position] = not any(
            f.severity in ("CRITICAL", "HIGH") for f in cert_findings
        )

    chrome164_pass = all(per_cert_chrome_ok.values())
    pp26_interim_pass = all(per_cert_pp26_ok.values())
    return {
        "epistemic_tag": "OFFICIAL_POLICY",
        "chain_file": str(pem_path),
        "certificates": [
            {
                **asdict(c),
                "chrome_164_compliant": per_cert_chrome_ok[c.position],
                "nsa_pp26_4956_interim_compliant": per_cert_pp26_ok[c.position],
            }
            for c in certs
        ],
        "chrome_164_mar2027_compliant": chrome164_pass,
        "nsa_pp26_4956_interim_compliant": pp26_interim_pass,
        "findings": [asdict(f) for f in findings],
    }


def _is_scannable_file(path: Path) -> bool:
    return path.suffix.lower() in SCANNABLE_EXTENSIONS or path.name in SCANNABLE_BASENAMES


def audit_config_directory(target_dir: Path, ignore_dirs: Optional[Sequence[str]] = None) -> Dict[str, object]:
    """Scan code and configuration files in a directory for ECC / PQC cryptographic issues."""
    skip = set(ignore_dirs or (".git", "__pycache__", ".venv", "node_modules"))
    findings: List[AuditFinding] = []
    files_scanned = 0
    rfc10024_hybrid_found = False

    compiled_rules = [
        (rule_id, sev, std, re.compile(pattern, re.IGNORECASE), summary, remediation)
        for rule_id, sev, std, pattern, summary, remediation in CONFIG_AUDIT_RULES
    ]
    rfc10024_re = re.compile(r"\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b", re.IGNORECASE)
    # AWS CloudFront OriginSslProtocols API enum caps at "TLSv1.2" (CloudFront auto-negotiates TLS 1.3 with TLS 1.3 origins).
    cf_origin_tls12_only_re = re.compile(
        r"^\s*origin_ssl_protocols\s*=\s*\[\s*['\"]TLSv1\.2['\"]\s*,?\s*\]\s*$",
        re.IGNORECASE,
    )

    root_resolved = target_dir.resolve()
    for path in sorted(target_dir.rglob("*")):
        rel = path.relative_to(target_dir)
        if any(part in skip for part in rel.parts):
            continue
        if path.is_symlink():
            try:
                path.resolve().relative_to(root_resolved)
            except (ValueError, OSError, RuntimeError):
                continue
        if not path.is_file():
            continue
        if not _is_scannable_file(path):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_scanned += 1

        for lineno, line in enumerate(text.splitlines(), start=1):
            active = _strip_line_comment(line)
            # H1 fix: Only count RFC 10024 hybrid when present in non-comment active directives!
            if active and rfc10024_re.search(active):
                rfc10024_hybrid_found = True

            for rule_id, sev, std, rx, summary, remediation in compiled_rules:
                # Always scan full line for hardcoded private keys & Solidity comments;
                # skip pure `#` comments for config directives to prevent false positives on docs.
                target_text = line if (rule_id == "sec-hardcoded-private-key" or path.suffix.lower() == ".sol") else active
                if not target_text:
                    continue
                if rule_id == "tls-legacy-protocol" and cf_origin_tls12_only_re.match(target_text):
                    continue
                for m in rx.finditer(target_text):
                    findings.append(
                        AuditFinding(
                            rule_id=rule_id,
                            severity=sev,
                            standard=std,
                            location=f"{rel}:{lineno}",
                            summary=summary,
                            remediation=remediation,
                            matched_token=m.group(0),
                        )
                    )

    return {
        "epistemic_tag": "OFFICIAL_POLICY",
        "target_directory": str(target_dir),
        "files_scanned": files_scanned,
        "rfc_10024_hybrid_detected": rfc10024_hybrid_found,
        "finding_count": len(findings),
        "severity_counts": {
            sev: sum(1 for f in findings if f.severity == sev)
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "INFO")
        },
        "findings": [asdict(f) for f in findings],
    }
