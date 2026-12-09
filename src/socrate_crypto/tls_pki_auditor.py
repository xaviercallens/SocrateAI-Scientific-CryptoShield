"""Defensive TLS/PKI & Cryptographic Configuration Auditor (Hardened Loop 1).

Audits X.509 PEM certificate chains (strict allowlist via system OpenSSL) and repository
source/config files against:
- NSA Cybersecurity Advisory PP-26-4956 (Dec 2, 2026): Strict allowlist for interim roots
  (P-384, P-521, RSA >= 3072, ML-DSA, SLH-DSA); flags all other curves, explicit EC params,
  DSA, EdDSA, pairings, RSA < 3072, RSA-PSS SHA-1, deprecated DH/IKE groups, and TLS < 1.3.
- Google Chrome 164 Policy (Mar 15, 2027 00:00:00 UTC): Rejects P-256 and non-allowlisted CA
  keys across roots, intermediates, v1 implicit self-signed roots, and chain issuers.
- NSA CNSA 2.0 and NIST IR 8547 ipd (initial public draft, Nov 2024): 112-bit deprecated after 2030, RSA/ECC disallowed after 2035 (post-quantum migration baselines).
"""

from __future__ import annotations

import base64
import ipaddress
import math
import re
import subprocess
import tempfile
import zlib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from ._bip39_english import BIP39_INDEX, bip39_checksum_valid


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
        r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY-----",
        "Hardcoded private key material detected in file.",
        "Remove private key from source control, rotate immediately, and use HSM/KMS or secrets vault.",
    ),
)

# Secret header rules kept out of CONFIG_AUDIT_RULES (whose rule ids map to Plan B workstreams);
# unmapped rule ids fall back to the B4/P1 secret-hygiene workstream in `industry_plan_b`.
EXTRA_SECRET_RULES: Sequence[Tuple[str, str, str, str, str, str]] = (
    (
        "sec-pgp-private-key-block",
        "CRITICAL",
        "OWASP / RFC 9580 OpenPGP Secret-Key Hygiene",
        r"-----BEGIN PGP PRIVATE KEY BLOCK-{5}",  # `-{5}` so this source line does not match itself
        "OpenPGP secret-key block (ASCII armor) detected in file.",
        "Remove the secret key from source control, revoke/rotate the OpenPGP key, and keep it on a hardware token or in a vault.",
    ),
)

# Since D5 the secret rules (`sec-*`) run on EVERY file whose content sniffs as text (UTF-8/UTF-16),
# gzip, or a DER/PKCS#12/JKS container, regardless of name. The extension/basename lists below now only
# scope the crypto-INVENTORY rules (curves, TLS versions, ciphers) so prose such as README files does
# not produce inventory noise.
SCANNABLE_EXTENSIONS = {
    ".py", ".go", ".ts", ".tsx", ".js", ".jsx", ".rs", ".sol", ".java", ".c", ".cpp", ".h",
    ".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".json", ".toml", ".tf", ".nginx",
    ".env", ".sh", ".txt", ".properties", ".xml", ".pem", ".key", ".crt",
}

SCANNABLE_BASENAMES = {
    "sshd_config", "ssh_config", "Dockerfile", "swanctl.conf", "openssl.cnf",
    "Makefile", "GNUmakefile", ".env", ".env.local", ".env.production",
}

BINARY_KEY_EXTENSIONS = {".der", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".p8", ".pkcs8", ".pkcs12", ".bks"}

MAX_SCANNABLE_TEXT_BYTES = 2 * 1024 * 1024  # head window read in full; larger files get head + tail windows
_TAIL_SCAN_BYTES = 1024 * 1024
_MAX_LINE_COUNT_BYTES = 256 * 1024 * 1024  # beyond this, tail findings report line numbers relative to the tail
_MAX_GZIP_DECOMPRESSED_BYTES = MAX_SCANNABLE_TEXT_BYTES
_MAX_BINARY_INSPECT_BYTES = 4096
_MAX_LINE_SCAN_LEN = 65536
_LONG_LINE_CHUNK_SIZE = 32768
_LONG_LINE_CHUNK_OVERLAP = 512

_RAW_HEX_KEY_RE = re.compile(
    r"(?:(?<![0-9A-Za-z_])0x|(?<![0-9A-Fa-f]))([0-9A-Fa-f]{128}|[0-9A-Fa-f]{96}|[0-9A-Fa-f]{64})(?![0-9A-Fa-f])"
)
_HEX_SECRET_CTX_RE = re.compile(
    r"(?:priv|private|secret|seed|mnemonic|ppk|psk|wallet|eth_?key|btc_?key|signing_?key|hmac_?key|hs384|hs512|jwt_?secret|api_?secret|bearer)",
    re.IGNORECASE,
)
_PUBLIC_DIGEST_CTX_RE = re.compile(
    r"(?:sha[-_]?256|sha[-_]?384|sha[-_]?512|digest|checksum|fingerprint|commit|pubkey|public_?key|publickey|peer_?pub|feed_sha256|hash|merkle|txid|block)",
    re.IGNORECASE,
)
_EXPLICIT_SECRET_KEY_RE = re.compile(
    r"(?:private_?key|priv_?key|secret_?key|signing_?key|hmac_?key|jwt_?secret|api_?secret|wallet_?secret|client_?secret|master_?(?:key|secret|seed)|presharedkey|wg_?psk|wg_?private|eth_?private|eth_?key|btc_?key|mnemonic|seed_?phrase|\bppk\b|\bpsk\b|\bbearer\b)",
    re.IGNORECASE,
)
_NEXT_ASSIGN_RE = re.compile(r"\s+[A-Za-z_][A-Za-z0-9_]*\s*[=:]")
# Matches headerless standard/URL-safe Base64-encoded PEM (`LS0tLS1CRUdJTi`) or ASN.1 DER SEQUENCE (`M...` >= 36 chars,
# verified structurally by decoding the first bytes via `_detect_binary_key_container`).
_HEADERLESS_PEM_ASN1_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])((?:LS0tLS1CRUdJTi|M[A-Za-z0-9+/_-]{3}|T[UF][A-Za-z0-9+/_-]{2})[A-Za-z0-9+/_-]{32,}={0,2})(?![A-Za-z0-9+/_=-])"
)
# Covers standard & URL-safe Base64 secrets from 32B unpadded (43 chars) up to 128B RFC 8784 PPKs (172-176 chars).
_SECRET_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{43,176}={0,2})(?![A-Za-z0-9+/_=-])"
)
_B64_SECRET_CTX_RE = re.compile(
    r"(?:priv|private|privatekey|presharedkey|secret|seed|mnemonic|ppk|psk|wg_?psk|signing_?key|hmac_?key|jwt_?secret|api_?secret|bearer|wallet)",
    re.IGNORECASE,
)
_B64_PUBLIC_CTX_RE = re.compile(
    r"(?:pubkey|public_?key|publickey|peer_?pub|sha[-_]?256|sha[-_]?384|sha[-_]?512|digest|checksum|fingerprint|integrity|sri|signature|feed_signature|cert)",
    re.IGNORECASE,
)
_PURE_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/_-]{16,80}={0,2}$")
_QUOTED_SINGLE_WORD_LINE_RE = re.compile(r"""^\s*(?:-\s*)?['"]([A-Za-z]{3,8})['"]\s*,?\s*$""")
_WORD_RUN_RE = re.compile(
    r"(?<![A-Za-z0-9_])((?:(?:\d{1,2}[.)]\s*)?['\"]?[A-Za-z]{3,8}['\"]?(?:[ \t,;]+(?:\d{1,2}[.)]\s*)?['\"]?[A-Za-z]{3,8}['\"]?){11,23}))(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
# BIP-39 detection (D6) uses the full official English wordlist plus checksum validation, see
# `_bip39_english.py` and `_bip39_verdict`. The former hand-picked "anchor" subset (which contained
# 9 words that are not in BIP-39, e.g. "cookie", "kernel", "thousand") has been removed.

_STATEFUL_HASHSIG_RE = re.compile(r"\b(?:lms|hss|xmss|xmssmt)\b", re.IGNORECASE)
_HSM_GUARD_RE = re.compile(
    r"\b(?:hsm|pkcs11|pkcs#11|tpm|monotonic[-_ ]?counter|nv[-_ ]?counter|hardware[-_ ]?state|cloudhsm|yubihsm)\b",
    re.IGNORECASE,
)
_SHARED_HMAC_ALG_RE = re.compile(r"\b(?:hs384|hs512|hmac[-_]?sha[-_]?(?:384|512))\b", re.IGNORECASE)
_MULTI_VERIFIER_CTX_RE = re.compile(
    r"\b(?:jwks|jwks_uri|verifier_services|shared_secret|microservice|microservices|external_verifier|public_verifier)\b",
    re.IGNORECASE,
)
_PUBLIC_PEM_BEGIN_RE = re.compile(r"^-----BEGIN (CERTIFICATE|PUBLIC KEY|CERTIFICATE REQUEST|X509 CRL|PKCS7)-----$")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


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


def audit_pem_chain(pem_path: Union[Path, str]) -> Dict[str, object]:
    """Audit an X.509 PEM certificate chain (Path or inline PEM string) using a strict allowlist (Chrome 164 & NSA PP-26-4956)."""
    if isinstance(pem_path, str):
        if "-----BEGIN " in pem_path:
            pem_text = pem_path
            chain_label = "inline.pem"
            chain_file_repr = "inline.pem"
        else:
            p_obj = Path(pem_path)
            pem_text = p_obj.read_text(encoding="utf-8")
            chain_label = p_obj.name
            chain_file_repr = str(p_obj)
    else:
        pem_text = pem_path.read_text(encoding="utf-8")
        chain_label = pem_path.name
        chain_file_repr = str(pem_path)

    blocks = _split_pem_blocks(pem_text)
    if not blocks:
        raise ValueError(f"No PEM CERTIFICATE blocks found in {chain_file_repr}")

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
        loc = f"{chain_label}[cert#{cert.position}:{cert.subject}]"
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
                    standard="NIST IR 8547 ipd (initial public draft, Nov 2024): 112-bit deprecated after 2030, RSA/ECC disallowed after 2035 / CNSA 2.0",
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
        "chain_file": chain_file_repr,
        "certificates": [
            {
                **asdict(c),
                "chrome_164_compliant": per_cert_chrome_ok[c.position],
                "nsa_pp26_4956_interim_compliant": per_cert_pp26_ok[c.position],
            }
            for c in certs
        ],
        "chrome_164_mar2027_compliant": chrome164_pass,
        "chrome_164_ready": chrome164_pass,
        "nsa_pp26_4956_interim_compliant": pp26_interim_pass,
        "pp26_4956_compliant": pp26_interim_pass,
        "findings": [asdict(f) for f in findings],
    }


def _shannon_entropy(s: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not s:
        return 0.0
    n = len(s)
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((cnt / n) * math.log2(cnt / n) for cnt in counts.values())


def _asn1_seq_inner_offset(data: bytes) -> Optional[int]:
    """Return byte offset of inner DER/BER content inside an ASN.1 SEQUENCE (0x30)."""
    if len(data) < 4 or data[0] != 0x30:
        return None
    length_byte = data[1]
    if length_byte < 0x80:
        return 2
    if length_byte == 0x80:
        return 2  # BER indefinite length (used by some PKCS#12 containers)
    num_len_bytes = length_byte & 0x7F
    if num_len_bytes > 4 or len(data) < 2 + num_len_bytes:
        return None
    return 2 + num_len_bytes


def _asn1_read_tlv_header(data: bytes, pos: int) -> Optional[Tuple[int, int, Optional[int]]]:
    """Parse ASN.1 DER/BER tag + length at `pos`. Returns `(tag, val_start, val_len_or_none)`."""
    if pos + 2 > len(data):
        return None
    tag = data[pos]
    lb = data[pos + 1]
    if lb < 0x80:
        return tag, pos + 2, lb
    if lb == 0x80:
        return tag, pos + 2, None  # BER indefinite length
    nlen = lb & 0x7F
    if nlen > 4 or pos + 2 + nlen > len(data):
        return None
    vlen = int.from_bytes(data[pos + 2 : pos + 2 + nlen], "big")
    return tag, pos + 2 + nlen, vlen


def _detect_binary_key_container(head: bytes, ext: str = "") -> Optional[str]:
    """Structurally inspect binary header bytes (extension-agnostic) for private-key containers.

    Detects JKS/JCEKS, KeePass KDBX, PKCS#8 PrivateKeyInfo (ANY algorithm OID incl. RSA/RSA-PSS/
    ECDSA/Ed25519/Ed448/X25519/X448/ML-DSA/ML-KEM/SLH-DSA), PKCS#8 EncryptedPrivateKeyInfo (PBES2/PBE),
    SEC1 ECPrivateKey, PKCS#1 RSAPrivateKey, and PKCS#12 PFX, while excluding public X.509 certs & SPKI.
    """
    if not head:
        return None
    if head.startswith(b"\xfe\xed\xfe\xed") or head.startswith(b"\xce\xce\xce\xce"):
        return "Java KeyStore (JKS/JCEKS)"
    if head.startswith(b"\x03\xd9\xa2\x9a"):
        return "KeePass KDBX database"

    outer = _asn1_read_tlv_header(head, 0)
    if outer is None or outer[0] != 0x30:
        return None
    inner_pos = outer[1]
    c1 = _asn1_read_tlv_header(head, inner_pos)
    if c1 is None:
        return None
    c1_tag, c1_val_start, c1_len = c1

    # 1. PKCS#12 PFX: SEQUENCE { INTEGER(3), SEQUENCE { OID(1.2.840.113549.1.7.1) ... } }
    if c1_tag == 0x02 and c1_len == 1 and c1_val_start + 1 <= len(head) and head[c1_val_start] == 0x03:
        if b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01" in head[:96]:
            return "ASN.1 PKCS#12 (PFX) container"
    if ext in (".p12", ".pfx") and b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01" in head[:96]:
        return "ASN.1 PKCS#12 (PFX) container"

    # 2. PKCS#8 EncryptedPrivateKeyInfo: SEQUENCE { SEQUENCE { OID(PBES2 / PKCS#5 / PKCS#12 PBE) ... }, OCTET STRING }
    if c1_tag == 0x30 and c1_len is not None:
        alg_slice = head[c1_val_start : c1_val_start + min(c1_len, 96)]
        pbe_prefixes = (
            b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0d",  # PBES2 (1.2.840.113549.1.5.13)
            b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x05",      # PKCS#5 pbeWith* (1.2.840.113549.1.5.*)
            b"\x06\x0a\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01",  # PKCS#12 PBE (1.2.840.113549.1.12.1.*)
        )
        if any(p in alg_slice for p in pbe_prefixes):
            c2_pos = c1_val_start + c1_len
            c2 = _asn1_read_tlv_header(head, c2_pos)
            if c2 is not None and c2[0] == 0x04 and (c2[2] is None or c2[2] >= 16):
                return "ASN.1 PKCS#8 EncryptedPrivateKeyInfo"

    # 3. Structural PKCS#8 PrivateKeyInfo (v0 or v1): SEQUENCE { INTEGER(0|1), SEQUENCE { OID ... }, OCTET STRING (>=16B) }
    #    Note: Public X.509 Certificates & SubjectPublicKeyInfo start with SEQUENCE (0x30), NOT INTEGER (0x02).
    if c1_tag == 0x02 and c1_len == 1 and c1_val_start + 1 <= len(head) and head[c1_val_start] in (0x00, 0x01):
        ver = head[c1_val_start]
        c2_pos = c1_val_start + 1
        c2 = _asn1_read_tlv_header(head, c2_pos)
        if c2 is not None:
            c2_tag, c2_val_start, c2_len = c2
            # 3a. PKCS#8 PrivateKeyInfo: child 2 is AlgorithmIdentifier SEQUENCE starting with OID (0x06), child 3 is OCTET STRING (0x04)
            if c2_tag == 0x30 and c2_len is not None and c2_len >= 5 and c2_val_start < len(head) and head[c2_val_start] == 0x06:
                c3_pos = c2_val_start + c2_len
                c3 = _asn1_read_tlv_header(head, c3_pos)
                if c3 is not None and c3[0] == 0x04 and (c3[2] is None or c3[2] >= 16):
                    return "ASN.1 PKCS#8 PrivateKeyInfo"
                # Truncated base64 prefix check (e.g. first 36-48 bytes of a PKCS#8 header where c3 starts past decoded prefix)
                if c3_pos >= len(head) and len(head) >= 24:
                    alg_slice = head[c2_val_start : min(len(head), c2_val_start + c2_len)]
                    known_key_oids = (
                        b"\x2a\x86\x48\xce\x3d\x02\x01",          # id-ecPublicKey
                        b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01",  # rsaEncryption
                        b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a",  # id-RSASSA-PSS
                        b"\x2b\x65\x6e",                          # X25519
                        b"\x2b\x65\x6f",                          # X448
                        b"\x2b\x65\x70",                          # Ed25519
                        b"\x2b\x65\x71",                          # Ed448
                        b"\x2a\x86\x48\xce\x38\x04\x01",          # id-dsa
                        b"\x60\x86\x48\x01\x65\x03\x04\x03",      # NIST ML-DSA / SLH-DSA
                        b"\x60\x86\x48\x01\x65\x03\x04\x04",      # NIST ML-KEM
                    )
                    if any(oid in alg_slice for oid in known_key_oids):
                        return "ASN.1 PKCS#8 PrivateKeyInfo"
            # 3b. SEC1 ECPrivateKey: SEQUENCE { INTEGER(1), OCTET STRING (16..96B), ... }
            if ver == 0x01 and c2_tag == 0x04 and c2_len is not None and 16 <= c2_len <= 96:
                return "ASN.1 SEC1 ECPrivateKey"
            # 3c. PKCS#1 RSAPrivateKey: SEQUENCE { INTEGER(0), INTEGER(modulus >= 64B), ... }
            if ver == 0x00 and c2_tag == 0x02 and c2_len is not None and c2_len >= 64:
                return "ASN.1 PKCS#1 RSAPrivateKey"
    return None


# ---------------------------------------------------------------------------
# Content sniffing, decoding layers and PKCS#12 SafeBag inspection (D5/D6)
# ---------------------------------------------------------------------------
_PKCS7_DATA_OID = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01"
_PKCS7_ENCRYPTED_DATA_OID = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x06"
_PKCS7_ENVELOPED_DATA_OID = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x03"
_PKCS12_BAG_OID_PREFIX = b"\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01"
_PKCS12_BAG_NAMES = {1: "keyBag", 2: "pkcs8ShroudedKeyBag", 3: "certBag", 4: "crlBag", 5: "secretBag", 6: "safeContentsBag"}
_MAX_PKCS12_PARSE_BYTES = 1024 * 1024
_MAX_DER_JUNK_PREFIX = 16
_MAX_DER_TRAILING_SLACK = 64


def _ber_tlv(data: bytes, pos: int, end: int, depth: int = 0) -> Optional[Tuple[int, int, int, int]]:
    """Parse one BER/DER TLV in ``data[pos:end]``.

    Returns ``(tag, content_start, content_end, next_pos)``. Indefinite lengths (BER, used by some
    PKCS#12 producers) are resolved by walking the children up to the end-of-contents octets.
    """
    if depth > 32 or pos + 2 > end:
        return None
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        return None  # high-tag-number form is never used by the structures inspected here
    lb = data[pos + 1]
    hdr = pos + 2
    if lb == 0x80:
        if not tag & 0x20:
            return None
        cur = hdr
        while True:
            if cur + 2 > end:
                return None
            if data[cur] == 0 and data[cur + 1] == 0:
                return tag, hdr, cur, cur + 2
            child = _ber_tlv(data, cur, end, depth + 1)
            if child is None:
                return None
            cur = child[3]
    if lb < 0x80:
        clen = lb
    else:
        nlen = lb & 0x7F
        if nlen > 4 or hdr + nlen > end:
            return None
        clen = int.from_bytes(data[hdr : hdr + nlen], "big")
        hdr += nlen
    if hdr + clen > end:
        return None
    return tag, hdr, hdr + clen, hdr + clen


def _ber_children(data: bytes, start: int, end: int) -> Optional[List[Tuple[int, int, int]]]:
    out: List[Tuple[int, int, int]] = []
    pos = start
    while pos < end:
        if pos + 2 <= end and data[pos] == 0 and data[pos + 1] == 0:
            break  # end-of-contents of an enclosing indefinite-length value
        tlv = _ber_tlv(data, pos, end)
        if tlv is None:
            return None
        out.append((tlv[0], tlv[1], tlv[2]))
        pos = tlv[3]
        if len(out) > 4096:
            return None
    return out


def _ber_octets(data: bytes, tag: int, start: int, end: int, depth: int = 0) -> Optional[bytes]:
    """Return the value of an OCTET STRING (primitive 0x04 or BER-constructed 0x24)."""
    if tag == 0x04:
        return data[start:end]
    if tag == 0x24 and depth < 8:
        kids = _ber_children(data, start, end)
        if kids is None:
            return None
        parts = []
        for ktag, ks, ke in kids:
            part = _ber_octets(data, ktag, ks, ke, depth + 1)
            if part is None:
                return None
            parts.append(part)
        return b"".join(parts)
    return None


def _pkcs12_scan_safe_contents(buf: bytes, summary: Dict[str, int], depth: int = 0) -> bool:
    """Count SafeBag types in a SafeContents (SEQUENCE OF SafeBag). Returns False if unparseable."""
    outer = _ber_tlv(buf, 0, len(buf))
    if outer is None or outer[0] != 0x30 or depth > 4:
        return False
    bags = _ber_children(buf, outer[1], outer[2])
    if bags is None:
        return False
    for btag, bs, be in bags:
        if btag != 0x30:
            return False
        fields = _ber_children(buf, bs, be)
        if not fields or fields[0][0] != 0x06:
            return False
        oid = buf[fields[0][1] : fields[0][2]]
        if len(oid) == len(_PKCS12_BAG_OID_PREFIX) + 1 and oid.startswith(_PKCS12_BAG_OID_PREFIX):
            name = _PKCS12_BAG_NAMES.get(oid[-1], "unknownBag")
        else:
            name = "unknownBag"
        summary[name] = summary.get(name, 0) + 1
        if name == "safeContentsBag" and len(fields) >= 2 and fields[1][0] == 0xA0:
            nested = buf[fields[1][1] : fields[1][2]]
            if not _pkcs12_scan_safe_contents(nested, summary, depth + 1):
                return False
    return True


def _pkcs12_bag_summary(data: bytes) -> Optional[Dict[str, int]]:
    """Walk a PKCS#12 PFX (RFC 7292) and count SafeBag types without any password.

    ``encryptedData``/``envelopedData`` ContentInfos are counted as ``opaqueContentInfo``: their bag
    types cannot be seen without the password. Returns None if the structure cannot be parsed.
    """
    outer = _ber_tlv(data, 0, len(data))
    if outer is None or outer[0] != 0x30:
        return None
    pfx = _ber_children(data, outer[1], outer[2])
    if not pfx or len(pfx) < 2 or pfx[0][0] != 0x02 or pfx[1][0] != 0x30:
        return None
    ci = _ber_children(data, pfx[1][1], pfx[1][2])
    if not ci or len(ci) < 2 or ci[0][0] != 0x06 or data[ci[0][1] : ci[0][2]] != _PKCS7_DATA_OID or ci[1][0] != 0xA0:
        return None  # signedData-protected PFX (public-key integrity mode) is reported as unparsed
    explicit = _ber_children(data, ci[1][1], ci[1][2])
    if not explicit:
        return None
    auth_safe = _ber_octets(data, explicit[0][0], explicit[0][1], explicit[0][2])
    if auth_safe is None:
        return None
    seq = _ber_tlv(auth_safe, 0, len(auth_safe))
    if seq is None or seq[0] != 0x30:
        return None
    infos = _ber_children(auth_safe, seq[1], seq[2])
    if infos is None:
        return None
    summary: Dict[str, int] = {}
    for itag, ist, ien in infos:
        if itag != 0x30:
            return None
        parts = _ber_children(auth_safe, ist, ien)
        if not parts or parts[0][0] != 0x06:
            return None
        oid = auth_safe[parts[0][1] : parts[0][2]]
        if oid == _PKCS7_DATA_OID:
            if len(parts) < 2 or parts[1][0] != 0xA0:
                return None
            inner = _ber_children(auth_safe, parts[1][1], parts[1][2])
            if not inner:
                return None
            safe_contents = _ber_octets(auth_safe, inner[0][0], inner[0][1], inner[0][2])
            if safe_contents is None or not _pkcs12_scan_safe_contents(safe_contents, summary):
                return None
        elif oid in (_PKCS7_ENCRYPTED_DATA_OID, _PKCS7_ENVELOPED_DATA_OID):
            summary["opaqueContentInfo"] = summary.get("opaqueContentInfo", 0) + 1
        else:
            summary["unknownContentInfo"] = summary.get("unknownContentInfo", 0) + 1
    return summary


def _find_der_key_container(data: bytes, ext: str = "", total_len: Optional[int] = None) -> Optional[Tuple[str, int]]:
    """Structural private-key container check at offset 0, then at up to 16 leading junk bytes.

    A match at a non-zero offset additionally requires the outer DER length to end within
    64 bytes of the end of the file, so random 0x30 bytes inside other binaries do not match.
    Returns ``(kind, offset)``.
    """
    kind = _detect_binary_key_container(data[:_MAX_BINARY_INSPECT_BYTES], ext)
    if kind is not None:
        return kind, 0
    limit = min(_MAX_DER_JUNK_PREFIX, len(data) - 4)
    flen = total_len if total_len is not None else len(data)
    for off in range(1, max(1, limit + 1)):
        if data[off] != 0x30:
            continue
        hdr = _asn1_read_tlv_header(data, off)
        if hdr is None or hdr[2] is None:
            continue
        der_end = hdr[1] + hdr[2]
        if der_end > flen or flen - der_end > _MAX_DER_TRAILING_SLACK:
            continue
        kind = _detect_binary_key_container(data[off : off + _MAX_BINARY_INSPECT_BYTES], ext)
        if kind is not None:
            return kind, off
    return None


def _sniff_text(data: bytes) -> Tuple[Optional[str], str]:
    """Decode ``data`` as text by content (BOM, BOM-less UTF-16 heuristic, UTF-8); None if binary."""
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        enc = "utf-16-le" if data[0] == 0xFF else "utf-16-be"
        body = data[2:]
        return body[: len(body) - (len(body) % 2)].decode(enc, errors="ignore"), enc
    sample = data[:_MAX_BINARY_INSPECT_BYTES]
    if len(sample) >= 16 and b"\x00" in sample:
        half = len(sample) // 2
        even_zero = sample[0::2].count(0)
        odd_zero = sample[1::2].count(0)
        if odd_zero >= 0.6 * half and even_zero <= 0.05 * half:
            return data[: len(data) - (len(data) % 2)].decode("utf-16-le", errors="ignore"), "utf-16-le"
        if even_zero >= 0.6 * half and odd_zero <= 0.05 * half:
            return data[: len(data) - (len(data) % 2)].decode("utf-16-be", errors="ignore"), "utf-16-be"
    if b"\x00" in sample:
        return None, "binary"
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    return data.decode("utf-8", errors="ignore"), "utf-8"


def _gunzip_bounded(data: bytes, limit: int) -> Optional[bytes]:
    """Decompress a gzip stream, returning at most ``limit`` bytes (zip-bomb safe)."""
    try:
        dec = zlib.decompressobj(wbits=31)
        out = dec.decompress(data, limit)
    except zlib.error:
        return None
    return out or None


_HEX_DER_RE = re.compile(r"(?<![0-9A-Fa-f])(30[0-9A-Fa-f]{70,})(?![0-9A-Fa-f])")
_BASE32_RE = re.compile(r"(?<![A-Za-z2-7])([A-Z2-7]{56,}={0,6})(?![A-Za-z2-7=])")
_PUTTY_HEADER_RE = re.compile(r"^PuTTY-User-Key-File-[1-3]:\s*\S+", re.MULTILINE)
_PUTTY_PRIVATE_RE = re.compile(r"^Private-Lines:\s*\d+", re.MULTILINE)
_JWK_PRIVATE_MEMBER_RE = re.compile(r'"(d|k|p|q|dp|dq|qi)"\s*:\s*"([A-Za-z0-9_-]{16,})"')
_JWK_KTY_RE = re.compile(r'"kty"\s*:\s*"(EC|OKP|RSA|oct|AKP)"')
_MNEMONIC_FIELD_RE = re.compile(
    r"(?:mnemonic|seed[_ -]?(?:phrase|words)|recovery[_ -]?(?:phrase|words|seed)|secret[_ -]?(?:phrase|recovery)|bip[-_ ]?39|wallet[_ -]?(?:seed|mnemonic|words|phrase|data|backup)|\bseed\b)",
    re.IGNORECASE,
)
_NONSECRET_SEED_CTX_RE = re.compile(
    r"(?:random|rng|prng|np|numpy|torch|tf|jax|test|shuffle|faker|hypothesis|fuzz|hash|salt)[_ -]?seed|seed[_ -]?(?:value|num|number|int)",
    re.IGNORECASE,
)


def _decode_hex_der_private_key(hex_blob: str) -> Optional[str]:
    """Decode a hex string and check it structurally for a DER private-key container."""
    sample = hex_blob[: 2 * _MAX_BINARY_INSPECT_BYTES]
    if len(sample) % 2:
        sample = sample[:-1]
    try:
        raw = bytes.fromhex(sample)
    except ValueError:
        return None
    return _detect_binary_key_container(raw, ".der")


def _decode_base32_private_key(b32_blob: str) -> Optional[str]:
    """Decode an RFC 4648 Base32 token and check it for a PEM or DER private-key container."""
    clean = b32_blob.rstrip("=")
    clean = clean[: (min(len(clean), 1024) // 8) * 8]
    if len(clean) < 56:
        return None
    try:
        raw = base64.b32decode(clean)
    except (ValueError, base64.binascii.Error):
        return None
    if b"-----BEGIN " in raw:
        return "Base32-encoded PEM private key" if b"PRIVATE KEY" in raw else None
    kind = _detect_binary_key_container(raw, ".der")
    return f"Base32-encoded {kind}" if kind else None


def _bip39_verdict(words: List[str], has_field_ctx: bool) -> Optional[str]:
    """Decide whether a 12-24 word run is a BIP-39 mnemonic.

    - Without a secret-named field: every word must be in the official 2048-word list AND the
      BIP-39 checksum must be valid (false-positive rate for random wordlist-only runs: 2^-(n/3)).
    - In a mnemonic/seed-phrase-named field: at most one word may be outside the list and the
      checksum is reported but not required (one wrong word is brute-forced in 2048*n tries).
    """
    if len(words) not in (12, 15, 18, 21, 24):
        return None
    in_list = sum(1 for w in words if w in BIP39_INDEX)
    checksum_ok = in_list == len(words) and bip39_checksum_valid(words)
    if checksum_ok:
        return "valid BIP-39 checksum"
    if has_field_ctx and in_list >= len(words) - 1:
        return f"{in_list}/{len(words)} official BIP-39 words in a seed-phrase field, checksum invalid"
    return None


def _mask_secret_token(token: str) -> str:
    """Fully mask a secret: no leading or trailing characters are kept, only its length."""
    return f"[REDACTED:{len(token)} chars]"


def _is_scannable_file(path: Path) -> bool:
    name = path.name
    return (
        path.suffix.lower() in SCANNABLE_EXTENSIONS
        or name in SCANNABLE_BASENAMES
        or name.startswith("Dockerfile")
        or name.startswith(".env")
    )


def _is_binary_key_file(path: Path) -> bool:
    return path.suffix.lower() in BINARY_KEY_EXTENSIONS


def _find_closed_public_pem_body_lines(lines: List[str]) -> set:
    """Return 1-based line numbers strictly inside verified closed multi-line PUBLIC PEM blocks.

    Never skips private-key blocks, arbitrary `-----BEGIN NOTE-----` comments, single-line escaped PEMs,
    unclosed banners, or fake `-----BEGIN CERTIFICATE-----` blocks wrapping ASN.1/PEM private keys
    (closing Loop 1 CRITICAL #1 & Loop 2 HIGH-1).
    """
    skip_lines: set = set()
    n = len(lines)
    i = 0
    while i < n:
        m = _PUBLIC_PEM_BEGIN_RE.match(lines[i].strip())
        if not m:
            i += 1
            continue
        end_marker = f"-----END {m.group(1)}-----"
        j = i + 1
        limit = min(n, i + 258)
        closed_at = -1
        while j < limit:
            st = lines[j].strip()
            if st == end_marker:
                closed_at = j
                break
            if not st or not re.fullmatch(r"[A-Za-z0-9+/=]+", st):
                break
            j += 1
        if closed_at > i:
            joined_body = "".join(lines[k].strip() for k in range(i + 1, closed_at))
            # Loop 2 HIGH-1: Refuse to skip fake public PEM wrappers hiding PKCS#8/SEC1/PKCS#1/PEM private keys!
            if _decode_headerless_b64_private_key(joined_body) is None:
                for k in range(i + 1, closed_at + 1):
                    skip_lines.add(k)
                skip_lines.add(closed_at + 1)
            i = closed_at + 1
        else:
            i += 1
    return skip_lines


def _local_field_context(chunk: str, start: int, end: int) -> Tuple[str, str]:
    """Extract local `(left_ctx, right_ctx)` stripping trailing `#`/`//`/`/*` comments & next assignments."""
    left_slice = chunk[max(0, start - 96) : start]
    for sep in (",", ";", "{", "}", "\n"):
        idx = left_slice.rfind(sep)
        if idx != -1:
            left_slice = left_slice[idx + 1 :]
    right_slice = chunk[end : min(len(chunk), end + 48)]
    for sep in (",", ";", "{", "}", "\n", "#", "//", "/*"):
        idx = right_slice.find(sep)
        if idx != -1:
            right_slice = right_slice[:idx]
    nm = _NEXT_ASSIGN_RE.search(right_slice)
    if nm is not None:
        right_slice = right_slice[: nm.start()]
    return left_slice, right_slice


def _iter_line_chunks(line: str) -> List[str]:
    """Yield overlapping bounded chunks so lines >65 KiB are still fully scanned without ReDoS."""
    if len(line) <= _MAX_LINE_SCAN_LEN:
        return [line]
    chunks: List[str] = []
    step = _LONG_LINE_CHUNK_SIZE - _LONG_LINE_CHUNK_OVERLAP
    pos = 0
    while pos < len(line):
        chunks.append(line[pos : pos + _LONG_LINE_CHUNK_SIZE])
        if pos + _LONG_LINE_CHUNK_SIZE >= len(line):
            break
        pos += step
    return chunks


def _decode_headerless_b64_private_key(b64_blob: str, _depth: int = 0) -> Optional[str]:
    """Verify if a headerless standard/URL-safe Base64 blob decodes to a PEM or ASN.1 private-key container."""
    clean = re.sub(r"\s+", "", b64_blob).replace("-", "+").replace("_", "/")
    if len(clean) < 36:
        return None
    sample = clean[:256]
    pad = (-len(sample)) % 4
    try:
        decoded = base64.b64decode(sample + ("=" * pad), validate=False)
    except Exception:
        return None
    if len(decoded) < 16:
        return None
    if b"-----BEGIN " in decoded:
        if b"PRIVATE KEY" in decoded:
            return "Headerless Base64-encoded PEM private key"
        return None
    kind = _detect_binary_key_container(decoded, ".der")
    if kind is None and _depth == 0 and re.fullmatch(rb"[A-Za-z0-9+/_=-]{36,}", decoded[:192]):
        # Double Base64 (an encoded blob encoded again): decode one more layer from the full token.
        try:
            inner = base64.b64decode(clean + ("=" * ((-len(clean)) % 4)), validate=False)[:384]
        except Exception:
            return None
        inner_kind = _decode_headerless_b64_private_key(inner.decode("ascii", errors="ignore"), _depth=1)
        return f"double-Base64 {inner_kind}" if inner_kind else None
    return kind


def _validate_live_host_port(host: str, port: int, timeout: float) -> Tuple[str, Optional[str]]:
    if not isinstance(host, str) or not host or host.startswith("-"):
        raise ValueError(f"Invalid host identifier: {host!r}")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in host):
        raise ValueError(f"Invalid whitespace/control characters in host: {host!r}")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Port must be an integer in 1..65535, got {port!r}")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0.0:
        raise ValueError(f"Timeout must be a positive finite float, got {timeout!r}")

    bare = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
    if "%" in bare:
        raise ValueError(f"IPv6 scope/zone identifiers are not permitted: {host!r}")
    try:
        ip_obj = ipaddress.ip_address(bare)
        # RFC 6066 §3: literal IPv4 and IPv6 addresses MUST NOT be sent in TLS SNI (`-servername`)
        if ip_obj.version == 6:
            return f"[{ip_obj.compressed}]:{port}", None
        return f"{ip_obj.compressed}:{port}", None
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(host):
        raise ValueError(f"Invalid RFC 1123 hostname or IP address: {host!r}")
    return f"{host}:{port}", host


def audit_live_upstream_tls_cert(
    host: str,
    port: int = 443,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Connect out-of-band to `(host, port)` via `openssl s_client`, extract post-ServerHello PEM chain, and audit it.

    Closes the Zero-TLS-Termination blind spot without touching server private keys.
    Fails closed on timeouts, unreachable endpoints, or missing certificate chains.
    """
    connect_target, servername = _validate_live_host_port(host, port, timeout)
    cmd = ["openssl", "s_client", "-showcerts"]
    if servername:
        cmd.extend(["-servername", servername])
    cmd.extend(["-connect", connect_target])

    try:
        proc = subprocess.run(
            cmd,
            input="",
            capture_output=True,
            text=True,
            timeout=float(timeout),
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Timed out retrieving upstream TLS certificate chain from {connect_target}") from exc
    except OSError as exc:
        raise RuntimeError(f"Failed executing openssl s_client against {connect_target}: {exc}") from exc

    combined = proc.stdout + "\n" + proc.stderr
    raw_blocks = _split_pem_blocks(combined)
    pems: List[str] = []
    seen_pems = set()
    for blk in raw_blocks:
        if blk not in seen_pems:
            seen_pems.add(blk)
            pems.append(blk)

    if not pems:
        raise RuntimeError(f"Failed to retrieve X.509 certificate chain from {connect_target}")

    with tempfile.TemporaryDirectory(prefix="socrate_upstream_tls_") as td:
        chain_file = Path(td) / "upstream_chain.pem"
        chain_file.write_text("\n".join(pems) + "\n", encoding="utf-8")
        chain_audit = audit_pem_chain(chain_file)

    chrome_ok = bool(chain_audit["chrome_164_mar2027_compliant"])
    pp26_ok = bool(chain_audit["nsa_pp26_4956_interim_compliant"])
    blocking_reasons = [
        f"{f['rule_id']} ({f['severity']}): {f['summary']}"
        for f in chain_audit.get("findings", [])
        if str(f.get("severity", "")).upper() in ("CRITICAL", "HIGH")
    ]
    if not (chrome_ok and pp26_ok) and not blocking_reasons:
        blocking_reasons.append("Upstream TLS certificate chain failed Chrome 164 / NSA PP-26-4956 compliance")

    return {
        "epistemic_tag": "OFFICIAL_POLICY",
        "host": host,
        "port": port,
        "compliant": bool(chrome_ok and pp26_ok),
        "blocking_reasons": blocking_reasons,
        "chain_audit": chain_audit,
    }


class _ScanContext:
    """Per-run compiled rules and accumulated results for `audit_config_directory`."""

    def __init__(self) -> None:
        self.findings: List[AuditFinding] = []
        self.rfc10024_hybrid_found = False
        self.compiled_rules = [
            (rule_id, sev, std, re.compile(pattern, re.IGNORECASE), summary, remediation)
            for rule_id, sev, std, pattern, summary, remediation in tuple(CONFIG_AUDIT_RULES) + tuple(EXTRA_SECRET_RULES)
        ]
        self.rfc10024_re = re.compile(r"\b(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)\b", re.IGNORECASE)
        # AWS CloudFront OriginSslProtocols API enum caps at "TLSv1.2" (CloudFront auto-negotiates TLS 1.3 with TLS 1.3 origins).
        self.cf_origin_tls12_only_re = re.compile(
            r"^\s*origin_ssl_protocols\s*=\s*\[\s*['\"]TLSv1\.2['\"]\s*,?\s*\]\s*$",
            re.IGNORECASE,
        )

    def add(self, **kw: Any) -> None:
        self.findings.append(AuditFinding(**kw))


def _container_finding(ctx: _ScanContext, rel: Path, data: bytes, ext: str, total_len: int, layer: str) -> bool:
    """Report a binary private-key container (with PKCS#12 SafeBag typing). True if the blob was a container."""
    found = _find_der_key_container(data, ext, total_len)
    if found is None:
        return False
    kind, offset = found
    where = f" at byte offset {offset}" if offset else ""
    if kind.startswith("ASN.1 PKCS#12"):
        bags = _pkcs12_bag_summary(data[offset : offset + _MAX_PKCS12_PARSE_BYTES])
        if bags is not None:
            key_bags = bags.get("keyBag", 0) + bags.get("pkcs8ShroudedKeyBag", 0)
            secret_bags = bags.get("secretBag", 0)
            opaque = bags.get("opaqueContentInfo", 0) + bags.get("unknownContentInfo", 0) + bags.get("unknownBag", 0)
            bag_txt = ", ".join(f"{k}={v}" for k, v in sorted(bags.items()))
            if key_bags or secret_bags:
                ctx.add(
                    rule_id="sec-binary-private-key-container",
                    severity="CRITICAL",
                    standard="OWASP / PKCS#12 (RFC 7292) Key Hygiene",
                    location=f"{rel}:1",
                    summary=f"PKCS#12 store with {key_bags} private-key bag(s) and {secret_bags} secret bag(s){layer}{where} ({bag_txt}).",
                    remediation="Remove the PKCS#12 key store from the repository, rotate the keys, and store them in KMS/HSM.",
                    matched_token="ASN.1 PKCS#12 (PFX) container with key bags",
                )
            elif opaque:
                ctx.add(
                    rule_id="sec-pkcs12-opaque-contents",
                    severity="HIGH",
                    standard="OWASP / PKCS#12 (RFC 7292) Key Hygiene",
                    location=f"{rel}:1",
                    summary=f"PKCS#12 store with password-encrypted contents whose bag types cannot be inspected{layer}{where} ({bag_txt}); no private-key bag is visible.",
                    remediation="Confirm it is a certificates-only trust store (e.g. `openssl pkcs12 -info -nokeys`); if it holds keys, remove it and rotate them.",
                    matched_token="ASN.1 PKCS#12 (PFX) container, encrypted contents",
                )
            else:
                ctx.add(
                    rule_id="pki-pkcs12-certificates-only",
                    severity="INFO",
                    standard="PKCS#12 (RFC 7292) Inventory",
                    location=f"{rel}:1",
                    summary=f"PKCS#12 trust store containing certificates only{layer}{where} ({bag_txt}); no private key.",
                    remediation="No secret exposure. Review the trusted certificates with the PEM chain auditor if needed.",
                    matched_token="ASN.1 PKCS#12 (PFX) certificates only",
                )
            return True
        kind = "ASN.1 PKCS#12 (PFX) container (SafeBags not parseable; treated as holding keys)"
    ctx.add(
        rule_id="sec-binary-private-key-container",
        severity="CRITICAL",
        standard="OWASP / PKCS#8 / PKCS#12 / JKS Key Hygiene",
        location=f"{rel}:1",
        summary=f"Binary private-key container ({kind}){layer}{where} committed in workspace.",
        remediation="Remove binary keystore/private-key container from repository, rotate keys, and store in KMS/HSM.",
        matched_token=kind,
    )
    return True


def _scan_text_content(
    ctx: _ScanContext,
    text: str,
    rel: Path,
    *,
    line_base: int,
    inventory_rules: bool,
    is_sol: bool,
    layer: str,
) -> List[Tuple[int, str]]:
    """Run the line-oriented secret rules (and, when in scope, inventory rules) over decoded text.

    Returns the active (comment-stripped) lines for the file-level contextual checks.
    """
    findings_add = ctx.add
    all_lines = text.splitlines()
    public_pem_body_lines = _find_closed_public_pem_body_lines(all_lines)
    active_lines: List[Tuple[int, str]] = []

    def _loc(lineno: int) -> str:
        return f"{rel}:{line_base + lineno}"

    b64_run_start = 0
    b64_run_buf: List[str] = []
    word_arr_start = 0
    word_arr_buf: List[str] = []
    word_arr_ctx = ""

    def _flush_b64_run() -> None:
        nonlocal b64_run_start, b64_run_buf
        if len(b64_run_buf) >= 2:
            joined = "".join(b64_run_buf)
            if len(joined) >= 56:
                kind = _decode_headerless_b64_private_key(joined)
                if kind is not None and _shannon_entropy(joined[:128]) >= 3.5:
                    findings_add(
                        rule_id="sec-headerless-base64-key",
                        severity="CRITICAL",
                        standard="OWASP / PKCS#8 / SEC1 Secret Hygiene (Scenario #7)",
                        location=_loc(b64_run_start),
                        summary=f"Multiline headerless Base64 private key blob ({kind}){layer} detected.",
                        remediation="Remove encoded private key from source/config, rotate immediately, and inject via KMS/vault.",
                        matched_token=_mask_secret_token(joined),
                    )
        b64_run_start = 0
        b64_run_buf = []

    def _flush_word_arr() -> None:
        nonlocal word_arr_start, word_arr_buf, word_arr_ctx
        verdict = _bip39_verdict(word_arr_buf, bool(_MNEMONIC_FIELD_RE.search(word_arr_ctx)))
        if verdict is not None:
            findings_add(
                rule_id="sec-bip39-mnemonic-seed",
                severity="CRITICAL",
                standard="BIP-39 / Custody Secret Hygiene (Scenario #7)",
                location=_loc(word_arr_start),
                summary=f"Multiline {len(word_arr_buf)}-word BIP-39 mnemonic seed array detected ({verdict}){layer}.",
                remediation="Purge mnemonic seed from repository/history immediately and sweep funds to fresh hardware/HSM-backed custody.",
                matched_token=f"[REDACTED BIP-39 mnemonic: {len(word_arr_buf)} words]",
            )
        word_arr_start = 0
        word_arr_buf = []
        word_arr_ctx = ""

    prev_line_ctx = ""
    for lineno, line in enumerate(all_lines, start=1):
        if lineno in public_pem_body_lines:
            _flush_b64_run()
            _flush_word_arr()
            prev_line_ctx = ""
            continue

        stripped_line = line.strip()
        if _PURE_B64_LINE_RE.match(stripped_line) and len(b64_run_buf) < 128:
            if not b64_run_buf:
                b64_run_start = lineno
            b64_run_buf.append(stripped_line)
        else:
            _flush_b64_run()

        wm = _QUOTED_SINGLE_WORD_LINE_RE.match(line)
        if wm and len(word_arr_buf) < 24:
            if not word_arr_buf:
                word_arr_start = lineno
                word_arr_ctx = prev_line_ctx
            word_arr_buf.append(wm.group(1).lower())
        else:
            _flush_word_arr()
            prev_line_ctx = stripped_line[:160]

        active = _strip_line_comment(line)
        if inventory_rules and active and active.strip():
            active_lines.append((lineno, active))
        # H1 fix: Only count RFC 10024 hybrid when present in non-comment active directives!
        if inventory_rules and active and ctx.rfc10024_re.search(active):
            ctx.rfc10024_hybrid_found = True

        seen_rule_tokens: set = set()

        def _emit_rule(rule_id: str, sev: str, std: str, rx: Any, summary: str, remediation: str, chunk: str) -> None:
            for m in rx.finditer(chunk):
                dedup = (rule_id, m.group(0))
                if dedup in seen_rule_tokens:
                    continue
                seen_rule_tokens.add(dedup)
                findings_add(
                    rule_id=rule_id,
                    severity=sev,
                    standard=std,
                    location=_loc(lineno),
                    summary=summary + (layer if rule_id.startswith("sec-") else ""),
                    remediation=remediation,
                    matched_token=m.group(0),
                )

        # Inventory rules: active (comment-stripped) text only, and only for code/config files.
        if inventory_rules and active and not is_sol:
            for active_chunk in _iter_line_chunks(active):
                for rule_id, sev, std, rx, summary, remediation in ctx.compiled_rules:
                    if rule_id.startswith("sec-"):
                        continue
                    if rule_id == "tls-legacy-protocol" and ctx.cf_origin_tls12_only_re.match(active_chunk):
                        continue
                    _emit_rule(rule_id, sev, std, rx, summary, remediation, active_chunk)

        for chunk in _iter_line_chunks(line):
            # Secret header rules run on the full line (keys inside comments are still leaked keys).
            for rule_id, sev, std, rx, summary, remediation in ctx.compiled_rules:
                if rule_id.startswith("sec-") or (is_sol and inventory_rules):
                    _emit_rule(rule_id, sev, std, rx, summary, remediation, chunk)

            # Scenario #7: Raw hex private keys (64/96/128 hex chars in local secret context, entropy >= 3.2)
            for m in _RAW_HEX_KEY_RE.finditer(chunk):
                hex_digits = m.group(1)
                if _shannon_entropy(hex_digits) < 3.2:
                    continue
                left_ctx, right_ctx = _local_field_context(chunk, m.start(), m.end())
                local_ctx = left_ctx + " " + right_ctx
                is_explicit_priv = bool(_EXPLICIT_SECRET_KEY_RE.search(left_ctx))
                # D6: `RANDOM_SEED = "<sha256 hex>"`, `rng_seed`, `test_seed`... are not secrets.
                secret_ctx = _NONSECRET_SEED_CTX_RE.sub(" ", local_ctx)
                if is_explicit_priv or (_HEX_SECRET_CTX_RE.search(secret_ctx) and not _PUBLIC_DIGEST_CTX_RE.search(local_ctx)):
                    dedup = ("sec-raw-hex-private-key", hex_digits[:16])
                    if dedup in seen_rule_tokens:
                        continue
                    seen_rule_tokens.add(dedup)
                    findings_add(
                        rule_id="sec-raw-hex-private-key",
                        severity="CRITICAL",
                        standard="OWASP / Secret Hygiene (Scenario #7)",
                        location=_loc(lineno),
                        summary=f"High-entropy raw hex private key or secret material detected{layer}.",
                        remediation="Remove raw hex key from source/config, rotate immediately, and load via KMS/HSM or ZeroizingSecretBuf.",
                        matched_token=_mask_secret_token(m.group(0)),
                    )

            # D5: hex-encoded DER private-key containers (e.g. `bytes.fromhex("3081...")`).
            if "30" in chunk:
                for m in _HEX_DER_RE.finditer(chunk):
                    kind = _decode_hex_der_private_key(m.group(1))
                    if kind is None:
                        continue
                    dedup = ("sec-hex-der-private-key", m.group(1)[:32])
                    if dedup in seen_rule_tokens:
                        continue
                    seen_rule_tokens.add(dedup)
                    findings_add(
                        rule_id="sec-hex-der-private-key",
                        severity="CRITICAL",
                        standard="OWASP / PKCS#8 / SEC1 Secret Hygiene",
                        location=_loc(lineno),
                        summary=f"Hex-encoded DER private key ({kind}){layer} detected.",
                        remediation="Remove the encoded private key from source/config, rotate it, and inject it via KMS/vault.",
                        matched_token=_mask_secret_token(m.group(1)),
                    )

            # D5: Base32-encoded PEM/DER private keys.
            for m in _BASE32_RE.finditer(chunk):
                kind = _decode_base32_private_key(m.group(1))
                if kind is None:
                    continue
                dedup = ("sec-base32-private-key", m.group(1)[:32])
                if dedup in seen_rule_tokens:
                    continue
                seen_rule_tokens.add(dedup)
                findings_add(
                    rule_id="sec-base32-private-key",
                    severity="CRITICAL",
                    standard="OWASP / PKCS#8 / SEC1 Secret Hygiene",
                    location=_loc(lineno),
                    summary=f"{kind}{layer} detected.",
                    remediation="Remove the encoded private key from source/config, rotate it, and inject it via KMS/vault.",
                    matched_token=_mask_secret_token(m.group(1)),
                )

            # Scenario #7: Headerless Base64 PEM/ASN.1 private keys (structurally decoded -> P-256/P-384/P-521/Ed25519/RSA/PQC)
            matched_b64_spans: set = set()
            for m in _HEADERLESS_PEM_ASN1_B64_RE.finditer(chunk):
                tok = m.group(1)
                if _shannon_entropy(tok) < 3.5:
                    continue
                kind = _decode_headerless_b64_private_key(tok)
                if kind is None:
                    continue
                matched_b64_spans.add((m.start(), m.end()))
                dedup = ("sec-headerless-base64-key", tok[:16])
                if dedup in seen_rule_tokens:
                    continue
                seen_rule_tokens.add(dedup)
                findings_add(
                    rule_id="sec-headerless-base64-key",
                    severity="CRITICAL",
                    standard="OWASP / PKCS#8 / SEC1 Secret Hygiene (Scenario #7)",
                    location=_loc(lineno),
                    summary=f"Headerless Base64 private key blob ({kind}){layer} detected.",
                    remediation="Remove encoded private key from source/config, rotate immediately, and inject via KMS/vault.",
                    matched_token=_mask_secret_token(tok),
                )

            for m in _SECRET_B64_RE.finditer(chunk):
                if any(s <= m.start() and m.end() <= e for s, e in matched_b64_spans):
                    continue
                tok = m.group(1)
                if _shannon_entropy(tok) < 4.2:
                    continue
                if "/" in tok and (not any(c.isupper() for c in tok) or (tok.startswith("/") and tok.count("/") >= 3)):
                    # File paths such as `src/esp_rfc8784_ppk` or `/home/u/proj/src/psk_tool` (random Base64 is
                    # ~never all lower-case, and rarely starts with "/" with >= 3 slashes: ~2^-10).
                    continue
                left_ctx, right_ctx = _local_field_context(chunk, m.start(), m.end())
                local_ctx = left_ctx + " " + right_ctx
                is_explicit_priv = bool(_EXPLICIT_SECRET_KEY_RE.search(left_ctx))
                if ("=" in left_ctx or ":" in left_ctx or "=" in right_ctx or ":" in right_ctx) and (
                    is_explicit_priv or (_B64_SECRET_CTX_RE.search(local_ctx) and not _B64_PUBLIC_CTX_RE.search(local_ctx))
                ):
                    dedup = ("sec-headerless-base64-key", tok[:16])
                    if dedup in seen_rule_tokens:
                        continue
                    seen_rule_tokens.add(dedup)
                    findings_add(
                        rule_id="sec-headerless-base64-key",
                        severity="CRITICAL",
                        standard="OWASP / WireGuard & Secret Key Hygiene (Scenario #7)",
                        location=_loc(lineno),
                        summary=f"High-entropy 32B-128B Base64 secret/PSK/PPK/private key detected in assignment context{layer}.",
                        remediation="Move Base64 private keys/PSKs/PPKs out of tracked files into chmod 0600 vault/KMS storage and rotate.",
                        matched_token=_mask_secret_token(tok),
                    )

            # Scenario #7 / D6: BIP-39 mnemonics, validated against the official 2048-word list + checksum.
            for m in _WORD_RUN_RE.finditer(chunk):
                words = [w.lower() for w in re.findall(r"[A-Za-z]{3,8}", m.group(1))]
                if len(words) not in (12, 15, 18, 21, 24):
                    continue
                left_ctx, right_ctx = _local_field_context(chunk, m.start(), m.end())
                has_ctx = bool(_MNEMONIC_FIELD_RE.search(left_ctx + " " + right_ctx))
                verdict = _bip39_verdict(words, has_ctx)
                if verdict is None:
                    continue
                dedup = ("sec-bip39-mnemonic-seed", m.start())
                if dedup in seen_rule_tokens:
                    continue
                seen_rule_tokens.add(dedup)
                findings_add(
                    rule_id="sec-bip39-mnemonic-seed",
                    severity="CRITICAL",
                    standard="BIP-39 / Custody Secret Hygiene (Scenario #7)",
                    location=_loc(lineno),
                    summary=f"{len(words)}-word BIP-39 mnemonic seed phrase detected ({verdict}){layer}.",
                    remediation="Purge mnemonic seed from repository/history immediately and sweep funds to fresh hardware/HSM-backed custody.",
                    matched_token=f"[REDACTED BIP-39 mnemonic: {len(words)} words]",
                )

    _flush_b64_run()
    _flush_word_arr()

    # D5: whole-text rules (multi-line structures).
    def _line_of(pos: int) -> int:
        return text.count("\n", 0, pos) + 1

    hdr = _PUTTY_HEADER_RE.search(text)
    if hdr is not None and _PUTTY_PRIVATE_RE.search(text, hdr.end()):
        findings_add(
            rule_id="sec-putty-private-key",
            severity="CRITICAL",
            standard="OWASP / SSH Key Hygiene (PuTTY .ppk)",
            location=_loc(_line_of(hdr.start())),
            summary=f"PuTTY private key file (PPK, with Private-Lines section){layer} detected.",
            remediation="Remove the PPK file from source control, rotate the SSH key pair, and use an agent or hardware token.",
            matched_token=hdr.group(0)[:64],
        )

    if '"kty"' in text:
        jwk_hits = 0
        for m in _JWK_PRIVATE_MEMBER_RE.finditer(text):
            window = text[max(0, m.start() - 4096) : m.end() + 4096]
            kty = _JWK_KTY_RE.search(window)
            if kty is None:
                continue
            member, kty_val = m.group(1), kty.group(1)
            if (kty_val == "oct") != (member == "k"):
                continue  # symmetric JWKs carry "k"; asymmetric private JWKs carry "d" (and RSA CRT members)
            if member not in ("d", "k"):
                continue
            jwk_hits += 1
            findings_add(
                rule_id="sec-jwk-private-key",
                severity="CRITICAL",
                standard="RFC 7517 / RFC 7518 JWK Secret Hygiene",
                location=_loc(_line_of(m.start())),
                summary=f"JSON Web Key with private member \"{member}\" (kty={kty_val}){layer} detected.",
                remediation="Publish only the public JWK (no \"d\"/\"k\" members); rotate the key and move the private JWK to KMS/vault.",
                matched_token=_mask_secret_token(m.group(2)),
            )
            if jwk_hits >= 32:
                break

    return active_lines


def _file_level_checks(ctx: _ScanContext, rel: Path, active_lines: List[Tuple[int, str]]) -> None:
    """Scenario #4 & #8: file-level contextual checks across active (non-comment) configuration/code."""
    if not active_lines:
        return
    full_active = "\n".join(a for _, a in active_lines)
    if _STATEFUL_HASHSIG_RE.search(full_active) and not _HSM_GUARD_RE.search(full_active):
        for lineno, act in active_lines:
            hm = _STATEFUL_HASHSIG_RE.search(act)
            if hm is not None:
                ctx.add(
                    rule_id="crypto-stateful-hashsig-no-hsm",
                    severity="HIGH",
                    standard="NIST SP 800-208 / NSA CNSA 2.0 (Scenario #4)",
                    location=f"{rel}:{lineno}",
                    summary=f"Stateful hash-based signature ({hm.group(0)}) configured without an HSM/TPM monotonic state-counter guard.",
                    remediation="Bind LMS/HSS/XMSS signing state strictly to an HSM/TPM hardware monotonic counter (never VM/container disk snapshots) or migrate to stateless SLH-DSA / ML-DSA-87.",
                    matched_token=hm.group(0),
                )
                break

    if _SHARED_HMAC_ALG_RE.search(full_active) and _MULTI_VERIFIER_CTX_RE.search(full_active):
        for lineno, act in active_lines:
            jm = _SHARED_HMAC_ALG_RE.search(act)
            if jm is not None:
                ctx.add(
                    rule_id="crypto-shared-hmac-blast-radius",
                    severity="MEDIUM",
                    standard="RFC 7518 / Plan B B4 Asymmetric Verifier Isolation (Scenario #8)",
                    location=f"{rel}:{lineno}",
                    summary=f"Shared symmetric JWT/MAC ({jm.group(0)}) paired with multi-service/external verifier context increases key-compromise blast radius.",
                    remediation="Restrict HS384/HS512 strictly to single-trust-domain internal tokens; use asymmetric ES384 (FIPS 186-5 Hedged) or ML-DSA-87 (FIPS 204) for multi-service verifiers.",
                    matched_token=jm.group(0),
                )
                break


def _analyze_blob(
    ctx: _ScanContext,
    data: bytes,
    rel: Path,
    *,
    ext: str,
    total_len: int,
    inventory_rules: bool,
    is_sol: bool,
    depth: int = 0,
    layer: str = "",
) -> bool:
    """Sniff ``data`` by content and run the matching detectors. Returns True if anything was scanned."""
    if data[:3] == b"\x1f\x8b\x08" and depth < 2:
        inner = _gunzip_bounded(data, _MAX_GZIP_DECOMPRESSED_BYTES)
        if inner is None:
            return False
        return _analyze_blob(
            ctx, inner, rel, ext="", total_len=len(inner), inventory_rules=False,
            is_sol=False, depth=depth + 1, layer=layer + " (inside gzip stream)",
        )
    if _container_finding(ctx, rel, data, ext, total_len, layer):
        return True
    text, encoding = _sniff_text(data)
    if text is None:
        return False
    enc_layer = layer + (f" (decoded from {encoding.upper()})" if encoding.startswith("utf-16") else "")
    active = _scan_text_content(
        ctx, text, rel, line_base=0, inventory_rules=inventory_rules, is_sol=is_sol, layer=enc_layer,
    )
    if inventory_rules:
        _file_level_checks(ctx, rel, active)
    return True


def _count_newlines(path: Path, start: int, end: int) -> Optional[int]:
    """Count b"\\n" in ``path[start:end]`` by streaming (bounded by `_MAX_LINE_COUNT_BYTES`)."""
    if end - start > _MAX_LINE_COUNT_BYTES:
        return None
    total = 0
    try:
        with path.open("rb") as fh:
            fh.seek(start)
            remaining = end - start
            while remaining > 0:
                buf = fh.read(min(1024 * 1024, remaining))
                if not buf:
                    break
                total += buf.count(b"\n")
                remaining -= len(buf)
    except OSError:
        return None
    return total


def audit_config_directory(target_dir: Path, ignore_dirs: Optional[Sequence[str]] = None) -> Dict[str, object]:
    """Scan every file for secrets (content-sniffed) and code/config files for ECC/PQC inventory issues.

    Secret detectors run on any file whose content is text (UTF-8, UTF-16 with or without BOM), gzip,
    or a DER/PKCS#12/JKS/KDBX container, independent of its name or extension. Files up to
    `MAX_SCANNABLE_TEXT_BYTES + _TAIL_SCAN_BYTES` are read in full; larger files are scanned in a
    head window (`MAX_SCANNABLE_TEXT_BYTES`) plus a tail window (`_TAIL_SCAN_BYTES`), so work per file
    stays bounded and total work stays linear in the bytes read.
    """
    skip = set(ignore_dirs or (".git", "__pycache__", ".venv", "node_modules"))
    ctx = _ScanContext()
    files_scanned = 0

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

        # Scenario #4 runtime enforcement: detect unacknowledged post-restore snapshot rotation sentinel!
        if path.name == ".cryptoshield_post_restore_reseed.json":
            try:
                sentinel_raw = path.read_bytes()[:4096].decode("utf-8", errors="ignore")
            except OSError:
                sentinel_raw = ""
            files_scanned += 1
            if "POST_RESTORE_ROTATION_REQUIRED" in sentinel_raw:
                ctx.add(
                    rule_id="crypto-post-restore-rotation-required",
                    severity="HIGH",
                    standard="NIST SP 800-38D / RFC 8452 Snapshot Nonce-Reuse Guard (Scenario #4)",
                    location=f"{rel}:1",
                    summary="Unacknowledged post-restore snapshot rotation sentinel detected; AEAD/HSM keys must be rotated before production traffic.",
                    remediation="Rotate all AES-256-GCM / session / LMS-XMSS keys (or migrate to AES-256-GCM-SIV RFC 8452) and remove .cryptoshield_post_restore_reseed.json once verified.",
                    matched_token="POST_RESTORE_ROTATION_REQUIRED",
                )
            continue

        try:
            size = path.stat().st_size
            with path.open("rb") as fh:
                if size <= MAX_SCANNABLE_TEXT_BYTES + _TAIL_SCAN_BYTES:
                    head = fh.read()
                    tail = b""
                else:
                    head = fh.read(MAX_SCANNABLE_TEXT_BYTES)
                    fh.seek(size - _TAIL_SCAN_BYTES)
                    tail = fh.read(_TAIL_SCAN_BYTES)
        except OSError:
            continue
        if not head:
            continue

        ext = path.suffix.lower()
        inventory_rules = _is_scannable_file(path)
        is_sol = ext == ".sol"
        scanned = _analyze_blob(
            ctx, head, rel, ext=ext, total_len=size, inventory_rules=inventory_rules, is_sol=is_sol,
        )
        if tail:
            # Bounded tail window: secret rules only, starting at the first full line of the window.
            text, encoding = _sniff_text(tail if not _encoding_is_utf16(head) else tail[(size - _TAIL_SCAN_BYTES) % 2 :])
            if text is not None:
                nl = text.find("\n")
                text = text[nl + 1 :] if nl != -1 else ""
                tail_start = size - _TAIL_SCAN_BYTES
                counted = _count_newlines(path, 0, tail_start) if not encoding.startswith("utf-16") else None
                line_base = (counted + 1) if counted is not None else 0
                where = "" if counted is not None else f" (tail window at byte {tail_start}; line relative to window)"
                _scan_text_content(
                    ctx, text, rel, line_base=line_base, inventory_rules=False, is_sol=False,
                    layer=f" (tail scan of {size}-byte file{where})",
                )
                scanned = True
        if scanned or _is_binary_key_file(path):
            files_scanned += 1

    findings = ctx.findings
    return {
        "epistemic_tag": "OFFICIAL_POLICY",
        "target_directory": str(target_dir),
        "files_scanned": files_scanned,
        "rfc_10024_hybrid_detected": ctx.rfc10024_hybrid_found,
        "finding_count": len(findings),
        "severity_counts": {
            sev: sum(1 for f in findings if f.severity == sev)
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "INFO")
        },
        "findings": [asdict(f) for f in findings],
    }


def _encoding_is_utf16(data: bytes) -> bool:
    """True if ``data`` sniffs as UTF-16 (used to keep the tail window code-unit aligned)."""
    return _sniff_text(data[:_MAX_BINARY_INSPECT_BYTES])[1].startswith("utf-16")
