"""CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) Exporter (Hardened Loop 1).

Produces schema-compliant CycloneDX 1.6 CBOM JSON (`bom-1.6.schema.json` / PQCA CBOMkit):
- Valid CycloneDX 1.6 `algorithmProperties.primitive` enum values (`signature`, `key-agree`,
  `hash`, `other`).
- Linked `bom-ref` algorithm components for X.509 `subjectPublicKeyRef` and `signatureAlgorithmRef`.
- No forbidden `isCA` key inside `certificateProperties` (emitted via `properties`).
- Accurate token-to-curve resolution (no P-192/P-224 misattribution to K-233) & unique `bom-ref`s.
- Proper `related-crypto-material` for private keys and `metadata.tools.components` + content-derived
  `serialNumber`.
- `cryptoProperties.oid`, `algorithmProperties.parameterSetIdentifier` and certificate
  `notValidBefore`/`notValidAfter` decoded from the DER; tool version taken from package metadata.
- `--dir` walks decode PEM bundles (certifi-style) and DER certificates into certificate components.
- Compliance labels (Chrome 164 / CNSA 1.0 / PP-26-4956 interim) are never presented as HNDL safety:
  every key carries `socrate:quantum_safe`, and ECDLP-based keys a `socrate:ecdlp_note`.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import hashlib
import importlib.metadata
import json
import re
import os
import shutil
import subprocess
import tomllib
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from .curves import CURVE_CATALOG, get_curve
from .risk_engine import assess_curve
from .tls_pki_auditor import _split_pem_blocks, audit_config_directory, audit_pem_chain


def _sp800_57_rsa_dsa_bits(label: str) -> Optional[int]:
    """NIST SP 800-57 Part 1 classical security strength estimate for RSA/DSA bit lengths."""
    low = label.lower()
    if not (low.startswith("rsa-") or low.startswith("dsa-")):
        return None
    parts = low.split("-")
    if len(parts) < 2 or not parts[1].isdigit():
        return None
    kbits = int(parts[1])
    if kbits < 1024:
        return 64
    if kbits < 2048:
        return 80
    if kbits < 3072:
        return 112
    if kbits < 4096:
        return 128
    if kbits < 7680:
        return 152
    return 192


def _resolve_curve_from_token(rule_id: str, token: str) -> Optional[Tuple[str, str]]:
    """Map matched config token to (canonical_curve_name, valid_cdx16_primitive)."""
    tok = token.lower().strip()
    if rule_id == "ecc-bn254-pairing-critical":
        return ("BN254", "other")
    if rule_id == "ecc-bls12-381-pairing":
        return ("BLS12-381", "signature")
    if rule_id == "ecc-secp256k1-standalone":
        return ("secp256k1", "signature")
    if rule_id == "ecc-p256-standalone":
        if "brainpool" in tok:
            return ("BrainpoolP256r1", "key-agree")
        return ("P-256", "signature" if tok == "es256" else "key-agree")
    if rule_id == "ecc-25519-standalone":
        if "448" in tok:
            return ("Curve448", "signature")
        return ("Curve25519", "signature" if "ed" in tok else "key-agree")
    if rule_id == "ecc-binary-or-legacy-curve":
        if "192" in tok:
            return ("P-192", "signature")
        if "224" in tok:
            return ("P-224", "signature")
        if "239" in tok:
            return ("prime239v1", "signature")
        if "233r" in tok or "b-233" in tok or "b233" in tok:
            return ("B-233", "signature")
        return ("K-233", "signature")
    return None


def _ensure_algo_component(
    components: List[Dict[str, Any]],
    seen_refs: set,
    bom_ref: str,
    name: str,
    primitive: str,
    curve: Optional[str] = None,
    classical_bits: Optional[int] = None,
    extra_props: Optional[List[Dict[str, str]]] = None,
    oid: Optional[str] = None,
    parameter_set: Optional[str] = None,
) -> str:
    if bom_ref in seen_refs:
        return bom_ref
    seen_refs.add(bom_ref)
    algo_props: Dict[str, Any] = {"primitive": primitive}
    if parameter_set:
        algo_props["parameterSetIdentifier"] = parameter_set
    if curve:
        algo_props["curve"] = curve
    if classical_bits is not None:
        algo_props["classicalSecurityLevel"] = classical_bits
        algo_props["nistQuantumSecurityLevel"] = 0
    crypto_props: Dict[str, Any] = {"assetType": "algorithm", "algorithmProperties": algo_props}
    if oid:
        crypto_props["oid"] = oid
    comp: Dict[str, Any] = {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": name,
        "cryptoProperties": crypto_props,
    }
    if extra_props:
        comp["properties"] = extra_props
    components.append(comp)
    return bom_ref


# ---------------------------------------------------------------------------
# Tool version (package metadata, not a hard-coded string)
# ---------------------------------------------------------------------------

def _package_version() -> str:
    """Version of the running `socrate-crypto` code: installed metadata when it describes THIS source tree,
    else the adjacent `pyproject.toml` (source checkout / PYTHONPATH=src / editable install)."""
    dist_version: Optional[str] = None
    try:
        dist = importlib.metadata.distribution("socrate-crypto")
        dist_version = dist.version
        located = Path(str(dist.locate_file("socrate_crypto/cbom.py"))).resolve()
        if located == Path(__file__).resolve():
            return dist_version
    except (importlib.metadata.PackageNotFoundError, OSError, ValueError):
        pass
    pyproject = Path(__file__).resolve().parents[2] / "pyproject.toml"
    try:
        project = tomllib.loads(pyproject.read_text(encoding="utf-8")).get("project", {})
        if project.get("name") == "socrate-crypto" and isinstance(project.get("version"), str):
            return project["version"]
    except (OSError, tomllib.TOMLDecodeError):
        pass
    return dist_version or "0+unknown"


# ---------------------------------------------------------------------------
# Minimal stdlib DER reader for X.509 details (OIDs, validity, key size)
# ---------------------------------------------------------------------------

_OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
_OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"

# Named-curve / key OIDs -> CycloneDX `parameterSetIdentifier` (key size or parameter set).
_PARAMETER_SET_BY_OID: Dict[str, str] = {
    "1.2.840.10045.3.1.1": "192",   # P-192
    "1.3.132.0.33": "224",          # P-224
    "1.3.132.0.26": "233",          # K-233
    "1.3.132.0.27": "233",          # B-233
    "1.2.840.10045.3.1.4": "239",   # prime239v1
    "1.3.101.110": "255",           # X25519 (RFC 8410)
    "1.3.101.112": "255",           # Ed25519 (RFC 8410)
    "1.3.101.111": "448",           # X448 (RFC 8410)
    "1.3.101.113": "448",           # Ed448 (RFC 8410)
    "1.2.840.10045.3.1.7": "256",   # P-256
    "1.3.132.0.10": "256",          # secp256k1
    "1.3.132.0.34": "384",          # P-384
    "1.3.132.0.35": "521",          # P-521
    "1.3.36.3.3.2.8.1.1.7": "256",  # brainpoolP256r1
    "1.3.36.3.3.2.8.1.1.11": "384", # brainpoolP384r1
    "1.3.36.3.3.2.8.1.1.13": "512", # brainpoolP512r1
    "2.16.840.1.101.3.4.3.17": "44",   # ML-DSA-44
    "2.16.840.1.101.3.4.3.18": "65",   # ML-DSA-65
    "2.16.840.1.101.3.4.3.19": "87",   # ML-DSA-87
    "2.16.840.1.101.3.4.4.1": "512",   # ML-KEM-512
    "2.16.840.1.101.3.4.4.2": "768",   # ML-KEM-768
    "2.16.840.1.101.3.4.4.3": "1024",  # ML-KEM-1024
}
_PARAMETER_SET_BY_OID.update({
    f"2.16.840.1.101.3.4.3.{20 + i}": f"{h}-{lvl}{v}"
    for i, (h, lvl, v) in enumerate(
        (h, lvl, v) for h in ("sha2", "shake") for lvl in ("128", "192", "256") for v in ("s", "f")
    )
})

# Canonical curve names (as used in this module) -> named-curve OID, for config-derived components.
_CURVE_OID_BY_NAME: Dict[str, str] = {
    "P-192": "1.2.840.10045.3.1.1",
    "P-224": "1.3.132.0.33",
    "P-256": "1.2.840.10045.3.1.7",
    "P-384": "1.3.132.0.34",
    "P-521": "1.3.132.0.35",
    "secp256k1": "1.3.132.0.10",
    "K-233": "1.3.132.0.26",
    "B-233": "1.3.132.0.27",
    "prime239v1": "1.2.840.10045.3.1.4",
    "Curve25519": "1.3.101.110",
    "Curve448": "1.3.101.111",
    "BrainpoolP256r1": "1.3.36.3.3.2.8.1.1.7",
    "BrainpoolP384r1": "1.3.36.3.3.2.8.1.1.11",
    "BrainpoolP512r1": "1.3.36.3.3.2.8.1.1.13",
}


def _resolve_curve_oid(curve_name: str, primitive: str) -> Optional[str]:
    """Return the RFC/ANSI/SEC curve OID, distinguishing Ed25519/Ed448 signatures from X25519/X448 KEX."""
    if curve_name == "Curve25519":
        return "1.3.101.112" if primitive == "signature" else "1.3.101.110"
    if curve_name == "Curve448":
        return "1.3.101.113" if primitive == "signature" else "1.3.101.111"
    return _CURVE_OID_BY_NAME.get(curve_name)

_QUANTUM_SAFE_KEY_OID_PREFIXES = ("2.16.840.1.101.3.4.3.", "2.16.840.1.101.3.4.4.")


def _der_tlv(buf: bytes, pos: int) -> Tuple[int, int, int]:
    """Return `(tag, content_start, content_end)` of the DER TLV at `pos` (definite lengths only)."""
    if pos + 2 > len(buf):
        raise ValueError("truncated DER")
    tag = buf[pos]
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > len(buf):
            raise ValueError("unsupported DER length")
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    if pos + length > len(buf):
        raise ValueError("truncated DER content")
    return tag, pos, pos + length


def _der_children(buf: bytes, start: int, end: int) -> List[Tuple[int, int, int]]:
    out: List[Tuple[int, int, int]] = []
    pos = start
    while pos < end:
        tlv = _der_tlv(buf, pos)
        out.append(tlv)
        pos = tlv[2]
    return out


def _der_oid(buf: bytes, tlv: Tuple[int, int, int]) -> str:
    tag, start, end = tlv
    if tag != 0x06 or end <= start:
        raise ValueError("not an OID")
    arcs: List[int] = []
    val = 0
    for byte in buf[start:end]:
        val = (val << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(val)
            val = 0
    first = arcs[0]
    head = [0, first] if first < 40 else [1, first - 40] if first < 80 else [2, first - 80]
    return ".".join(str(a) for a in head + arcs[1:])


def _der_time(buf: bytes, tlv: Tuple[int, int, int]) -> str:
    tag, start, end = tlv
    raw = buf[start:end].decode("ascii")
    if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ (RFC 5280: YY >= 50 -> 19YY)
        yy = int(raw[0:2])
        raw = f"{1900 + yy if yy >= 50 else 2000 + yy}{raw[2:]}"
    elif tag != 0x18:  # GeneralizedTime YYYYMMDDHHMMSSZ
        raise ValueError("not a time")
    if not raw.endswith("Z") or len(raw) < 15:
        raise ValueError("unsupported time format")
    return f"{raw[0:4]}-{raw[4:6]}-{raw[6:8]}T{raw[8:10]}:{raw[10:12]}:{raw[12:14]}Z"


def _x509_der_details(der: bytes) -> Dict[str, Any]:
    """Extract signature/key OIDs, validity and RSA modulus size from one DER X.509 certificate."""
    tag, cs, ce = _der_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("not a DER SEQUENCE")
    cert = _der_children(der, cs, ce)
    if len(cert) < 3 or cert[0][0] != 0x30 or cert[1][0] != 0x30:
        raise ValueError("not an X.509 certificate")
    tbs = _der_children(der, cert[0][1], cert[0][2])
    i = 1 if tbs and tbs[0][0] == 0xA0 else 0
    if len(tbs) < i + 6:
        raise ValueError("truncated TBSCertificate")
    validity = _der_children(der, tbs[i + 3][1], tbs[i + 3][2])
    spki = _der_children(der, tbs[i + 5][1], tbs[i + 5][2])
    spki_alg = _der_children(der, spki[0][1], spki[0][2])
    sig_alg = _der_children(der, cert[1][1], cert[1][2])
    out: Dict[str, Any] = {
        "signature_algorithm_oid": _der_oid(der, sig_alg[0]),
        "public_key_algorithm_oid": _der_oid(der, spki_alg[0]),
        "not_valid_before": _der_time(der, validity[0]),
        "not_valid_after": _der_time(der, validity[1]),
        "named_curve_oid": None,
        "rsa_modulus_bits": None,
    }
    if out["public_key_algorithm_oid"] == _OID_EC_PUBLIC_KEY and len(spki_alg) > 1 and spki_alg[1][0] == 0x06:
        out["named_curve_oid"] = _der_oid(der, spki_alg[1])
    if out["public_key_algorithm_oid"] == _OID_RSA_ENCRYPTION and len(spki) > 1 and spki[1][0] == 0x03:
        rsa_seq = _der_tlv(der, spki[1][1] + 1)  # skip the BIT STRING "unused bits" octet
        n_tlv = _der_children(der, rsa_seq[1], rsa_seq[2])[0]
        out["rsa_modulus_bits"] = int.from_bytes(der[n_tlv[1]:n_tlv[2]], "big").bit_length()
    return out


def _pem_block_to_der(block: str) -> bytes:
    body = "".join(line for line in block.splitlines() if line and not line.startswith("-----"))
    return base64.b64decode(body, validate=False)


def _key_identity(details: Optional[Dict[str, Any]]) -> Tuple[Optional[str], Optional[str]]:
    """Return `(cryptoProperties.oid, parameterSetIdentifier)` for a certificate's subject public key."""
    if not details:
        return None, None
    key_oid = details.get("named_curve_oid") or details.get("public_key_algorithm_oid")
    if details.get("rsa_modulus_bits"):
        return key_oid, str(details["rsa_modulus_bits"])
    return key_oid, _PARAMETER_SET_BY_OID.get(str(key_oid))


def _hndl_props(key_oid: Optional[str], key_label: str) -> List[Dict[str, str]]:
    """Quantum/HNDL posture: compliance labels (Chrome 164, CNSA 1.0) are NOT HNDL safety."""
    safe = bool(key_oid) and str(key_oid).startswith(_QUANTUM_SAFE_KEY_OID_PREFIXES)
    props = [{"name": "socrate:quantum_safe", "value": str(safe).lower()}]
    low = key_label.lower()
    if not safe and any(t in low for t in ("p-", "secp", "prime", "brainpool", "ed25519", "ed448", "curve")):
        props.append({
            "name": "socrate:ecdlp_note",
            "value": "ECDLP-based: compliance-only interim at best; no protection against a structural ECDLP advance",
        })
    return props


def _append_certificate_components(
    components: List[Dict[str, Any]],
    seen_refs: set,
    pem_source: Union[Path, str],
    ref_prefix: str = "",
    location: Optional[str] = None,
) -> int:
    """Append linked CycloneDX 1.6 certificate / public-key / algorithm components for a PEM chain or bundle."""
    pem_res = audit_pem_chain(pem_source)
    pem_text = pem_source if isinstance(pem_source, str) and "-----BEGIN " in pem_source else Path(pem_source).read_text(encoding="utf-8")
    blocks = _split_pem_blocks(pem_text)
    details_by_pos: Dict[int, Optional[Dict[str, Any]]] = {}
    for pos, blk in enumerate(blocks):
        try:
            details_by_pos[pos] = _x509_der_details(_pem_block_to_der(blk))
        except (ValueError, IndexError, UnicodeDecodeError, binascii.Error):
            details_by_pos[pos] = None
    certs = list(pem_res["certificates"])
    key_label_by_subject = {str(c["subject"]): str(c["curve_or_bits"]) for c in certs}

    for cert in certs:
        # Linked components: certificate.subjectPublicKeyRef -> related-crypto-material (public-key) -> algorithm,
        # certificate.signatureAlgorithmRef -> algorithm.
        pos = cert["position"]
        details = details_by_pos.get(pos)
        key_label = str(cert["curve_or_bits"])
        sig_label = str(cert["signature_algorithm"])
        slug = key_label.lower().replace(" ", "_")
        algo_pk_ref = f"algo-pk-{ref_prefix}{pos}-{slug}"
        pubkey_mat_ref = f"pubkey-{ref_prefix}{pos}-{slug}"
        sig_ref = f"algo-sig-{ref_prefix}{pos}-{hashlib.sha256(sig_label.encode()).hexdigest()[:8]}"
        key_oid, param_set = _key_identity(details)

        # L2-H5 fix: Resolve PEM curves via get_curve() (aliases like Ed25519/prime256v1) + SP 800-57 RSA/DSA
        pk_curve: Optional[str] = None
        pk_bits: Optional[int] = _sp800_57_rsa_dsa_bits(key_label)
        if pk_bits is None:
            try:
                spec = get_curve(key_label)
                pk_curve = spec.name
                pk_bits = int(round(assess_curve(spec).best_peer_classical_bits))
            except KeyError:
                pk_curve = None
                pk_bits = None
        _ensure_algo_component(
            components,
            seen_refs,
            bom_ref=algo_pk_ref,
            name=key_label,
            primitive="signature",
            curve=pk_curve,
            classical_bits=pk_bits,
            oid=key_oid,
            parameter_set=param_set,
            extra_props=_hndl_props(key_oid, key_label),
        )
        if pubkey_mat_ref not in seen_refs:
            seen_refs.add(pubkey_mat_ref)
            components.append(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": pubkey_mat_ref,
                    "name": f"Subject Public Key ({key_label})",
                    "cryptoProperties": {
                        "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": {
                            "type": "public-key",
                            "state": "active",
                            "algorithmRef": algo_pk_ref,
                        },
                    },
                }
            )
        # The signature OID names a hash + family (ecdsa-with-SHA384 is often used with P-256 keys), so record the
        # signer's key when the issuer is in the same chain/bundle (self-signed: its own key).
        signer_key = key_label_by_subject.get(str(cert["issuer"]))
        sig_props = [{"name": "socrate:algorithm", "value": signer_key}] if signer_key else None
        _ensure_algo_component(
            components,
            seen_refs,
            bom_ref=sig_ref,
            name=sig_label,
            primitive="signature",
            oid=details.get("signature_algorithm_oid") if details else None,
            extra_props=sig_props,
        )

        cert_ref = f"cert-{ref_prefix}{pos}-{slug}"
        if cert_ref not in seen_refs:
            seen_refs.add(cert_ref)
            cert_props: Dict[str, Any] = {
                "subjectName": cert["subject"],
                "issuerName": cert["issuer"],
                "signatureAlgorithmRef": sig_ref,
                "subjectPublicKeyRef": pubkey_mat_ref,
                "certificateFormat": "X.509",
            }
            if details:
                cert_props["notValidBefore"] = details["not_valid_before"]
                cert_props["notValidAfter"] = details["not_valid_after"]
            props = [
                {"name": "socrate:is_ca", "value": str(cert["is_ca"]).lower()},
                {"name": "socrate:key_curve_or_bits", "value": key_label},
                {
                    "name": "socrate:chrome164_mar2027_compliant",
                    "value": str(cert["chrome_164_compliant"]).lower(),
                },
                {
                    "name": "socrate:nsa_pp26_4956_interim_compliant",
                    "value": str(cert["nsa_pp26_4956_interim_compliant"]).lower(),
                },
            ] + _hndl_props(key_oid, key_label)
            if location:
                props.append({"name": "socrate:location", "value": f"{location}[cert#{pos}]"})
            components.append(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": cert_ref,
                    "name": f"X.509 {'CA' if cert['is_ca'] else 'Leaf'} ({key_label})",
                    "cryptoProperties": {
                        "assetType": "certificate",
                        "certificateProperties": cert_props,
                    },
                    "properties": props,
                }
            )
    return len(certs)


_CERT_IGNORE_DIRS = frozenset({".git", "__pycache__", ".venv", "node_modules"})
_DER_CERT_SUFFIXES = frozenset({".der", ".cer", ".crt", ".cert"})
_MAX_CERT_FILE_BYTES = 8 * 1024 * 1024


def _iter_certificate_sources(target_dir: Path) -> List[Tuple[str, str]]:
    """Find PEM (incl. certifi-style bundles) and DER certificates under `target_dir` -> `[(rel_path, pem_text)]`."""
    out: List[Tuple[str, str]] = []
    root = target_dir.resolve()
    for path in sorted(target_dir.rglob("*")):
        rel = path.relative_to(target_dir)
        if any(part in _CERT_IGNORE_DIRS for part in rel.parts):
            continue
        try:
            path.resolve().relative_to(root)
            if not path.is_file() or path.stat().st_size > _MAX_CERT_FILE_BYTES:
                continue
            raw = path.read_bytes()
        except (ValueError, OSError, RuntimeError):
            continue
        if b"CERTIFICATE-----" in raw:
            text = raw.decode("utf-8", errors="ignore")
            if _split_pem_blocks(text):
                out.append((rel.as_posix(), text))
            continue
        if path.suffix.lower() in _DER_CERT_SUFFIXES and raw[:1] == b"\x30":
            pem = _der_cert_to_pem(raw)
            if pem is not None:
                out.append((rel.as_posix(), pem))
            continue
        if path.suffix.lower() in _KEYSTORE_SUFFIXES:
            stored = _keystore_certificates(path, raw)
            if stored is not None:
                out.append((f"{rel.as_posix()}#keystore", stored))
            continue
        if path.suffix.lower() in _EMBEDDED_CERT_SUFFIXES:
            out.extend(_iter_embedded_certificates(rel.as_posix(), raw))
    return out


# Java keystores/truststores (PKCS#12 and JKS). Certificates only are read (never private keys), with
# $CRYPTOSHIELD_KEYSTORE_PASSWORD if set, then the JDK default `changeit`, then an empty password. The password
# reaches openssl/keytool through an environment variable, never the command line. Stores that open with none
# of these stay reported as opaque containers by the config scan.
_KEYSTORE_SUFFIXES = frozenset({".p12", ".pfx", ".jks", ".keystore", ".truststore"})
KEYSTORE_PASSWORD_ENV = "CRYPTOSHIELD_KEYSTORE_PASSWORD"
_DEFAULT_STORE_PASSWORDS = ("changeit", "")
_JKS_MAGIC = (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce")  # JKS, JCEKS


def _keystore_certificates(path: Path, raw: bytes) -> Optional[str]:
    """PEM text of the certificates in a PKCS#12 or JKS store under `path`, or None if it cannot be opened."""
    is_jks = raw[:4] in _JKS_MAGIC
    if not is_jks and raw[:1] != b"\x30":
        return None
    keytool = shutil.which("keytool") if is_jks else None
    if is_jks and keytool is None:
        return None
    supplied = os.environ.get(KEYSTORE_PASSWORD_ENV)
    passwords = ([supplied] if supplied else []) + [p for p in _DEFAULT_STORE_PASSWORDS if p != supplied]
    for password in passwords:
        if is_jks:
            if len(password) < 6:  # keytool rejects shorter store passwords
                continue
            commands = [[keytool, "-list", "-rfc", "-keystore", str(path), "-storepass:env", "CS_STORE_PW"]]
        else:
            base = ["openssl", "pkcs12", "-in", str(path), "-nokeys", "-passin", "env:CS_STORE_PW"]
            # OpenSSL 3 needs -legacy for RC2/3DES-encrypted stores written by older JDKs and Windows.
            commands = [base, base + ["-legacy"]]
        for cmd in commands:
            try:
                res = subprocess.run(cmd, capture_output=True, timeout=30, stdin=subprocess.DEVNULL,
                                     env=dict(os.environ, CS_STORE_PW=password))
            except (OSError, subprocess.SubprocessError):
                return None
            if res.returncode == 0 and b"CERTIFICATE-----" in res.stdout:
                text = res.stdout.decode("utf-8", errors="ignore")
                return text if _split_pem_blocks(text) else None
    return None


# Kubernetes/OpenShift `kubernetes.io/tls` Secrets, ConfigMaps, webhook/APIService `caBundle`, Helm values and
# GitOps manifests carry certificates base64-encoded under keys such as `tls.crt`, `ca.crt` or `caBundle`.
_EMBEDDED_CERT_SUFFIXES = frozenset({".yaml", ".yml", ".json"})
_EMBEDDED_CERT_RE = re.compile(
    r"""["']?([A-Za-z0-9_.-]*(?:\.crt|\.pem|\.cer|caBundle|[Cc]ertificate|[Cc]ert))["']?\s*:\s*["']?([A-Za-z0-9+/]{200,}={0,2})"""
)


def _der_cert_to_pem(der: bytes) -> Optional[str]:
    try:
        _x509_der_details(der)
        end = _der_tlv(der, 0)[2]
    except (ValueError, IndexError, UnicodeDecodeError):
        return None
    b64 = base64.b64encode(der[:end]).decode("ascii")
    body = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n"


def _iter_embedded_certificates(rel: str, raw: bytes) -> List[Tuple[str, str]]:
    """Certificates stored base64-encoded (PEM text or DER) as YAML/JSON values -> `[(rel:line#key, pem_text)]`."""
    found: List[Tuple[str, str]] = []
    text = raw.decode("utf-8", errors="ignore")
    for lineno, line in enumerate(text.splitlines(), 1):
        for m in _EMBEDDED_CERT_RE.finditer(line):
            try:
                decoded = base64.b64decode(m.group(2), validate=True)
            except (ValueError, binascii.Error):
                continue
            if b"CERTIFICATE-----" in decoded:
                pem = decoded.decode("utf-8", errors="ignore")
                if not _split_pem_blocks(pem):
                    continue
            elif decoded[:1] == b"\x30":
                pem = _der_cert_to_pem(decoded)
                if pem is None:
                    continue
            else:
                continue
            found.append((f"{rel}:{lineno}#{m.group(1)}", pem))
    return found


def build_cyclonedx_cbom(
    target_dir: Optional[Path] = None,
    pem_path: Optional[Path] = None,
    tool_version: Optional[str] = None,
    *,
    precomputed_cfg_audit: Optional[Dict[str, Any]] = None,
    include_files: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Generate a CycloneDX 1.6 CBOM JSON payload from config and/or PEM scans.

    `--dir` scans also decode every PEM (including multi-certificate bundles such as certifi's `cacert.pem`)
    and DER certificate found under the directory.
    """
    components: List[Dict[str, Any]] = []
    seen_refs: set = set()
    include_set: Optional[set] = (
        {Path(p).as_posix().lstrip("./") for p in include_files}
        if include_files is not None
        else None
    )

    if pem_path is not None:
        _append_certificate_components(components, seen_refs, pem_path)

    if target_dir is not None:
        for rel_path, pem_text in _iter_certificate_sources(target_dir):
            if include_set is not None:
                base_file = rel_path.split("#", 1)[0].split(":", 1)[0]
                if base_file not in include_set:
                    continue
            prefix = f"f{hashlib.sha256(rel_path.encode('utf-8')).hexdigest()[:8]}-"
            try:
                _append_certificate_components(components, seen_refs, pem_text, ref_prefix=prefix, location=rel_path)
            except (ValueError, OSError, subprocess.CalledProcessError, UnicodeDecodeError):
                continue

    if target_dir is not None:
        cfg_res = (
            precomputed_cfg_audit
            if precomputed_cfg_audit is not None
            else audit_config_directory(target_dir, include_files=include_files)
        )
        for idx, finding in enumerate(cfg_res["findings"]):
            rule_id = finding["rule_id"]
            token = finding.get("matched_token") or rule_id
            curve_info = _resolve_curve_from_token(rule_id, token)

            if curve_info:
                curve_name, primitive = curve_info
                if curve_name in CURVE_CATALOG:
                    risk = assess_curve(CURVE_CATALOG[curve_name])
                    c_bits = int(round(risk.best_peer_classical_bits))
                    r_tier = risk.risk_tier
                    r_score = str(risk.composite_risk_score)
                else:
                    # Legacy X9.62 prime239v1/v2/v3 (~119-bit Pollard-rho)
                    c_bits = 119
                    r_tier = "HIGH"
                    r_score = "66.0"
                bom_ref = f"algo-{curve_name.lower()}-{finding['location']}-{idx}"
                curve_oid = _resolve_curve_oid(curve_name, primitive)
                _ensure_algo_component(
                    components,
                    seen_refs,
                    bom_ref=bom_ref,
                    name=curve_name,
                    primitive=primitive,
                    curve=curve_name,
                    classical_bits=c_bits,
                    oid=curve_oid,
                    parameter_set=_PARAMETER_SET_BY_OID.get(curve_oid or ""),
                    extra_props=_hndl_props(curve_oid, curve_name) + [
                        {"name": "socrate:location", "value": finding["location"]},
                        {"name": "socrate:matched_token", "value": token},
                        {"name": "socrate:severity", "value": finding["severity"]},
                        {"name": "socrate:risk_tier", "value": r_tier},
                        {"name": "socrate:composite_risk_score", "value": r_score},
                        {"name": "socrate:standard", "value": finding["standard"]},
                    ],
                )
            elif rule_id == "sec-pkcs12-opaque-contents":
                bom_ref = f"keymat-{rule_id}-{finding['location']}-{idx}"
                seen_refs.add(bom_ref)
                components.append(
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": bom_ref,
                        "name": f"Encrypted PKCS#12 Container ({finding['location']})",
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "other",
                                "state": "active",
                            },
                        },
                        "properties": [
                            {"name": "socrate:rule_id", "value": rule_id},
                            {"name": "socrate:location", "value": finding["location"]},
                            {"name": "socrate:severity", "value": finding["severity"]},
                            {"name": "socrate:standard", "value": finding["standard"]},
                        ],
                    }
                )
            elif rule_id.startswith("sec-"):
                bom_ref = (
                    f"keymat-{finding['location']}-{idx}"
                    if rule_id == "sec-hardcoded-private-key"
                    else f"keymat-{rule_id}-{finding['location']}-{idx}"
                )
                seen_refs.add(bom_ref)
                mat_type = "secret-key" if "mnemonic" in rule_id else "private-key"
                comp_label = (
                    f"Hardcoded Private Key ({finding['location']})"
                    if rule_id == "sec-hardcoded-private-key"
                    else f"Exposed Secret Material [{rule_id}] ({finding['location']})"
                )
                components.append(
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": bom_ref,
                        "name": comp_label,
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": mat_type,
                                "state": "compromised",
                            },
                        },
                        "properties": [
                            {"name": "socrate:rule_id", "value": rule_id},
                            {"name": "socrate:location", "value": finding["location"]},
                            {"name": "socrate:severity", "value": finding["severity"]},
                            {"name": "socrate:standard", "value": finding["standard"]},
                        ],
                    }
                )
            elif rule_id == "crypto-weak-hash":
                bom_ref = f"hash-{finding['location']}-{idx}"
                _ensure_algo_component(
                    components,
                    seen_refs,
                    bom_ref=bom_ref,
                    name=token,
                    primitive="hash",
                    extra_props=[
                        {"name": "socrate:location", "value": finding["location"]},
                        {"name": "socrate:severity", "value": finding["severity"]},
                        {"name": "socrate:standard", "value": finding["standard"]},
                    ],
                )
            else:
                bom_ref = f"proto-{rule_id}-{finding['location']}-{idx}"
                seen_refs.add(bom_ref)
                tok_low = token.lower()
                loc_low = finding["location"].lower()
                if "tls" in rule_id or "ssl" in tok_low:
                    proto_type = "tls"
                elif "ssh" in tok_low or "diffie-hellman-group" in tok_low or "ssh" in loc_low:
                    proto_type = "ssh"
                else:
                    proto_type = "ike"
                components.append(
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": bom_ref,
                        "name": f"{rule_id} ({token})",
                        "cryptoProperties": {
                            "assetType": "protocol",
                            "protocolProperties": {
                                "type": proto_type,
                            },
                        },
                        "properties": [
                            {"name": "socrate:location", "value": finding["location"]},
                            {"name": "socrate:severity", "value": finding["severity"]},
                            {"name": "socrate:standard", "value": finding["standard"]},
                            {"name": "socrate:summary", "value": finding["summary"]},
                        ],
                    }
                )

    # L1 fix: Derive serialNumber from canonical content hash so modified scans get a fresh URN
    canonical_digest = hashlib.sha256(
        json.dumps(components, sort_keys=True).encode("utf-8")
    ).hexdigest()
    serial = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'socrate-cbom:{canonical_digest}')}"

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "authors": [{"name": "SocrateAI Scientific Cryptography"}],
                        "name": "socrate-crypto",
                        "version": tool_version or _package_version(),
                    }
                ]
            },
        },
        "components": components,
    }
