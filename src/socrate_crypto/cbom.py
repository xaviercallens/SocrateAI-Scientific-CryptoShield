"""CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) Exporter (Hardened Loop 1).

Produces schema-compliant CycloneDX 1.6 CBOM JSON (`bom-1.6.schema.json` / PQCA CBOMkit):
- Valid CycloneDX 1.6 `algorithmProperties.primitive` enum values (`signature`, `key-agree`,
  `hash`, `other`).
- Linked `bom-ref` algorithm components for X.509 `subjectPublicKeyRef` and `signatureAlgorithmRef`.
- No forbidden `isCA` key inside `certificateProperties` (emitted via `properties`).
- Accurate token-to-curve resolution (no P-192/P-224 misattribution to K-233) & unique `bom-ref`s.
- Proper `related-crypto-material` for private keys and `metadata.tools.components` + content-derived
  `serialNumber`.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .curves import CURVE_CATALOG, get_curve
from .risk_engine import assess_curve
from .tls_pki_auditor import audit_config_directory, audit_pem_chain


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
) -> str:
    if bom_ref in seen_refs:
        return bom_ref
    seen_refs.add(bom_ref)
    algo_props: Dict[str, Any] = {"primitive": primitive}
    if curve:
        algo_props["curve"] = curve
    if classical_bits is not None:
        algo_props["classicalSecurityLevel"] = classical_bits
        algo_props["nistQuantumSecurityLevel"] = 0
    comp: Dict[str, Any] = {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": name,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": algo_props,
        },
    }
    if extra_props:
        comp["properties"] = extra_props
    components.append(comp)
    return bom_ref


def build_cyclonedx_cbom(
    target_dir: Optional[Path] = None,
    pem_path: Optional[Path] = None,
    tool_version: str = "0.2.0-wave2",
) -> Dict[str, Any]:
    """Generate a CycloneDX 1.6 CBOM JSON payload from config and/or PEM scans."""
    components: List[Dict[str, Any]] = []
    seen_refs: set = set()

    if pem_path is not None:
        pem_res = audit_pem_chain(pem_path)
        for cert in pem_res["certificates"]:
            # Create linked CycloneDX 1.6 components:
            # certificate.subjectPublicKeyRef -> related-crypto-material (public-key) -> algorithm
            # certificate.signatureAlgorithmRef -> algorithm
            key_label = str(cert["curve_or_bits"])
            sig_label = str(cert["signature_algorithm"])
            slug = key_label.lower().replace(" ", "_")
            algo_pk_ref = f"algo-pk-{cert['position']}-{slug}"
            pubkey_mat_ref = f"pubkey-{cert['position']}-{slug}"
            sig_ref = f"algo-sig-{cert['position']}-{hashlib.sha256(sig_label.encode()).hexdigest()[:8]}"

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
            _ensure_algo_component(
                components,
                seen_refs,
                bom_ref=sig_ref,
                name=sig_label,
                primitive="signature",
            )

            cert_ref = f"cert-{cert['position']}-{slug}"
            if cert_ref not in seen_refs:
                seen_refs.add(cert_ref)
                components.append(
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": cert_ref,
                        "name": f"X.509 {'CA' if cert['is_ca'] else 'Leaf'} ({key_label})",
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {
                                "subjectName": cert["subject"],
                                "issuerName": cert["issuer"],
                                "signatureAlgorithmRef": sig_ref,
                                "subjectPublicKeyRef": pubkey_mat_ref,
                            },
                        },
                        "properties": [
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
                        ],
                    }
                )

    if target_dir is not None:
        cfg_res = audit_config_directory(target_dir)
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
                _ensure_algo_component(
                    components,
                    seen_refs,
                    bom_ref=bom_ref,
                    name=curve_name,
                    primitive=primitive,
                    curve=curve_name,
                    classical_bits=c_bits,
                    extra_props=[
                        {"name": "socrate:location", "value": finding["location"]},
                        {"name": "socrate:matched_token", "value": token},
                        {"name": "socrate:severity", "value": finding["severity"]},
                        {"name": "socrate:risk_tier", "value": r_tier},
                        {"name": "socrate:composite_risk_score", "value": r_score},
                        {"name": "socrate:standard", "value": finding["standard"]},
                    ],
                )
            elif rule_id == "sec-hardcoded-private-key":
                bom_ref = f"keymat-{finding['location']}-{idx}"
                seen_refs.add(bom_ref)
                components.append(
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": bom_ref,
                        "name": f"Hardcoded Private Key ({finding['location']})",
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "private-key",
                                "state": "compromised",
                            },
                        },
                        "properties": [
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
                        "version": tool_version,
                    }
                ]
            },
        },
        "components": components,
    }
