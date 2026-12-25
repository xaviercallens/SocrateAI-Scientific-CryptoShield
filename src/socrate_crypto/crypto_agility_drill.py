"""Phase 5D — Offline Break-Glass Crypto-Agility Drill & Multi-Family PQC Resilience Planner.

Consumes a CycloneDX 1.6 CBOM (or scans a target directory on the fly) and deterministically
simulates emergency cryptanalytic or policy shocks:
  - `ecdlp-break`: hypothetical structural break affecting standalone classical ECC (`P-256`,
    `P-384`, `P-521`, `Curve25519`/`X25519`/`Ed25519`, `secp256k1`, `BN254`, `BLS12-381`).
  - `bn254-break`: pairing/STNFS collapse targeting `BN254`/`alt_bn128` ZK & pairing estates.
  - `p256-ca-distrust`: WebPKI CA freeze & Chrome 164 (Mar 15, 2027) 256-bit ECC CA distrust.

Outputs blast radius, surviving multi-family/PQC/symmetric assets, readiness score, non-lockout
rotation waves, and the High-Resilience Multi-Family PQC target profile (`ML-KEM + HQC` SP 800-227,
`RFC 8784 PPK-256`, `SLH-DSA (FIPS 205) / LMS-XMSS`, and `BN254 -> BLS12-381 -> STARK` zero-ECC).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .epistemic import HYPOTHETICAL, OFFICIAL_POLICY

SUPPORTED_DRILL_SCENARIOS = frozenset({"ecdlp-break", "bn254-break", "p256-ca-distrust"})

MULTI_FAMILY_PQC_PROFILE: Dict[str, Any] = {
    "profile_id": "CRYPTOSHIELD-HIGH-RESILIENCE-MULTIFAMILY-V1",
    "epistemic_tag": OFFICIAL_POLICY,
    "design_principle": (
        "Eliminate single-assumption risk across both elliptic curves and structured lattices by "
        "combining independent mathematical families (lattices + codes/symmetric PPK + pure hashing)."
    ),
    "pillars": {
        "key_exchange_tls": {
            "primary": "X25519MLKEM768 / SecP384r1MLKEM1024 (RFC 10024 / FIPS 203)",
            "high_assurance_diversity": "NIST SP 800-227 Dual-KEM Combiner (ML-KEM + HQC)",
            "audited_providers": ["OpenSSL >= 3.5", "BoringSSL", "AWS-LC", "liboqs", "RustCrypto ml-kem"],
        },
        "key_exchange_vpn_ipsec": {
            "primary": "IKEv2 RFC 8784 256-bit PPK (strongSwan 5.9 LTS / Libreswan)",
            "upgrade": "strongSwan >= 6.0 `ke1_mlkem1024` + mandatory PPK-256",
        },
        "signatures_root_firmware_ci": {
            "primary": "ML-DSA-87 (FIPS 204) + SLH-DSA-256 (FIPS 205) / LMS-XMSS (SP 800-208)",
            "zero_algebraic_structure_option": "SLH-DSA / LMS-XMSS (pure hash-based; immune to ECC & lattice advances)",
        },
        "zk_and_pairings": {
            "immediate_exit": "Retire BN254 / alt_bn128 -> BLS12-381 (interim only)",
            "long_term_zero_ecc": "Hash-based STARK / FRI / WHIR over small fields (zero elliptic-curve dependency)",
        },
        "symmetric_and_hash": {
            "aead": "AES-256-GCM-SIV / ChaCha20-Poly1305 (256-bit key -> >=128b ideal Grover floor)",
            "hash": "SHA-384 / SHA-512 / SHA3-256 / SHAKE256",
        },
    },
}

_PQC_SAFE_TOKENS = (
    "ml-kem",
    "mlkem",
    "ml-dsa",
    "mldsa",
    "slh-dsa",
    "slhdsa",
    "sphincs",
    "lms",
    "xmss",
    "hqc",
    "sntrup",
    "ppk",
    "aes-256",
    "aes256",
    "chacha20",
    "sha-384",
    "sha384",
    "sha-512",
    "sha512",
    "sha3-256",
    "sha3-384",
    "sha3-512",
    "shake256",
    "stark",
    "fri",
    "whir",
)

_CLASSICAL_ECC_TOKENS = (
    "p-256",
    "p256",
    "secp256r1",
    "prime256v1",
    "p-384",
    "p384",
    "secp384r1",
    "p-521",
    "p521",
    "secp521r1",
    "curve25519",
    "x25519",
    "ed25519",
    "curve448",
    "x448",
    "ed448",
    "secp256k1",
    "brainpool",
    "ecdsa",
    "ecdh",
    "bn254",
    "alt_bn128",
    "bls12-381",
    "bls12_381",
)

_BN254_TOKENS = ("bn254", "alt_bn128", "bn_254", "groth16")
_P256_TOKENS = ("p-256", "p256", "secp256r1", "prime256v1", "brainpoolp256", "curve25519", "x25519", "ed25519")


def _component_text(comp: Dict[str, Any]) -> str:
    parts = [
        str(comp.get("name", "")),
        str(comp.get("bom-ref", "")),
        str(comp.get("description", "")),
    ]
    cp = comp.get("cryptoProperties") or {}
    if isinstance(cp, dict):
        parts.append(str(cp.get("assetType", "")))
        parts.append(str(cp.get("oid", "")))
        ap = cp.get("algorithmProperties") or {}
        if isinstance(ap, dict):
            parts.append(str(ap.get("primitive", "")))
            parts.append(str(ap.get("curve", "")))
            parts.append(str(ap.get("parameterSetIdentifier", "")))
    for prop in comp.get("properties") or []:
        if isinstance(prop, dict):
            parts.append(f"{prop.get('name', '')}={prop.get('value', '')}")
    return " ".join(parts).lower()


def _classify_asset_under_scenario(comp: Dict[str, Any], scenario: str) -> Tuple[str, str, str]:
    """Return `(status, wave, action)` for one CycloneDX component under `scenario`."""
    blob = _component_text(comp)
    cp = comp.get("cryptoProperties") or {}
    asset_type = str(cp.get("assetType", "")).lower() if isinstance(cp, dict) else ""

    if asset_type == "related-crypto-material":
        return (
            "EXPOSED_SECRET_CRITICAL",
            "Wave 0 (Immediate)",
            "Revoke and rotate exposed secret material immediately; purge from VCS/images.",
        )

    is_hybrid_or_pqc = any(tok in blob for tok in _PQC_SAFE_TOKENS)
    is_bn254 = any(tok in blob for tok in _BN254_TOKENS)
    is_p256 = any(tok in blob for tok in _P256_TOKENS)
    is_any_ecc = any(tok in blob for tok in _CLASSICAL_ECC_TOKENS)

    if scenario == "ecdlp-break":
        if is_hybrid_or_pqc:
            return ("SURVIVED", "None (Compliant)", "Retain hybrid/PQC/256-bit symmetric protection; monitor provider updates.")
        if is_bn254:
            return (
                "IMPACTED_CRITICAL",
                "Wave 0 (Immediate)",
                "Exit BN254/alt_bn128 pairing circuits; migrate to hash-based STARK/FRI/WHIR (zero ECC).",
            )
        if is_any_ecc:
            return (
                "IMPACTED_HIGH",
                "Wave 1 (Hybrid PQC Cutover)",
                "Enable X25519MLKEM768/SecP384r1MLKEM1024 (TLS), mlkem768x25519-sha256 (SSH), RFC 8784 PPK-256 (IPsec), and ML-DSA/SLH-DSA (signatures).",
            )
        return ("SURVIVED", "None (Unaffected)", "No standalone ECC exposure detected under ecdlp-break scenario.")

    if scenario == "bn254-break":
        if is_bn254:
            return (
                "IMPACTED_CRITICAL",
                "Wave 0 (Immediate)",
                "Freeze BN254 verifier contracts/circuits; transition to BLS12-381 (interim) and hash-based STARK (target).",
            )
        return ("SURVIVED", "None (Unaffected)", "Unaffected by BN254 pairing collapse.")

    # scenario == "p256-ca-distrust"
    if is_hybrid_or_pqc:
        return ("SURVIVED", "None (Compliant)", "Already hybrid/PQC or strong symmetric.")
    if is_p256:
        return (
            "IMPACTED_HIGH",
            "Wave 1 (Before Mar 15, 2027)",
            "Replace P-256 CA/leaf keys with P-384 / RSA>=3072 interim + hybrid X25519MLKEM768 key exchange; keep fallbacks during rollout.",
        )
    return ("SURVIVED", "None (Unaffected)", "Not affected by 256-bit ECC CA distrust.")


def run_crypto_agility_drill(
    cbom_doc: Dict[str, Any],
    *,
    scenario: str = "ecdlp-break",
) -> Dict[str, Any]:
    """Deterministically simulate an emergency crypto-agility drill from a CycloneDX 1.6 CBOM."""
    if scenario not in SUPPORTED_DRILL_SCENARIOS:
        raise ValueError(f"Unsupported drill scenario {scenario!r}; expected one of {sorted(SUPPORTED_DRILL_SCENARIOS)}")
    if not isinstance(cbom_doc, dict):
        raise ValueError("cbom_doc must be a JSON object (CycloneDX 1.6)")

    components = [
        c for c in (cbom_doc.get("components") or [])
        if isinstance(c, dict) and (c.get("type") == "cryptographic-asset" or "cryptoProperties" in c)
    ]

    impacted: List[Dict[str, Any]] = []
    survived: List[Dict[str, Any]] = []
    wave_counts: Dict[str, int] = {}

    for comp in components:
        status, wave, action = _classify_asset_under_scenario(comp, scenario)
        entry = {
            "name": str(comp.get("name", "unknown")),
            "bom_ref": str(comp.get("bom-ref", "")),
            "status": status,
            "wave": wave,
            "action": action,
        }
        if status == "SURVIVED":
            survived.append(entry)
        else:
            impacted.append(entry)
            wave_counts[wave] = wave_counts.get(wave, 0) + 1

    total = len(components)
    readiness_pct = 100.0 if total == 0 else round((len(survived) / float(total)) * 100.0, 2)

    return {
        "schema": "socrateai.crypto_agility_drill/v1",
        "epistemic_tag": HYPOTHETICAL if scenario != "p256-ca-distrust" else OFFICIAL_POLICY,
        "scenario": scenario,
        "total_crypto_assets": total,
        "blast_radius_count": len(impacted),
        "survived_count": len(survived),
        "readiness_score_pct": readiness_pct,
        "rotation_wave_counts": wave_counts,
        "impacted_assets": impacted,
        "survived_assets": survived,
        "non_lockout_guardrails": [
            "Stage TLS hybrid groups (`X25519MLKEM768:SecP384r1MLKEM1024:secp384r1:secp521r1`) only after `nginx -V` confirms OpenSSL >= 3.5.",
            "Keep `rsa-sha2-512,rsa-sha2-256` alongside hybrid SSH KEX (`mlkem768x25519-sha256`) to prevent host-key lockout.",
            "Roll out IKEv2 RFC 8784 PPK in `permit` / `monitor` mode before switching to `insist` / `enforce`.",
        ],
        "multi_family_target_profile": MULTI_FAMILY_PQC_PROFILE,
    }


def run_crypto_agility_drill_from_file(cbom_path: Path, *, scenario: str = "ecdlp-break") -> Dict[str, Any]:
    """Load a CycloneDX 1.6 CBOM JSON file (fail-closed on symlinks) and run a tabletop drill."""
    if cbom_path.is_symlink():
        raise ValueError(f"Refusing symlink CBOM path: {cbom_path}")
    if not cbom_path.is_file():
        raise ValueError(f"CBOM file not found: {cbom_path}")
    doc = json.loads(cbom_path.read_text(encoding="utf-8"))
    return run_crypto_agility_drill(doc, scenario=scenario)


def render_drill_markdown(report: Dict[str, Any]) -> str:
    """Render a crypto-agility drill report as concise GitHub-flavored Markdown."""
    lines = [
        f"# CryptoShield Break-Glass Crypto-Agility Drill (`{report['scenario']}`)",
        "",
        f"- **Epistemic Tag:** `{report['epistemic_tag']}`",
        f"- **Assets Inventoried:** `{report['total_crypto_assets']}` | **Impacted (Blast Radius):** `{report['blast_radius_count']}` | **Survived (PQC/Hybrid/Safe):** `{report['survived_count']}`",
        f"- **Readiness Score:** `{report['readiness_score_pct']:.2f}%`",
        "",
        "## Impacted Assets & Ordered Rotation Waves",
        "",
    ]
    if not report["impacted_assets"]:
        lines.append("Zero impacted assets under this scenario.")
    else:
        lines.extend([
            "| Asset | Status | Rotation Wave | Action |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for item in report["impacted_assets"]:
            lines.append(f"| `{item['name']}` | `{item['status']}` | {item['wave']} | {item['action']} |")
    lines.extend(["", "## Non-Lockout Guardrails", ""])
    for g in report["non_lockout_guardrails"]:
        lines.append(f"- {g}")
    lines.append("")
    return "\n".join(lines)
