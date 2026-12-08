"""Catalog of deployed cryptographic elliptic curves and structural metadata.

Covers NIST prime curves, binary/Koblitz curves, Montgomery/Edwards curves,
Brainpool curves, secp256k1, and pairing-friendly curves (BN254, BLS12-381, BLS12-461).
All parameters reflect public standards (FIPS 186-4/5, SP 800-186, RFC 7748/8032,
RFC 5639, SEC 2, EIP-196/197, Zcash/Ethereum BLS12-381 specs) and policy status
as of December 8, 2026 (NSA CNSA 1.0/2.0, NSA PP-26-4956, NIST IR 8547, Chrome 164).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional, Tuple


@dataclass(frozen=True)
class CurveSpec:
    """Structural and cryptographic metadata for an elliptic curve."""

    name: str
    aliases: Tuple[str, ...]
    family: str  # prime_weierstrass | montgomery_edwards | pairing_friendly | binary_koblitz | binary_random
    field_type: str  # prime | binary_extension
    field_bits: int  # ceil(log2(p)) or m for F_{2^m}
    subgroup_bits: int  # ceil(log2(r)) where r is prime subgroup order
    cofactor: int
    embedding_degree: Optional[int]  # None => generic/large (~r)
    tower_shape: Optional[Tuple[int, int]]  # e.g., (6, 2) for k=12 STNFS
    endomorphism_speedup: float  # multiplicative Pollard-rho speedup factor (e.g., sqrt(6) for GLV)
    small_coefficients: bool  # small a, b or Montgomery A aiding Regev/circuit arithmetic
    twist_secure: bool
    nsa_cnsa1_approved: bool
    nsa_pp26_4956_flagged: bool
    chrome164_ca_distrusted_mar2027: bool
    nist_ir8547_status: str
    primary_deployments: Tuple[str, ...]
    notes: str


CURVE_CATALOG: Dict[str, CurveSpec] = {
    "BN254": CurveSpec(
        name="BN254",
        aliases=("alt_bn128", "BN128", "BN-P254"),
        family="pairing_friendly",
        field_type="prime",
        field_bits=254,
        subgroup_bits=254,
        cofactor=1,
        embedding_degree=12,
        tower_shape=(6, 2),
        endomorphism_speedup=2.4495,  # sqrt(6) GLV-style CM endomorphism
        small_coefficients=True,  # y^2 = x^3 + 3
        twist_secure=False,
        nsa_cnsa1_approved=False,
        nsa_pp26_4956_flagged=True,
        chrome164_ca_distrusted_mar2027=False,
        nist_ir8547_status="Not NIST-approved; pairing-based crypto flagged",
        primary_deployments=("Ethereum EIP-196/197 zk-SNARKs", "Groth16 privacy pools"),
        notes=(
            "Vulnerable to STNFS in F_{p^12}^* (Botrel ePrint 2026/2831: 2^95.4 scalar ops; "
            "effective classical margin warned at ~60-78 bits in Dec 2026) AND 254-bit subgroup ECDLP."
        ),
    ),
    "P-192": CurveSpec(
        name="P-192",
        aliases=("prime192v1", "secp192r1"),
        family="prime_weierstrass",
        field_type="prime",
        field_bits=192,
        subgroup_bits=192,
        cofactor=1,
        embedding_degree=None,
        tower_shape=None,
        endomorphism_speedup=1.4142,  # sqrt(2) negation map
        small_coefficients=False,
        twist_secure=False,
        nsa_cnsa1_approved=False,
        nsa_pp26_4956_flagged=True,
        chrome164_ca_distrusted_mar2027=False,  # Never trusted in modern WebPKI
        nist_ir8547_status="Deprecated / Disallowed (legacy < 112-bit)",
        primary_deployments=("Legacy embedded PKI", "Historical FIPS 186-2"),
        notes="Only 96-bit classical Pollard-rho security; 1997 drand48 seed provenance verified Oct 2026.",
    ),
    "P-224": CurveSpec(
        name="P-224",
        aliases=("secp224r1",),
        family="prime_weierstrass",
        field_type="prime",
        field_bits=224,
        subgroup_bits=224,
        cofactor=1,
        embedding_degree=None,
        tower_shape=None,
        endomorphism_speedup=1.4142,
        small_coefficients=False,
        twist_secure=False,
        nsa_cnsa1_approved=False,
        nsa_pp26_4956_flagged=True,
        chrome164_ca_distrusted_mar2027=False,  # Not trusted in Chrome Root Program
        nist_ir8547_status="Deprecated >2030, Disallowed >2035 (112-bit tier)",
        primary_deployments=("Legacy TLS/X.509", "NIST SP 800-186 legacy"),
        notes="112-bit Pollard-rho; 1,098 logical qubits under Chevignard et al. (EUROCRYPT 2026).",
    ),
    "K-233": CurveSpec(
        name="K-233",
        aliases=("sect233k1",),
        family="binary_koblitz",
        field_type="binary_extension",
        field_bits=233,
        subgroup_bits=232,
        cofactor=4,
        embedding_degree=None,
        tower_shape=None,
        endomorphism_speedup=21.5870,  # sqrt(2 * 233) Frobenius + negation
        small_coefficients=True,  # binary Koblitz a=0, b=1
        twist_secure=False,
        nsa_cnsa1_approved=False,
        nsa_pp26_4956_flagged=True,
        chrome164_ca_distrusted_mar2027=False,  # Not trusted in Chrome Root Program
        nist_ir8547_status="Deprecated in NIST SP 800-186 (binary curves)",
        primary_deployments=("Legacy hardware/smartcards",),
        notes=(
            "Frobenius automorphism gives ~4.4-bit Pollard-rho speedup; binary extension structure "
            "exposes Weil-descent / Semaev summation-polynomial surfaces and Regev small-coeff optimizations."
        ),
    ),
    "B-233": CurveSpec(
        name="B-233",
        aliases=("sect233r1",),
        family="binary_random",
        field_type="binary_extension",
        field_bits=233,
        subgroup_bits=232,
        cofactor=2,
        embedding_degree=None,
        tower_shape=None,
        endomorphism_speedup=1.4142,
        small_coefficients=False,
        twist_secure=False,
        nsa_cnsa1_approved=False,
        nsa_pp26_4956_flagged=True,
        chrome164_ca_distrusted_mar2027=False,  # Not trusted in Chrome Root Program
        nist_ir8547_status="Deprecated in NIST SP 800-186 (binary curves)",
        primary_deployments=("Legacy FIPS 186-4 binary implementations",),
        notes="Binary extension field F_{2^233}; deprecated due to binary index-calculus/summation-polynomial risk.",
    ),
    "BLS12-381": CurveSpec(
        name="BLS12-381",
        aliases=("BLS12_381",),
        family="pairing_friendly",
        field_type="prime",
        field_bits=381,
        subgroup_bits=255,
        cofactor=1,  # G1 prime subgroup r has 255 bits; full E(F_p) cofactor ~ 2^126
        embedding_degree=12,
        tower_shape=(6, 2),
        endomorphism_speedup=2.4495,  # sqrt(6) GLV/CM endomorphism
        small_coefficients=True,  # y^2 = x^3 + 4
        twist_secure=False,
        nsa_cnsa1_approved=False,
        nsa_pp26_4956_flagged=True,
        chrome164_ca_distrusted_mar2027=False,
        nist_ir8547_status="Not NIST-approved; pairing-based crypto flagged",
        primary_deployments=("Ethereum 2.0 consensus", "Filecoin", "Zcash Sapling", "BLS signatures"),
        notes=(
            "CRITICAL SUBGROUP TRAP: Base field is 381 bits, but prime subgroup order r is ONLY 255 bits! "
            "Exposed both to STNFS in F_{p^12}^* (Botrel ePrint 2026/2831: 2^120.4 scalar ops) and any 256-bit subgroup ECDLP speedup."
        ),
    ),
    "secp256k1": CurveSpec(
        name="secp256k1",
        aliases=("K-256",),
        family="prime_weierstrass",
        field_type="prime",
        field_bits=256,
        subgroup_bits=256,
        cofactor=1,
        embedding_degree=None,
        tower_shape=None,
        endomorphism_speedup=2.4495,  # sqrt(6) GLV endomorphism + negation
        small_coefficients=True,  # y^2 = x^3 + 7 (a=0, b=7)
        twist_secure=False,
        nsa_cnsa1_approved=False,
        nsa_pp26_4956_flagged=True,
        chrome164_ca_distrusted_mar2027=False,  # Not used for WebPKI CAs
        nist_ir8547_status="Not NIST-approved; classical ECC deprecated >2030",
        primary_deployments=("Bitcoin", "Ethereum EOA/ECDSA", "Nostr"),
        notes=(
            "GLV CM endomorphism gives sqrt(6) (~1.3-bit) classical Pollard-rho speedup and small coeffs (a=0,b=7). "
            "Target of Google QAI/Stanford/EF (arXiv:2603.28846): <=1,200 logical / <500k physical qubits in minutes."
        ),
    ),
    "P-256": CurveSpec(
        name="P-256",
        aliases=("secp256r1", "prime256v1", "NISTP256"),
        family="prime_weierstrass",
        field_type="prime",
        field_bits=256,
        subgroup_bits=256,
        cofactor=1,
        embedding_degree=None,
        tower_shape=None,
        endomorphism_speedup=1.4142,
        small_coefficients=False,  # Solinas pseudo-Mersenne prime, pseudo-random b
        twist_secure=False,
        nsa_cnsa1_approved=False,
        nsa_pp26_4956_flagged=True,
        chrome164_ca_distrusted_mar2027=True,
        nist_ir8547_status="Deprecated >2030, Disallowed >2035; Chrome 164 CA distrust Mar 15, 2027",
        primary_deployments=("WebPKI / TLS 1.3", "FIDO2 / WebAuthn", "JWT ES256", "SSH"),
        notes=(
            "1997 drand48 seed provenance verified Oct 2026 (no NSA backdoor), but excluded by NSA PP-26-4956, "
            "distrusted for CA keys in Chrome 164 (Mar 15, 2027), and 1,193 logical qubits (ePrint 2026/280)."
        ),
    ),
    "Curve25519": CurveSpec(
        name="Curve25519",
        aliases=("X25519", "Ed25519"),
        family="montgomery_edwards",
        field_type="prime",
        field_bits=255,
        subgroup_bits=253,
        cofactor=8,
        embedding_degree=None,
        tower_shape=None,
        endomorphism_speedup=1.4142,
        small_coefficients=True,  # Montgomery A=486662, p = 2^255 - 19
        twist_secure=True,
        nsa_cnsa1_approved=False,
        nsa_pp26_4956_flagged=True,
        chrome164_ca_distrusted_mar2027=False,  # Not used for WebPKI CAs
        nist_ir8547_status="Deprecated >2030, Disallowed >2035 (standalone); RFC 10024 hybrid X25519MLKEM768 allowed",
        primary_deployments=("TLS 1.3", "SSH", "Signal", "WireGuard", "Solana"),
        notes=(
            "Twist-secure & fast constant-time, but 253-bit prime subgroup order is explicitly implicated by "
            "NSA PP-26-4956 (flagging EdDSA & <P-384 curves). Use inside RFC 10024 X25519MLKEM768 for KEM."
        ),
    ),
    "BrainpoolP256r1": CurveSpec(
        name="BrainpoolP256r1",
        aliases=("brainpoolP256r1",),
        family="prime_weierstrass",
        field_type="prime",
        field_bits=256,
        subgroup_bits=256,
        cofactor=1,
        embedding_degree=None,
        tower_shape=None,
        endomorphism_speedup=1.4142,
        small_coefficients=False,
        twist_secure=False,
        nsa_cnsa1_approved=False,
        nsa_pp26_4956_flagged=True,
        chrome164_ca_distrusted_mar2027=False,  # Not in Chrome Root Program
        nist_ir8547_status="Not NIST-approved; 256-bit ECC tier",
        primary_deployments=("European eID / BSI TR-03111", "German telematics"),
        notes="Verifiably random prime/coefficients (pi/e), but shares identical 256-bit subgroup classical/quantum exposure.",
    ),
    "BLS12-461": CurveSpec(
        name="BLS12-461",
        aliases=("BLS12_461",),
        family="pairing_friendly",
        field_type="prime",
        field_bits=461,
        subgroup_bits=308,
        cofactor=1,
        embedding_degree=12,
        tower_shape=(6, 2),
        endomorphism_speedup=2.4495,
        small_coefficients=True,
        twist_secure=False,
        nsa_cnsa1_approved=False,
        nsa_pp26_4956_flagged=True,
        chrome164_ca_distrusted_mar2027=False,
        nist_ir8547_status="Not NIST-approved; pairing-based crypto flagged",
        primary_deployments=("Research pairing protocols", "Higher-margin SNARK prototypes"),
        notes="Larger 461-bit base field & 308-bit subgroup raise STNFS margin above BLS12-381, still quantum-broken.",
    ),
    "P-384": CurveSpec(
        name="P-384",
        aliases=("secp384r1", "NISTP384"),
        family="prime_weierstrass",
        field_type="prime",
        field_bits=384,
        subgroup_bits=384,
        cofactor=1,
        embedding_degree=None,
        tower_shape=None,
        endomorphism_speedup=1.4142,
        small_coefficients=False,
        twist_secure=False,
        nsa_cnsa1_approved=True,
        nsa_pp26_4956_flagged=False,
        chrome164_ca_distrusted_mar2027=False,
        nist_ir8547_status="Interim classical stopgap (CNSA 1.0 / Chrome 164); deprecated >2030, disallowed >2035",
        primary_deployments=("NSA CNSA 1.0 NSS", "WebPKI Roots/Intermediates", "RFC 10024 SecP384r1MLKEM1024"),
        notes=(
            "Retains 192-bit Pollard-rho and 128-bit margin even under hypothetical O(2^(n/3)) stress test; "
            "still quantum-broken at 1,494 logical qubits (Chevignard et al. ePrint 2026/280)."
        ),
    ),
    "BrainpoolP384r1": CurveSpec(
        name="BrainpoolP384r1",
        aliases=("brainpoolP384r1",),
        family="prime_weierstrass",
        field_type="prime",
        field_bits=384,
        subgroup_bits=384,
        cofactor=1,
        embedding_degree=None,
        tower_shape=None,
        endomorphism_speedup=1.4142,
        small_coefficients=False,
        twist_secure=False,
        nsa_cnsa1_approved=False,
        nsa_pp26_4956_flagged=True,
        chrome164_ca_distrusted_mar2027=False,
        nist_ir8547_status="Not NIST-approved; interim 384-bit classical margin",
        primary_deployments=("EU/BSI government PKI",),
        notes="384-bit prime subgroup matches P-384 classical margin but is outside CNSA 1.0/2.0.",
    ),
    "Curve448": CurveSpec(
        name="Curve448",
        aliases=("X448", "Ed448"),
        family="montgomery_edwards",
        field_type="prime",
        field_bits=448,
        subgroup_bits=446,
        cofactor=4,
        embedding_degree=None,
        tower_shape=None,
        endomorphism_speedup=1.4142,
        small_coefficients=True,  # Solinas trinomial prime 2^448 - 2^224 - 1
        twist_secure=True,
        nsa_cnsa1_approved=False,
        nsa_pp26_4956_flagged=True,  # PP-26-4956 flags EdDSA broadly as non-CNSA
        chrome164_ca_distrusted_mar2027=False,
        nist_ir8547_status="Deprecated >2030, Disallowed >2035",
        primary_deployments=("TLS 1.3 optional", "RFC 7748/8032 high-margin ECC"),
        notes="223-bit Pollard-rho and ~148.7-bit hypothetical n/3 margin; twist-secure, but not in CNSA 1.0/2.0.",
    ),
    "P-521": CurveSpec(
        name="P-521",
        aliases=("secp521r1", "NISTP521"),
        family="prime_weierstrass",
        field_type="prime",
        field_bits=521,
        subgroup_bits=521,
        cofactor=1,
        embedding_degree=None,
        tower_shape=None,
        endomorphism_speedup=1.4142,
        small_coefficients=False,  # Mersenne prime 2^521 - 1
        twist_secure=False,
        nsa_cnsa1_approved=False,  # Allowed alongside P-384 in PP-26-4956 inventory exclusion
        nsa_pp26_4956_flagged=False,
        chrome164_ca_distrusted_mar2027=False,
        nist_ir8547_status="Highest-margin classical NIST curve; deprecated >2030, disallowed >2035",
        primary_deployments=("High-assurance classical PKI", "SSH ecdsa-sha2-nistp521"),
        notes=(
            "260.5-bit Pollard-rho and ~173.7-bit hypothetical n/3 margin; Mersenne prime 2^521 - 1; "
            "1,895 logical qubits under Chevignard et al. (ePrint 2026/280)."
        ),
    ),
}


def get_curve(name: str) -> CurveSpec:
    """Lookup a curve by canonical name or alias (case-insensitive)."""
    key = name.strip().lower()
    for spec in CURVE_CATALOG.values():
        if spec.name.lower() == key or any(a.lower() == key for a in spec.aliases):
            return spec
    raise KeyError(f"Unknown elliptic curve: {name!r}")
