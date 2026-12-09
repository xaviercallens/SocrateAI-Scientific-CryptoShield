"""Catalog of deployed cryptographic elliptic curves and structural metadata.

Covers NIST prime curves, binary/Koblitz curves, Montgomery/Edwards curves,
Brainpool curves, secp256k1, and pairing-friendly curves (BN254, BLS12-381, BLS12-461).
Curve parameters (field size, subgroup order r, cofactor) are VERIFIED_MATH: they follow
public standards (FIPS 186-4/5, SP 800-186, RFC 7748/8032, RFC 5639, SEC 2, EIP-196/197,
the BLS12-381 specification, and BLS12-461 from x = -2^77 + 2^50 + 2^33) and are recomputed
in tests/test_validation_math_curves.py. Policy fields are labelled by provenance: the
NIST IR 8547 strings follow the November 2024 initial public draft (OFFICIAL_POLICY), while
the "NSA PP-26-4956" and "Chrome 164" flags are EXTERNAL_CLAIM_UNVERIFIED
(unverifiable from public sources at time of review).
"""

from __future__ import annotations

import math
from dataclasses import dataclass, replace
from typing import Dict, Optional, Tuple


@dataclass(frozen=True)
class CurveSpec:
    """Structural and cryptographic metadata for an elliptic curve."""

    name: str
    aliases: Tuple[str, ...]
    family: str  # prime_weierstrass | montgomery_edwards | pairing_friendly | binary_koblitz | binary_random
    field_type: str  # prime | binary_extension
    field_bits: int  # ceil(log2(p)) or m for F_{2^m}
    subgroup_bits: int  # bit length of r, the prime subgroup order (= ceil(log2(r)) for non-powers of 2)
    cofactor: int  # h = #E(F_p) / r; for pairing curves this is the G1 cofactor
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
    # Exact prime subgroup order r (VERIFIED_MATH: recomputed and checked against OpenSSL
    # or the curve's defining polynomial in tests/test_validation_math_curves.py).
    subgroup_order: int = 0

    @property
    def subgroup_order_log2(self) -> float:
        """Exact log2(r); falls back to ``subgroup_bits`` only if r is not recorded."""
        return math.log2(self.subgroup_order) if self.subgroup_order > 0 else float(self.subgroup_bits)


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
            "Exposed to STNFS in F_{p^12}^* (PREPRINT Botrel ePrint 2026/2831: 2^95.4 scalar ops) and to "
            "254-bit subgroup ECDLP. A '~60-78-bit effective margin' warning is EXTERNAL_CLAIM_UNVERIFIED (no paper located)."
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
        notes=(
            "Only ~96-bit classical Pollard-rho security; seed reproducible as a 1997 srand48/drand48 output "
            "(limits seed-manipulation freedom; does not exclude choice of run or acceptance criteria)."
        ),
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
        nist_ir8547_status="IR 8547 ipd (Nov 2024): 112-bit tier deprecated after 2030, disallowed after 2035",
        primary_deployments=("Legacy TLS/X.509", "NIST SP 800-186 legacy"),
        notes="112-bit Pollard-rho; 1,098 logical qubits under Chevignard et al. (PREPRINT ePrint 2026/280).",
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
        subgroup_bits=233,  # n = 0x1000...3cfe0d7 has 233 bits (h = 2)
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
        cofactor=0x396C8C005555E1568C00AAAB0000AAAB,  # G1 cofactor h1 = (x-1)^2/3, ~2^125.84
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
            "381-bit base field with a 255-bit prime subgroup r (rho = log p / log r ~ 1.5 is the intended BLS12 "
            "design; Pollard rho on r gives ~127 bits). Pairing target group F_{p^12}^* is exposed to STNFS "
            "(PREPRINT ePrint 2026/2831: 2^120.4 scalar ops, unverifiable from public sources at time of review)."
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
        nist_ir8547_status="Not a NIST curve; IR 8547 ipd (Nov 2024) disallows 128-bit ECC after 2035",
        primary_deployments=("Bitcoin", "Ethereum EOA/ECDSA", "Nostr"),
        notes=(
            "GLV CM endomorphism gives sqrt(6) (~1.3-bit) classical Pollard-rho speedup and small coeffs (a=0,b=7). "
            "Target of Google QAI/Stanford/EF (PREPRINT arXiv:2603.28846, unverifiable from public sources at time of "
            "review): <=1,200 logical / <500k physical qubits in minutes."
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
        nist_ir8547_status="IR 8547 ipd (Nov 2024): 128-bit ECC disallowed after 2035 (no 2030 deprecation step)",
        primary_deployments=("WebPKI / TLS 1.3", "FIDO2 / WebAuthn", "JWT ES256", "SSH"),
        notes=(
            "Seed reproducible as a 1997 srand48(ts)/drand48 output (chance match < 2^-115): this strongly limits "
            "seed-manipulation freedom but does not by itself exclude choice of run or acceptance criteria. "
            "PP-26-4956 exclusion and Chrome 164 CA distrust are EXTERNAL_CLAIM_UNVERIFIED; 1,193 logical qubits "
            "is a PREPRINT figure (ePrint 2026/280)."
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
        nist_ir8547_status="IR 8547 ipd (Nov 2024): 128-bit ECC disallowed after 2035; use inside hybrid X25519MLKEM768",
        primary_deployments=("TLS 1.3", "SSH", "Signal", "WireGuard", "Solana"),
        notes=(
            "Twist-secure & fast constant-time; ~126-bit Pollard rho on the 253-bit subgroup. The PP-26-4956 flag "
            "(EdDSA & <P-384 curves) is EXTERNAL_CLAIM_UNVERIFIED. Use inside hybrid X25519MLKEM768 for key exchange."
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
        cofactor=0x1555554FFFFD55AAAB01556AAA7FFFEAAAAAAAB,  # G1 cofactor (x-1)^2/3 for x = -2^77+2^50+2^33, ~2^152.4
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
        notes=(
            "461-bit base field and 308-bit prime subgroup raise the STNFS margin above BLS12-381 "
            "(the BLS12-461 STNFS figure is an EXTRAPOLATED two-point fit); still broken by Shor."
        ),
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
        nist_ir8547_status="CNSA 1.0 curve; IR 8547 ipd (Nov 2024): ECC disallowed after 2035",
        primary_deployments=("NSA CNSA 1.0 NSS", "WebPKI Roots/Intermediates", "RFC 10024 SecP384r1MLKEM1024"),
        notes=(
            "~192-bit Pollard-rho. Same ECDLP family as P-256: P-384 is NOT a mitigation against a structural "
            "ECDLP advance, only against generic-size attacks. Broken by Shor (1,494 logical qubits, PREPRINT ePrint 2026/280)."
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
        nist_ir8547_status="IR 8547 ipd (Nov 2024): ECC disallowed after 2035",
        primary_deployments=("TLS 1.3 optional", "RFC 7748/8032 high-margin ECC"),
        notes="~223-bit Pollard-rho; twist-secure, but not in CNSA 1.0/2.0.",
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
        nist_ir8547_status="Highest-margin classical NIST curve; IR 8547 ipd (Nov 2024): ECC disallowed after 2035",
        primary_deployments=("High-assurance classical PKI", "SSH ecdsa-sha2-nistp521"),
        notes=(
            "~260-bit Pollard-rho; Mersenne prime 2^521 - 1; "
            "1,895 logical qubits under Chevignard et al. (PREPRINT ePrint 2026/280)."
        ),
    ),
}


# Exact prime subgroup orders r (VERIFIED_MATH). Named NIST/SEC/Brainpool orders match
# `openssl ecparam -param_enc explicit -text`; BN254 and BLS12 orders are recomputed from
# their defining polynomials (BN: 36x^4+36x^3+18x^2+6x+1, BLS12: x^4-x^2+1) in
# tests/test_validation_math_curves.py.
_SUBGROUP_ORDERS: Dict[str, int] = {
    "BN254": 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001,
    "P-192": 0xFFFFFFFFFFFFFFFFFFFFFFFF99DEF836146BC9B1B4D22831,
    "P-224": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D,
    "K-233": 0x8000000000000000000000000000069D5BB915BCD46EFB1AD5F173ABDF,
    "B-233": 0x1000000000000000000000000000013E974E72F8A6922031D2603CFE0D7,
    "BLS12-381": 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001,
    "secp256k1": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    "P-256": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    "Curve25519": 0x1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED,
    "BrainpoolP256r1": 0xA9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7,
    "BLS12-461": 0xFFFFFF7FFFC0180017FE05FD000E801FC017FFC80001100007FEFFFEFFFFC0000000000000001,
    "P-384": int(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973", 16
    ),
    "BrainpoolP384r1": int(
        "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565", 16
    ),
    "Curve448": int(
        "3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7CCA23E9C44EDB49AED63690216CC2728DC58F552378C292AB5844F3",
        16,
    ),
    "P-521": int(
        "1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
        "A51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409",
        16,
    ),
}

CURVE_CATALOG = {name: replace(spec, subgroup_order=_SUBGROUP_ORDERS[name]) for name, spec in CURVE_CATALOG.items()}


def get_curve(name: str) -> CurveSpec:
    """Lookup a curve by canonical name or alias (case-insensitive)."""
    key = name.strip().lower()
    for spec in CURVE_CATALOG.values():
        if spec.name.lower() == key or any(a.lower() == key for a in spec.aliases):
            return spec
    raise KeyError(f"Unknown elliptic curve: {name!r}")
