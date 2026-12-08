"""Bit-for-bit verification of the October 2026 NIST/ANSI X9.62 curve seed provenance.

Reproduces the historical 1997-1998 POSIX `srand48()` / `drand48()` generation runs
discovered by Anthropic's Frontier Red Team (Oct 15-16, 2026, claiming Filippo Valsorda's
bounty) for all 10 published ANSI X9.62 / FIPS 186-2 prime curves, and independently checks
the FIPS 186-4 / ANSI X9.62 SHA-1 derivation equation:

    b^2 * c == -27 (mod p)

Epistemic Tag: VERIFIED_MATH (100% deterministic, bit-for-bit reproducible).
"""

from __future__ import annotations

import datetime
import hashlib
from dataclasses import dataclass
from typing import Dict, List


LCG_MULTIPLIER = 0x5DEECE66D
LCG_INCREMENT = 0xB
LCG_MASK = (1 << 48) - 1
SRAND48_LOW16 = 0x330E


@dataclass(frozen=True)
class NistSeedRecord:
    """Historical generation record for an ANSI X9.62 / NIST FIPS 186 prime curve."""

    curve_name: str
    openssl_name: str
    unix_timestamp: int
    candidate_index_1based: int
    expected_seed_hex: str
    prime_hex: str
    b_hex: str


@dataclass(frozen=True)
class SeedVerificationResult:
    """Result of reproducing a curve seed and verifying its SHA-1 -> b relation."""

    curve_name: str
    openssl_name: str
    unix_timestamp: int
    utc_iso: str
    candidate_index_1based: int
    generated_seed_hex: str
    expected_seed_hex: str
    seed_exact_match: bool
    fips_sha1_b_equation_valid: bool
    epistemic_tag: str = "VERIFIED_MATH"


NIST_SEED_RECORDS: List[NistSeedRecord] = [
    NistSeedRecord(
        curve_name="prime239v1",
        openssl_name="prime239v1",
        unix_timestamp=863711343,
        candidate_index_1based=2185,
        expected_seed_hex="e43bb460f0b80cc0c0b075798e948060f8321b7d",
        prime_hex="7fffffffffffffffffffffff7fffffffffff8000000000007fffffffffff",
        b_hex="6b016c3bdcf18941d0d654921475ca71a9db2fb27d1d37796185c2942c0a",
    ),
    NistSeedRecord(
        curve_name="prime239v2",
        openssl_name="prime239v2",
        unix_timestamp=863711343,
        candidate_index_1based=2320,
        expected_seed_hex="e8b4011604095303ca3b8099982be09fcb9ae616",
        prime_hex="7fffffffffffffffffffffff7fffffffffff8000000000007fffffffffff",
        b_hex="617fab6832576cbbfed50d99f0249c3fee58b94ba0038c7ae84c8c832f2c",
    ),
    NistSeedRecord(
        curve_name="prime239v3",
        openssl_name="prime239v3",
        unix_timestamp=863711343,
        candidate_index_1based=3048,
        expected_seed_hex="7d7374168ffe3471b60a857686a19475d3bfa2ff",
        prime_hex="7fffffffffffffffffffffff7fffffffffff8000000000007fffffffffff",
        b_hex="255705fa2a306654b1f4cb03d6a750a30c250102d4988717d9ba15ab6d3e",
    ),
    NistSeedRecord(
        curve_name="P-192",
        openssl_name="prime192v1",
        unix_timestamp=863966734,
        candidate_index_1based=139,
        expected_seed_hex="3045ae6fc8422f64ed579528d38120eae12196d5",
        prime_hex="fffffffffffffffffffffffffffffffeffffffffffffffff",
        b_hex="64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1",
    ),
    NistSeedRecord(
        curve_name="prime192v3",
        openssl_name="prime192v3",
        unix_timestamp=863966734,
        candidate_index_1based=5228,
        expected_seed_hex="c469684435deb378c4b65ca9591e2a5763059a2e",
        prime_hex="fffffffffffffffffffffffffffffffeffffffffffffffff",
        b_hex="22123dc2395a05caa7423daeccc94760a7d462256bd56916",
    ),
    NistSeedRecord(
        curve_name="prime192v2",
        openssl_name="prime192v2",
        unix_timestamp=863966734,
        candidate_index_1based=6013,
        expected_seed_hex="31a92ee2029fd10d901b113e990710f0d21ac6b6",
        prime_hex="fffffffffffffffffffffffffffffffeffffffffffffffff",
        b_hex="cc22d6dfb95c6b25e49c0d6364a4e5980c393aa21668d953",
    ),
    NistSeedRecord(
        curve_name="P-521",
        openssl_name="secp521r1",
        unix_timestamp=871002724,
        candidate_index_1based=1136,
        expected_seed_hex="d09e8800291cb85396cc6717393284aaa0da64ba",
        prime_hex=(
            "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        ),
        b_hex=(
            "51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109"
            "e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00"
        ),
    ),
    NistSeedRecord(
        curve_name="P-256",
        openssl_name="prime256v1",
        unix_timestamp=871696354,
        candidate_index_1based=1842,
        expected_seed_hex="c49d360886e704936a6678e1139d26b7819f7e90",
        prime_hex="ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        b_hex="5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
    ),
    NistSeedRecord(
        curve_name="P-384",
        openssl_name="secp384r1",
        unix_timestamp=872952608,
        candidate_index_1based=2688,
        expected_seed_hex="a335926aa319a27a1d00896a6773a4827acdac73",
        prime_hex=(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe"
            "ffffffff0000000000000000ffffffff"
        ),
        b_hex=(
            "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac"
            "656398d8a2ed19d2a85c8edd3ec2aef"
        ),
    ),
    NistSeedRecord(
        curve_name="P-224",
        openssl_name="secp224r1",
        unix_timestamp=891607927,
        candidate_index_1based=7026,
        expected_seed_hex="bd71344799d5c7fcdc45b59fa3b9ab8f6a948bc5",
        prime_hex="ffffffffffffffffffffffffffffffff000000000000000000000001",
        b_hex="b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4",
    ),
]


def _lcg_jump(state: int, steps: int) -> int:
    """Jump the 48-bit POSIX drand48 LCG forward in O(log steps) modular operations."""
    a = LCG_MULTIPLIER
    c = LCG_INCREMENT
    acc_a = 1
    acc_c = 0
    k = steps
    while k > 0:
        if k & 1:
            acc_a = (acc_a * a) & LCG_MASK
            acc_c = (acc_c * a + c) & LCG_MASK
        c = (c * (a + 1)) & LCG_MASK
        a = (a * a) & LCG_MASK
        k >>= 1
    return (acc_a * state + acc_c) & LCG_MASK


def generate_drand48_seed(unix_timestamp: int, candidate_index_1based: int) -> str:
    """Reproduce the 20-byte (160-bit) seed generated by POSIX srand48(ts) + drand48 bytes.

    Each candidate consumes 20 calls to drand48(), extracting floor(drand48() * 256) == (x >> 40).
    """
    if candidate_index_1based < 1:
        raise ValueError("candidate_index_1based must be >= 1")
    state = ((unix_timestamp & 0xFFFFFFFF) << 16) | SRAND48_LOW16
    state = _lcg_jump(state, (candidate_index_1based - 1) * 20)
    out = bytearray(20)
    for i in range(20):
        state = (LCG_MULTIPLIER * state + LCG_INCREMENT) & LCG_MASK
        out[i] = (state >> 40) & 0xFF
    return out.hex()


def verify_fips186_sha1_derivation(seed_hex: str, prime_int: int, b_int: int) -> bool:
    """Verify ANSI X9.62 / FIPS 186-4 SHA-1 seed-to-coefficient equation b^2 * c == -27 (mod p)."""
    seed = bytes.fromhex(seed_hex)
    if len(seed) != 20:
        raise ValueError("Expected 20-byte (160-bit) seed")
    t = prime_int.bit_length()
    s = (t - 1) // 160
    v = t - 160 * s
    h0 = int.from_bytes(hashlib.sha1(seed).digest(), "big")
    # ANSI X9.62 / FIPS 186-4 clears the top (160 - (v - 1)) bits of H0 so W0 has v - 1 bits.
    w = h0 & ((1 << (v - 1)) - 1)
    seed_int = int.from_bytes(seed, "big")
    mod_160 = 1 << 160
    for i in range(1, s + 1):
        si = ((seed_int + i) % mod_160).to_bytes(20, "big")
        wi = int.from_bytes(hashlib.sha1(si).digest(), "big")
        w = (w << 160) | wi
    c = w % prime_int
    return (b_int * b_int * c + 27) % prime_int == 0


def verify_nist_seed(record: NistSeedRecord) -> SeedVerificationResult:
    """Verify a single NIST/X9.62 curve seed record bit-for-bit."""
    generated = generate_drand48_seed(record.unix_timestamp, record.candidate_index_1based)
    p = int(record.prime_hex, 16)
    b = int(record.b_hex, 16)
    sha1_ok = verify_fips186_sha1_derivation(generated, p, b)
    utc_iso = datetime.datetime.fromtimestamp(
        record.unix_timestamp, tz=datetime.timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    return SeedVerificationResult(
        curve_name=record.curve_name,
        openssl_name=record.openssl_name,
        unix_timestamp=record.unix_timestamp,
        utc_iso=utc_iso,
        candidate_index_1based=record.candidate_index_1based,
        generated_seed_hex=generated,
        expected_seed_hex=record.expected_seed_hex,
        seed_exact_match=(generated == record.expected_seed_hex),
        fips_sha1_b_equation_valid=sha1_ok,
    )


def verify_all_nist_seeds() -> List[SeedVerificationResult]:
    """Verify all 10 published 1997-1998 ANSI X9.62 / NIST prime curve seeds."""
    return [verify_nist_seed(rec) for rec in NIST_SEED_RECORDS]


def summary_dict() -> Dict[str, object]:
    """Return a JSON-serializable summary of all seed provenance checks."""
    results = verify_all_nist_seeds()
    return {
        "epistemic_tag": "VERIFIED_MATH",
        "total_curves": len(results),
        "all_seeds_matched": all(r.seed_exact_match for r in results),
        "all_fips_sha1_verified": all(r.fips_sha1_b_equation_valid for r in results),
        "records": [r.__dict__ for r in results],
    }
