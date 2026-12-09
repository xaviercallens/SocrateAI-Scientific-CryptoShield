"""Exact-integer lattice tooling for the Hidden Number Problem (HNP) on ECDSA nonce leaks.

Scope and limits (read before citing results):

* ``lll_reduce_exact`` is a textbook integral LLL (Cohen, *A Course in Computational Algebraic
  Number Theory*, Algorithm 2.6.7, delta = 3/4).  All arithmetic is exact Python integers, so
  there is no floating-point loss at 256-bit (or larger) entry sizes.  It is pure Python: fine
  for the dimensions used here (m + 2 <= ~40), far too slow for research-scale lattices.
* If ``fpylll`` is importable it can be used instead (``backend="fpylll"`` or ``"auto"``).  It
  is never required and is not a project dependency.
* Only LLL is provided -- no BKZ, no sieving, no enumeration.  LLL on the Boneh-Venkatesan /
  Kannan embedding reliably recovers the key when the leaked information comfortably exceeds
  the group size, roughly ``num_signatures * leaked_bits >= bits(n) + margin``.  Validated in
  the test suite on secp256k1 with 128 leaked bits x 3 signatures and 64 leaked bits x 6
  signatures.  Small leaks (1-4 bits per signature at 256-bit) need many signatures plus BKZ,
  sieving or Bleichenbacher-style Fourier methods, which this module does NOT implement.
* Every candidate is confirmed by recomputing ``d * G == Q`` when a public key is supplied, so
  a reported recovery is never a false positive.

This module is a defensive demonstration and regression oracle: it shows that a nonce leak is
fatal and lets the tool's own self-tests confirm it.  It operates only on keys generated at run
time by the caller.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

Point = Optional[Tuple[int, int]]


# ---------------------------------------------------------------------------
# Short-Weierstrass curves (public domain parameters only)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class WeierstrassCurve:
    name: str
    p: int
    a: int
    b: int
    gx: int
    gy: int
    n: int

    @property
    def g(self) -> Tuple[int, int]:
        return (self.gx, self.gy)


CURVES: Dict[str, WeierstrassCurve] = {
    "secp256k1": WeierstrassCurve(
        "secp256k1",
        p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        a=0,
        b=7,
        gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
        n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    ),
    "P-256": WeierstrassCurve(
        "P-256",
        p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        a=-3 % 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    ),
}


def ec_add(c: WeierstrassCurve, pa: Point, pb: Point) -> Point:
    if pa is None:
        return pb
    if pb is None:
        return pa
    x1, y1 = pa
    x2, y2 = pb
    if x1 == x2 and (y1 + y2) % c.p == 0:
        return None
    if pa == pb:
        lam = (3 * x1 * x1 + c.a) * pow(2 * y1, -1, c.p) % c.p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, c.p) % c.p
    x3 = (lam * lam - x1 - x2) % c.p
    return (x3, (lam * (x1 - x3) - y1) % c.p)


def ec_mul(c: WeierstrassCurve, k: int, pt: Point) -> Point:
    """Variable-time double-and-add.  Verification/test use only (not side-channel safe)."""
    res: Point = None
    cur = pt
    k %= c.n
    while k:
        if k & 1:
            res = ec_add(c, res, cur)
        cur = ec_add(c, cur, cur)
        k >>= 1
    return res


# ---------------------------------------------------------------------------
# RFC 6979 deterministic nonce (Section 3.2), any hash supported by hashlib
# ---------------------------------------------------------------------------
def _bits2int(data: bytes, qlen: int) -> int:
    v = int.from_bytes(data, "big")
    blen = len(data) * 8
    return v >> (blen - qlen) if blen > qlen else v


def rfc6979_nonce(x: int, q: int, h1: bytes, hash_name: str = "sha256", extra: bytes = b"") -> int:
    """RFC 6979 Section 3.2 nonce for private key ``x``, group order ``q`` and message hash ``h1``.

    ``extra`` is the optional additional data of Section 3.6 (used for hedged signing when it is
    fresh randomness).  With ``extra=b""`` this is plain deterministic RFC 6979.
    """
    qlen = q.bit_length()
    rlen = (qlen + 7) // 8
    hlen = hashlib.new(hash_name).digest_size

    def int2octets(v: int) -> bytes:
        return v.to_bytes(rlen, "big")

    def bits2octets(data: bytes) -> bytes:
        z1 = _bits2int(data, qlen)
        z2 = z1 - q
        return int2octets(z1 if z2 < 0 else z2)

    if not 0 < x < q:
        raise ValueError("private key out of range")
    v = b"\x01" * hlen
    k = b"\x00" * hlen
    seed = int2octets(x) + bits2octets(h1) + extra
    k = hmac.new(k, v + b"\x00" + seed, hash_name).digest()
    v = hmac.new(k, v, hash_name).digest()
    k = hmac.new(k, v + b"\x01" + seed, hash_name).digest()
    v = hmac.new(k, v, hash_name).digest()
    while True:
        t = b""
        while len(t) * 8 < qlen:
            v = hmac.new(k, v, hash_name).digest()
            t += v
        cand = _bits2int(t, qlen)
        if 1 <= cand < q:
            return cand
        k = hmac.new(k, v + b"\x00", hash_name).digest()
        v = hmac.new(k, v, hash_name).digest()


# ---------------------------------------------------------------------------
# Exact integral LLL (Cohen Algorithm 2.6.7) with optional fpylll backend
# ---------------------------------------------------------------------------
def lll_reduce_exact(basis: Sequence[Sequence[int]], delta: Tuple[int, int] = (3, 4)) -> List[List[int]]:
    """LLL-reduce linearly independent integer row vectors with exact integer arithmetic.

    ``delta`` is given as a fraction ``(num, den)`` with ``1/4 < num/den <= 1``.
    """
    b = [[int(v) for v in row] for row in basis]
    n = len(b)
    if n == 0:
        return []
    dn, dd = delta
    if not (4 * dn > dd and dn <= dd):
        raise ValueError("delta must satisfy 1/4 < delta <= 1")

    def dot(x: List[int], y: List[int]) -> int:
        return sum(p * q for p, q in zip(x, y))

    d = [0] * (n + 1)  # d[0] = 1; d[i + 1] is d_i of row i (Gram determinant)
    lam = [[0] * n for _ in range(n)]
    d[0] = 1
    d[1] = dot(b[0], b[0])
    if d[1] == 0:
        raise ValueError("basis vectors are linearly dependent")
    k = 1
    kmax = 0

    def red(k_: int, l_: int) -> None:
        if 2 * abs(lam[k_][l_]) > d[l_ + 1]:
            qv = (2 * lam[k_][l_] + d[l_ + 1]) // (2 * d[l_ + 1])
            b[k_] = [x - qv * y for x, y in zip(b[k_], b[l_])]
            lam[k_][l_] -= qv * d[l_ + 1]
            for i in range(l_):
                lam[k_][i] -= qv * lam[l_][i]

    def swap(k_: int) -> None:
        b[k_], b[k_ - 1] = b[k_ - 1], b[k_]
        for j in range(k_ - 1):
            lam[k_][j], lam[k_ - 1][j] = lam[k_ - 1][j], lam[k_][j]
        lv = lam[k_][k_ - 1]
        bb = (d[k_ - 1] * d[k_ + 1] + lv * lv) // d[k_]
        for i in range(k_ + 1, kmax + 1):
            t = lam[i][k_]
            lam[i][k_] = (d[k_ + 1] * lam[i][k_ - 1] - lv * t) // d[k_]
            lam[i][k_ - 1] = (bb * t + lv * lam[i][k_]) // d[k_ + 1]
        d[k_] = bb

    while k < n:
        if k > kmax:
            kmax = k
            for j in range(k + 1):
                u = dot(b[k], b[j])
                for i in range(j):
                    u = (d[i + 1] * u - lam[k][i] * lam[j][i]) // d[i]
                if j < k:
                    lam[k][j] = u
                else:
                    if u == 0:
                        raise ValueError("basis vectors are linearly dependent")
                    d[k + 1] = u
        red(k, k - 1)
        # Lovasz: d_k d_{k-2} < delta d_{k-1}^2 - lam^2  (scaled by den to stay integral)
        if dd * d[k + 1] * d[k - 1] < dn * d[k] * d[k] - dd * lam[k][k - 1] ** 2:
            swap(k)
            k = max(1, k - 1)
        else:
            for l_ in range(k - 2, -1, -1):
                red(k, l_)
            k += 1
    return b


def fpylll_available() -> bool:
    try:
        import fpylll  # noqa: F401  (optional, never required)
    except Exception:
        return False
    return True


def lll_reduce(basis: Sequence[Sequence[int]], backend: str = "auto") -> List[List[int]]:
    """LLL with ``backend`` in {"exact", "fpylll", "auto"}; "auto" prefers fpylll if importable."""
    if backend not in ("exact", "fpylll", "auto"):
        raise ValueError(f"unknown LLL backend {backend!r}")
    if backend == "fpylll" or (backend == "auto" and fpylll_available()):
        from fpylll import LLL, IntegerMatrix  # type: ignore[import-not-found]

        mat = IntegerMatrix.from_matrix([[int(v) for v in row] for row in basis])
        LLL.reduction(mat)
        return [[int(mat[i, j]) for j in range(mat.ncols)] for i in range(mat.nrows)]
    return lll_reduce_exact(basis)


# ---------------------------------------------------------------------------
# HNP: samples, ECDSA conversion, recovery
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class HNPSample:
    """One relation ``k = t * d + u (mod n)`` with ``0 <= k < bound``."""

    t: int
    u: int


def ecdsa_sign_with_nonce(c: WeierstrassCurve, d: int, z: int, k: int) -> Tuple[int, int]:
    """Textbook ECDSA with an explicit nonce (used to model a leaking signer in tests)."""
    r_pt = ec_mul(c, k, c.g)
    if r_pt is None:
        raise ValueError("degenerate nonce")
    r = r_pt[0] % c.n
    s = pow(k, -1, c.n) * (z + r * d) % c.n
    if r == 0 or s == 0:
        raise ValueError("degenerate signature")
    return r, s


def hnp_samples_from_ecdsa_msb_leak(
    n: int,
    signatures: Sequence[Tuple[int, int, int]],
    leaked_bits: int,
    known_msbs: Sequence[int],
    nonce_bits: Optional[int] = None,
) -> Tuple[List[HNPSample], int]:
    """Turn ECDSA signatures ``(r, s, z)`` with the top ``leaked_bits`` of each nonce known into
    HNP samples.  Returns ``(samples, bound)`` with ``0 <= k_low < bound``.

    ``nonce_bits`` is the nominal nonce width (default ``n.bit_length()``); the leak is the top
    ``leaked_bits`` of that width.  A zero-MSB leak (biased nonces) is ``known_msbs = [0, ...]``.
    """
    width = nonce_bits or n.bit_length()
    if not 0 < leaked_bits < width:
        raise ValueError("leaked_bits must be in (0, nonce_bits)")
    if len(known_msbs) != len(signatures):
        raise ValueError("one known MSB value per signature")
    shift = width - leaked_bits
    samples = []
    for (r, s, z), a in zip(signatures, known_msbs):
        s_inv = pow(s, -1, n)
        samples.append(HNPSample(t=s_inv * r % n, u=(s_inv * z - (a << shift)) % n))
    return samples, 1 << shift


def build_hnp_lattice(n: int, samples: Sequence[HNPSample], bound: int) -> List[List[int]]:
    """Integer Kannan embedding of the recentred HNP.

    Recentring: ``2k - B = 2t*d + (2u - B) (mod n)`` with ``|2k - B| <= B``.  Rows (scaled by n):
    ``n^2 e_i``; ``(n*t'_1..n*t'_m, B, 0)``; ``(n*u'_1..n*u'_m, 0, n*B)``.  The target vector is
    ``(n*(2k_i - B), d*B, n*B)``.
    """
    m = len(samples)
    if m < 1:
        raise ValueError("need at least one sample")
    tt = [(2 * s.t) % n for s in samples]
    uu = [(2 * s.u - bound) % n for s in samples]
    rows: List[List[int]] = []
    for i in range(m):
        row = [0] * (m + 2)
        row[i] = n * n
        rows.append(row)
    rows.append([n * t for t in tt] + [bound, 0])
    rows.append([n * u for u in uu] + [0, n * bound])
    return rows


def _consistent(n: int, samples: Sequence[HNPSample], bound: int, d: int) -> bool:
    return all(0 <= (s.t * d + s.u) % n < bound for s in samples)


def recover_key_hnp(
    n: int,
    samples: Sequence[HNPSample],
    bound: int,
    *,
    curve: Optional[WeierstrassCurve] = None,
    public_point: Point = None,
    backend: str = "auto",
) -> Optional[int]:
    """Recover ``d`` from HNP samples, or return ``None``.

    A candidate is accepted only if every sample is consistent with it and, when ``curve`` and
    ``public_point`` are given, ``d * G == Q``.  Without a public key the consistency check alone
    is used (it is a strong filter when ``m * leaked_bits`` exceeds ``bits(n)``).
    """
    reduced = lll_reduce(build_hnp_lattice(n, samples, bound), backend=backend)
    m = len(samples)
    nb = n * bound
    seen = set()
    for row in reduced:
        if abs(row[m + 1]) != nb:
            continue
        sign = 1 if row[m + 1] > 0 else -1
        if (sign * row[m]) % bound:
            continue
        cand = (sign * row[m] // bound) % n
        for c_d in (cand, (-cand) % n):
            if c_d in seen or c_d == 0:
                continue
            seen.add(c_d)
            if not _consistent(n, samples, bound, c_d):
                continue
            if curve is not None and public_point is not None:
                if ec_mul(curve, c_d, curve.g) != public_point:
                    continue
            return c_d
    return None


def simulate_msb_leak_recovery(
    curve_name: str = "secp256k1",
    leaked_bits: int = 128,
    num_signatures: int = 3,
    *,
    seed: Optional[int] = None,
    backend: str = "auto",
) -> Dict[str, object]:
    """End-to-end demo: ephemeral key, ``num_signatures`` ECDSA signatures whose nonces leak their
    top ``leaked_bits`` bits, then LLL recovery verified by ``d * G == Q``.

    ``seed`` makes the instance reproducible (for tests); ``None`` uses the OS CSPRNG.
    """
    import random
    import time

    c = CURVES[curve_name]
    rng = random.Random(seed) if seed is not None else secrets.SystemRandom()
    d = rng.randrange(1, c.n)
    q_pub = ec_mul(c, d, c.g)
    width = c.n.bit_length()
    shift = width - leaked_bits
    sigs, msbs = [], []
    while len(sigs) < num_signatures:
        k = rng.randrange(1, c.n)
        z = rng.getrandbits(width) % c.n
        try:
            r, s = ecdsa_sign_with_nonce(c, d, z, k)
        except ValueError:
            continue
        sigs.append((r, s, z))
        msbs.append(k >> shift)
    samples, bound = hnp_samples_from_ecdsa_msb_leak(c.n, sigs, leaked_bits, msbs)
    t0 = time.perf_counter()
    got = recover_key_hnp(c.n, samples, bound, curve=c, public_point=q_pub, backend=backend)
    elapsed = time.perf_counter() - t0
    return {
        "curve": curve_name,
        "leaked_bits": leaked_bits,
        "num_signatures": num_signatures,
        "lattice_dimension": num_signatures + 2,
        "backend": "fpylll" if (backend == "fpylll" or (backend == "auto" and fpylll_available())) else "exact",
        "recovered": got == d,
        "verified_by_public_key": got is not None and ec_mul(c, got, c.g) == q_pub,
        "seconds": round(elapsed, 3),
        "epistemic_tag": "VERIFIED_MATH",
        "scope_note": (
            "LLL only (no BKZ/sieving). Succeeds when num_signatures * leaked_bits comfortably exceeds "
            "the group size; small leaks (1-4 bits at 256-bit) are out of scope."
        ),
    }
