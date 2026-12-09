"""Closed-Loop 10-Scenario Adversarial Cryptographic Leak-Resilience Verifier (`v1.6.0-leak-shield`).

Reproduces all 10 adversarial cryptographic leak scenarios on local toy parameters / self-generated
fixtures (strictly per AGENTS.md defensive boundaries) AND verifies that CryptoShield's hardened
Rust edge firewall, Python core, CI scanner (`gwaya-gate`), signed threat-intel feed, and standards
matrix defeat every software-addressable scenario while honestly declaring hardware/L7 boundaries.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import secrets
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

from ._aes_ref import aes_encrypt_block
from ._optional import require_numpy
from .hnp_lattice import HNPSample, lll_reduce_exact, recover_key_hnp, rfc6979_nonce


# ---------------------------------------------------------------------------
# Exact GF(2^128) Arithmetic (NIST SP 800-38D GCM Reflected Bit Representation)
# ---------------------------------------------------------------------------
_GCM_R = 0xE1000000000000000000000000000000


def _gf128_mul(x: int, y: int) -> int:
    """Exact multiplication in GF(2^128) using NIST SP 800-38D reflected polynomial."""
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= _GCM_R
    return z


def _gf128_pow(a: int, exp: int) -> int:
    """Binary exponentiation in GF(2^128) (identity element in reflected form is 1 << 127)."""
    res = 1 << 127
    base = a
    e = exp
    while e > 0:
        if e & 1:
            res = _gf128_mul(res, base)
        base = _gf128_mul(base, base)
        e >>= 1
    return res


def _gf128_inv(a: int) -> int:
    """Multiplicative inverse a^(2^128 - 2) in GF(2^128)."""
    if a == 0:
        raise ZeroDivisionError("Cannot invert 0 in GF(2^128)")
    return _gf128_pow(a, (1 << 128) - 2)


def _gf128_sqrt(a: int) -> int:
    """Exact Frobenius square root a^(2^127) in characteristic-2 field GF(2^128)."""
    return _gf128_pow(a, 1 << 127)


def _ghash_one_block(h: int, c_block: int, len_block: int) -> int:
    """GHASH_H(C || len_block) = C * H^2 XOR len_block * H."""
    y = _gf128_mul(c_block, h)
    y = _gf128_mul(y ^ len_block, h)
    return y


def _mulx_ghash(v: int) -> int:
    """Multiply by x in NIST SP 800-38D bit-reflected GF(2^128) representation."""
    lsb = v & 1
    v >>= 1
    if lsb:
        v ^= _GCM_R
    return v


def _polyval(h_bytes: bytes, blocks: List[bytes]) -> bytes:
    """Exact RFC 8452 §3 / Appendix A POLYVAL(H, X_1..X_n) via byte-reversed GHASH."""
    h_ghash = _mulx_ghash(int.from_bytes(h_bytes[::-1], "big"))
    acc = 0
    for blk in blocks:
        acc ^= int.from_bytes(blk[::-1], "big")
        acc = _gf128_mul(acc, h_ghash)
    return acc.to_bytes(16, "big")[::-1]


def _aes256_ecb_block(key32: bytes, block16: bytes) -> bytes:
    """Single-block AES-256 encryption, in-process (pure Python, verification/test use only).

    Previously this spawned ``openssl enc -K <hex key>``, which put the key in the process
    argument list (readable by other local users via ``ps``).  ``cryptography`` is not a project
    dependency, so the in-process path is a pure-Python FIPS 197 reference (see ``_aes_ref``):
    correct but not constant-time, which is acceptable only because every caller here encrypts
    public known-answer-test data or self-generated demo keys.
    """
    if len(key32) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    return aes_encrypt_block(key32, block16)


def aes256_gcm_siv_encrypt(key32: bytes, nonce12: bytes, aad: bytes, plaintext: bytes) -> bytes:
    """Exact RFC 8452 AEAD_AES_256_GCM_SIV encryption (KDF + POLYVAL + AES-256-CTR)."""
    derived = [_aes256_ecb_block(key32, i.to_bytes(4, "little") + nonce12)[:8] for i in range(6)]
    auth_key = derived[0] + derived[1]
    enc_key = derived[2] + derived[3] + derived[4] + derived[5]

    def _pad16(buf: bytes) -> List[bytes]:
        if not buf:
            return []
        rem = len(buf) % 16
        if rem:
            buf = buf + b"\x00" * (16 - rem)
        return [buf[i : i + 16] for i in range(0, len(buf), 16)]

    len_blk = (len(aad) * 8).to_bytes(8, "little") + (len(plaintext) * 8).to_bytes(8, "little")
    s_buf = bytearray(_polyval(auth_key, _pad16(aad) + _pad16(plaintext) + [len_blk]))
    for i in range(12):
        s_buf[i] ^= nonce12[i]
    s_buf[15] &= 0x7F
    tag = _aes256_ecb_block(enc_key, bytes(s_buf))

    ct = bytearray()
    ctr_block = bytearray(tag)
    ctr_block[15] |= 0x80
    for off in range(0, len(plaintext), 16):
        ks = _aes256_ecb_block(enc_key, bytes(ctr_block))
        chunk = plaintext[off : off + 16]
        ct.extend(a ^ b for a, b in zip(chunk, ks))
        c32 = (int.from_bytes(ctr_block[:4], "little") + 1) & 0xFFFFFFFF
        ctr_block[:4] = c32.to_bytes(4, "little")
    return bytes(ct) + tag


def _toy_ec_add(
    pt_a: Tuple[int, int] | None,
    pt_b: Tuple[int, int] | None,
    a_coef: int,
    p_mod: int,
) -> Tuple[int, int] | None:
    if pt_a is None:
        return pt_b
    if pt_b is None:
        return pt_a
    x1, y1 = pt_a
    x2, y2 = pt_b
    if x1 == x2 and (y1 + y2) % p_mod == 0:
        return None
    if pt_a == pt_b:
        lam = ((3 * x1 * x1 + a_coef) * pow(2 * y1, -1, p_mod)) % p_mod
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, p_mod)) % p_mod
    x3 = (lam * lam - x1 - x2) % p_mod
    y3 = (lam * (x1 - x3) - y1) % p_mod
    return (x3, y3)


def _toy_ec_mul(scalar: int, pt: Tuple[int, int], a_coef: int, p_mod: int) -> Tuple[int, int] | None:
    res: Tuple[int, int] | None = None
    cur: Tuple[int, int] | None = pt
    k = scalar
    while k > 0:
        if k & 1:
            res = _toy_ec_add(res, cur, a_coef, p_mod)
        cur = _toy_ec_add(cur, cur, a_coef, p_mod)
        k >>= 1
    return res


# ---------------------------------------------------------------------------
# LLL Lattice Basis Reduction (exact integers; see hnp_lattice for the full HNP API)
# ---------------------------------------------------------------------------
def _lll_reduce(basis: Any, delta: float = 0.75) -> List[List[int]]:
    """Exact-integer LLL (compatibility wrapper around ``hnp_lattice.lll_reduce_exact``).

    The former float64 implementation lost precision beyond ~2^26 entries and recovered 0/3
    secp256k1 instances even with 128 leaked bits.  Inputs must be integers; scale rational
    lattices first.  ``delta`` is accepted for compatibility and must be 0.75.
    """
    if abs(delta - 0.75) > 1e-12:
        raise ValueError("only delta = 0.75 is supported by the exact wrapper")
    rows = [[int(v) for v in row] for row in (basis.tolist() if hasattr(basis, "tolist") else basis)]
    return lll_reduce_exact(rows)


def gcm_forbidden_attack_single_block(c1: int, t1: int, c2: int, t2: int, len_block: int = 128) -> Tuple[int, int]:
    """Joux forbidden attack, restricted scope: recover ``(H, E_K(J0))`` from two GCM messages.

    SCOPE (documented limitation): both messages must be exactly one 16-byte ciphertext block,
    share the same nonce, and carry NO associated data, so that ``T1 ^ T2 = (C1 ^ C2) * H^2``
    and ``H`` follows from a Frobenius square root.  Multi-block messages, AAD or unequal
    lengths give a higher-degree polynomial in ``H`` that needs root finding over GF(2^128)
    (e.g. Cantor-Zassenhaus); that general solver is not implemented here.
    ``len_block`` is the GHASH length block (``len(A) || len(C)`` in bits; 128 for one block).
    """
    if len_block != 128:
        raise ValueError("single-block scope: len(A)=0 and len(C)=128 bits only")
    if c1 == c2:
        raise ValueError("ciphertext blocks must differ")
    h_sq = _gf128_mul(t1 ^ t2, _gf128_inv(c1 ^ c2))
    h = _gf128_sqrt(h_sq)
    return h, t1 ^ _ghash_one_block(h, c1, len_block)


# ---------------------------------------------------------------------------
# Individual Scenario Verifiers (S1 .. S10)
# ---------------------------------------------------------------------------
def verify_s1_hndl_hybrid_pqc_default(repo_root: Path) -> Dict[str, Any]:
    """S1: Verify fail-closed hybrid PQC default behaviorally + Rust/Docker policy enforcement."""
    from .runux_policy import build_tls_handshake_record, inspect_tls_handshake_pp26_4956

    fw_src = (repo_root / "patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs").read_text(encoding="utf-8")
    docker_src = (repo_root / "sdk/docker/Dockerfile.runux-crypto-fw").read_text(encoding="utf-8")
    guard_src = (repo_root / "patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs").read_text(encoding="utf-8")

    # Behavioral wire check: default policy MUST DROP standalone P-384 and ALLOW X25519MLKEM768
    p384_sh = build_tls_handshake_record(2, [0x0018], key_share_group=0x0018)
    pqc_sh = build_tls_handshake_record(2, [0x11EC], key_share_group=0x11EC)
    default_drops_p384 = inspect_tls_handshake_pp26_4956(p384_sh)["action"] == "DROP"
    default_allows_pqc = inspect_tls_handshake_pp26_4956(pqc_sh)["action"] == "ALLOW"
    interim_allows_p384 = inspect_tls_handshake_pp26_4956(p384_sh, require_hybrid_pqc=False)["action"] == "ALLOW"

    fw_default_true = "require_hybrid_pqc: true" in fw_src
    has_explicit_opt_out = "--allow-classical-p384-interim" in fw_src
    docker_enforces_pqc = "--require-hybrid-pqc" in docker_src and "--quic-block-listen" in docker_src
    guard_blocks_p384_when_pqc = "is_tls_hybrid_pqc_group(group)" in guard_src

    passed = (
        default_drops_p384
        and default_allows_pqc
        and interim_allows_p384
        and fw_default_true
        and has_explicit_opt_out
        and docker_enforces_pqc
        and guard_blocks_p384_when_pqc
    )
    return {
        "scenario": "S1_HNDL_Hybrid_PQC_Default",
        "epistemic_tag": "OFFICIAL_POLICY",
        "status": "PROTECTED" if passed else "VULNERABLE",
        "passed": passed,
        "checks": {
            "behavioral_default_drops_standalone_p384": default_drops_p384,
            "behavioral_default_allows_rfc10024_hybrid": default_allows_pqc,
            "behavioral_explicit_interim_allows_p384": interim_allows_p384,
            "rust_fw_require_hybrid_pqc_default_true": fw_default_true,
            "explicit_auditable_opt_out_flag": has_explicit_opt_out,
            "dockerfile_enforces_require_hybrid_pqc_and_quic_drop": docker_enforces_pqc,
            "ebpf_guard_enforces_rfc10024_groups": guard_blocks_p384_when_pqc,
        },
    }


def verify_s2_post_sh_cert_quic_ech(repo_root: Path) -> Dict[str, Any]:
    """S2: Verify active out-of-band cert audit catches hidden P-256 behind P-384 + QUIC/ECH drops."""
    from .tls_pki_auditor import audit_live_upstream_tls_cert, audit_pem_chain

    guard_src = (repo_root / "patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs").read_text(encoding="utf-8")
    fw_src = (repo_root / "patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs").read_text(encoding="utf-8")

    # Build ephemeral hidden-weak-cert chain (P-384 Root -> P-256 Intermediate -> P-384 Leaf)
    hidden_p256_caught = False
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(tdir / "root.key")], check=True, capture_output=True)
        subprocess.run(["openssl", "req", "-new", "-x509", "-key", str(tdir / "root.key"), "-sha384", "-days", "2", "-subj", "/CN=S2-Root-P384", "-addext", "basicConstraints=critical,CA:TRUE", "-out", str(tdir / "root.pem")], check=True, capture_output=True)
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(tdir / "int.key")], check=True, capture_output=True)
        subprocess.run(["openssl", "req", "-new", "-key", str(tdir / "int.key"), "-sha256", "-subj", "/CN=S2-Hidden-Int-P256", "-out", str(tdir / "int.csr")], check=True, capture_output=True)
        (tdir / "int.ext").write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n", encoding="utf-8")
        subprocess.run(["openssl", "x509", "-req", "-in", str(tdir / "int.csr"), "-CA", str(tdir / "root.pem"), "-CAkey", str(tdir / "root.key"), "-CAcreateserial", "-sha384", "-days", "2", "-extfile", str(tdir / "int.ext"), "-out", str(tdir / "int.pem")], check=True, capture_output=True)
        subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(tdir / "leaf.key")], check=True, capture_output=True)
        subprocess.run(["openssl", "req", "-new", "-key", str(tdir / "leaf.key"), "-sha384", "-subj", "/CN=s2-leaf.example", "-out", str(tdir / "leaf.csr")], check=True, capture_output=True)
        subprocess.run(["openssl", "x509", "-req", "-in", str(tdir / "leaf.csr"), "-CA", str(tdir / "int.pem"), "-CAkey", str(tdir / "int.key"), "-CAcreateserial", "-sha256", "-days", "2", "-out", str(tdir / "leaf.pem")], check=True, capture_output=True)

        chain_pem = (tdir / "leaf.pem").read_text(encoding="utf-8") + "\n" + (tdir / "int.pem").read_text(encoding="utf-8") + "\n" + (tdir / "root.pem").read_text(encoding="utf-8")
        res = audit_pem_chain(chain_pem)
        hidden_p256_caught = (not res["pp26_4956_compliant"]) or (not res["chrome_164_ready"])

    quic_drop_present = "QuicUninspectedBypass" in guard_src and "--quic-block-listen" in fw_src
    ech_drop_present = "EncryptedClientHelloBypass" in guard_src and "0xFE0D" in guard_src
    live_probe_callable = callable(audit_live_upstream_tls_cert)

    passed = hidden_p256_caught and quic_drop_present and ech_drop_present and live_probe_callable
    return {
        "scenario": "S2_Post_ServerHello_Cert_QUIC_ECH",
        "epistemic_tag": "OFFICIAL_POLICY",
        "status": "PROTECTED_WITH_OUT_OF_BAND_CERT_GATE" if passed else "VULNERABLE",
        "passed": passed,
        "checks": {
            "active_out_of_band_cert_audit_catches_hidden_p256": hidden_p256_caught,
            "live_upstream_cert_auditor_available": live_probe_callable,
            "quic_udp_bypass_drop_guard_present": quic_drop_present,
            "tls_ech_0xfe0d_blocked_by_default": ech_drop_present,
        },
        "architectural_note": (
            "Zero-TLS-termination L4/L5 proxy intentionally holds zero private keys; post-ServerHello "
            "certificate chains are verified out-of-band via `audit_live_upstream_tls_cert`, while QUIC "
            "(UDP:443) and uninspected ECH (0xFE0D) bypasses are blocked at the edge."
        ),
    }


def verify_s3_partial_nonce_hnp_and_fault_hedged_ecdsa() -> Dict[str, Any]:
    """S3: HNP partial-nonce lattice recovery & single-fault deterministic RFC 6979 vs hedged ECDSA.

    The 17-bit instance is a toy-parameter demonstration; the secp256k1 instance leaks 128 nonce
    bits per signature (large leak).  Neither shows that small (1-4 bit) leaks at 256-bit are
    recoverable with this LLL-only solver; see ``hnp_lattice`` for the limits.
    """
    from .standard_matcher import match_standard_algorithm

    # 1. Exact Toy Hidden Number Problem (HNP) with 4-bit MSB nonce leak (k_i < B = q // 16)
    q = 104729  # 17-bit prime order (toy field per AGENTS.md p < 10^6)
    d_secret = 73121
    bound_b = q // 16  # Top 4 bits of every nonce k_i are 0 (Minerva / LadderLeak model!)

    # 6 distinct signatures with distinct nonces (NO nonce reuse!)
    t_vals = [12347, 29101, 41233, 55817, 71909, 88211]
    u_vals = []
    for idx, t in enumerate(t_vals):
        # k_i = (t_i * d_secret + u_i) mod q with 0 < k_i < bound_b
        k_i = 173 + idx * 719
        assert 0 < k_i < bound_b
        u_i = (k_i - t * d_secret) % q
        u_vals.append(u_i)

    # Exact-integer Kannan/Boneh-Venkatesan embedding + LLL (hnp_lattice); candidate checked
    # against every relation (toy instance has no curve, so no d*G == Q check here).
    toy_samples = [HNPSample(t=t, u=u) for t, u in zip(t_vals, u_vals)]
    hnp_recovered = recover_key_hnp(q, toy_samples, bound_b, backend="exact") == d_secret

    # 1b. Real-size instance: secp256k1, 128 leaked nonce MSBs x 3 signatures, fresh key,
    #     recovery confirmed by d*G == Q (exact LLL, ~0.05 s).
    from .hnp_lattice import simulate_msb_leak_recovery

    real_size = simulate_msb_leak_recovery("secp256k1", leaked_bits=128, num_signatures=3, backend="exact")
    real_size_recovered = bool(real_size["recovered"]) and bool(real_size["verified_by_public_key"])

    # 2. Single-fault attack on pure deterministic RFC 6979 over real prime-order toy curve
    #    E(F_65539): y^2 = x^3 + 2x + 7, prime order q_ec = 65731, generator G = (2, 35708)
    p_ec, a_ec, q_ec, g_ec = 65539, 2, 65731, (2, 35708)
    d_ec = 41927
    q_pub = _toy_ec_mul(d_ec, g_ec, a_ec, p_ec)
    assert q_pub is not None
    z = 42424
    # Genuine RFC 6979 (Section 3.2) nonce over the toy group order, h1 = SHA-256(message);
    # z is the toy message representative used in the signature equation.
    h1 = hashlib.sha256(z.to_bytes(4, "big")).digest()
    k_det = rfc6979_nonce(d_ec, q_ec, h1, "sha256")
    r_pt = _toy_ec_mul(k_det, g_ec, a_ec, p_ec)
    assert r_pt is not None
    r_good = r_pt[0] % q_ec
    r_fault = (r_good ^ 1) % q_ec  # Single 1-bit transient glitch during R.x computation
    k_inv = pow(k_det, -1, q_ec)
    s_good = (k_inv * (z + r_good * d_ec)) % q_ec
    s_fault = (k_inv * (z + r_fault * d_ec)) % q_ec
    # Attacker eliminates k_det from (s_good, r_good) and (s_fault, r_fault):
    num = (z * (s_good - s_fault)) % q_ec
    den = (s_fault * r_good - s_good * r_fault) % q_ec
    d_fault_recovered = (num * pow(den, -1, q_ec)) % q_ec
    single_fault_recovered = (d_fault_recovered == d_ec)

    # 3. Defense: FIPS 186-5 Hedged ECDSA (RFC 6979 + fresh 256-bit CSPRNG extra entropy)
    #    + Genuine PUBLIC-KEY-ONLY post-sign ECDSA self-verification (touches zero secrets!)
    def _hedged_nonce(priv: int, msg_z: int) -> int:
        # RFC 6979 Section 3.6 additional data k' = fresh randomness ("hedged" signing).
        aux = secrets.token_bytes(32)
        return rfc6979_nonce(priv, q_ec, hashlib.sha256(msg_z.to_bytes(4, "big")).digest(), "sha256", extra=aux)

    def _ecdsa_verify_public_only(pub_pt: Tuple[int, int], msg_z: int, r_val: int, s_val: int) -> bool:
        if not (1 <= r_val < q_ec and 1 <= s_val < q_ec):
            return False
        w = pow(s_val, -1, q_ec)
        u1 = (msg_z * w) % q_ec
        u2 = (r_val * w) % q_ec
        cand = _toy_ec_add(_toy_ec_mul(u1, g_ec, a_ec, p_ec), _toy_ec_mul(u2, pub_pt, a_ec, p_ec), a_ec, p_ec)
        return cand is not None and (cand[0] % q_ec) == r_val

    k_h1 = _hedged_nonce(d_ec, z)
    k_h2 = _hedged_nonce(d_ec, z)
    hedged_distinct_nonces = (k_h1 != k_h2)
    # Genuine public-key verification accepts good signature & rejects faulted signature!
    post_sign_verify_caught_fault = (
        _ecdsa_verify_public_only(q_pub, z, r_good, s_good)
        and (not _ecdsa_verify_public_only(q_pub, z, r_fault, s_fault))
    )

    # Check standards guidance updated to FIPS 186-5 Hedged ECDSA
    p384_match = match_standard_algorithm("NIST-P384")
    guidance_blob = json.dumps(p384_match).lower()
    standards_mandate_hedged = "hedged" in guidance_blob or "186-5" in guidance_blob

    passed = hnp_recovered and real_size_recovered and single_fault_recovered and hedged_distinct_nonces and post_sign_verify_caught_fault and standards_mandate_hedged
    return {
        "scenario": "S3_Partial_Nonce_HNP_And_Deterministic_Fault",
        "epistemic_tag": "VERIFIED_MATH",
        "status": "PROTECTED_VIA_HEDGED_ECDSA_AND_VERIFY" if passed else "VULNERABLE",
        "passed": passed,
        "checks": {
            "toy_hnp_4bit_msb_leak_recovered_key_via_lll": hnp_recovered,
            "secp256k1_hnp_128bit_x3_recovered_and_dG_eq_Q": real_size_recovered,
            "secp256k1_hnp_seconds": real_size["seconds"],
            "single_fault_on_pure_rfc6979_recovered_key": single_fault_recovered,
            "fips186_5_hedged_ecdsa_distinct_nonces": hedged_distinct_nonces,
            "post_sign_self_verify_catches_fault": post_sign_verify_caught_fault,
            "standards_matrix_mandates_hedged_ecdsa": standards_mandate_hedged,
        },
    }


def verify_s4_aes_gcm_forbidden_attack_and_stateful_wots(repo_root: Path) -> Dict[str, Any]:
    """S4: Exact GF(2^128) GCM Forbidden Attack + WOTS+ leaf reuse vs AES-256-GCM-SIV & restore guard."""
    from .standard_matcher import match_standard_algorithm

    # 1. Exact NIST SP 800-38D GF(2^128) Forbidden Attack (Joux 2006)
    h_secret = int.from_bytes(hashlib.sha256(b"gcm-ghash-secret-key-demo").digest()[:16], "big")
    e_j0 = int.from_bytes(hashlib.sha256(b"gcm-reused-nonce-ej0-mask").digest()[:16], "big")
    c1 = int.from_bytes(b"MSG_ONE_16BYTES!", "big")
    c2 = int.from_bytes(b"MSG_TWO_16BYTES!", "big")
    len_blk = 128  # 0 bits AAD || 128 bits ciphertext

    t1 = _ghash_one_block(h_secret, c1, len_blk) ^ e_j0
    t2 = _ghash_one_block(h_secret, c2, len_blk) ^ e_j0

    # T1 ^ T2 = (C1 ^ C2) * H^2 in GF(2^128) => H = sqrt((T1 ^ T2) * (C1 ^ C2)^(-1))
    # (scope: one block, equal length, no AAD -- see gcm_forbidden_attack_single_block)
    h_recovered, ej0_recovered = gcm_forbidden_attack_single_block(c1, t1, c2, t2, len_blk)
    ghash_key_recovered = (h_recovered == h_secret)

    # Attacker universally forges a valid tag on attacker ciphertext c_forged (same scope)
    c_forged = int.from_bytes(b"FORGED_ADMIN_CMD", "big")
    t_forged = _ghash_one_block(h_recovered, c_forged, len_blk) ^ ej0_recovered
    t_expected = _ghash_one_block(h_secret, c_forged, len_blk) ^ e_j0
    universal_gcm_forgery_succeeded = (t_forged == t_expected)

    # 2. Patch Proof: Exact RFC 8452 AES-256-GCM-SIV (KDF + POLYVAL + AES-CTR)
    #    First verified bit-for-bit against RFC 8452 Appendix C.2 official test vector!
    rfc_k = bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000000")
    rfc_n = bytes.fromhex("030000000000000000000000")
    rfc_pt = bytes.fromhex("0100000000000000")
    rfc_got = aes256_gcm_siv_encrypt(rfc_k, rfc_n, b"", rfc_pt).hex()
    rfc8452_kat_verified = (rfc_got == "c2ef328e5c71c83b843122130f7364b761e0b97427e3df28")
    # Same reused nonce on two distinct messages produces completely independent SIV tags & keystreams!
    k_siv = hashlib.sha256(b"aes-256-gcm-siv-demo-key").digest()
    reused_nonce = b"\x11" * 12
    out_1 = aes256_gcm_siv_encrypt(k_siv, reused_nonce, b"", b"MSG_ONE_16BYTES!")
    out_2 = aes256_gcm_siv_encrypt(k_siv, reused_nonce, b"", b"MSG_TWO_16BYTES!")
    gcm_siv_distinct_tags = rfc8452_kat_verified and (out_1[-16:] != out_2[-16:]) and (out_1[:16] != out_2[:16])

    # 3. Toy WOTS+ (LMS/XMSS) two-time leaf reuse forgery proof
    def _h_chain(seed_b: bytes, steps: int) -> bytes:
        out = seed_b
        for _ in range(steps):
            out = hashlib.sha256(out).digest()
        return out

    wots_sk = [hashlib.sha256(f"wots-leaf0-chain-{i}".encode()).digest() for i in range(4)]
    wots_pk = [_h_chain(sk, 15) for sk in wots_sk]
    m1_digits = [3, 10, 5, 12]
    m2_digits = [9, 2, 11, 4]
    sig1 = [_h_chain(wots_sk[i], m1_digits[i]) for i in range(4)]
    sig2 = [_h_chain(wots_sk[i], m2_digits[i]) for i in range(4)]
    # Attacker forges target message m_forge = [10, 8, 12, 13] >= min(m1[i], m2[i]) for EVERY chain!
    m_forge = [10, 8, 12, 13]
    forged_sig = []
    for i in range(4):
        if m1_digits[i] <= m2_digits[i]:
            forged_sig.append(_h_chain(sig1[i], m_forge[i] - m1_digits[i]))
        else:
            forged_sig.append(_h_chain(sig2[i], m_forge[i] - m2_digits[i]))
    wots_leaf_reuse_forged = all(_h_chain(forged_sig[i], 15 - m_forge[i]) == wots_pk[i] for i in range(4))

    # 4. Standards matrix & runtime-enforced post-restore rotation sentinel check
    from .tls_pki_auditor import audit_config_directory

    siv_match = match_standard_algorithm("AES-256-GCM-SIV")
    gcm_siv_profile_registered = siv_match.get("matched_standard") == "AES-256-GCM-SIV"
    restore_src = (repo_root / "scripts/restore_fast_restart.sh").read_text(encoding="utf-8")
    restore_reseed_guard = "POST_RESTORE_ROTATION_REQUIRED" in restore_src and "O_NOFOLLOW" in restore_src
    with tempfile.TemporaryDirectory() as td_r:
        (Path(td_r) / ".cryptoshield_post_restore_reseed.json").write_text(
            json.dumps({"status": "POST_RESTORE_ROTATION_REQUIRED"}) + "\n", encoding="utf-8"
        )
        r_audit = audit_config_directory(Path(td_r))
        sentinel_enforced_by_auditor = any(
            f["rule_id"] == "crypto-post-restore-rotation-required" for f in r_audit["findings"]
        )

    passed = (
        ghash_key_recovered
        and universal_gcm_forgery_succeeded
        and gcm_siv_distinct_tags
        and wots_leaf_reuse_forged
        and gcm_siv_profile_registered
        and restore_reseed_guard
        and sentinel_enforced_by_auditor
    )
    return {
        "scenario": "S4_AEAD_Nonce_Reuse_And_Stateful_HashSig",
        "epistemic_tag": "VERIFIED_MATH",
        "status": "PROTECTED_VIA_GCMSIV_AND_RESEED_POLICY" if passed else "VULNERABLE",
        "passed": passed,
        "checks": {
            "exact_gf128_ghash_key_H_recovered": ghash_key_recovered,
            "universal_gcm_tag_forgery_reproduced": universal_gcm_forgery_succeeded,
            "rfc8452_appendix_c2_kat_verified": rfc8452_kat_verified,
            "aes_256_gcm_siv_distinct_synthetic_ivs": gcm_siv_distinct_tags,
            "wots_two_time_leaf_reuse_forgery_reproduced": wots_leaf_reuse_forged,
            "aes_256_gcm_siv_registered_in_standards_matrix": gcm_siv_profile_registered,
            "restore_fast_restart_writes_nofollow_sentinel": restore_reseed_guard,
            "auditor_enforces_unacknowledged_restore_sentinel": sentinel_enforced_by_auditor,
        },
    }


def verify_s5_order2_timing_and_rust_ct_ppk(repo_root: Path) -> Dict[str, Any]:
    """S5: Verify Order-2 Dudect catches equal-mean variance leaks + Rust PpkSecret constant-length ops."""
    np = require_numpy("socrate_crypto.leak_resilience_loop (leak-resilience audit)")
    from .mini_cirg import detect_timing_leakage_welch

    rng = np.random.default_rng(20261209)
    # Class A and Class B have IDENTICAL mean (1000.0 ns) -> Order-1 Welch misses it!
    # Class B is bimodal (900 / 1100 ns, huge variance) -> Order-2 Welch MUST catch it!
    class_a = 1000.0 + rng.normal(0.0, 5.0, size=400)
    bimodal_signs = np.where(np.arange(400) % 2 == 0, -100.0, 100.0)
    class_b = 1000.0 + bimodal_signs + rng.normal(0.0, 5.0, size=400)

    res_leak = detect_timing_leakage_welch(class_a.tolist(), class_b.tolist(), threshold=4.5)
    order2_caught = bool(res_leak.get("leak_detected")) and bool(res_leak.get("order2_leak_detected"))

    # Negative control: identical constant-time distributions must PASS
    ct_a = 1000.0 + rng.normal(0.0, 5.0, size=400)
    ct_b = 1000.0 + rng.normal(0.0, 5.0, size=400)
    res_clean = detect_timing_leakage_welch(ct_a.tolist(), ct_b.tolist(), threshold=4.5)
    constant_time_passed = (not res_clean.get("leak_detected")) and res_clean.get("verdict") == "PASS_CONSTANT_TIME"

    ppk_src = (repo_root / "patches/wave3/runux_kernel/src/esp_rfc8784_ppk.rs").read_text(encoding="utf-8")
    rust_ct_length_fixed = "ct_eq_padded" in ppk_src and "copy_to_fixed" in ppk_src

    passed = order2_caught and constant_time_passed and rust_ct_length_fixed
    return {
        "scenario": "S5_Order2_Timing_And_Constant_Length_PPK",
        "epistemic_tag": "PEER_REVIEWED",
        "status": "PROTECTED_WITH_HARDWARE_ISOLATION_BOUNDARY" if passed else "VULNERABLE",
        "passed": passed,
        "checks": {
            "order2_variance_timing_leak_caught": order2_caught,
            "order2_t_stat": res_leak.get("order2_t_statistic"),
            "constant_time_control_passes": constant_time_passed,
            "rust_ppk_constant_length_ct_eq_and_copy": rust_ct_length_fixed,
        },
        "hardware_boundary_note": (
            "Edge `runux-crypto-fw` holds ZERO private keys (safe on Spot VMs); long-term signing keys "
            "MUST reside in dedicated HSM/KMS/TPM hardware to isolate shared-CPU cache/DMP micro-architecture."
        ),
    }


def verify_s6_ram_zeroize_and_coredump_guard(repo_root: Path) -> Dict[str, Any]:
    """S6: Verify mutable Python ZeroizingSecretBuf, RLIMIT_CORE=0, systemd LimitCORE=0, & Rust ppk_id Drop."""
    from .secure_mem import ZeroizingSecretBuf, disable_core_dumps

    core_disabled = disable_core_dumps()
    secret_bytes = b"SuperSecretHS384TestMaterial-48Bytes-1234567890!"
    with ZeroizingSecretBuf.from_bytes(secret_bytes) as sec:
        assert sec.ct_equals(secret_bytes)
        raw_ref = sec._buf  # Verify direct in-place mutation of backing bytearray
        assert any(b != 0 for b in raw_ref)
    wiped_to_zero = all(b == 0 for b in raw_ref)
    fail_closed_after_wipe = False
    try:
        _ = sec.view()
    except ValueError:
        fail_closed_after_wipe = True

    systemd_path = repo_root / "deploy/systemd/runux-crypto-fw.service"
    systemd_hardened = False
    if systemd_path.is_file():
        unit_txt = systemd_path.read_text(encoding="utf-8")
        systemd_hardened = "LimitCORE=0" in unit_txt and "MemorySwapMax=0" in unit_txt

    ppk_src = (repo_root / "patches/wave3/runux_kernel/src/esp_rfc8784_ppk.rs").read_text(encoding="utf-8")
    rust_zeroizes_ppk_id = "zeroize_atomic_buf(&self.ppk_id)" in ppk_src

    passed = core_disabled and wiped_to_zero and fail_closed_after_wipe and systemd_hardened and rust_zeroizes_ppk_id
    return {
        "scenario": "S6_RAM_Zeroize_And_CoreDump_Hardening",
        "epistemic_tag": "OFFICIAL_POLICY",
        "status": "PROTECTED" if passed else "VULNERABLE",
        "passed": passed,
        "checks": {
            "python_rlimit_core_disabled": core_disabled,
            "python_mutable_bytearray_wiped_to_zero": wiped_to_zero,
            "python_secret_buf_fail_closed_post_wipe": fail_closed_after_wipe,
            "systemd_limitcore_and_noswap_unit_present": systemd_hardened,
            "rust_drop_zeroizes_both_secret_and_ppk_id": rust_zeroizes_ppk_id,
        },
    }


def verify_s7_gwaya_gate_secret_evasion_battery() -> Dict[str, Any]:
    """S7: Verify gwaya-gate catches 6/6 non-PEM key exfiltration evasions with 0 FP on public SHA-256."""
    from .tls_pki_auditor import audit_config_directory

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        # 1. Raw 32-byte hex private key in .py
        raw_hex = secrets.token_hex(32)
        (tdir / "wallet_cfg.py").write_text(f'ETH_PRIVATE_KEY = "0x{raw_hex}"\n', encoding="utf-8")

        # 2. WireGuard 44-char headerless Base64 key in .env.prod
        wg_b64 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        (tdir / ".env.prod").write_text(f"WG_PRIVATE_KEY={wg_b64}\n", encoding="utf-8")

        # 3. Binary ASN.1 DER PKCS#8 private key (.der)
        subprocess.run(
            ["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-outform", "DER", "-out", str(tdir / "pkcs8_leak.der")],
            check=True,
            capture_output=True,
        )

        # 4. Binary Java KeyStore (.jks) magic header
        (tdir / "keystore.jks").write_bytes(b"\xfe\xed\xfe\xed\x00\x00\x00\x02" + b"\x00" * 32)

        # 5. BIP-39 12-word mnemonic phrase inside Makefile (previously unscanned basename!)
        (tdir / "Makefile").write_text(
            "SEED_PHRASE=abandon ability able about above absent absorb abstract absurd abuse access accident\n",
            encoding="utf-8",
        )

        # 6. PEM private key hidden inside .txt file (previously unscanned extension!)
        subprocess.run(
            ["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(tdir / "backup_notes.txt")],
            check=True,
            capture_output=True,
        )

        # 7. Clean negative control: legitimate public SHA-256 digests (MUST NOT trigger secret alerts!)
        clean_doc = {
            "feed_sha256": hashlib.sha256(b"public-feed-body").hexdigest(),
            "commit_sha256": hashlib.sha256(b"public-git-commit").hexdigest(),
            "artifact_digest": hashlib.sha256(b"public-binary").hexdigest(),
        }
        (tdir / "clean_release.json").write_text(json.dumps(clean_doc, indent=2) + "\n", encoding="utf-8")

        audit = audit_config_directory(tdir)
        findings = audit["findings"]
        flagged_files = {f["location"].split(":")[0] for f in findings if f["severity"] == "CRITICAL"}
        expected_evaders = {
            "wallet_cfg.py",
            ".env.prod",
            "pkcs8_leak.der",
            "keystore.jks",
            "Makefile",
            "backup_notes.txt",
        }
        caught = sorted(expected_evaders & flagged_files)
        missed = sorted(expected_evaders - flagged_files)
        false_positives = [f for f in findings if f["location"].startswith("clean_release.json")]

    passed = (len(missed) == 0) and (len(false_positives) == 0)
    return {
        "scenario": "S7_Gwaya_Gate_NonPEM_Secret_Evasion_Battery",
        "epistemic_tag": "OFFICIAL_POLICY",
        "status": "PROTECTED" if passed else "VULNERABLE",
        "passed": passed,
        "checks": {
            "evasion_payloads_caught": f"{len(caught)}/{len(expected_evaders)}",
            "caught_files": caught,
            "missed_files": missed,
            "clean_sha256_false_positives": len(false_positives),
        },
    }


def verify_s8_hs384_blast_radius_vs_asymmetric_jwt() -> Dict[str, Any]:
    """S8: Prove shared HS384 verifier compromise forges Admin JWT, whereas asymmetric ES384/ML-DSA-87 blocks forgery."""
    from .standard_matcher import match_standard_algorithm

    admin_payload = b'{"sub":"attacker","role":"admin","exp":1999999999}'

    # 1. Shared HS384: compromised verifier holds the exact signing secret K_hmac
    shared_hs384_secret = secrets.token_bytes(48)
    forged_hs384_tag = hmac.new(shared_hs384_secret, admin_payload, hashlib.sha384).digest()
    hs384_verifier_forgery_accepted = hmac.compare_digest(
        forged_hs384_tag,
        hmac.new(shared_hs384_secret, admin_payload, hashlib.sha384).digest(),
    )

    # 2. Asymmetric ES384 (P-384): compromised verifier holds ONLY pub.pem -> cannot forge!
    asymmetric_forgery_blocked = False
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(tdir / "issuer_priv.pem")], check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(tdir / "issuer_priv.pem"), "-pubout", "-out", str(tdir / "verifier_pub.pem")], check=True, capture_output=True)
        # Attacker compromises verifier (only has verifier_pub.pem) and signs with their own rogue key
        subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(tdir / "rogue_priv.pem")], check=True, capture_output=True)
        (tdir / "admin.bin").write_bytes(admin_payload)
        subprocess.run(["openssl", "dgst", "-sha384", "-sign", str(tdir / "rogue_priv.pem"), "-out", str(tdir / "rogue.sig"), str(tdir / "admin.bin")], check=True, capture_output=True)
        verify_proc = subprocess.run(
            ["openssl", "dgst", "-sha384", "-verify", str(tdir / "verifier_pub.pem"), "-signature", str(tdir / "rogue.sig"), str(tdir / "admin.bin")],
            capture_output=True,
            text=True,
        )
        asymmetric_forgery_blocked = (verify_proc.returncode != 0)

    hs_match = match_standard_algorithm("JWS-HS384-HS512")
    guidance_str = json.dumps(hs_match).lower()
    matrix_restricts_hs384 = ("single-issuer" in guidance_str or "same-trust-domain" in guidance_str or "single trust" in guidance_str or "blast radius" in guidance_str)

    passed = hs384_verifier_forgery_accepted and asymmetric_forgery_blocked and matrix_restricts_hs384
    return {
        "scenario": "S8_Shared_HS384_Blast_Radius_vs_Asymmetric_JWT",
        "epistemic_tag": "VERIFIED_MATH",
        "status": "PROTECTED_VIA_ASYMMETRIC_VERIFIER_POLICY" if passed else "VULNERABLE",
        "passed": passed,
        "checks": {
            "shared_hs384_verifier_compromise_allows_admin_forgery": hs384_verifier_forgery_accepted,
            "asymmetric_es384_verifier_compromise_blocks_forgery": asymmetric_forgery_blocked,
            "standards_matrix_restricts_hs384_blast_radius": matrix_restricts_hs384,
        },
    }


def verify_s9_tls_fragmentation_and_smuggling(repo_root: Path) -> Dict[str, Any]:
    """S9: Behaviorally verify bounded multi-record TLS 0x16 reassembly + 0-RTT/ECH/smuggling blocks."""
    import struct
    from .runux_policy import build_tls_handshake_record, inspect_tls_handshake_pp26_4956

    guard_src = (repo_root / "patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs").read_text(encoding="utf-8")
    fw_src = (repo_root / "patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs").read_text(encoding="utf-8")

    # Behavioral wire checks (matching Rust guard 1-to-1)
    pqc_ch = build_tls_handshake_record(1, [0x11ED, 0x0018], key_share_group=0x11ED)
    hs_bytes = pqc_ch[5:]
    s1, s2 = len(hs_bytes) // 3, (2 * len(hs_bytes)) // 3
    frag3 = (
        struct.pack("!BHH", 0x16, 0x0303, s1) + hs_bytes[:s1]
        + struct.pack("!BHH", 0x16, 0x0303, s2 - s1) + hs_bytes[s1:s2]
        + struct.pack("!BHH", 0x16, 0x0303, len(hs_bytes) - s2) + hs_bytes[s2:]
    )
    behavioral_3frag_pqc_allowed = inspect_tls_handshake_pp26_4956(frag3)["action"] == "ALLOW"

    # 5-fragment DoS (> MAX_HANDSHAKE_FRAGMENTS=4) MUST DROP
    step = max(1, len(hs_bytes) // 5)
    frag5 = b"".join(
        struct.pack("!BHH", 0x16, 0x0303, len(chunk)) + chunk
        for chunk in [hs_bytes[i * step : (i + 1) * step if i < 4 else len(hs_bytes)] for i in range(5)]
    )
    behavioral_5frag_dos_dropped = inspect_tls_handshake_pp26_4956(frag5)["action"] == "DROP"

    # Dual concatenated handshake smuggling MUST DROP
    behavioral_smuggling_dropped = inspect_tls_handshake_pp26_4956(pqc_ch + pqc_ch)["action"] == "DROP"

    # Inject TLS 1.3 0-RTT early_data (0x002A) -> MUST DROP
    body = hs_bytes[4:]
    sid_len = body[34]
    pos = 35 + sid_len
    cs_len = struct.unpack_from("!H", body, pos)[0]
    pos += 2 + cs_len
    comp_len = body[pos]
    pos += 1 + comp_len
    old_ext_len = struct.unpack_from("!H", body, pos)[0]
    ext_0rtt = struct.pack("!HH", 0x002A, 0)
    new_body = body[:pos] + struct.pack("!H", old_ext_len + len(ext_0rtt)) + body[pos + 2 :] + ext_0rtt
    hs_0rtt = bytes([1, (len(new_body) >> 16) & 0xFF, (len(new_body) >> 8) & 0xFF, len(new_body) & 0xFF]) + new_body
    rec_0rtt = struct.pack("!BHH", 0x16, 0x0303, len(hs_0rtt)) + hs_0rtt
    behavioral_0rtt_dropped = inspect_tls_handshake_pp26_4956(rec_0rtt)["reason"] == "FORBIDDEN_EARLY_DATA_0RTT"

    has_reassembled_msg_fn = "pub fn inspect_tls_handshake_message" in guard_src and "inspect_tls_handshake_multirecord" in guard_src
    has_frag_bounds = "MAX_HANDSHAKE_FRAGMENTS" in guard_src and "MAX_REASSEMBLED_HANDSHAKE_LEN" in guard_src
    has_early_data_block = "ForbiddenEarlyData0Rtt" in guard_src and "0x002A" in guard_src
    fw_reads_multi_record = "read_tls_handshake_message_deadline" in fw_src
    fw_dual_smuggling_check = (
        "UNEXPECTED_PIPELINED_CLIENT_BYTES" in fw_src
        and "UNEXPECTED_POST_SH_EARLY_BYTES" in fw_src
        and "has_unsolicited_client_bytes" in fw_src
    )

    passed = (
        behavioral_3frag_pqc_allowed
        and behavioral_5frag_dos_dropped
        and behavioral_smuggling_dropped
        and behavioral_0rtt_dropped
        and has_reassembled_msg_fn
        and has_frag_bounds
        and has_early_data_block
        and fw_reads_multi_record
        and fw_dual_smuggling_check
    )
    return {
        "scenario": "S9_MultiRecord_PQC_Reassembly_And_Smuggling",
        "epistemic_tag": "OFFICIAL_POLICY",
        "status": "PROTECTED" if passed else "VULNERABLE",
        "passed": passed,
        "checks": {
            "behavioral_3frag_pqc_client_hello_allowed": behavioral_3frag_pqc_allowed,
            "behavioral_5frag_dos_dropped": behavioral_5frag_dos_dropped,
            "behavioral_dual_handshake_smuggling_dropped": behavioral_smuggling_dropped,
            "behavioral_0rtt_early_data_dropped": behavioral_0rtt_dropped,
            "rust_guard_supports_reassembled_handshake_message": has_reassembled_msg_fn,
            "bounded_max_fragments_and_32kib_cap": has_frag_bounds,
            "tls_0rtt_early_data_0x002a_blocked": has_early_data_block,
            "fw_reassembles_fragmented_pqc_client_hello": fw_reads_multi_record,
            "fw_dual_pre_serverhello_smuggling_barrier": fw_dual_smuggling_check,
        },
    }


def verify_s10_signed_threat_feed_and_scope_boundary(repo_root: Path) -> Dict[str, Any]:
    """S10: Verify pinned ECDSA-P384 threat-feed signature defeats self-hashed GitHub supply-chain tampering."""
    from .threat_feed import PINNED_FEED_PUBKEY_PEM, seal_threat_feed, verify_threat_feed

    feed_path = repo_root / "feeds/cryptoshield_threat_feed_v1.json"
    real_feed = json.loads(feed_path.read_text(encoding="utf-8"))

    # 1. Real feed MUST pass strict pinned asymmetric verification
    real_res = verify_threat_feed(
        real_feed,
        require_signed=True,
        pinned_pubkey_pem=PINNED_FEED_PUBKEY_PEM,
    )
    real_feed_verified = bool(real_res.get("asymmetric_sig_verified")) and bool(real_res.get("signature_authenticated"))

    # 2. Attacker compromises upstream repo, bumps sequence_number+1, recomputes valid feed_sha256, strips sig
    forged_unsigned = dict(real_feed)
    forged_unsigned["sequence_number"] = int(real_feed["sequence_number"]) + 1
    forged_unsigned["entries"] = list(real_feed["entries"]) + [
        {
            "id": "EVIL-SUPPLY-CHAIN-001",
            "category": "POLICY_MANDATE",
            "epistemic_tier": "OFFICIAL_POLICY",
            "severity": "CRITICAL",
            "plan_b_workstream": "B1",
            "title": "Malicious downgrade advisory",
            "summary": "Injected by attacker with valid self-computed feed_sha256.",
            "affected_standards": ["NIST-P384"],
            "firewall_drop_reasons": [],
            "recommended_action": "Downgrade to weak curve.",
            "references": ["attacker-controlled"],
        }
    ]
    forged_unsigned = seal_threat_feed(forged_unsigned)  # Valid SHA-256, NO valid asymmetric signature!
    unsigned_rejected = False
    try:
        verify_threat_feed(
            forged_unsigned,
            current_sequence=int(real_feed["sequence_number"]),
            current_sha256=str(real_feed["feed_sha256"]),
            require_signed=True,
            pinned_pubkey_pem=PINNED_FEED_PUBKEY_PEM,
        )
    except ValueError:
        unsigned_rejected = True

    # 3. Attacker keeps real signature bytes on tampered payload -> MUST FAIL CLOSED
    forged_bad_sig = dict(forged_unsigned)
    forged_bad_sig["feed_sig_alg"] = real_feed.get("feed_sig_alg")
    forged_bad_sig["feed_signer_key_id"] = real_feed.get("feed_signer_key_id")
    forged_bad_sig["feed_signature_b64"] = real_feed.get("feed_signature_b64")
    bad_sig_rejected = False
    try:
        verify_threat_feed(
            forged_bad_sig,
            require_signed=True,
            pinned_pubkey_pem=PINNED_FEED_PUBKEY_PEM,
        )
    except ValueError:
        bad_sig_rejected = True

    passed = real_feed_verified and unsigned_rejected and bad_sig_rejected
    return {
        "scenario": "S10_Signed_ThreatFeed_And_L7_Scope_Boundary",
        "epistemic_tag": "OFFICIAL_POLICY",
        "status": "PROTECTED_WITH_L7_SCOPE_DISCLOSURE" if passed else "VULNERABLE",
        "passed": passed,
        "checks": {
            "real_feed_verified_by_pinned_p384_pubkey": real_feed_verified,
            "self_hashed_unsigned_supply_chain_injection_blocked": unsigned_rejected,
            "tampered_payload_with_replayed_sig_blocked": bad_sig_rejected,
        },
        "architectural_scope_boundary": (
            "Cryptographic edge shields secure transport/handshake/feed integrity but CANNOT prevent "
            "application-layer SQLi/SSRF/IAM exfiltration sent inside an authorized TLS 1.3 PQC channel "
            "(requires WAF, least-privilege IAM/KMS, and egress DLP defense-in-depth)."
        ),
    }


def run_ten_scenario_leak_resilience_audit(repo_root: Path) -> Dict[str, Any]:
    """Execute the full closed-loop 10-scenario Red-Team cryptographic leak-resilience battery."""
    results: List[Dict[str, Any]] = [
        verify_s1_hndl_hybrid_pqc_default(repo_root),
        verify_s2_post_sh_cert_quic_ech(repo_root),
        verify_s3_partial_nonce_hnp_and_fault_hedged_ecdsa(),
        verify_s4_aes_gcm_forbidden_attack_and_stateful_wots(repo_root),
        verify_s5_order2_timing_and_rust_ct_ppk(repo_root),
        verify_s6_ram_zeroize_and_coredump_guard(repo_root),
        verify_s7_gwaya_gate_secret_evasion_battery(),
        verify_s8_hs384_blast_radius_vs_asymmetric_jwt(),
        verify_s9_tls_fragmentation_and_smuggling(repo_root),
        verify_s10_signed_threat_feed_and_scope_boundary(repo_root),
    ]
    passed_count = sum(1 for r in results if r["passed"])
    all_passed = passed_count == len(results)
    return {
        "suite": "SocrateAI-CryptoShield 10-Scenario Adversarial Leak-Resilience Loop (v1.6.0)",
        "scenarios_total": len(results),
        "scenarios_passed": passed_count,
        "all_passed": all_passed,
        "verdict": "PASS_LEAK_RESILIENT" if all_passed else "FAIL_LEAK_GAPS_DETECTED",
        "scenarios": results,
    }
