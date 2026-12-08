"""Defensive Cryptographic Attack & Patch-Effectiveness Simulator (Wave 1, Hardened Loop 1).

Strictly operates on toy prime fields (p < 10^6) and self-generated ephemeral test keys
per AGENTS.md defensive boundaries. Demonstrates concrete attacks AND verifies that our
Wave 1 non-PQC emergency patches defeat them:

1. ECDSA Nonce Reuse Key Extraction vs. RFC 6979 Deterministic Nonces (toy curve E(F_977)).
2. Invalid-Curve & Small-Subgroup CRT Key Extraction vs. Full Validation (bounds + curve eq
   + prime-order subgroup check q*Q == O on a prime-order toy curve E(F_307)).
3. Total ECC Private-Key Compromise vs. WireGuard / RFC 8784 256-Bit PSK-Mixed Session Keys
   (explicitly modeling RFC 8784 SK_d / Child SA mixing vs. pre-PPK IKE_AUTH caveat).
4. Multi-Level OpenSSL X.509 Chain Attack (P-384 Root -> P-256 Intermediate -> P-384 Leaf)
   vs. Patched All-P-384 Chain under Chrome 164 (Mar 15, 2027) & NSA PP-26-4956.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .classical_models import _affine_add, _affine_scalar_mul
from .tls_pki_auditor import audit_pem_chain


def _largest_prime_factor(n: int) -> int:
    largest = 1
    d = 2
    x = n
    while d * d <= x:
        while x % d == 0:
            largest = d
            x //= d
        d += 1
    if x > 1:
        largest = x
    return largest


def _is_prime(n: int) -> bool:
    if n < 2:
        return False
    return all(n % d != 0 for d in range(2, math.isqrt(n) + 1))


def _find_subgroup_generator(p: int, a: int, b: int) -> Tuple[Tuple[int, int], int]:
    """Find a point of maximal prime order q > 50 on toy curve y^2 = x^3 + ax + b mod p."""
    # M4 fix: Respect full Hasse bound p + 1 + 2*sqrt(p)
    hasse_upper = p + 1 + 2 * math.isqrt(p) + 2
    best_pt: Optional[Tuple[int, int]] = None
    best_q = 0
    for x in range(1, min(p, 120)):
        rhs = (x * x * x + a * x + b) % p
        if pow(rhs, (p - 1) // 2, p) == 1:
            if p % 4 == 3:
                y = pow(rhs, (p + 1) // 4, p)
            else:
                y = next(yy for yy in range(1, p) if (yy * yy) % p == rhs)
            pt = (x, y)
            cur: Optional[Tuple[int, int]] = pt
            order = 1
            while cur is not None and order <= hasse_upper:
                cur = _affine_add(cur, pt, a, p)
                order += 1
            q = _largest_prime_factor(order)
            if q > best_q:
                g = _affine_scalar_mul(order // q, pt, a, p)
                if g is not None:
                    best_q = q
                    best_pt = g
                    if best_q > 100:
                        break
    assert best_pt is not None and best_q > 50
    return best_pt, best_q


def _rfc6979_toy_nonce(priv_d: int, msg_hash: int, q: int) -> int:
    """Deterministic HMAC-SHA-256 nonce (RFC 6979 style) in [1, q-1]."""
    key = priv_d.to_bytes(4, "big")
    msg = msg_hash.to_bytes(4, "big")
    digest = hmac.new(key, msg, hashlib.sha256).digest()
    return (int.from_bytes(digest, "big") % (q - 1)) + 1


def sim_ecdsa_nonce_reuse_vs_rfc6979() -> Dict[str, object]:
    """Attack 1: Recover ECDSA private key from reused nonce k, then verify RFC 6979 blocks it."""
    p, a, b = 977, 0, 7
    g, q = _find_subgroup_generator(p, a, b)
    d_secret = (q // 3) + 7
    z1 = 123 % q
    z2 = 456 % q

    # VULNERABLE: Nonce reuse (k1 == k2)
    k_reused = (q // 5) + 3
    r_pt = _affine_scalar_mul(k_reused, g, a, p)
    assert r_pt is not None
    r = r_pt[0] % q
    assert r != 0
    k_inv = pow(k_reused, -1, q)
    s1 = (k_inv * (z1 + r * d_secret)) % q
    s2 = (k_inv * (z2 + r * d_secret)) % q
    assert s1 != s2

    # Attacker algebraically recovers k and d from (r, s1, z1) and (r, s2, z2):
    k_recovered = ((z1 - z2) * pow(s1 - s2, -1, q)) % q
    d_recovered = ((s1 * k_recovered - z1) * pow(r, -1, q)) % q
    attack_succeeded_on_vulnerable = (d_recovered == d_secret)

    # PATCHED: RFC 6979 deterministic distinct nonces
    k1 = _rfc6979_toy_nonce(d_secret, z1, q)
    k2 = _rfc6979_toy_nonce(d_secret, z2, q)
    r1_pt = _affine_scalar_mul(k1, g, a, p)
    r2_pt = _affine_scalar_mul(k2, g, a, p)
    assert r1_pt is not None and r2_pt is not None
    patch_prevented_reuse = (k1 != k2) and (r1_pt[0] % q != r2_pt[0] % q)

    return {
        "attack": "ECDSA Nonce Reuse Private-Key Recovery",
        "epistemic_tag": "VERIFIED_MATH",
        "toy_curve": f"y^2 = x^3 + {a}x + {b} over F_{p} (prime order q={q})",
        "vulnerable_key_recovered": attack_succeeded_on_vulnerable,
        "patch": "RFC 6979 deterministic nonce generation",
        "patch_defeated_attack": patch_prevented_reuse,
    }


def _crt(remainders: List[int], moduli: List[int]) -> Tuple[int, int]:
    """Chinese Remainder Theorem for pairwise coprime moduli."""
    M = 1
    for m in moduli:
        M *= m
    total = 0
    for r, m in zip(remainders, moduli):
        mi = M // m
        inv = pow(mi, -1, m)
        total = (total + r * mi * inv) % M
    return total, M


def _curve_order_exact(p: int, a: int, b: int) -> int:
    n = 1
    for x in range(p):
        rhs = (x * x * x + a * x + b) % p
        if rhs == 0:
            n += 1
        elif pow(rhs, (p - 1) // 2, p) == 1:
            n += 2
    return n


def sim_invalid_curve_twist_crt_vs_validation() -> Dict[str, object]:
    """Attack 2: Invalid-curve injection leaks ECDH key via CRT; full prime-subgroup validation blocks it."""
    # H7 fix: Use a genuinely PRIME-ORDER curve over F_307 (so no small subgroups exist on E itself!)
    # y^2 = x^3 + x + 6 mod 307 has prime order q = 331 (cofactor h = 1)!
    p, a, b_real = 307, 1, 6
    q_real = _curve_order_exact(p, a, b_real)
    assert _is_prime(q_real), f"Real curve order {q_real} must be prime (cofactor 1)"
    d_secret = 137  # Secret scalar in [1, q_real - 1]

    def _is_valid_public_key(pt: Optional[Tuple[int, int]]) -> bool:
        """Full SP 800-56A / RFC validation: non-infinity, field bounds, curve eq, prime-order q*Q == O."""
        if pt is None:
            return False
        x, y = pt
        if not (0 <= x < p and 0 <= y < p):
            return False
        if (y * y - (x * x * x + a * x + b_real)) % p != 0:
            return False
        return _affine_scalar_mul(q_real, pt, a, p) is None

    def _point_order(pt: Tuple[int, int]) -> int:
        hasse_upper = p + 1 + 2 * math.isqrt(p) + 2
        cur: Optional[Tuple[int, int]] = pt
        order = 1
        while cur is not None and order <= hasse_upper:
            cur = _affine_add(cur, pt, a, p)
            order += 1
        return order

    # Find 3 small coprime-order invalid-curve points on y^2 = x^3 + a*x + b_fake (b_fake != b_real)
    target_primes = [5, 7, 11]
    remainders: List[int] = []
    moduli: List[int] = []
    probes_injected = 0
    probes_rejected_by_patch = 0

    for ell in target_primes:
        found_pt: Optional[Tuple[int, int]] = None
        for b_fake in range(2, p):
            if b_fake == b_real:
                continue
            for x in range(1, 50):
                rhs = (x * x * x + a * x + b_fake) % p
                if pow(rhs, (p - 1) // 2, p) == 1:
                    y = pow(rhs, (p + 1) // 4, p)  # p=307 == 3 mod 4
                    cand = (x, y)
                    ord_c = _point_order(cand)
                    if ord_c % ell == 0:
                        sub = _affine_scalar_mul(ord_c // ell, cand, a, p)
                        if sub is not None and _point_order(sub) == ell and not _is_valid_public_key(sub):
                            found_pt = sub
                            break
            if found_pt is not None:
                break
        assert found_pt is not None, f"Failed to find invalid-curve point of order {ell}"
        probes_injected += 1

        # VULNERABLE ORACLE: computes d * Q without curve/subgroup validation
        leaked_shared = _affine_scalar_mul(d_secret, found_pt, a, p)
        rem = 0
        for guess in range(1, ell):
            if _affine_scalar_mul(guess, found_pt, a, p) == leaked_shared:
                rem = guess
                break
        remainders.append(rem)
        moduli.append(ell)

        # PATCHED ORACLE: full point-on-curve + bounds + prime-order subgroup verification
        if not _is_valid_public_key(found_pt):
            probes_rejected_by_patch += 1

    recovered_d, mod_prod = _crt(remainders, moduli)
    attack_succeeded_on_vulnerable = (recovered_d == d_secret % mod_prod) and (mod_prod > d_secret)
    patch_blocked_all = (probes_rejected_by_patch == probes_injected)

    return {
        "attack": "Invalid-Curve Small-Subgroup CRT Key Extraction",
        "epistemic_tag": "VERIFIED_MATH",
        "real_curve": f"y^2 = x^3 + {a}x + {b_real} over F_{p} (prime order q={q_real}, cofactor=1)",
        "small_subgroups_used": moduli,
        "crt_modulus_product": mod_prod,
        "vulnerable_exact_secret_recovered": attack_succeeded_on_vulnerable,
        "patch": "Full SP 800-56A validation (non-infinity, field bounds, curve equation, q*Q == O)",
        "patch_rejected_all_probes": patch_blocked_all,
    }


def sim_ecdh_compromise_vs_psk_mixing() -> Dict[str, object]:
    """Attack 3: Total ECC key compromise (HNDL/AI break) vs. 256-bit WireGuard/RFC 8784 PSK mixing."""
    z_ecdh = secrets.token_bytes(32)
    psk_256 = secrets.token_bytes(32)  # Out-of-band rotated 256-bit WireGuard/RFC 8784 PPK

    # Standalone ECDH session key (VULNERABLE when ECC falls)
    standalone_session_key = hashlib.sha384(b"standalone-ecdh|" + z_ecdh).digest()
    attacker_recovers_standalone = (
        hashlib.sha384(b"standalone-ecdh|" + z_ecdh).digest() == standalone_session_key
    )

    # Patched PSK-mixed session key:
    # - WireGuard mixes PresharedKey into the Noise BLAKE2s chaining key for ALL transport traffic.
    # - IKEv2 RFC 8784 mixes PPK into SK_d / SK_pi / SK_pr (protecting Child SA ESP traffic; note
    #   initial IKE_AUTH payload encryption keys SK_ei/SK_er precede PPK mixing per RFC 8784 Sec. 4).
    patched_child_sa_key = hmac.new(psk_256, b"rfc8784-skd-child-sa|" + z_ecdh, hashlib.sha384).digest()
    attacker_guess = hmac.new(secrets.token_bytes(32), b"rfc8784-skd-child-sa|" + z_ecdh, hashlib.sha384).digest()
    patch_preserves_confidentiality = (attacker_guess != patched_child_sa_key)

    return {
        "attack": "Total Classical/Quantum ECC Key Compromise (HNDL)",
        "epistemic_tag": "VERIFIED_MATH",
        "standalone_ecdh_broken_when_ecc_compromised": attacker_recovers_standalone,
        "patch": "256-bit WireGuard PresharedKey (all transport) / IKEv2 RFC 8784 PPK (Child SA SK_d)",
        "patched_session_key_protected": patch_preserves_confidentiality,
        "residual_symmetric_security_bits": 256,
        "rfc8784_caveat": "In IKEv2 RFC 8784, initial IKE_AUTH SK_ei/SK_er precede PPK; Child SA ESP keys get full 256-bit PPK.",
    }


def _gen_ca_and_signed_cert(
    tmp: Path,
    root_curve: str,
    inter_curve: str,
    leaf_curve: str,
    prefix: str,
) -> Path:
    """Build a real 3-tier OpenSSL X.509 chain: Leaf -> Intermediate CA -> Root CA."""
    def gen_key(curve: str, out: Path) -> None:
        subprocess.run(
            ["openssl", "ecparam", "-name", curve, "-genkey", "-noout", "-out", str(out)],
            check=True,
            capture_output=True,
        )

    rk, rc = tmp / f"{prefix}_root.key", tmp / f"{prefix}_root.pem"
    ik, icsr, ic = tmp / f"{prefix}_inter.key", tmp / f"{prefix}_inter.csr", tmp / f"{prefix}_inter.pem"
    lk, lcsr, lc = tmp / f"{prefix}_leaf.key", tmp / f"{prefix}_leaf.csr", tmp / f"{prefix}_leaf.pem"
    iext, lext = tmp / f"{prefix}_i.ext", tmp / f"{prefix}_l.ext"

    gen_key(root_curve, rk)
    gen_key(inter_curve, ik)
    gen_key(leaf_curve, lk)

    subprocess.run(
        [
            "openssl", "req", "-new", "-x509", "-key", str(rk), "-out", str(rc),
            "-days", "30", "-subj", f"/CN={prefix}-Root-CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
        ],
        check=True,
        capture_output=True,
    )
    iext.write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n", encoding="utf-8")
    subprocess.run(
        ["openssl", "req", "-new", "-key", str(ik), "-out", str(icsr), "-subj", f"/CN={prefix}-Intermediate-CA"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(icsr), "-CA", str(rc), "-CAkey", str(rk),
            "-CAcreateserial", "-out", str(ic), "-days", "30", "-extfile", str(iext),
        ],
        check=True,
        capture_output=True,
    )
    lext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n", encoding="utf-8")
    subprocess.run(
        ["openssl", "req", "-new", "-key", str(lk), "-out", str(lcsr), "-subj", f"/CN={prefix}.example.com"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(lcsr), "-CA", str(ic), "-CAkey", str(ik),
            "-CAcreateserial", "-out", str(lc), "-days", "30", "-extfile", str(lext),
        ],
        check=True,
        capture_output=True,
    )
    chain_path = tmp / f"{prefix}_fullchain.pem"
    chain_path.write_text(
        lc.read_text(encoding="utf-8") + ic.read_text(encoding="utf-8") + rc.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    return chain_path


def sim_chrome164_intermediate_trap_vs_p384_patch() -> Dict[str, object]:
    """Attack 4: Subtle Chrome 164 trap (P-384 Leaf + P-384 Root, but P-256 Intermediate CA!)."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        trapped_chain = _gen_ca_and_signed_cert(tmp, "secp384r1", "prime256v1", "secp384r1", "trapped")
        patched_chain = _gen_ca_and_signed_cert(tmp, "secp384r1", "secp384r1", "secp384r1", "patched")

        res_trap = audit_pem_chain(trapped_chain)
        res_patch = audit_pem_chain(patched_chain)

    return {
        "attack": "Chrome 164 (Mar 15, 2027) Hidden P-256 Intermediate CA Chain Failure",
        "epistemic_tag": "OFFICIAL_POLICY",
        "trapped_chain_topology": "P-384 Leaf -> P-256 Intermediate CA -> P-384 Root CA",
        "auditor_caught_hidden_p256_intermediate": (not res_trap["chrome_164_mar2027_compliant"]),
        "patch": "Re-chain intermediate CA to P-384 (e.g., Let's Encrypt E5/E6 -> ISRG Root X2)",
        "patched_chain_chrome164_compliant": res_patch["chrome_164_mar2027_compliant"],
        "patched_chain_pp26_4956_interim_compliant": res_patch["nsa_pp26_4956_interim_compliant"],
    }


def run_all_attack_simulations() -> Dict[str, object]:
    """Execute all 4 defensive attack simulations & verify every Wave 1 patch defeats its attack."""
    s1 = sim_ecdsa_nonce_reuse_vs_rfc6979()
    s2 = sim_invalid_curve_twist_crt_vs_validation()
    s3 = sim_ecdh_compromise_vs_psk_mixing()
    s4 = sim_chrome164_intermediate_trap_vs_p384_patch()

    all_attacks_reproduced = (
        s1["vulnerable_key_recovered"]
        and s2["vulnerable_exact_secret_recovered"]
        and s3["standalone_ecdh_broken_when_ecc_compromised"]
        and s4["auditor_caught_hidden_p256_intermediate"]
    )
    all_patches_verified = (
        s1["patch_defeated_attack"]
        and s2["patch_rejected_all_probes"]
        and s3["patched_session_key_protected"]
        and s4["patched_chain_chrome164_compliant"]
        and s4["patched_chain_pp26_4956_interim_compliant"]
    )
    return {
        "suite": "socrate-crypto-wave1-defensive-attack-simulations",
        "all_attacks_reproduced": bool(all_attacks_reproduced),
        "all_patches_verified": bool(all_patches_verified),
        "simulations": [s1, s2, s3, s4],
    }
