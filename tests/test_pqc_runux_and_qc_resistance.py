"""End-to-end tests for pure-core FIPS 202/203 Rust + RunuX PQC encryption and QC resistance suite."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import unittest
from pathlib import Path

from socrate_crypto.qc_resistance_bench import (
    DEFAULT_PROBE_REL,
    load_qc_anchors,
    run_grover_scaling_simulation,
    run_qc_resistance_suite,
    run_toy_shor_rsa_breaks,
)

ROOT = Path(__file__).resolve().parents[1]
RUNUX_KERNEL = ROOT / "patches" / "wave3" / "runux_kernel"


def _independent_py_mlkem1024_ek_sha3_256(d: bytes) -> str:
    """Minimal independent Python FIPS 203 Algorithm 13 (K-PKE.KeyGen) SHA3-256(ek) cross-check."""
    q, n, k = 3329, 256, 4

    def bitrev7(x: int) -> int:
        return int(f"{x:07b}"[::-1], 2)

    zetas = [pow(17, bitrev7(i), q) for i in range(128)]

    def ntt(f: list[int]) -> list[int]:
        a = f[:]
        i = 1
        length = 128
        while length >= 2:
            for start in range(0, n, 2 * length):
                z = zetas[i]
                i += 1
                for j in range(start, start + length):
                    t = (z * a[j + length]) % q
                    a[j + length] = (a[j] - t) % q
                    a[j] = (a[j] + t) % q
            length //= 2
        return a

    def mul_ntt(f: list[int], g: list[int]) -> list[int]:
        out = [0] * n
        for i in range(128):
            gamma = zetas[64 + (i // 2)]
            if i % 2 == 1:
                gamma = (-gamma) % q
            a0, a1 = f[2 * i], f[2 * i + 1]
            b0, b1 = g[2 * i], g[2 * i + 1]
            out[2 * i] = (a0 * b0 + a1 * b1 * gamma) % q
            out[2 * i + 1] = (a0 * b1 + a1 * b0) % q
        return out

    def sample_ntt(rho: bytes, col: int, row: int) -> list[int]:
        stream = hashlib.shake_128(rho + bytes([col, row])).digest(168 * 6)
        coeffs: list[int] = []
        idx = 0
        while len(coeffs) < n:
            d1 = stream[idx] + 256 * (stream[idx + 1] % 16)
            d2 = (stream[idx + 1] // 16) + 16 * stream[idx + 2]
            if d1 < q:
                coeffs.append(d1)
            if d2 < q and len(coeffs) < n:
                coeffs.append(d2)
            idx += 3
        return coeffs

    def sample_cbd2(sigma: bytes, nonce: int) -> list[int]:
        raw = hashlib.shake_256(sigma + bytes([nonce])).digest(128)
        bits = [((raw[i // 8] >> (i % 8)) & 1) for i in range(1024)]
        return [(bits[4 * i] + bits[4 * i + 1] - bits[4 * i + 2] - bits[4 * i + 3]) % q for i in range(n)]

    def byte_encode_12(f: list[int]) -> bytes:
        acc = 0
        out = bytearray()
        nbits = 0
        for val in f:
            acc |= (val % q) << nbits
            nbits += 12
            while nbits >= 8:
                out.append(acc & 0xFF)
                acc >>= 8
                nbits -= 8
        return bytes(out)

    g = hashlib.sha3_512(d + bytes([k])).digest()
    rho, sigma = g[:32], g[32:]
    s = [ntt(sample_cbd2(sigma, i)) for i in range(k)]
    e = [ntt(sample_cbd2(sigma, k + i)) for i in range(k)]
    ek = bytearray()
    for i in range(k):
        t = e[i][:]
        for j in range(k):
            prod = mul_ntt(sample_ntt(rho, j, i), s[j])
            t = [(t[idx] + prod[idx]) % q for idx in range(n)]
        ek.extend(byte_encode_12(t))
    ek.extend(rho)
    return hashlib.sha3_256(bytes(ek)).hexdigest()


class TestPqcRunuxAndQcResistance(unittest.TestCase):
    def test_qc_anchors_provenance_and_toy_simulations(self) -> None:
        anchors = load_qc_anchors(ROOT)
        self.assertEqual(anchors["upstream_commit"], "6feeb17")
        self.assertIn("SocrateAI-Scientific-QuantumComputing", anchors["upstream_repo"])
        self.assertEqual(
            anchors["cat_qubit_2026_benchmarks"]["RSA2048_LdpcCat_pZ_5e-4_13_16"]["estimated_qubits"],
            22593,
        )
        self.assertEqual(
            anchors["cat_qubit_2026_benchmarks"]["ECDLP256_LdpcCat_pZ_5e-4_13_16"]["estimated_qubits"],
            29588,
        )
        self.assertEqual(
            anchors["wave18_zeckendorf_regev_lll"]["track_A"]["rsa2048_fibonacci_regev_logical_qubits"],
            14400,
        )

        shor = run_toy_shor_rsa_breaks()
        self.assertEqual(shor["broken_count"], 3)

        grover = run_grover_scaling_simulation()
        for row in grover["rows"]:
            self.assertGreater(row["grover_success_prob"], 0.99)
            self.assertAlmostEqual(row["sqrt_n_ratio"], 0.7854, delta=0.05)

    def test_live_rust_pqc_probe_fips202_fips203_and_adversarial_suite(self) -> None:
        cargo = shutil.which("cargo")
        if not cargo:
            self.skipTest("cargo toolchain unavailable")
        probe = ROOT / DEFAULT_PROBE_REL
        if not probe.is_file():
            subprocess.run(
                [cargo, "build", "--release", "--manifest-path", str(RUNUX_KERNEL / "Cargo.toml"), "--bin", "runux-pqc-probe"],
                cwd=str(ROOT),
                check=True,
                capture_output=True,
                text=True,
            )

        report = run_qc_resistance_suite(ROOT, probe_bin=probe, iterations=5)
        self.assertTrue(report["all_passed"], report)
        self.assertTrue(report["fips202_cross_language"]["all_matched"])
        self.assertEqual(report["fips202_cross_language"]["cases_checked"], 5)

        rust_checks = report["rust_pqc_probe"]["checks"]
        self.assertTrue(all(rust_checks.values()), rust_checks)
        self.assertEqual(report["rust_pqc_probe"]["mlkem768_ek_bytes"], 1184)
        self.assertEqual(report["rust_pqc_probe"]["mlkem768_ct_bytes"], 1088)
        self.assertEqual(report["rust_pqc_probe"]["mlkem1024_ek_bytes"], 1568)
        self.assertEqual(report["rust_pqc_probe"]["mlkem1024_ct_bytes"], 1568)

        # Independent bit-for-bit cross-language FIPS 203 ML-KEM-1024 keygen check
        expected_ek_hash = _independent_py_mlkem1024_ek_sha3_256(bytes([0x13] * 32))
        self.assertEqual(report["rust_pqc_probe"]["mlkem1024_ek_sha3_256"], expected_ek_hash)

    def test_zero_unsafe_in_new_pqc_rust_modules(self) -> None:
        for fname in ("fips202.rs", "mlkem_fips203.rs", "pqc_envelope.rs"):
            src = (RUNUX_KERNEL / "src" / fname).read_text(encoding="utf-8")
            code_lines = [line.split("//", 1)[0] for line in src.splitlines()]
            code = "\n".join(code_lines)
            self.assertNotIn("unsafe {", code, fname)
            self.assertNotIn("alloc::", code, fname)
            self.assertNotIn("std::", code, fname)


if __name__ == "__main__":
    unittest.main()
