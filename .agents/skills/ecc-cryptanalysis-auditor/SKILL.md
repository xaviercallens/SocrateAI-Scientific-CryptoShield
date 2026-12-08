---
name: ecc-cryptanalysis-auditor
description: >-
  Mathematical elliptic-curve cryptanalysis and optimization-risk skill built in
  the rmyndharis/antigravity-skills architecture. Use when evaluating which
  elliptic curves admit classical, pairing STNFS, algebraic, or quantum circuit
  optimizations (ePrint 2026/280, arXiv:2603.28846, ePrint 2026/2831, Semaev
  summation polynomials, Regev/Ekera-Gartner curve extensions) and ranking
  decryption risk across deployed curves.
---

# ECC Cryptanalysis & Decryption-Risk Auditor

*Engineered in the `rmyndharis/antigravity-skills` operational idiom (`Capabilities`, `Use/Do-Not-Use`, `Safety`, `Arguments Handling`, and multi-agent coordination) for defensive mathematical cryptanalysis of elliptic curves.*

## Capabilities

- Quantitative ranking of 15 cryptographic elliptic curves (`BN254`, `K-233`, `BLS12-381`, `P-192`, `B-233`, `P-224`, `BLS12-461`, `secp256k1`, `P-256`, `Curve25519`, `BrainpoolP256r1`, `BrainpoolP384r1`, `Curve448`, `P-384`, `P-521`) by algorithmic optimization surface and decryption risk.
- Executable verification of **Chevignard, Fouque & Schrottenloher (`ePrint 2026/280`)** inversion-free Jacobian Legendre-symbol output compression and logical qubit halving.
- Surface-code physical footprint scaling anchored to **Google Quantum AI / Stanford / Ethereum Foundation (`arXiv:2603.28846`)** and **Gidney RSA-2048 (`arXiv:2505.15917`)**.
- **Gautam Botrel (`ePrint 2026/2831`, *Twisted Towers*)** STNFS pairing-curve cost modeling over $\mathbb{F}_{p^{12}}^*$.
- Executable **Semaev summation polynomial $S_3$** Point Decomposition Problem (PDP) simulation on toy prime curves plus Macaulay / Gröbner-basis ($F_4$/$F_5$) Weil-descent scaling.
- **Regev (2023) / Ekerå–Gärtner (2024)** multi-dimensional quantum-classical curve trade-off profiling.

## Use this skill when

- Determining **which elliptic curves can be most easily optimized** for classical, algebraic, pairing, or quantum decryption.
- Comparing curve families (pairing-friendly vs. binary Koblitz vs. GLV prime vs. Montgomery/Edwards vs. NIST `P-384`/`P-521`).
- Reproducing peer-reviewed 2025–2026 cryptanalysis claims and separating proven results from speculative December 2026 $O(2^{n/3})$ stress tests.

## Do not use this skill when

- Requested to build offensive key-extraction tools against live third-party endpoints, wallets, or unauthorized targets.
- Auditing general web-application vulnerabilities (XSS, SQLi, IAM) unrelated to elliptic curve mathematics (use the `cybersecurity` skill instead).

## Arguments Handling

- `$CURVE_SET`: Target curve list (default: all 15 cataloged curves in `socrate_crypto.curves`).
- `$THREAT_MODEL`: `classical_peer` | `pairing_stnfs` | `quantum_2026` | `hypothetical_stress` | `combined` (default: `combined`).
- `$SIMULATION_DEPTH`: `quick` (selftest + ranking) | `full` (includes Legendre compression, Semaev $S_3$ PDP, Gröbner scaling, Regev profiles, and report generation).

## Instructions

1. Consult [references/attack_models.md](./references/attack_models.md) to ensure exact citations and strict epistemic labeling (`VERIFIED_MATH`, `PEER_REVIEWED`, `OFFICIAL_POLICY`, `HYPOTHETICAL_STRESS_TEST`).
2. Run the automated self-test to validate mathematical invariants:
   ```bash
   python3 .agents/skills/ecc-cryptanalysis-auditor/scripts/run_ecc_risk_pipeline.py --selftest
   ```
3. Run the optimization & decryption-risk ranking across `$CURVE_SET`:
   ```bash
   python3 .agents/skills/ecc-cryptanalysis-auditor/scripts/run_ecc_risk_pipeline.py --rank
   ```
4. Execute the deep-dive mathematical simulations and refresh `reports/`:
   ```bash
   python3 .agents/skills/ecc-cryptanalysis-auditor/scripts/run_ecc_risk_pipeline.py --simulate --report
   ```
5. Run Wave 2 pairing-migration (`BN254` -> `EIP-2537` / STARK) and `secp256k1` exposed-key custody audits, plus constructive Lean 4 verification (`lean/SemaevS3Root.lean`, `lean/CMjZero.lean`):
   ```bash
   PYTHONPATH=src python3 -m socrate_crypto audit-bn254 --dir <contracts_dir>
   PYTHONPATH=src python3 -m socrate_crypto audit-custody --manifest <custody_manifest.json>
   ```
6. Hand off `CRITICAL` and `HIGH` curve findings to the `cybersecurity` skill or `cybersecurity-ecc-defender` subagent for operational PKI/TLS remediation.

## Safety

- All executable algebraic demonstrations strictly target toy primes ($p < 10^4$) and public domain parameters.
- Never conflate `HYPOTHETICAL_STRESS_TEST` (unverified $O(2^{r/3})$ models) with `PEER_REVIEWED` breaks in stakeholder reports.
- Require explicit human confirmation before modifying external configuration files or production certificate stores.
