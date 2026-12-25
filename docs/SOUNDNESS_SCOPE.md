# Soundness & Verification Scope (`SOUNDNESS_SCOPE.md`)

> **Purpose (Anti-*Verification Facade* Boundary):**
> Following the December 2026 cryptographic audit literature — specifically Symbolic Software's *Verification Facade* critique (Dec 23, 2026) and Bruce Schneier's reminder (Dec 24, 2026) that *"a formal proof only guarantees that a conclusion follows from its definitions and assumptions"* — this document states **precisely** what SocrateAI Scientific CryptoShield proves formally, what it tests empirically/statically, and what it **does NOT prove**.

---

## 1. What IS Formally Proved in Lean 4 (`VERIFIED_MATH`)

Every `.lean` file in `lean/` is checked directly by the Lean 4 kernel (`lean/lean-toolchain`) with **zero `sorry`**, **zero custom `axiom` declarations**, **zero `native_decide`**, and a strict constructive axiom allowlist (`propext`, `Quot.sound` — **zero `Classical.choice`**):

| Lean 4 File | Exact Mathematical Scope Certified by Lean Kernel | Does NOT Certify |
| :--- | :--- | :--- |
| `lean/ChevignardLegendre.lean` | Constructive arithmetic bounds & Legendre-symbol algebraic identities for Chevignard et al. (`ePrint 2026/280`). | Concrete quantum hardware wall-clock times. |
| `lean/CMjZero.lean` | Complex-multiplication `j = 0` curve algebraic identities (`secp256k1`, `BN254`, `BLS12-381`). | Classical or quantum key recovery implementations. |
| `lean/SemaevS3Root.lean` | Semaev $S_3$ summation polynomial root identities on toy finite fields. | Asymptotic Gröbner-basis solver runtimes. |
| `lean/GolayLeechReconciliation.lean` | Extended binary Golay $G_{24}$ / Leech reconciliation distance inequalities. | Full production KEM implementations. |
| `lean/MiniCirgGateSoundness.lean` | Fail-closed monotonicity and sound composition of the Mini-CIRG gate logic. | Absence of bugs in Python I/O or third-party scanners. |
| `lean/CatQubitCryptanalysisThresholds.lean` | Monotone threshold arithmetic for cat-qubit error-suppression sensitivity models. | Physical superconducting device error rates. |
| `lean/ThreatFeedAntiRollback.lean` | Anti-rollback sequence monotonicity & expiry checks for signed threat feeds. | HSM key custody of feed signing keys. |
| `lean/PqcQuantumResistanceBounds.lean` | Hybrid security floor `max(q_ec, q_pq)`, Grover/Core-SVP (`Chailloux-Loyer`), and CNS collision inequalities. | **Compiled Rust/C binaries in `patches/wave3/runux_kernel/`.** |
| `lean/CryptoShieldPqcBounds.lean` | Supplementary PQC security-margin arithmetic inequalities. | Compiled native binaries or physical hardware timing. |

---

## 2. What IS Checked by Automated Static, Differential & Empirical Gates

Where formal Lean 4 proofs stop, independent executable gates take over:

| Layer | Mechanism | What It Actually Checks | Remaining Gap |
| :--- | :--- | :--- | :--- |
| **Compiled x86-64 ELF Constant-Time** | Binary ELF disassembly gate (`float` + memory-operand `cmov` inspection on `patches/wave3/runux_kernel`) | `0` floating-point instructions & `0` memory-operand `cmov` in compiled RunuX PQC release objects, verified against planted-leak assembly selftests. | Does **not** detect hardware micro-architectural leaks (GoFetch DMP, Hertzbleed DVFS) or unmeasured target CPUs/compilers. |
| **Rust Refusal-Branch Mutation Testing** | Guard/check mutation gate + `verification/runux_mutants_survivors.json` | Every security refusal check in `patches/wave3/runux_kernel` is mutated and killed by `cargo test` (or explicitly proven algebraically equivalent). | Tests unit-level refusal logic; does not constitute formal functional equivalence to RFC/FIPS text. |
| **FIPS 203 Edge-Case & Differential Interop** | `patches/wave3/runux_kernel/tests/fips203_crucible_edge_cases.rs` & ACVP/differential KATs | §7.2 encapsulation-key modulus rejection (`>= 3329` across even/odd coefficient positions and polynomials), Algorithm 18 IND-CCA2 implicit rejection `J(z \|\| c)`, corrupted `dk`/`H(ek)` handling, boundary seeds. | Reference `#![no_std]` crate is **not** independently FIPS 140-3 CMVP validated. |
| **Empirical Timing (`dudect`)** | `socrate_crypto.mini_cirg.dudect_measure_and_test()` (`ePrint 2016/1123`) | Random-interleaved Order-1, Order-2, and pooled upper-tail cropped Welch's t-test (`|t| <= 10.0`). | **Strictly silicon-dependent** — attests only the measured host CPU/compiler/workload (`cross_silicon_proven: false`). |
| **ML Dataset Integrity (`jepa-SecLM` v3)** | `socrate_crypto.jepa_seclm_v3` (`audit_oracle_provenance_no_llm_judge`, `run_deanonymization_canary_audit`) | Deterministic `rustc` + property oracle (`llm_judge_used: false`), zero comments, length deconfounding, 5-gram Jaccard dedup, zero train→test function-name overlap, zero verdict tokens, balanced metadata canaries. | Downstream evaluators (e.g., HiveMind) must score candidates independently without cross-sibling grouping. |

---

## 3. What Is Explicitly OUT OF SCOPE (Never Claimed)

1. **Cross-Silicon Constant-Time Immunity:** No static proof, Rust `black_box`, or x86-64 `dudect` run proves immunity on untested silicon. Specifically:
   - **Apple Silicon (M1/M2/M3) GoFetch DMP** can leak decrypted ML-KEM-768 buffers even when Apple's Data-Independent Timing (`DIT`) mode is enabled.
   - **AMD Zen 5 / Intel Hertzbleed-class DVFS** can create secret-dependent cycle/frequency variations on branchless code.
2. **Compiler-Level Formal Verification (`Rust → ELF`):** CryptoShield does **not** run a verified compiler (such as CompCert or Aeneas-to-machine-code equivalence) linking `patches/wave3/runux_kernel/` to emitted ELF bytes.
3. **Independent FIPS 140-3 / Common Criteria Certification:** The `patches/wave3/runux_kernel/` pure-`core` PQC crate is an educational / `#![no_std]` reference and research implementation (`EXPERIMENTAL_REFERENCE_CRYPTO`). **For regulated production deployments, pair CryptoShield policy/auditing with audited OpenSSL 3.5+, BoringSSL, AWS-LC, liboqs, or RustCrypto `ml-kem` validated on target hardware.**
4. **Speculative Complexity Claims:** Hypothetical sensitivity models (e.g., cube-root $O(2^{n/3})$ or subexponential $L_q[1/2, c]$ ECDLP scenarios) are strictly tagged `HYPOTHETICAL_STRESS_TEST`, isolated from composite risk scores, and never presented as proven breaks.
