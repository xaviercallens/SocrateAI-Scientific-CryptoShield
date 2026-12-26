# Implementation Plan — Phase 5 (`v2.29.0`): Post-Dec 2026 AI-Math Evolution, Comparator-Grade Proofs, Multi-Silicon CT & Crypto-Agility

> **Date:** 2026-12-25 (UTC)
> **Prerequisite PRs (already open, 100% CI green, zero conflicts):**
> - **PR #53** (`agora/agy/dec2026-ai-math-epistemic-and-issues`, `15/15` CI PASS): Dec 2026 AI-math epistemic sources & compiled receipts, isolated `L_q[1/2, c]` sensitivity, P3/P5/P6 fixes, and 4 CI gates (ELF CT, Lean 4 `#print axioms`, RunuX mutation, opt-in FIPS 203 interop).
> - **PR #54** (`agora/agy/anti-verification-facade-hardening`, `6/6` CI PASS): `mini_cirg.py` silicon-dependent CT & Lean scope caveats, `docs/SOUNDNESS_SCOPE.md`, Crucible-inspired FIPS 203 edge-case tests, and `jepa_seclm_v3.py` anti-LLM-as-Judge & de-anonymization canary.
> **Governance:** One PR per wave (`agora/agy/<topic>` from updated `origin/main` after PR #53 & PR #54 merge). Human review & merge only. Sealed `feeds/cryptoshield_threat_feed_v1.json` untouched. Core Python remains stdlib-only (`-W error::SyntaxWarning` clean).

---

## 1. Strategic Context & Evidence Separation

This plan translates **five verified December 2026 shifts** into concrete, reproducible engineering upgrades for both open-source and enterprise users:

1. **AI Arithmetic Geometry Breakthroughs (`PREPRINT` + `MACHINE_CHECKED_STATEMENT`):** OpenAI's Dec 19, 2026 family 386 manuscripts (*Birch and Swinnerton-Dyer rank conjecture* — 896 pp., $\text{Ш}$ finiteness, RH for $\operatorname{Sym}^m E$, Tate conjecture) built on *Arithmetic Tensor Geometry* and checked by MIT's Andrew Sutherland (48/48 Lean Comparator checks, Dec 20). **Direct ECC break risk = `0.0`** ($E(\mathbb{Q})$ rank equality yields no bounded-height lifting oracle for $E(\mathbb{F}_p)$ ECDLP), **but transferable-method watch = `HIGH`**.
2. **Formal Verification vs. *Verification Facade* (`INDEPENDENT_AUDIT`):** Symbolic Software's Dec 23 audit of `anthropics/crypto-notes` (222 notes) + M. Rubinstein's Dec 25 UWaterloo report established 5 failure modes: *Concrete Bound Vacuity* (`000005`/`000006`/`000007`), *Undischarged Security Assumptions* (`000006`), *Abstract-CPU Side-Channel Blindness* (`000003`/`000015`), *Spec/Cost-Model Drift* (`000014`/`000025`/`000028`), and *LLM-as-Judge Contamination* (`000090`).
3. **Real-Silicon Side-Channel Gap (`VERIFIED_EMPIRICAL`):** Code proved constant-time on abstract ISA models leaked on **Apple M2 (GoFetch DMP persisting under DIT on ML-KEM-768 buffers)** and **AMD Zen 5 (Hertzbleed-class DVFS)**, and Ubuntu `gcc -O2` reintroduced memory-operand `cmov` on `000003 fastpq`.
4. **Diminishing Returns of Longer Classical Curves (`OFFICIAL_POLICY` + `VERIFIED_MATH`):** DoW/NSA/CISA (Dec 1), NIST (Dec 3), ANSSI (Dec 4), Anthropic/OpenAI (Dec 5), and BSI (Dec 18, 2026) converge: longer classical curves (`P-384`/`P-521`) satisfy compliance only and **cannot replace or delay hybrid PQC** (`ML-KEM`, `ML-DSA`, `SLH-DSA`/`LMS`, `HQC`).
5. **Crypto-Agility Speed (`OPERATIONAL_GOVERNANCE`):** With major open problems and algorithmic preprints arriving monthly, an organization's **Mean Time to Inventory & Rotate (MTTI/MTTR)** via CBOM + automated drills matters more than predicting which specific curve breaks first.

---

## 2. Wave Architecture & Execution Flow

```mermaid
flowchart LR
  M["Merge PR #53 + PR #54 into main"] --> A["Wave 5A (PR A, P0): AI-Math Taxonomy & Crossover Engine"]
  M --> B["Wave 5B (PR B, P1): Comparator-Grade Lean Specs & Supply-Chain Rule"]
  A --> C["Wave 5C (PR C, P1): Multi-ISA ELF CT & Native Rust dudect"]
  B --> D["Wave 5D (PR D, P2): Multi-Family PQC, Break-Glass Drill & jepa-SecLM v4"]
  C --> D
  D --> R["Release v2.29.0 + Signed Threat Feed v2 (Maintainer Offline Key)"]
```

---

## 3. Detailed Wave-by-Wave Implementation Specification

### Wave 5A — PR A (`P0`): Structured AI-Math Signal Taxonomy & Concrete Crossover Calculator
- **Branch:** `agora/agy/phase5a-ai-math-taxonomy-crossover`
- **Problem solved:** Eliminates media-driven false panic (e.g., "BSD broke Bitcoin/TLS") while giving security architects exact numeric crossover thresholds whenever a new asymptotic paper ($L_q[\alpha, c]$ or lattice dimension threshold $n \ge 2^k$) appears.
- **Files to modify / add:**
  - `src/socrate_crypto/epistemic.py`: add primary UTC-timestamped entries `OPENAI-BSD-RANK-2026-12-19`, `OPENAI-ATG-2026-12-11`, `OPENAI-TATE-SHAFAREVICH-2026-12-19` (tagged `PREPRINT` with explicit `machine_checked_statement` note referencing MIT Sutherland's Dec 20 Comparator report; never `PEER_REVIEWED` until journal acceptance).
  - `src/socrate_crypto/ai_math_risk.py`: add structured 4-field assessment metadata (`direct_break_risk`, `transferable_method_watch`, `verification_stage`, `concrete_parameter_threshold`) to `AlgorithmAiMathAssessment` / new `AiMathClaimSignal` dataclass; certify `direct_break_risk = 0.0` for BSD/RH/GRH while surfacing `transferable_method_watch = "HIGH"` for *Arithmetic Tensor Geometry* on ECC/pairings.
  - `src/socrate_crypto/classical_models.py`: add `compute_asymptotic_crossover(alpha, c, deployed_bits=(256, 384, 521))` (pure `math`, strictly isolated from `risk_engine.assess_curve()` per M4) outputting: exact crossover bit-length where $L_q[\alpha, c]$ beats Pollard-$\rho$, leading-term $\log_2$ steps at `256/384/521`, and concrete verdict (`BELOW_POLLARD_RHO_AT_DEPLOYED` vs `ASYMPTOTIC_ONLY_SLOWER_THAN_RHO`).
  - `src/socrate_crypto/cli.py`: expose `socrate-crypto ai-math-crossover --alpha 0.5 --c 3.464` (JSON/Markdown).
  - `tests/test_phase5a_ai_math_crossover.py`: unit tests + negative controls confirming `assess_curve("P-256")`, `assess_curve("P-384")`, `assess_curve("BN254")` scores remain **bit-for-bit unchanged** and `OPENAI-BSD-RANK-2026-12-19` reports `direct_break_risk == 0.0`.
- **Verification gate:** `PYTHONPATH=src python3 -W error::SyntaxWarning -m unittest tests/test_phase5a_ai_math_crossover.py tests/test_dec2026_ai_math_and_p3_p5_p6.py tests/test_validation_math_sources.py tests/test_validation_math_tiers.py -v`.

---

### Wave 5B — PR B (`P1`): Comparator-Grade Lean 4 Spec Separation & AI-Crypto Supply-Chain Rule
- **Branch:** `agora/agy/phase5b-comparator-lean-and-supplychain`
- **Problem solved:** Hardens CryptoShield against Symbolic Software's *Verification Facade* modes #1, #2, and #4 (vacuous concrete bounds, circular axioms, silent spec drift) and warns teams against dropping unverified AI-generated crypto libraries into production.
- **Files to modify / add:**
  - `lean/specs/CryptoShieldSpecs.lean`: concise (< 150 lines), human-auditable specification file declaring the exact public constants (NIST Category 1/3/5 parameters, Chailloux–Loyer exponent `0.257`, CNSA 2.0 hash lengths, Mini-CIRG fail-closed predicate) and theorem signatures.
  - `scripts/ci_lean4_spec_comparator.py`: verifies that every theorem proved in `lean/*.lean` matches its exact statement in `lean/specs/CryptoShieldSpecs.lean` AND includes at least one concrete numeric instantiation at deployed NIST/CNSA parameter sizes (blocking symbolic-only vacuity).
  - `.github/workflows/cryptoshield-ct-lean-mutate.yml`: wire `ci_lean4_spec_comparator.py` into `lean4-strict-axiom-gate` (keeping SHA pins and `permissions: contents: read`).
  - `src/socrate_crypto/rules/ai_crypto_supplychain.py` + `src/socrate_crypto/rule_catalog.py`: declarative `RuleRecord` (`supplychain-unverified-ai-crypto-dep`) flagging `Cargo.toml` / `pyproject.toml` / `package.json` / CMake dependencies pointing to experimental or unverified AI-generated crypto repos (or `runux_kernel` used directly in production manifests without audited provider pairing), with `--explain` guidance and zero-FP fixtures on audited libraries (`openssl`, `boringssl`, `aws-lc`, `liboqs`, `rustcrypto`/`ml-kem`).
  - `tests/test_phase5b_comparator_and_supplychain.py`: positive + negative controls (altered spec statement MUST fail comparator; vacuous theorem without concrete NIST bound MUST fail; audited RustCrypto/OpenSSL manifests produce 0 FP).
- **Verification gate:** `python3 scripts/ci_lean4_axiom_gate.py && python3 scripts/ci_lean4_spec_comparator.py` + full `unittest` suite.

---

### Wave 5C — PR C (`P1`): Multi-ISA / Multi-Opt-Level Binary ELF CT & Native Rust `dudect`
- **Branch:** `agora/agy/phase5c-multi-isa-elf-ct-native-dudect`
- **Problem solved:** Eliminates compiler-flag and single-ISA blind spots exposed by Ubuntu `gcc -O2` (`000003 fastpq`) and adds reproducible native binary timing receipts scoped to host CPU identity.
- **Files to modify / add:**
  - `tools/anthropic_ct/aarch64_ct.py` (stdlib-only companion to `float.py`/`cmov.py`, MIT): inspects `aarch64` disassembly (`llvm-objdump` / `aarch64-linux-gnu-objdump`) for secret-path floating-point/NEON FP (`fadd`, `fmul`, `scvtf`, `fcvtzs`) and memory-dependent conditional patterns, with planted-leak assembly selftests.
  - `scripts/ci_runux_elf_ct_gate.py`: extend matrix to test `-C opt-level=2`, `-C opt-level=3`, and `-C opt-level=s` on `x86_64`, plus `aarch64` cross-build check when target toolchain is present (`--require-aarch64` flag in CI).
  - `patches/wave3/runux_kernel/src/bin/runux_dudect_bench.rs` (opt-in `std` bench binary, excluded from `#![no_std]` lib & 20-file `manifest.json` so zero bundle bloat): runs random-interleaved timing measurements on compiled `--release` `mlkem768::decaps_internal` (valid vs invalid `ct`), `ct_eq`, and `chacha20_poly1305::open_in_place`, emitting JSON traces consumable directly by `socrate_crypto.mini_cirg.detect_timing_leakage_welch()` with host CPU/rustc/LLVM metadata (`cross_silicon_proven: false`).
  - `src/socrate_crypto/rules/apple_silicon_dmp.py` + `src/socrate_crypto/rule_catalog.py`: advisory `MEDIUM`/`INFO` rule (`pqc-mlkem-apple-silicon-dmp-advisory`) flagging macOS/ARM64 deployment manifests invoking unmitigated ML-KEM implementations without hardware DMP guidance (`GoFetch`).
  - `tests/test_phase5c_multi_isa_ct_and_dudect.py`: planted-leak selftests + compiled `runux_dudect_bench` smoke test + Apple Silicon advisory positive/negative fixtures.
- **Verification gate:** `cargo test --manifest-path patches/wave3/runux_kernel/Cargo.toml` + `python3 scripts/ci_runux_elf_ct_gate.py --opt-levels 2,3,s` + `unittest`.

---

### Wave 5D — PR D (`P2`): Multi-Family PQC Resilience, Break-Glass Drill & `jepa-SecLM` v4
- **Branch:** `agora/agy/phase5d-multifamily-drill-jepa-v4`
- **Problem solved:** Equips enterprise teams for instant crypto-agility drills if an algorithmic break strikes ECC/pairings, formalizes multi-family PQC diversity (zero single-assumption risk), and feeds Dec 2026 implementation failure modes into `HiveMind` (`jepa-SecLM`).
- **Files to modify / add:**
  - `src/socrate_crypto/standard_matcher.py` & `patches/industry_plan_b/`: add optional **"High-Resilience Multi-Family PQC"** profile combining `ML-KEM` + `HQC` (NIST SP 800-227) or `RFC 8784 PPK-256`, `SLH-DSA (FIPS 205)` / `LMS-XMSS` hash-only root/firmware signatures, and automated `BN254 → BLS12-381 → STARK (zero-ECC)` ZK migration guidance.
  - `src/socrate_crypto/crypto_agility_drill.py` + CLI `socrate-crypto drill --cbom <cbom.json> --scenario <ecdlp-break|bn254-break|p256-ca-distrust>`: deterministic offline tabletop simulator producing: (a) blast-radius inventory by component & HNDL sensitivity, (b) ordered rotation wave plan (non-lockout), (c) readiness score & MTTI checklist in JSON/Markdown.
  - `feeds/proposals/cryptoshield_threat_feed_v2_schema.json`: draft v2 feed schema adding machine-readable `action_required` (`KEEP_PQC_SCHEDULE` | `ACCELERATE_HYBRID` | `EMERGENCY_ROTATE`) and `verification_stage` fields (keeping `feeds/cryptoshield_threat_feed_v1.json` untouched; actual v2 signing performed offline by maintainer).
  - `src/socrate_crypto/jepa_seclm_v4.py` + `artifacts/jepa_seclm/pqc_rust_jepa_seclm_v4.{jsonl,sha256.json,summary.json}` (preserving `v1`/`v2`/`v3` untouched): adds 16+ new disjoint `#![no_std]` Rust tasks specifically targeting Dec 2026 real-world audit failure modes (FIPS 203 §7.2 non-canonical `ek` decoding, IND-CCA2 `J(z||c)` branchless selection, FAEST′-class fault/nonce-reuse guards, domain-separation framing, zeroize-on-drop), 100% `rustc`-compiled, passing `audit_oracle_provenance_no_llm_judge` (`llm_judge_used: false`) and `run_deanonymization_canary_audit` (`0` leaks).
  - `tests/test_phase5d_drill_multifamily_and_jepa_v4.py`: full determinism, fail-closed, negative-control, and `v1`/`v2`/`v3` immutability checks.
- **Verification gate:** Full `python3 -W error::SyntaxWarning -m unittest discover -s tests -v` + `cargo test` + `scripts/run_pqc_quantum_loop.py`.

---

## 4. Definition of Done & Release Checklist (`v2.29.0`)

1. **Merge order:** Merge **PR #53** and **PR #54** first (zero conflict), then land **PR A → PR B → PR C → PR D** sequentially with green CI on each PR.
2. **Non-regression invariants on every wave:**
   - `python3 -W error::SyntaxWarning -m unittest discover -s tests -v` passes 100% on Python 3.11 / 3.12 / 3.13.
   - All 9+ `lean/*.lean` files pass Lean 4 kernel + `#print axioms` (`0 sorryAx`, `0 Classical.choice`, `0 custom axioms`).
   - `patches/wave3/runux_kernel` passes `cargo test`, ELF CT (`0 float`, `0 mem-cmov`), and mutation kill gates (`0` undocumented survivors).
   - `feeds/cryptoshield_threat_feed_v1.json` SHA-256 and `artifacts/jepa_seclm/pqc_rust_jepa_seclm_v{1,2,3}` seals remain bit-for-bit untouched.
   - Every new rule carries declarative `RuleRecord`, `--explain` documentation, and zero-FP hardened fixtures.
3. **SemVer release (`v2.29.0`):** Single `CHANGELOG.md` entry (minor version for new rules/CLI commands/CI gates) + PyPI Trusted Publishing tag + signed CycloneDX SBOM & build provenance.
