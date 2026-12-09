# Wave 2 (`v0.2.0-wave2`) — 3-Loop Internal AI-Agent Red-Team Attack & Fix Audit Log

> **Note (December 2026 independent validation):** the reviews recorded here are internal reviews by the authors' AI agents (`.agents/agents/`); no external audit had been performed. "APPROVED" means the internal agents found no open issue, not an external sign-off. See [`independent_validation_2026-12.md`](independent_validation_2026-12.md) for the first external review and its findings.


*Date: December 8, 2026 (Ahead of Schedule — Planned for Wed Dec 9)*  
*Internal Auditor Agent (authors' AI agent): `wave2-redteam-auditor` (zero-context read-only adversarial agent)*  
*Final Gate Verdict: **`APPROVED`** (`0 CRITICAL`, `0 HIGH`, `0 MEDIUM`, `1 LOW` advisory fixed post-sign-off)*

---

## Convergence Summary Across All 3 Closed Loops

| Loop | CRITICAL | HIGH | MEDIUM | LOW | Verdict | Key Outcome |
| :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Loop 1** | 1 | 4 | 4 | 3 | `CHANGES_REQUIRED` | Caught 1-of-N vault bricking & missing guardian rotation in `CommitRevealCustodyVault.sol`, EIP-7702 master-key re-delegation bypass, BN254 multiline/`call`/`uint160`/FP bugs, Rust `#` / lifetime & JS `#private`/backtick comment-strip bugs, `NaN`/`"false"`/raw-P2PK/mixed-case Bech32 custody spoofing, `vetoExitBatch` front-run DoS, BN254/BLS12-381 GLV eigenvalue pairing (`lambda^2`), EIP-2537 discount interpolation error, and Attack 6 circularity. |
| **Loop 2** | **0** | 2 | 3 | 1 | `CHANGES_REQUIRED` | Verified all 12 Loop 1 fixes + Lean 4 (`0 warnings`, `0 sorryAx`, `0 Classical.choice`) + 128/128 EIP-2537 G1 table; caught `snarkjs` 2-level nested `staticcall(sub(gas(), 2000), 8, ...)` & `delegatecall`/`callcode` evasion, Rust `r#"..."#` raw-string STARK spoofing, `emergencyPause` already-paused token burn, `1e308+1e308` float sum overflow, malformed `P2PKH`/`P2SH` fail-open, and `address(this)` guardian rotation edge case. |
| **Loop 3** | **0** | **0** | **0** | 1 *(fixed immediately)* | **`APPROVED`** | All 18 Loop 1 & Loop 2 findings verified closed; `26/26` tests green (`-W error::SyntaxWarning`), `4/4` skills strict-portable lint clean, all 3 Lean 4.36.0 proofs constructive 0-`sorry`, `patches/wave1/` & `patches/wave2/` byte-identical to generators. Advisory `W2-L3-L1` (JS `fn.call(this, 12)` scoping) patched immediately after sign-off. |

---

## Detailed Defect & Remediation Ledger

### Loop 1 Findings Resolved (`12 / 12`)
- **`W2-L1-C1` (`CommitRevealCustodyVault.sol`):** Replaced `immutable` guardian config with mutable `guardianCount`/`threshold`, added M-of-N governance (`approveRotateGuardian`, `approveRemoveGuardian`, `approveRearmPause`) bound to `govNonce` & `guardianEpoch` (invalidating stale approvals on set change), replaced unlimited single-guardian pause with single-use `hasPausePrivilege` token, and required `>= 2` distinct guardians for `approveCancelCommit`.
- **`W2-L1-H1` (`CommitRevealCustodyVault.sol` & `secp256k1_custody.py`):** Documented vault strictly as standalone contract-only (never an EIP-7702 delegation target), inverted `locked` to `0 = unlocked / 1 = locked`, classified `EIP7702_COMMIT_REVEAL` as `HIGH` (`eth-eip7702-master-key-redelegation-risk`), and enforced `explicit_exposed` checks on contract vaults.
- **`W2-L1-H2` (`bn254_migration.py`):** Switched to full-text multiline scanning with `address(uint160(...))`, bare 20-byte precompile literals, optional `0x` hex primes, and all 7 EIP-2537 precompile identifiers.
- **`W2-L1-H3` (`bn254_migration.py`):** Made `strip_code_comments(text, ext, blank_strings)` extension-aware (`#` only for `.py`/`.yaml`/`.yml`/`.toml`), added Rust lifetime & JS/Go backtick & Python triple-quoted/raw string handling, and blanked string literals before positive EIP-2537/STARK readiness checks.
- **`W2-L1-H4` (`secp256k1_custody.py`):** Added strict finite non-negative numeric parsing (rejecting `NaN`/`Inf`/`bool`), strict boolean parsing (rejecting `"false"`-as-`True`), strict BIP-173/350 Bech32 single-case charset & Base58Check validation, raw SEC1 P2PK hex detection, and higher-risk override on declaration/address mismatches.
- **`W2-L1-M1` (`BN254TimelockGuard.sol`):** Made `vetoExitBatch` non-reverting on already-executed/vetoed IDs and added atomic `pauseAndVetoBatch`.
- **`W2-L1-M2` (`lean/CMjZero.lean`):** Paired exact `bn254_lambda` and `bls12_381_lambda` eigenvalues so $\phi(G) = \lambda G$ holds for all 3 standard generators (`secp256k1`, `BN254`, `BLS12-381`), added `secp256k1_lambda` nontriviality bounds, and proved `cm_j0_glv_x_distinct` constructively.
- **`W2-L1-M3` (`bn254_migration.py`):** Replaced 19-anchor interpolation with the exact 128-entry EIP-2537 G1 MSM Pippenger discount table (`0/128` mismatches vs `research/wave2/docs/eip-2537.md`).
- **`W2-L1-M4` (`attack_sim.py`):** Upgraded Attack 6 to executable toy-curve `E(F_977)` ECDSA signing + ECDLP recovery + forged redirect signature alongside full `CommitRevealCustodyVault` state-machine verification.
- **`W2-L1-L1` / `W2-L1-L2` / `W2-L1-L3`:** Corrected `SemaevS3Root.lean` Theorem 6 docstring sign (`P3=(257,661)`), added `offset + 64 > data.length` guard + `verifyG2Subgroup` in `EIP2537BLS12381Verifier.sol`, aligned `25 x 1h buckets` comment in `BN254TimelockGuard.sol`, and migrated `cbom.py` tool metadata from deprecated `author` to CycloneDX 1.6 `authors`.

### Loop 2 Findings Resolved (`6 / 6`)
- **`W2-L2-H1` (`bn254_migration.py`):** Replaced 1-level regex with balanced-parenthesis `_iter_evm_call_targets()` handling arbitrary nesting (`staticcall(sub(gas(), mul(2, 1000)), 8, ...)`) plus `delegatecall`/`callcode` with zero false positives on args 3–6.
- **`W2-L2-H2` (`bn254_migration.py`):** Added Rust raw-string (`r#*"..."#*` / `br#*"..."#*`) scanner in `strip_code_comments()` blocking multiline and inner-quote STARK spoofing.
- **`W2-L2-M1` (`CommitRevealCustodyVault.sol`):** Added `notPaused` modifier to `emergencyPause()` so concurrent incident responders never silently burn their single-use pause token.
- **`W2-L2-M2` (`secp256k1_custody.py`):** Enforced `math.isfinite(total_usd) and math.isfinite(exposed_usd)` after aggregation, rejecting IEEE-754 sum overflow (`1e308 + 1e308`).
- **`W2-L2-M3` (`secp256k1_custody.py`):** Extended fail-closed Bitcoin address format verification to ALL hash-hidden script types (`P2WPKH`, `P2WSH`, `P2PKH`, `P2SH`).
- **`W2-L2-L1` (`CommitRevealCustodyVault.sol`):** Rejected `address(this)` in both `constructor` and `approveRotateGuardian`.

### Loop 3 Advisory Polish Resolved (`1 / 1`)
- **`W2-L3-L1` (`bn254_migration.py`):** Scoped `_iter_evm_call_targets` strictly to `{".sol", ".yul"}` and prepended `(?<!\.)` to `_EVM_CALL_HEAD_RE`, eliminating cross-language `fn.call(this, 12)` false positives in JavaScript/TypeScript.
