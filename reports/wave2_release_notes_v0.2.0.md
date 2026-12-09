# Release Notes — `v0.2.0-wave2` (Wave 2: Constructive Semaev/CM Lean 4 Proofs, `BN254` $\to$ `EIP-2537`/STARK Migration & `secp256k1` Custody Hardening)

> **Note (December 2026 independent validation):** the reviews recorded here are internal reviews by the authors' AI agents (`.agents/agents/`); no external audit had been performed. "APPROVED" means the internal agents found no open issue, not an external sign-off. See [`independent_validation_2026-12.md`](independent_validation_2026-12.md) for the first external review and its findings.


*Release Date: December 8, 2026 (Ahead of Schedule — 5-Day Production Roadmap targeting Monday Dec 14 `v1.0.0`)*  
*Verification Gate: **`APPROVED`** across 3 closed internal AI-agent red-team loops (`19/19` total findings resolved), `26/26` automated tests passing (`-W error::SyntaxWarning`), `29` constructive 0-`sorry` Lean 4.36.0 theorems across 3 files, `4/4` strict-portable skills passing.*

---

## Highlights & Deliverables

### 1. Wave 2 Research & Standards Corpus (`research/wave2/`)
- Primary specifications ingested: Ethereum **`EIP-2537`** (Pectra Final BLS12-381 precompiles `0x0b..0x11` & exact 128-entry G1/G2 Pippenger discount tables), Ethereum **`EIP-7702`**, Bitcoin **`BIP-360`**, Semaev **`ePrint 2004/031`**, Trail of Bits `guidelines-advisor`, `Consensys/gnark`, `safe-global/safe-smart-account`, `bitcoin-core/secp256k1`, `Verified-zkEVM/ArkLib`, and SocrateAI's local `Agora/Geometry/Weierstrass.lean`.

### 2. Two New Constructive 0-`sorry` Lean 4.36.0 Formal Proofs (`lean/`)
- **[`lean/SemaevS3Root.lean`](../lean/SemaevS3Root.lean)** (`6` theorems, `0 warnings`, `0 sorryAx`, `0 Classical.choice`): Proves the universal ring-level discriminant identity $T^2 - 4(x_1^3+Ax_1+B)(x_2^3+Ax_2+B) = (x_1-x_2)^2 S_3(A,B,x_1,x_2,x_3)$, the universal modular vanishing theorem over **every prime modulus $p$** and **every short Weierstrass curve**, the $j=0$ specialization, and concrete verification on $E(\mathbb{F}_{977}): y^2 = x^3 + 7$.
- **[`lean/CMjZero.lean`](../lean/CMjZero.lean)** (`17` theorems, `0 warnings`, `0 sorryAx`, `0 Classical.choice`): Extends SocrateAI's `Weierstrass.lean` ($j=0$ hexagonal lattice) to cryptographic prime fields, proving GLV endomorphism curve preservation, 6-element orbit membership, constructive pairwise x-coordinate distinctness (`cm_j0_glv_x_distinct`), order-3 identity, and **bit-for-bit verification of the real 254–381-bit paired GLV parameters $(\beta, \lambda)$ for `secp256k1`, `BN254`, and `BLS12-381`** ($\phi(G) = \lambda G$ verified on all three standard generators).

### 3. `BN254` $\to$ `EIP-2537` BLS12-381 / Hash-Based STARK Migration Engine (`src/socrate_crypto/bn254_migration.py`)
- Balanced-parenthesis EVM assembly scanner (`audit-bn254`) catching canonical `snarkjs` Groth16 calls (`staticcall(sub(gas(), 2000), 8, ...)`), `call`/`delegatecall`/`callcode`, `address(uint160(8))`, bare 20-byte precompile literals, and hardcoded `BN254` primes—with extension-aware comment/string stripping (Rust raw strings `r#"..."#`, lifetimes, JS backticks/`#private`, Python triple-quoted/raw strings).
- Exact EIP-1108 vs. EIP-2537 (all 128 official G1 Pippenger discounts) vs. Hash-Based STARK gas & security comparator.
- Hardened **[`patches/wave2/p0_bn254_migration/EIP2537BLS12381Verifier.sol`](../patches/wave2/p0_bn254_migration/EIP2537BLS12381Verifier.sol)** (`0x0b..0x11`, bounds-checked canonical `Fp < BLS12_P` validation, `verifyG1Subgroup` + `verifyG2Subgroup`) and upgraded rolling-24h (`25 x 1h` buckets) + non-reverting `vetoExitBatch` / `pauseAndVetoBatch` **[`BN254TimelockGuard.sol`](../patches/wave2/p0_bn254_migration/BN254TimelockGuard.sol)**.

### 4. `secp256k1` Exposed-Key Custody Scanner & Commit-Reveal Vault (`src/socrate_crypto/secp256k1_custody.py`)
- Offline fail-closed Bitcoin/Ethereum custody auditor (`audit-custody`) detecting `P2PK` (including raw SEC1 hex), `P2TR` Taproot, reused `P2WPKH`/`P2WSH`/`P2PKH`/`P2SH`, `tx_out_count > 0` EOAs, and `EIP7702_COMMIT_REVEAL` master-key re-delegation risk, with strict BIP-173/350 Bech32, Base58Check, and IEEE-754 overflow guards.
- Hardened standalone **[`patches/wave2/p1_secp256k1_custody/CommitRevealCustodyVault.sol`](../patches/wave2/p1_secp256k1_custody/CommitRevealCustodyVault.sol)** featuring M-of-N domain-separated hash commitments bound to `(chainId, address(this), guardianEpoch, nonce)`, mandatory reveal delay + expiry window, single-use per-guardian emergency pause tokens (blocking 1-of-N permanent freeze), `>= 2`-guardian cancellation, and M-of-N guardian key rotation/removal.

### 5. CycloneDX 1.6 CBOM Fidelity, Expanded Attack Simulations (6/6) & Skill Upgrades
- `cbom.py` now routes X.509 `subjectPublicKeyRef` through a CycloneDX 1.6 `related-crypto-material` (`public-key`) node linking to `algorithmRef`, and uses CycloneDX 1.6 `authors` metadata.
- `attack_sim.py` adds **Attack 5** (midnight 2x epoch burst & 23h02m boundary vs. 25-bucket rolling guard) and **Attack 6** (executable `E(F_977)` ECDSA/ECDLP key-recovery mempool front-run vs. full `CommitRevealCustodyVault` state machine).
- Updated `ecc-cryptanalysis-auditor` and `crypto-redteam-verifier` skills (`4/4` strict-portable lint clean).

---

## Next Up — Wave 3 (`v0.3.0-wave3`)
- `RunuX` Rust `#[no_std]` `ebpf_firewall` `PP-26-4956` Action 6 weak-crypto packet/TLS-SNI/cipher-suite blocker + `esp4`/`esp6` `RFC 8784` PPK mixing specs + `lean/GolayLeechReconciliation.lean` ($E_8$ / Golay $\Lambda_{24}$ reconciliation bounds) + 3-loop red-team sign-off.
