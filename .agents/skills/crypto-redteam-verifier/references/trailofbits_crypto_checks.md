# Cryptographic Red-Team & Trail of Bits Verification Checklist

*Distilled from `trailofbits/skills` (`constant-time-analysis`, `zeroize-audit`, `writing-lean-proofs`, `post-patch-validation`) and adapted for Wave 1–5 ECC/PQC releases.*

## 1. Constant-Time Execution Audit (`constant-time-analysis`)
- **Rule:** Secret scalars ($d$, ECDSA nonces $k$, PSK bytes) must NEVER control branches (`if`), array indices (lookup tables), or variable-latency CPU division/modulo instructions.
- **Verification:** Audit compiled Rust/C scalar multiplication and HMAC comparison routines for constant-time primitives (`subtle::ConstantTimeEq`, `hmac.compare_digest`, `bitcoin-core/secp256k1`, audited OpenSSL/BoringSSL).

## 2. Secret Zeroization Audit (`zeroize-audit`)
- **Rule:** Ephemeral private keys, ECDH shared secrets, and 256-bit WireGuard/RFC 8784 PSKs must be scrubbed from stack/heap memory on drop using compiler-barriered zeroization (`zeroize::ZeroizeOnDrop` in Rust, `OPENSSL_cleanse` in C)—never plain `memset` that LLVM/GCC dead-store elimination removes!
- **Verification:** Check drop implementations, panic unwind paths, and verify no plaintext keys appear in logs, crash dumps, or generated dry-run patches.

## 3. Lean 4 Formal Proof Hygiene (`writing-lean-proofs` + `lsernau/grh-lean`)
- **Rule:** Every Lean 4 theorem module MUST compile with exit code `0`, zero warnings, zero `sorryAx`, and explicit `#print axioms` showing only standard core axioms (`propext`, `Classical.choice`, `Quot.sound`).

## 4. Post-Patch Adversarial Validation (`post-patch-validation`)
- **Rule:** Every generated emergency patch (nginx, strongSwan, OpenSSH, cert-manager, Solidity guard, custody policy) MUST be scanned by `socrate_crypto.tls_pki_auditor` itself AND tested against adversarial inputs (case variations, multi-cert intermediate traps, malformed PEMs, downgrade ciphers) across **3 closed red-team loops**.
