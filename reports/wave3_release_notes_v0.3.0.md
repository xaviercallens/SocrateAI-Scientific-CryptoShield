# Release Notes — `v0.3.0-wave3` (RunuX Zero-Unsafe Rust Firewall, RFC 8784 PPK & Constructive $E_8$/Golay Lean 4)

> **Note (December 2026 independent validation):** the reviews recorded here are internal reviews by the authors' AI agents (`.agents/agents/`); no external audit had been performed. "APPROVED" means the internal agents found no open issue, not an external sign-off. See [`independent_validation_2026-12.md`](independent_validation_2026-12.md) for the first external review and its findings.


**Release Date:** December 8, 2026  
**Tag:** `v0.3.0-wave3`  
**Red-Team Sign-Off:** **`APPROVED`** (3-loop internal AI-agent audit by `wave3-redteam-auditor`; 27/27 findings closed across Loops 1–2; 0 CRITICAL / 0 HIGH / 0 MEDIUM / 0 LOW remaining)

---

## Highlights

### 1. Constructive Lean 4.36.0 Lattice & Code Bounds (`VERIFIED_MATH`)
- [`lean/GolayLeechReconciliation.lean`](../lean/GolayLeechReconciliation.lean): **13 constructive theorems** verified with **0 errors, 0 warnings, 0 `sorryAx`, 0 `Classical.choice`**:
  - Exhaustive 4096-codeword weight enumerator of the extended binary Golay code $G_{24}$ `[24, 12, 8]`: `(1, 759, 2576, 759, 1, 0)`.
  - Exact pairwise minimum Hamming distance $d_{\min} = 8$ and $t = 3$ unique error-correction guarantee.
  - Leech lattice $\Lambda_{24}$ Construction A norm floor and $E_8$ even unimodular lattice scaling (`2E_8` squared norm divisible by 8 and $\ge 8$ for nonzero vectors).
- [`src/socrate_crypto/lattice_reconciliation.py`](../src/socrate_crypto/lattice_reconciliation.py): Exact $G_{24}$ `[24, 12, 8]` syndrome encoder/decoder + Conway–Sloane $O(8)$ $E_8$ Voronoi quantizer (strict `2^50` overflow guard & `rtol=0.0` membership verifier) + `cli.py simulate-lattice-recon`.

### 2. RunuX `#![no_std]` Zero-Unsafe Rust Kernel Crate & Intelligent Firewall Daemon (`OFFICIAL_POLICY`)
- [`patches/wave3/runux_kernel/`](../patches/wave3/runux_kernel/) (bit-for-bit parity with [`src/socrate_crypto/runux_policy.py`](../src/socrate_crypto/runux_policy.py)):
  - **`pp26_4956_ebpf_guard.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`):** Wire-level NSA PP-26-4956 Action 2 & Action 6 filter for TLS 1.3 (ClientHello, ServerHello, HelloRetryRequest, GREASE filtering, duplicate-extension rejection, strict TLS 1.3 vs TLS 1.2 cipher separation) and IKEv2 (`IKE_SA_INIT` multi-proposal DH allowlist `{16, 17, 18, 20, 21}`, sole-`SK=46` `IKE_AUTH` framing, post-decrypt initiator & responder RFC 8784 `PPK_IDENTITY`/`NO_PPK_AUTH` validation).
  - **`esp_rfc8784_ppk.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`):** Fail-closed RFC 8784 PPK keyring (`32..=128` byte PPKs), constant-time `ct_eq` `verify_ppk_id`, LLVM-DSE-resistant `AtomicU8`/`Ordering::SeqCst` + `compiler_fence` Drop zeroization, and RFC 4303 §2.1 reserved-SPI (`< 256`) rejection.
  - **`runux-crypto-fw` (`src/bin/runux_crypto_fw.rs`, 574 KB x86_64 release binary):** Zero-TLS-termination L4/L5 intelligent cryptographic firewall supporting RFC 8446 §D.4 HRR + dummy `ChangeCipherSpec`, cumulative `Instant` Slowloris deadline, bounded concurrent UDP IKEv2 relay (`MAX_IKE_INFLIGHT = 64` + `connect(upstream)`), fail-closed CLI, and strict `/healthz` + `/metrics` JSON telemetry.

### 3. Final Real-World Validation Stage (Local Rust Host + Low-Cost GCP `e2-micro` VM)
- Added **Final Real-World Validation Gate** to [`.agents/workflows/five-day-release-redteam-loop.md`](../.agents/workflows/five-day-release-redteam-loop.md).
- [`deploy/local_validate_firewall.sh`](../deploy/local_validate_firewall.sh): **Verified PASS live** on local Rust host (`rustc 1.100.1`) with real OpenSSL 3.0.22 `s_server`/`s_client` and UDP IKEv2 probes (**9/9 live probes PASS**, including live TLS 1.3 HelloRetryRequest + dummy CCS `P-521:P-384 -> P-384`).
- [`deploy/gcp_firewall/`](../deploy/gcp_firewall/): Dry-run-by-default low-cost GCP `e2-micro` (`us-central1-a`, 10 GB `pd-standard`, Always-Free eligible / ~\$6/mo) deployment, hardened `systemd` units (`DynamicUser=yes`, `MemoryMax=128M`, `ProtectSystem=strict`), strict single-IP `CALLER_IP/32` firewall rule, external validation script (`validate_gcp_vm.sh`), and 1-command teardown (`--teardown`).

### 4. Defensive Attack Simulations & Verification
- Added **Attacks 7 & 8** to [`src/socrate_crypto/attack_sim.py`](../src/socrate_crypto/attack_sim.py) (8/8 defensive attack simulations passing).
- **31/31** Python unit tests (`-W error::SyntaxWarning`), **6/6** Rust `cargo test`, **4/4** constructive Lean 4 proofs (`0 sorryAx`, `0 Classical.choice`), and **`SKILLS_LINT: PASS (0 errors, 0 warnings)`**.
