# SocrateAI Scientific CryptoShield `v2.0.2` — Release Notes

**Release Tag:** `v2.0.2` (maintenance release; supersedes `v2.0.1`)
**License:** MIT

This is a CI, portability and packaging release. It changes no cryptographic policy, no Lean
theorem statement and no proof script.

## Fixed

- **CI was red on `main`.** elan only downloads the `v4.36.0` toolchain on the first `lean` call.
  In CI, that first call was the proof check of `CMjZero.lean` (alphabetically first), and the
  verifier, which also rejects any unexpected output, reported it as failed. With the toolchain
  resolved first and the `.lean` files unchanged, all five proofs check cleanly under Lean `v4.36.0`. The verifier
  (`socrate_crypto.mini_cirg._verify_lean_dir_zero_sorry`) now resolves the toolchain before
  checking, runs `lean` from the proof directory, and reports the Lean diagnostics on failure. The
  strict policy is unchanged: no `sorry`, no custom `axiom`, no `Classical.choice`, no warnings.
- **Live TLS audit with OpenSSL >= 3.5.** `audit_live_tls_endpoint` only parsed
  `Server Temp Key:`. OpenSSL 3.5+ prints `Peer Temp Key:` (or `Negotiated TLS1.3 group:`), so a
  compliant TLS 1.3 + P-384 endpoint was reported as non-compliant. All three forms are now parsed,
  still anchored after the certificate chain, so certificate DNs cannot spoof them.
- **`wireguard_psk_rotator.sh` on macOS/BSD.** The permission check used GNU-only `stat -c`; it now
  falls back to BSD `stat -f '%Lp'`.
- **Flaky Rust firewall test.** `handle_tls_client_enforces_pqc_ech_0rtt_smuggling_and_fragmentation`
  failed about 1 run in 15: the mock upstream closed its socket with unread ClientHello bytes, and the
  resulting TCP RST raced the proxy's ServerHello read. The mock now drains its socket before closing.
- **PDF report generator on macOS.** `scripts/generate_crypto_wave_pdf.py` now also finds Chromium or
  Google Chrome in their standard macOS application bundles.

## Changed

- **Lean toolchain pin.** New `lean-toolchain` file (`leanprover/lean4:v4.36.0`). CI installs the
  version it names, so local runs (via elan) and CI use the same Lean.
- **numpy is optional.** `numpy` moved from `dependencies` to the `sim` extra
  (`pip install "socrate-crypto[sim]"`). It is imported lazily, only by the numerical simulations
  (`attack_sim`, `leak_resilience_loop`, `mini_cirg` statistics, `lattice_reconciliation`). Without
  numpy those features raise an `ImportError` that names the extra. The CLI, the Web GUI and the
  auditors need only the standard library.
- **Portable test suite.** A test that needs an absent tool (the pinned Lean, `cargo`, a headless PDF
  renderer, numpy) is now skipped locally, and the reason is printed. CI sets
  `CRYPTOSHIELD_REQUIRE_TOOLCHAINS=1`, which turns any such skip into a failure.
- **README.** Added a live CI status badge. Measurements taken once on a cloud VM are now labelled as
  one-off measurements, not CI-verified facts.
