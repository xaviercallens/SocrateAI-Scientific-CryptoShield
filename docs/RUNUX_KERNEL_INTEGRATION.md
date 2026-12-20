# RunuX Rust Kernel Integration (`runux_kcore`)

This document describes how SocrateAI CryptoShield integrates verified pure-`core` primitives from **[`xaviercallens/runux`](https://github.com/xaviercallens/runux)** (commit `7e60f35`, MIT license) alongside the companion **[`xaviercallens/rust-linux-mini-kernel`](https://github.com/xaviercallens/rust-linux-mini-kernel)** (`2813b68`) firewall design inside [`patches/wave3/runux_kernel/`](../patches/wave3/runux_kernel/).

## Epistemic Status

- **`VERIFIED_CODE`**: Vendored `kcore` modules (`bitmap.rs`, `logring.rs`, `queue.rs`, `udp.rs`), bridge wrappers (`src/runux_kcore/mod.rs`), daemon hardening (`runux-crypto-fw`), SHA-256 provenance verification (`UPSTREAM_PROVENANCE.json`), and license gate (`deny.toml`) are compiled and tested with `#![forbid(unsafe_code)]`, `#![deny(clippy::all)]`, and zero external crates.
- **Scope boundary (anti-overclaim)**: This integration runs `runux_kcore` inside the userspace `runux-crypto-fw` daemon and the `#![no_std]` `runux_pp26_4956_crypto_guard` library crate. It does **not** boot a full RunuX x86_64 kernel image inside CryptoShield CI or claim Aeneas/Lean 4 proofs covering the CryptoShield policy parser itself.

## What Is Vendored (Bit-for-Bit Verifiable)

All four files under `patches/wave3/runux_kernel/src/runux_kcore/` are copied unmodified from `xaviercallens/runux@7e60f35` (`crates/kcore/src/`), with SHA-256 digests pinned in [`UPSTREAM_PROVENANCE.json`](../patches/wave3/runux_kernel/src/runux_kcore/UPSTREAM_PROVENANCE.json):

| Module | Purpose in CryptoShield | Properties |
| :--- | :--- | :--- |
| `bitmap.rs` | Backs `BoundedSlotPool<WORDS>` and `EspSaSlotTable<WORDS>` for O(1) lowest-free slot allocation, duplicate-SPI rejection, and double-free detection. | `#![no_std]`, zero `alloc`, zero `unsafe` |
| `logring.rs` | Backs `TelemetryRing<16384>` inside `runux-crypto-fw` for bounded 16 KiB forensic event retention that prevents log-flood OOM. | `#![no_std]`, zero `alloc`, zero `unsafe` |
| `queue.rs` | Backs `AuditEventQueue<256>` for non-blocking bounded FIFO drop/would-drop event codes with explicit overflow accounting (`runux_queue_dropped`). | `#![no_std]`, zero `alloc`, zero `unsafe` |
| `udp.rs` | Backs `inspect_ethernet_ipv4_ikev2_frame` and `inspect_ethernet_ipv4_quic_frame` to verify Ethernet framing, non-fragmentation, exact lengths, and RFC 1071 IPv4 header checksums before PP-26-4956 / RFC 8784 inspection. Uses Charon/Aeneas-friendly index loops upstream. | `#![no_std]`, zero `alloc`, zero `unsafe` |

**Intentionally excluded:** `crates/kcore/src/funnel.rs` requires `alloc::vec::Vec` and is therefore excluded to keep the `runux_pp26_4956_crypto_guard` library strictly zero-`alloc` pure `core`. It remains a candidate for future large static allowlist caches.

## Security & Performance Hardening in `runux-crypto-fw`

1. **Bounded forensic ring (`TelemetryRing<16384>`)**: Policy `DROP`/`WOULD_DROP` and resource-limit events push into a fixed 16 KiB inline buffer rather than growing heap memory under flood.
2. **Non-blocking audit queue (`AuditEventQueue<256>`)**: Compact `(proto_code, reason_code)` entries never block packet forwarding when saturated; overflows increment `queue_dropped`.
3. **Hard `per_ip` table bound (`max_tracked_ips`)**: `Metrics::try_acquire_ip` now enforces an explicit upper bound sized from `--max-conns` so distinct attacker IPs can never grow the tracking `HashMap` unboundedly.
4. **Zero-allocation L2/L3/L4 frame guards**: Raw Ethernet/IPv4/UDP frames fail closed as `DropReason::MalformedPacket` on bad RFC 1071 IPv4 checksums, fragmentation flags, or truncated lengths before invoking protocol parsers.
5. **Additive telemetry**:
   - `GET /metrics` keeps all existing fields and adds `runux_kcore_commit`, `runux_ring_events`, `runux_queue_len`, and `runux_queue_dropped`.
   - `GET /runux-status` returns `{"engine":"runux-kcore","upstream_repo":"xaviercallens/runux","commit":"7e60f35","ring_capacity_bytes":16384,"events_pushed":...,"queue_capacity":256,"queue_len":...,"queue_dropped":...,"max_tracked_ips":...}`.
6. **License gate (`deny.toml`)**: Mirrors `xaviercallens/runux/deny.toml` (MIT / Apache-2.0 / 0BSD / BSD / Zlib / ISC / Unicode only; GPL refused).

## Verification Commands

```bash
cargo test --manifest-path patches/wave3/runux_kernel/Cargo.toml
cargo build --release --manifest-path patches/wave3/runux_kernel/Cargo.toml
cargo run --manifest-path sdk/rust_embed_example/Cargo.toml
CARGO_BIN="$(which cargo)" bash deploy/local_validate_firewall.sh
PYTHONPATH=src python3 -W error::SyntaxWarning -m unittest tests/test_runux_kcore_integration.py tests/test_validation_wire_policy.py -v
```
