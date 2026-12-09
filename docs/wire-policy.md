# Wire policy and firewall availability (`runux-crypto-fw`)

This note describes how the TLS and IKEv2 wire inspectors decide, how the `runux-crypto-fw`
daemon applies those decisions, and what to expect when the firewall is placed in front of real
clients. The Python inspector (`socrate_crypto.runux_policy`) and the Rust guard
(`patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs`) implement the same logic; the shared
byte vectors in `patches/wave3/runux_kernel/tests/wire_vectors.txt` are checked by both test
suites.

## 1. TLS: the server's selection decides

The policy decision is taken on the **ServerHello** (and HelloRetryRequest), which is sent in the
clear even when Encrypted Client Hello is used:

| ServerHello check | Default (`--require-hybrid-pqc`) | `--allow-classical-p384-interim` |
|---|---|---|
| Version | TLS 1.3 only | TLS 1.3 only |
| Cipher suite | 0x1301 / 0x1302 / 0x1303 | same |
| Selected group | hybrid (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) or pure ML-KEM (MLKEM768, MLKEM1024) | the same, plus P-384 and P-521 |
| Key share length | must match the group (FIPS 203 / RFC 8446) | same |

A **ClientHello** is dropped only when it is malformed, uses 0-RTT `early_data`, offers a legacy
protocol version, or offers *no* allowlisted group or cipher suite. Legacy groups (P-192, P-224,
ffdhe2048) and legacy cipher suites (below 0x0100) that a client merely *offers* are recorded as
observations, counted in `/metrics`, and logged as an `OBSERVE` event with reason
`LEGACY_OFFER(...)`. They are not a reason to drop. This matters because:

- OpenSSL 3.x clients offer finite-field DHE suites (0x009E, 0x009F, 0x0067, 0x006B, 0x0033,
  0x0039) and static-RSA suites by default when TLS 1.2 is enabled, and list ffdhe2048 in
  `supported_groups`, even when they also offer X25519MLKEM768.
- Chrome offers static-RSA suites (0x002F, 0x0035, 0x009C, 0x009D) next to X25519MLKEM768.

DHE suites are forward-secret (ephemeral finite-field Diffie-Hellman). They are outside the modern
AEAD allowlist, but the code never reports them as "non-PFS".

If the client's key shares do not include an allowlisted group but `supported_groups` does, the
ClientHello is allowed: the server can answer with a HelloRetryRequest for an allowlisted group,
and that selection is checked.

### Structural checks (always on)

- `legacy_session_id` at most 32 bytes (RFC 8446 §4.1.2).
- Key share length per group: x25519 32, P-256 65, P-384 97, P-521 133, x448 56, ffdhe2048..8192
  256..1024, MLKEM768 1184 / 1088, MLKEM1024 1568 / 1568, X25519MLKEM768 1216 / 1120,
  SecP256r1MLKEM768 1249 / 1153, SecP384r1MLKEM1024 1665 / 1665 (ClientHello / ServerHello).
  Unknown groups are not length-checked.
- Every ClientHello key share group must appear in `supported_groups` (RFC 8446 §4.2.8).
- At most 16 key share entries, 64 extensions, 4 records and 32 KiB per handshake message;
  duplicate extensions are dropped.

### Group sets

`TLS_HYBRID_GROUPS` (hybrids only), `TLS_PURE_MLKEM_GROUPS` and their union
`TLS_PQ_OR_HYBRID_GROUPS`. The old name `TLS_HYBRID_PQC_GROUPS` is kept as a deprecated alias of the
union. In Rust: `is_tls_hybrid_group`, `is_tls_pure_mlkem_group`, `is_tls_pq_or_hybrid_group`
(`is_tls_hybrid_pqc_group` is kept as a deprecated alias).

### ECH

ECH (extension 0xFE0D) is **allowed by default**. Chrome sends GREASE ECH on every connection, so
blocking it blocks Chrome. The ServerHello check above still enforces the group. Use
`--block-ech` (Python: `allow_ech=False`) to block it. `--allow-ech` is still accepted and is now
a no-op.

### Lab-only strict options

`--strict-client-groups` drops a ClientHello that offers any group outside the allowlist, and
`--strict-client-ciphers` drops one that offers any suite below 0x0100. Both drop mainstream
browsers and OpenSSL clients. They are meant for lab measurements only and are not set in any
shipped configuration.

## 2. Firewall modes

```
runux-crypto-fw --mode monitor   # default: log WOULD_DROP and forward
runux-crypto-fw --mode enforce   # drop
```

- `--mode monitor` (the default) logs every policy failure with `"verdict":"WOULD_DROP"` and
  forwards the connection or datagram. A relayed handshake that tripped a check ends with
  `RELAYED_IN_MONITOR_MODE`; a clean one ends with `ALLOW` / `PP26_4956_COMPLIANT`.
- `--mode enforce` drops on policy failures.
- Both modes always enforce the resource limits (section 4) and close connections that cannot be
  parsed as TLS (read errors, no ClientHello, a double HelloRetryRequest, oversize handshakes).

**Why monitor is the default.** The firewall is a drop-in edge component. Under the default
hybrid policy, enforcement blocks every client that cannot negotiate a hybrid or ML-KEM group. In
most networks today that includes OpenSSL before 3.5, Go before 1.24, Java runtimes without hybrid
ML-KEM support, many mobile and IoT TLS stacks, and older browsers. A drop-in default that silently
cuts those clients off is an outage, not a control. Run in monitor mode first, read the counters
below, then switch to `--mode enforce`.

The shipped Docker Compose files take the mode from `RUNUX_FW_MODE` (default `monitor`); the
Dockerfile and `deploy/systemd/runux-crypto-fw.service` run in monitor mode. The GCP validation VM
unit (`deploy/gcp_firewall/runux-crypto-fw.service`) and `deploy/local_validate_firewall.sh` pass
`--mode enforce` explicitly because they measure drops.

`--allow-classical-p384-interim` admits standalone P-384 and P-521. That keeps CNSA 1.0 clients
working, but standalone P-384 gives no protection against a structural ECDLP advance or a
quantum attacker; only the hybrid and ML-KEM groups do.

Python: `apply_firewall_mode(decision, mode)` mirrors the Rust `mode_action` mapping.

### Counters (`GET /metrics`)

`mode`, `tls_allowed`, `tls_dropped`, `tls_would_drop`, `ike_allowed`, `ike_dropped`,
`ike_would_drop`, `quic_dropped`, `per_ip_rejected`, and the ClientHello offer counters
`ch_inspected`, `ch_hybrid_offered`, `ch_pq_or_hybrid_offered`, `ch_legacy_group_offered`,
`ch_legacy_cipher_offered`, `ch_ech_present`, plus `sh_hybrid_selected` and
`sh_pq_or_hybrid_selected`. The hybrid-offer share is `ch_hybrid_offered / ch_inspected`; the
share of handshakes that would pass enforcement is visible from `tls_would_drop`.

## 3. IKEv2

| Message | Rule |
|---|---|
| IKE_SA_INIT (34) | KE transforms and KE payload in {16, 17, 18, 20, 21}; RFC 9370 ADDKE transforms (types 6-12) in {NONE (0), ML-KEM-768 (36), ML-KEM-1024 (37)}; N(USE_PPK) required unless `--no-ppk-mandatory` |
| IKE_SA_INIT notify-only reply | Response flag set, only Notify / Vendor ID payloads, containing N(INVALID_KE_PAYLOAD) (17) naming an allowlisted group, or N(COOKIE) (16390) with 1-64 bytes |
| IKE_AUTH (35), CREATE_CHILD_SA (36), INFORMATIONAL (37), IKE_INTERMEDIATE (43), IKE_FOLLOWUP_KE (44) | the sole outer payload is SK (46) or an RFC 7383 SKF fragment (53), with non-empty ciphertext; SKF numbers are checked and non-first fragments must carry next-payload 0 |
| other exchange types | dropped (`UNSUPPORTED_IKE_EXCHANGE`) |

Rekeying (CREATE_CHILD_SA), dead-peer detection and deletes (INFORMATIONAL) and the RFC 9370
additional key exchanges (IKE_INTERMEDIATE, IKE_FOLLOWUP_KE) now pass. This matters for RFC 8784:
IKE_AUTH is still protected by the non-PPK SK_e, and RFC 8784 recommends rekeying the IKE SA
immediately after it is established, which needs CREATE_CHILD_SA. The wire filter cannot decrypt
SK, so the PPK checks of IKE_AUTH run post-decrypt
(`inspect_ikev2_decrypted_auth_payloads`).

ADDKE with ML-KEM-512 (35) or any classical group is dropped, in line with the project's strict
group floor.

**NAT traversal (UDP/4500).** Start the IKE listener with `--ike-udp-encap` when it receives
UDP/4500 traffic: the 4-byte non-ESP marker is stripped for inspection and the original datagram
is forwarded. ESP-in-UDP datagrams and NAT keepalives are not IKE messages and are not relayed by
this request/response proxy; route the ESP data plane around it. Python:
`inspect_ikev2_udp_encap_pp26_4956`, `strip_ike_non_esp_marker`; Rust: `inspect_ikev2_udp_encap`,
`strip_non_esp_marker`.

Not relayed yet: N(NO_PROPOSAL_CHOSEN) notify-only replies (the initiator times out instead of
failing fast).

## 4. Limits and timeouts

| Flag | Default | Notes |
|---|---|---|
| `--max-conns N` | 256 | global concurrent TLS connections (>= 1) |
| `--max-conns-per-ip N` | 32 | per source IP; `0` disables; capped at `--max-conns` |
| `--max-ike-inflight N` | 64 | concurrent IKE request/response relays |
| `--handshake-timeout-secs N` | 5 | wall-clock budget from ClientHello to the relayed ServerHello (1-300) |
| `--idle-timeout-secs N` | 300 | relay read/write idle timeout; `0` disables it for long-lived connections |
| `--ike-upstream-timeout-ms N` | 1000 | wait for the IKE responder's reply (1-60000) |

The per-IP cap stops one client from taking every slot. Behind an L4 load balancer that does not
preserve client addresses, every connection appears to come from the balancer: set
`--max-conns-per-ip 0` there and size `--max-conns` instead.

**PROXY protocol** (v1/v2) is not implemented. It is future work: it needs a trusted-sender
allowlist so that clients cannot forge their source address, and it changes which address the
per-IP cap sees.

## 5. Availability, HA and fail-open guidance

- The daemon fails closed: if it is down, the protected service is unreachable through it. Run at
  least two instances behind an L4 load balancer or DNS pool, with `GET /healthz` as the health
  check.
- Decide up front whether the path should fail open. Fail-open means a load-balancer or routing
  rule that sends traffic straight to the backend when no healthy instance is left; it trades the
  policy for availability and should be an explicit, logged operator decision.
- Monitor mode is the soft-fail setting: inspection, logging and counters stay on, but policy
  failures do not cut traffic.
- Long-lived connections (WebSockets, gRPC streams) need `--idle-timeout-secs` above their idle
  period, or `0`.

## 6. Compatibility notes

- Python `inspect_tls_handshake_pp26_4956`: `allow_ech` now defaults to `True`; new keyword
  `strict_client_ciphers`; results carry an `observations` dict. The reason
  `FORBIDDEN_NON_PFS_RSA_CIPHER_SUITE` no longer exists, and `FORBIDDEN_NON_PFS_CIPHER_SUITES` is
  now `NO_ALLOWLISTED_CIPHER_SUITE`. New reasons: `MALFORMED_SESSION_ID_LENGTH`,
  `INVALID_KEY_SHARE_LENGTH`, `KEY_SHARE_GROUP_NOT_IN_SUPPORTED_GROUPS`, `EXCESSIVE_KEY_SHARES`,
  `STRICT_LEGACY_CIPHER_SUITE_OFFERED`. `PP26_4956_FORBIDDEN_LEGACY_GROUP_OFFERED` and
  `PP26_4956_KEY_SHARE_NOT_ALLOWLISTED` are no longer produced.
- `build_tls_handshake_record` now writes RFC-correct key share lengths.
- Rust: `inspect_tls_handshake` now allows ECH; new `TlsPolicy`, `TlsObservations`,
  `inspect_tls_record_ex` and `inspect_tls_handshake_message_ex`; new `DropReason` variants 13-19
  (existing discriminants are unchanged). Unsupported IKE exchanges now report
  `UnsupportedIkeExchange` instead of `MalformedPacket`.
- `runux-crypto-fw`: default mode is `monitor`; ECH allowed by default (`--block-ech` to block);
  the relay idle timeout changed from a fixed 30 s to a configurable 300 s.
