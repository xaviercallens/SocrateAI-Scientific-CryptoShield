# Live Cloud Platform Validation & Multi-Agent Attack Report — GCP `e2-micro` Spot VM

> **Note (December 2026 independent validation):** the reviews recorded here are internal reviews by the authors' AI agents (`.agents/agents/`); no external audit had been performed. "APPROVED" means the internal agents found no open issue, not an external sign-off. See [`independent_validation_2026-12.md`](independent_validation_2026-12.md) for the first external review and its findings.

**Date:** December 8, 2026  
**Target Instance:** `runux-crypto-fw-vm` (`e2-micro`, `SPOT` / `preemptible=true`, `us-central1-a`, `10GB pd-standard`, Debian 12)  
**External IP:** `<VM public IP, redacted>` | **Internal IP:** `<VM internal IP, redacted>`  
**Ingress Firewall Rule:** `allow-runux-crypto-fw-validation` (strict single-IP `/32`, `tcp:8443,udp:8500,tcp:8080`, `logConfig.enable=true`)  
**Binary Deployed:** `runux-crypto-fw` (`582 KB` zero-unsafe Rust release ELF, `#![no_std]` library core, zero TLS termination)  
**Live Result:** **`19/19 PASSED` (`all_passed=True`) — 0 CRITICAL, 0 HIGH, 0 MEDIUM, 0 LOW residual findings**

> **Configuration caveat (validation finding C3).** This run validated the firewall with `require_hybrid_pqc=false` and `strict_client_groups=false` (recorded in [`gcp_live_attack_suite_results.json`](gcp_live_attack_suite_results.json)), **not the v2 defaults** (`require_hybrid_pqc=true`). Every "19/19" figure below refers to that non-default configuration. It is a one-off measurement and is not re-run by CI. The VM addresses were redacted from this Markdown report in December 2026 (the JSON evidence file is left unchanged as recorded).

---

## 1. Epistemic Summary
- **`VERIFIED_OBSERVATION`:** Live WAN traffic tests across the public internet (Europe → GCP `us-central1-a`), `systemd-analyze security`, `/proc/<pid>/fd` zero-termination verification, and `journalctl` JSON drop logs.
- **`OFFICIAL_POLICY`:** CNSA 2.0 (`TLS_AES_256_GCM_SHA384`; `P-384`/`ecdsa-with-SHA384` belong to CNSA 1.0 and are not a mitigation against a structural ECDLP advance); IETF RFC 8446 (§4.1.4 HRR, §D.4 Middlebox Compatibility CCS), RFC 7296 (`SK=46`), RFC 8784 (PPK).
- **`EXTERNAL_CLAIM_UNVERIFIED`** (unverifiable from public sources at time of review): NSA Advisory PP-26-4956 Actions 2, 3, 6; Google Chrome 164 (Mar 15, 2027 P-256 CA cutoff).

---

## 2. Live VM Footprint, Isolation & Hardening Telemetry

| Metric | Before Live Agent Audit | After Live Hardening | Verification Evidence |
| :--- | :---: | :---: | :--- |
| **Provisioning / Cost** | `e2-micro` SPOT | `e2-micro` SPOT (~$2–$3/mo) | `provisioningModel: SPOT`, `instanceTerminationAction: STOP` |
| **Memory Footprint (RSS)** | `1.12 MB` (`564 KB` cgroup) | `1.12 MB` (`MemoryMax=128M`) | `ps` & `systemctl show MemoryCurrent` |
| **Zero-Termination Key Boundary** | Verified (`0` key FDs) | Verified (`0` key FDs) | `runux-crypto-fw` UID `64913` cannot access `server.key` (`0600` UID `61524`) |
| **Live X.509 Cert Signature** | `ecdsa-with-SHA256` *(flagged)* | **`ecdsa-with-SHA384`** (`secp384r1`) | `openssl s_client \| openssl x509 -noout -text` |
| **`systemd-analyze security`** | `6.6 MEDIUM` *(flagged)* | **`1.2 OK :-)`** | Empty `CapabilityBoundingSet=`, `PrivateDevices=yes`, `SystemCallFilter=@system-service`, `UMask=0077`, `ProtectProc=invisible` |
| **VPC Firewall Logging** | `false` *(flagged)* | **`true`** (strict `/32`) | `gcloud compute firewall-rules update --enable-logging` |

---

## 3. Dual-Agent Live Cloud Findings & Closure (`crypto-redteam-attacker` + `cybersecurity-ecc-defender`)

Two of the authors' AI agents attacked and audited the live GCP Spot VM (`<VM public IP, redacted>`) in parallel:

| Finding ID | Agent | Severity | Live Observation | Remediation & Live Re-Verification |
| :--- | :--- | :---: | :--- | :--- |
| **`LIVE-RT-M1`** | Red-Team Attacker | MEDIUM | Sending `ch_p384 \|\| ch_p256` pipelined in a single TCP write passed `ch_p384` and forwarded trailing uninspected bytes into `io::copy` | Added non-blocking `client.peek(&mut [0u8; 1])` immediately after `ch_rec` before upstream connect (`UNEXPECTED_PIPELINED_CLIENT_BYTES`). **Live re-verified: `0B` TCP RST (`PASS`).** |
| **`LIVE-RT-M2`** | Red-Team Attacker | MEDIUM | 1 idle TCP socket on `:8080` stalled concurrent `GET /healthz` for `2.18s` (single-threaded HoL blocking) | Spawned bounded concurrent health workers (`MAX_HEALTH_CONNS = 8` + RAII `HealthConnGuard` + `1s` timeout). **Live re-verified: concurrent `/healthz` returned `200 OK` in `0.257s` (`PASS`).** |
| **`LIVE-RT-L1`** | Red-Team Attacker | LOW | `GET /metrics JUNK_NO_HTTP` returned `200 OK` due to prefix match | Enforced exact match against `HTTP/1.1` / `HTTP/1.0`. **Live re-verified: `404 Not Found` (`PASS`).** |
| **`LIVE-DEF-1`** | ECC Defender | MEDIUM | Ephemeral P-384 test cert signed with `ecdsa-with-SHA256` | Added `-sha384` to `openssl req -new -x509`. **Live re-verified: `ecdsa-with-SHA384` (`PASS`).** |
| **`LIVE-DEF-2`** | ECC Defender | MEDIUM | `runux-crypto-fw.service` exposure score `6.6 MEDIUM` | Hardened `runux-crypto-fw.service` with full systemd sandboxing. **Live re-verified: `1.2 OK :-)` (`PASS`).** |
| **`LIVE-DEF-3`** | ECC Defender | LOW | VPC firewall rule logging disabled & Secure Boot not explicitly set | Enabled `--enable-logging` and `--shielded-secure-boot` in `deploy_gcp_vm.sh`. |

---

## 4. Final Live Cloud Suite Results (`deploy/gcp_firewall/live_attack_suite.py` → `<VM public IP, redacted>`)

Full structured JSON output saved to [`reports/gcp_live_attack_suite_results.json`](gcp_live_attack_suite_results.json):

- **19/19 Scenarios PASSED (`all_passed=True`), with `require_hybrid_pqc=false` and `strict_client_groups=false` (not the v2 defaults):**
  1. `healthz_200` (`integration`) — `HTTP 200`
  2. `metrics_baseline` (`integration`) — `HTTP 200`
  3. `health_unknown_route_and_bad_http_ver_404` (`attack`, `LIVE-RT-L1`) — `GET /secret` & `JUNK_NO_HTTP` → `404 Not Found`
  4. `health_concurrent_no_hol_stall` (`attack`, `LIVE-RT-M2`) — concurrent `/healthz` during idle socket open → `HTTP 200` in `0.257s`
  5. `tls13_p256_downgrade_blocked` (`attack`) — real OpenSSL `s_client -groups P-256` DROPPED before backend
  6. `tls13_x25519_downgrade_blocked` (`attack`) — real OpenSSL `s_client -groups X25519` DROPPED before backend
  7. `tls13_p384_direct_allowed` (`integration`) — real OpenSSL `P-384` completed end-to-end (`TLS_AES_256_GCM_SHA384`)
  8. `tls13_hrr_dummy_ccs_allowed` (`integration`) — real OpenSSL `P-521:P-384` HRR + RFC 8446 §D.4 dummy CCS completed end-to-end
  9. `tls_duplicate_ext_smuggling_dropped` (`attack`) — `0B` EOF
  10. `tls_grease_ssl3_smuggling_dropped` (`attack`) — `0B` EOF
  11. `tls13_cipher_confusion_dropped` (`attack`) — `0B` EOF
  12. `tls_direction_confusion_serverhello_as_client_dropped` (`attack`) — `0B` EOF
  13. `tls_pipelined_multirecord_smuggling_dropped` (`attack`, `LIVE-RT-M1`) — `0B` TCP RST
  14. `tls_slowloris_cumulative_deadline_enforced` (`attack`) — terminated cleanly in `6.03s`
  15. `ikev2_group22_and_group25_dropped` (`attack`) — `100%` dropped
  16. `ikev2_missing_and_malformed_use_ppk_dropped` (`attack`) — `100%` dropped
  17. `ikev2_cleartext_presk_auth_dropped` (`attack`) — `100%` dropped
  18. `ikev2_compliant_and_10x_concurrent_burst_allowed` (`integration`) — `10/10` concurrent UDP relays echoed
  19. `metrics_delta_and_zero_leak_verified` (`integration`) — exact deltas (`tls_allow=+2, tls_drop=+8, ike_allow=+10, ike_drop=+5`), `active_conns=0`, `ike_inflight=0`.

- **Additional Live Red-Team Scenarios Verified Earlier in Campaign (All PASS):**
  - Fragmented TCP ClientHello (`3+2+10+rest` bytes with `TCP_NODELAY`): P-384 allowed, P-256 dropped.
  - Coalesced 2-handshake inside 1 TLS record & oversized `16385B` record header: dropped.
  - Pre-ClientHello dummy CCS & double dummy CCS flood during HRR: dropped.
  - 25× concurrent P-256 TCP attacks + simultaneous OpenSSL P-384 handshake: `25/25` blocked, P-384 succeeded in `2.33s`, `active_conns=0`.
  - Truncated 10B IKEv2, `more_p=0` smuggled Proposal #2 Group 22, non-zero KE reserved bytes, IKEv1 `0x10` version: `100%` dropped.
