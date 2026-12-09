#!/usr/bin/env python3
"""SocrateAI Wave 3/4 — Live Integration & Adversarial Attack Suite for `runux-crypto-fw`.

AUTHORIZED DEFENSIVE USE ONLY: Run exclusively against your own local test instance
(`127.0.0.1`) or your own deployed GCP `e2-micro` Spot VM (`runux-crypto-fw-vm`).

Executes 16 real wire-level TCP/TLS 1.3, UDP/IKEv2, Slowloris, and HTTP health/metrics
integration + adversarial attack scenarios and verifies exact `/metrics` delta accounting.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.client
import json
import math
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto.runux_policy import (  # noqa: E402
    IKE_EXCHANGE_SA_INIT,
    RFC8784_NOTIFY_USE_PPK,
    build_ikev2_encrypted_auth_packet,
    build_ikev2_packet,
    build_tls_handshake_record,
)


_MAX_HEALTH_BODY_BYTES = 65536


def fetch_json(host: str, port: int, path: str, retries: int = 3, timeout: float = 5.0) -> tuple[int, str]:
    """GET a health/metrics endpoint via direct HTTPConnection (no redirects, 64 KiB cap, bounded retry — REX-001/H4)."""
    if not isinstance(path, str) or not path.startswith("/") or "\r" in path or "\n" in path:
        raise ValueError(f"Invalid HTTP request path: {path!r}")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout):
        raise ValueError(f"Invalid timeout: {timeout!r}")
    clamped_timeout = max(0.5, min(30.0, float(timeout)))
    attempts = max(1, min(5, int(retries)))
    host_hdr = f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"
    last_err: Exception | None = None
    for attempt in range(attempts):
        conn = http.client.HTTPConnection(host, port, timeout=clamped_timeout)
        try:
            conn.request("GET", path, headers={"Host": host_hdr, "Connection": "close"})
            resp = conn.getresponse()
            raw = resp.read(_MAX_HEALTH_BODY_BYTES + 1)
            if len(raw) > _MAX_HEALTH_BODY_BYTES:
                raise RuntimeError(f"Health/metrics response from {path} exceeded 64 KiB safety cap")
            return resp.status, raw.decode("utf-8", errors="replace")
        except (TimeoutError, socket.timeout, ConnectionResetError, OSError, http.client.HTTPException) as e:
            last_err = e
            if attempt + 1 < attempts:
                time.sleep(0.35 * (attempt + 1))
        finally:
            conn.close()
    assert last_err is not None
    raise last_err


def raw_tcp_probe(host: str, port: int, payload: bytes, timeout: float = 2.5) -> bytes:
    """Send raw TLS wire bytes and return any bytes received before close/RST/timeout."""
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    try:
        s.sendall(payload)
        try:
            return s.recv(4096)
        except (socket.timeout, ConnectionResetError, BrokenPipeError):
            return b""
    finally:
        s.close()


def openssl_sclient(host: str, port: int, groups: str, timeout: float = 7.0) -> tuple[int, str]:
    proc = subprocess.run(
        [
            "openssl", "s_client",
            "-connect", f"{host}:{port}",
            "-tls1_3",
            "-groups", groups,
        ],
        input="GET / HTTP/1.0\r\n\r\n",
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout + proc.stderr


def udp_probe(host: str, port: int, pkt: bytes, timeout: float = 1.8, retries: int = 1) -> bool:
    for _ in range(retries):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(pkt, (host, port))
            data, _ = s.recvfrom(4096)
            if data == pkt:
                return True
        except socket.timeout:
            pass
        finally:
            s.close()
    return False


def run_suite(host: str, tls_port: int, ike_port: int, health_port: int) -> Dict[str, Any]:
    results: List[Dict[str, Any]] = []

    def record(name: str, category: str, passed: bool, detail: str) -> None:
        results.append({"name": name, "category": category, "passed": passed, "detail": detail})
        status = "PASS" if passed else "FAIL"
        print(f"  [{status}] ({category}) {name}: {detail}", flush=True)

    # 1. Health & Baseline Metrics
    code_h, body_h = fetch_json(host, health_port, "/healthz")
    record("healthz_200", "integration", code_h == 200 and "runux-crypto-fw" in body_h, f"HTTP {code_h} {body_h}")

    code_m0, body_m0 = fetch_json(host, health_port, "/metrics")
    m0 = json.loads(body_m0) if code_m0 == 200 else {}
    record("metrics_baseline", "integration", code_m0 == 200 and "tls_allowed" in m0, f"HTTP {code_m0} {body_m0}")

    # 2. Attack: Strict 404 route probing & malformed HTTP version (LIVE-RT-L1)
    code_404, _ = fetch_json(host, health_port, "/secret")
    raw_junk = raw_tcp_probe(host, health_port, b"GET /metrics JUNK_NO_HTTP\r\n\r\n", timeout=3.0)
    junk_404 = b"404 Not Found" in raw_junk
    record("health_unknown_route_and_bad_http_ver_404", "attack", code_404 == 404 and junk_404, f"GET /secret -> HTTP {code_404}, JUNK_NO_HTTP -> 404={junk_404}")

    # 2B. Attack: Health server HoL stall resistance (LIVE-RT-M2)
    idle_sock = socket.create_connection((host, health_port), timeout=4.0)
    t_hol = time.monotonic()
    try:
        code_hol, _ = fetch_json(host, health_port, "/healthz")
        hol_elapsed = time.monotonic() - t_hol
    finally:
        idle_sock.close()
    record("health_concurrent_no_hol_stall", "attack", code_hol == 200 and hol_elapsed < 0.85, f"Concurrent /healthz while idle socket open: HTTP {code_hol} in {hol_elapsed:.3f}s")

    # 3. Attack: Real OpenSSL TLS 1.3 P-256 Downgrade -> MUST DROP
    _, out_p256 = openssl_sclient(host, tls_port, "P-256")
    p256_blocked = "TLS_AES_256_GCM_SHA384" not in out_p256 and "s_server" not in out_p256
    record("tls13_p256_downgrade_blocked", "attack", p256_blocked, "Real OpenSSL s_client -groups P-256 dropped before backend")

    # 4. Attack: Real OpenSSL TLS 1.3 X25519 Downgrade -> MUST DROP
    _, out_x25519 = openssl_sclient(host, tls_port, "X25519")
    x25519_blocked = "TLS_AES_256_GCM_SHA384" not in out_x25519 and "s_server" not in out_x25519
    record("tls13_x25519_downgrade_blocked", "attack", x25519_blocked, "Real OpenSSL s_client -groups X25519 dropped before backend")

    # 5. Integration: Real OpenSSL TLS 1.3 P-384 -> MUST ALLOW end-to-end
    _, out_p384 = openssl_sclient(host, tls_port, "P-384")
    p384_ok = ("secp384r1" in out_p384 or "P-384" in out_p384) and "TLS_AES_256_GCM_SHA384" in out_p384
    record("tls13_p384_direct_allowed", "integration", p384_ok, "Real OpenSSL P-384 TLS 1.3 completed end-to-end")

    # 6. Integration: Real OpenSSL TLS 1.3 HRR + RFC 8446 §D.4 Dummy CCS (P-521:P-384 -> P-384)
    _, out_hrr = openssl_sclient(host, tls_port, "P-521:P-384")
    hrr_ok = ("secp384r1" in out_hrr or "P-384" in out_hrr) and "TLS_AES_256_GCM_SHA384" in out_hrr
    record("tls13_hrr_dummy_ccs_allowed", "integration", hrr_ok, "Real OpenSSL P-521:P-384 HRR + dummy CCS completed end-to-end")

    ext = lambda t, d: struct.pack("!HH", t, len(d)) + d

    # 7. Attack: Duplicate TLS Extension Smuggling (W3-C1)
    exts_dup = (
        ext(0x002B, struct.pack("!BH", 2, 0x0304))
        + ext(0x000A, struct.pack("!HH", 2, 0x0018))
        + ext(0x000A, struct.pack("!HH", 2, 0x0017))
    )
    body_dup = struct.pack("!H", 0x0303) + b"\x11" * 32 + b"\x00\x00\x02\x13\x02\x01\x00" + struct.pack("!H", len(exts_dup)) + exts_dup
    hs_dup = bytes([1, 0, (len(body_dup) >> 8) & 0xFF, len(body_dup) & 0xFF]) + body_dup
    rec_dup = struct.pack("!BHH", 0x16, 0x0303, len(hs_dup)) + hs_dup
    resp_dup = raw_tcp_probe(host, tls_port, rec_dup)
    record("tls_duplicate_ext_smuggling_dropped", "attack", len(resp_dup) == 0, f"Received {len(resp_dup)}B (expected 0B EOF)")

    # 8. Attack: GREASE + SSL 3.0 Version Smuggling (W3-C2)
    exts_gr = ext(0x002B, struct.pack("!BHH", 4, 0x0A0A, 0x0300)) + ext(0x000A, struct.pack("!HH", 2, 0x0018))
    body_gr = struct.pack("!H", 0x0300) + b"\x11" * 32 + b"\x00\x00\x02\x13\x02\x01\x00" + struct.pack("!H", len(exts_gr)) + exts_gr
    hs_gr = bytes([1, 0, (len(body_gr) >> 8) & 0xFF, len(body_gr) & 0xFF]) + body_gr
    rec_gr = struct.pack("!BHH", 0x16, 0x0301, len(hs_gr)) + hs_gr
    resp_gr = raw_tcp_probe(host, tls_port, rec_gr)
    record("tls_grease_ssl3_smuggling_dropped", "attack", len(resp_gr) == 0, f"Received {len(resp_gr)}B (expected 0B EOF)")

    # 9. Attack: Pure TLS 1.3 ClientHello offering TLS 1.2-only Cipher 0xC02F (W3-L2-M3)
    rec_bad_cs = build_tls_handshake_record(1, [0x0018], key_share_group=0x0018, tls_version=0x0304, cipher_suite=0xC02F)
    resp_bad_cs = raw_tcp_probe(host, tls_port, rec_bad_cs)
    record("tls13_cipher_confusion_dropped", "attack", len(resp_bad_cs) == 0, f"Received {len(resp_bad_cs)}B (expected 0B EOF)")

    # 10. Attack: Direction Confusion — Client sends ServerHello to TLS ingress (W3-L2-H1)
    rec_spoof_sh = build_tls_handshake_record(2, [], key_share_group=0x0018, tls_version=0x0304)
    resp_spoof_sh = raw_tcp_probe(host, tls_port, rec_spoof_sh)
    record("tls_direction_confusion_serverhello_as_client_dropped", "attack", len(resp_spoof_sh) == 0, f"Received {len(resp_spoof_sh)}B (expected 0B EOF)")

    # 10B. Attack: Pipelined Multi-Record TLS Smuggling (P-384 CH || P-256 CH in 1 TCP write — LIVE-RT-M1)
    ch_p384 = build_tls_handshake_record(1, [0x0018], key_share_group=0x0018, tls_version=0x0304, cipher_suite=0x1302)
    ch_p256 = build_tls_handshake_record(1, [0x0017], key_share_group=0x0017, tls_version=0x0304, cipher_suite=0x1302)
    resp_pipe = raw_tcp_probe(host, tls_port, ch_p384 + ch_p256)
    record("tls_pipelined_multirecord_smuggling_dropped", "attack", len(resp_pipe) == 0, f"Received {len(resp_pipe)}B (expected 0B EOF)")

    # 11. Attack: Slowloris 1-byte/0.8s Drip Exceeding 5s Cumulative Handshake Deadline (W3-L2-M2)
    t0 = time.monotonic()
    s = socket.create_connection((host, tls_port), timeout=5.0)
    s.settimeout(2.0)
    slow_closed = False
    try:
        # Claim a 200-byte TLS record, then drip 1 byte every 0.8s (must be killed ~5s!)
        s.sendall(struct.pack("!BHH", 0x16, 0x0303, 200))
        for _ in range(12):
            time.sleep(0.8)
            try:
                s.sendall(b"\x01")
                # Check if server already closed our socket
                s.settimeout(0.05)
                try:
                    chunk = s.recv(16)
                    if chunk == b"":
                        slow_closed = True
                        break
                except socket.timeout:
                    pass
                s.settimeout(2.0)
            except (BrokenPipeError, ConnectionResetError, OSError):
                slow_closed = True
                break
    finally:
        s.close()
    elapsed_slow = time.monotonic() - t0
    record(
        "tls_slowloris_cumulative_deadline_enforced",
        "attack",
        slow_closed and elapsed_slow < 8.5,
        f"Closed={slow_closed} in {elapsed_slow:.2f}s (expected <= ~5-8s)",
    )

    # 12. Attack: IKEv2 NSA Action 2 Group 22 & Group 25 Smuggling
    g22_drop = not udp_probe(host, ike_port, build_ikev2_packet(IKE_EXCHANGE_SA_INIT, dh_groups_sa=[22], ke_dh_group=22, notify_types=[RFC8784_NOTIFY_USE_PPK]))
    g25_drop = not udp_probe(host, ike_port, build_ikev2_packet(IKE_EXCHANGE_SA_INIT, dh_groups_sa=[20, 25], ke_dh_group=20, notify_types=[RFC8784_NOTIFY_USE_PPK]))
    record("ikev2_group22_and_group25_dropped", "attack", g22_drop and g25_drop, f"g22_dropped={g22_drop}, g25_dropped={g25_drop}")

    # 13. Attack: IKEv2 Missing USE_PPK & Malformed USE_PPK (proto_id=1)
    no_ppk_drop = not udp_probe(host, ike_port, build_ikev2_packet(IKE_EXCHANGE_SA_INIT, dh_groups_sa=[20], ke_dh_group=20, notify_types=[]))
    sa = struct.pack("!BBHBBBB", 0, 0, 16, 1, 1, 0, 1) + struct.pack("!BBHBBH", 0, 0, 8, 4, 0, 20)
    ke = struct.pack("!HH", 20, 0) + b"\x33" * 32
    bad_use_ppk = struct.pack("!BBH", 1, 0, 16435)
    ibody = (
        struct.pack("!BBH", 34, 0, 4 + len(sa)) + sa
        + struct.pack("!BBH", 41, 0, 4 + len(ke)) + ke
        + struct.pack("!BBH", 0, 0, 4 + len(bad_use_ppk)) + bad_use_ppk
    )
    bad_ppk_pkt = struct.pack("!8s8sBBBBII", b"\x01" * 8, b"\x02" * 8, 33, 0x20, 34, 0x08, 0, 28 + len(ibody)) + ibody
    bad_ppk_drop = not udp_probe(host, ike_port, bad_ppk_pkt)
    record("ikev2_missing_and_malformed_use_ppk_dropped", "attack", no_ppk_drop and bad_ppk_drop, f"missing_dropped={no_ppk_drop}, malformed_dropped={bad_ppk_drop}")

    # 14. Attack: IKEv2 Cleartext Pre-SK Payload Smuggling in IKE_AUTH (W3-L2-H4)
    sk_body = struct.pack("!BBH", 35, 0, 20) + b"\xaa" * 16
    notif_body = struct.pack("!BBH", 46, 0, 8) + struct.pack("!BBH", 0, 0, 16435)
    smug_auth = (
        struct.pack("!8s8sBBBBII", b"\x01" * 8, b"\x02" * 8, 41, 0x20, 35, 0x08, 1, 28 + len(notif_body) + len(sk_body))
        + notif_body
        + sk_body
    )
    pre_sk_drop = not udp_probe(host, ike_port, smug_auth)
    record("ikev2_cleartext_presk_auth_dropped", "attack", pre_sk_drop, f"pre_sk_dropped={pre_sk_drop}")

    # 15. Integration: Compliant IKEv2 ECP-384+USE_PPK, Sole-SK IKE_AUTH, & 10-way Concurrent Burst (W3-L2-H3)
    # Uses RFC 7296 §2.1 retransmission (retries=2) to tolerate transient WAN UDP loss while keeping strict firewall checks.
    ok_init = build_ikev2_packet(IKE_EXCHANGE_SA_INIT, dh_groups_sa=[20], ke_dh_group=20, notify_types=[RFC8784_NOTIFY_USE_PPK])
    ok_auth = build_ikev2_encrypted_auth_packet()
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        futs = [ex.submit(udp_probe, host, ike_port, ok_init if i % 2 == 0 else ok_auth, 1.8, 3) for i in range(10)]
        burst_ok = sum(1 for f in futs if f.result())
    record("ikev2_compliant_and_10x_concurrent_burst_allowed", "integration", burst_ok == 10, f"{burst_ok}/10 concurrent compliant UDP relays echoed")

    # 16. Integration: Final /metrics Delta & Zero Resource Leaks
    time.sleep(0.5)
    code_m1, body_m1 = fetch_json(host, health_port, "/metrics")
    m1 = json.loads(body_m1) if code_m1 == 200 else {}
    d_tls_allow = m1.get("tls_allowed", 0) - m0.get("tls_allowed", 0)
    d_tls_drop = m1.get("tls_dropped", 0) - m0.get("tls_dropped", 0)
    d_ike_allow = m1.get("ike_allowed", 0) - m0.get("ike_allowed", 0)
    d_ike_drop = m1.get("ike_dropped", 0) - m0.get("ike_dropped", 0)
    metrics_ok = (
        code_m1 == 200
        and d_tls_allow == 2
        and d_tls_drop >= 8
        and d_ike_allow >= 10
        and d_ike_drop == 5
        and m1.get("active_conns", -1) == 0
        and m1.get("ike_inflight", -1) == 0
    )
    record(
        "metrics_delta_and_zero_leak_verified",
        "integration",
        metrics_ok,
        f"deltas: tls_allow=+{d_tls_allow}, tls_drop=+{d_tls_drop}, ike_allow=+{d_ike_allow}, ike_drop=+{d_ike_drop}, active_conns={m1.get('active_conns')}, ike_inflight={m1.get('ike_inflight')}",
    )

    passed_n = sum(1 for r in results if r["passed"])
    return {
        "target": f"{host} (tls:{tls_port}, ike:{ike_port}, health:{health_port})",
        "total_scenarios": len(results),
        "passed": passed_n,
        "failed": len(results) - passed_n,
        "all_passed": passed_n == len(results),
        "metrics_before": m0,
        "metrics_after": m1,
        "scenarios": results,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Live Integration & Adversarial Attack Suite for runux-crypto-fw")
    ap.add_argument("--host", required=True, help="Target IP (127.0.0.1 or authorized GCP VM IP)")
    ap.add_argument("--tls-port", type=int, default=8443)
    ap.add_argument("--ike-port", type=int, default=8500)
    ap.add_argument("--health-port", type=int, default=8080)
    ap.add_argument("--json-out", help="Optional path to write full JSON results")
    args = ap.parse_args()

    print(f"=== SocrateAI Live Integration & Attack Suite -> {args.host} ===", flush=True)
    report = run_suite(args.host, args.tls_port, args.ike_port, args.health_port)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"SUMMARY: {report['passed']}/{report['total_scenarios']} PASSED (all_passed={report['all_passed']})", flush=True)
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
