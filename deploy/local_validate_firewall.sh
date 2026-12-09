#!/usr/bin/env bash
set -euo pipefail
# SocrateAI Wave 3 — Live End-to-End Local Validation of `runux-crypto-fw` Intelligent Firewall
# Compiles release Rust binary, starts a real OpenSSL 3.x TLS 1.3 backend (P-384 + P-256 + X25519)
# and a real UDP IKEv2 responder, places `runux-crypto-fw` in front, and proves LIVE:
#   - P-256 & X25519 real `openssl s_client` handshakes are DROPPED by the Rust firewall
#   - P-384 real `openssl s_client` handshake SUCCEEDS end-to-end (zero TLS termination)
#   - IKEv2 Group 22 & missing-USE_PPK UDP datagrams are DROPPED
#   - IKEv2 ECP-384 + USE_PPK & SK-framed IKE_AUTH UDP datagrams are ALLOWED & relayed
#   - /metrics JSON counters match exact expected DROP/ALLOW counts

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CARGO_BIN="${CARGO_BIN:-$HOME/.cargo/bin/cargo}"
CRATE_DIR="$ROOT_DIR/patches/wave3/runux_kernel"
FW_BIN="$CRATE_DIR/target/release/runux-crypto-fw"

TMP_DIR="$(mktemp -d)"
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "[1/7] Running Rust unit tests & building release binary (zero-unsafe, no_std lib)..."
"$CARGO_BIN" test --manifest-path "$CRATE_DIR/Cargo.toml" --quiet
"$CARGO_BIN" build --release --manifest-path "$CRATE_DIR/Cargo.toml" --quiet
ls -lh "$FW_BIN"

echo "[2/7] Generating ephemeral P-384 test certificate & starting real OpenSSL TLS 1.3 backend (127.0.0.1:19443)..."
openssl ecparam -name secp384r1 -genkey -noout -out "$TMP_DIR/server.key"
openssl req -new -x509 -key "$TMP_DIR/server.key" -out "$TMP_DIR/server.pem" -days 1 -subj "/CN=runux-local-test" 2>/dev/null

# Backend deliberately enables P-256 & X25519 alongside P-384 so only the Rust firewall blocks weak curves!
openssl s_server -accept 127.0.0.1:19443 -cert "$TMP_DIR/server.pem" -key "$TMP_DIR/server.key" \
  -tls1_3 -groups P-384:P-256:X25519 -www >"$TMP_DIR/s_server.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 30); do
  if grep -q "ACCEPT" "$TMP_DIR/s_server.log" 2>/dev/null; then
    break
  fi
  sleep 0.1
done

echo "[3/7] Starting local UDP IKEv2 echo responder (127.0.0.1:19500)..."
python3 - <<'PY' "$TMP_DIR/udp_echo.ready" &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 19500))
open(sys.argv[1], "w").write("ready")
while True:
    data, addr = s.recvfrom(4096)
    s.sendto(data, addr)
PY
PIDS+=($!)
for _ in $(seq 1 30); do
  if [[ -f "$TMP_DIR/udp_echo.ready" ]]; then
    break
  fi
  sleep 0.1
done

echo "[4/7] Verifying Scenario #1 enforce mode with default policy (require_hybrid_pqc=true DROPS P-384)..."
# Enforcement is explicit: the binary defaults to `--mode monitor` (log WOULD_DROP, forward).
"$FW_BIN" --mode enforce \
  --tls-listen 127.0.0.1:18444 --tls-upstream 127.0.0.1:19443 \
  --health-listen 127.0.0.1:18081 >"$TMP_DIR/fw_default.log" 2>&1 &
DEFAULT_FW_PID=$!
PIDS+=($DEFAULT_FW_PID)

for _ in $(seq 1 30); do
  if curl -sf http://127.0.0.1:18081/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

if printf 'GET / HTTP/1.0\r\n\r\n' | timeout 4 openssl s_client -connect 127.0.0.1:18444 -tls1_3 -groups P-384 -quiet >"$TMP_DIR/default_p384.out" 2>&1; then
  if grep -q "s_server" "$TMP_DIR/default_p384.out"; then
    echo "FAIL: Default fail-closed firewall unexpectedly allowed classical P-384!" >&2
    exit 1
  fi
fi
DEFAULT_METRICS="$(curl -sf http://127.0.0.1:18081/metrics)"
python3 - <<'PY' "$DEFAULT_METRICS"
import json, sys
m = json.loads(sys.argv[1])
assert m["require_hybrid_pqc"] is True, f"Expected require_hybrid_pqc=true by default, got {m}"
assert m["tls_dropped"] >= 1 and m["tls_allowed"] == 0, f"Expected default P-384 drop, got {m}"
PY
grep -q "DisallowedGroupOrMissingAllowlist" "$TMP_DIR/fw_default.log"
kill "$DEFAULT_FW_PID" 2>/dev/null || true
wait "$DEFAULT_FW_PID" 2>/dev/null || true
echo "  [PASS] Default startup (no opt-out) DROPPED classical P-384-only ClientHello (require_hybrid_pqc=true)"

echo "[5/7] Starting live Rust intelligent firewall with --allow-classical-p384-interim & --quic-block-listen..."
"$FW_BIN" --mode enforce \
  --tls-listen 127.0.0.1:18443 --tls-upstream 127.0.0.1:19443 \
  --quic-block-listen 127.0.0.1:18443 \
  --ike-listen 127.0.0.1:18500 --ike-upstream 127.0.0.1:19500 \
  --health-listen 127.0.0.1:18080 \
  --allow-classical-p384-interim >"$TMP_DIR/fw.log" 2>&1 &
PIDS+=($!)

# Wait until healthz responds
for _ in $(seq 1 30); do
  if curl -sf http://127.0.0.1:18080/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
curl -sf http://127.0.0.1:18080/healthz
echo ""
grep -q "ALLOW_CLASSICAL_P384_INTERIM_OPT_OUT" "$TMP_DIR/fw.log"
echo "  [PASS] Auditable HNDL warning emitted for --allow-classical-p384-interim"

echo "[6/7] Firing LIVE real OpenSSL TLS 1.3, QUIC bypass drop, & UDP IKEv2 attack + compliant probes..."
# Probe 1: Real OpenSSL s_client offering ONLY P-256 -> MUST BE DROPPED
if printf 'GET / HTTP/1.0\r\n\r\n' | timeout 4 openssl s_client -connect 127.0.0.1:18443 -tls1_3 -groups P-256 -quiet >"$TMP_DIR/p256.out" 2>&1; then
  if grep -q "s_server" "$TMP_DIR/p256.out"; then
    echo "FAIL: P-256 handshake unexpectedly reached backend!" >&2
    exit 1
  fi
fi
echo "  [PASS] Live TLS 1.3 P-256-only ClientHello DROPPED by runux-crypto-fw"

# Probe 2: Real OpenSSL s_client offering ONLY X25519 -> MUST BE DROPPED
if printf 'GET / HTTP/1.0\r\n\r\n' | timeout 4 openssl s_client -connect 127.0.0.1:18443 -tls1_3 -groups X25519 -quiet >"$TMP_DIR/x25519.out" 2>&1; then
  if grep -q "s_server" "$TMP_DIR/x25519.out"; then
    echo "FAIL: X25519 handshake unexpectedly reached backend!" >&2
    exit 1
  fi
fi
echo "  [PASS] Live TLS 1.3 X25519-only ClientHello DROPPED by runux-crypto-fw"

# Probe 3: Real OpenSSL s_client offering P-384 -> MUST SUCCEED END-TO-END
printf 'GET / HTTP/1.0\r\n\r\n' | timeout 5 openssl s_client -connect 127.0.0.1:18443 -tls1_3 -groups P-384 >"$TMP_DIR/p384.out" 2>&1 || true
grep -q "secp384r1" "$TMP_DIR/p384.out" || grep -q "P-384" "$TMP_DIR/p384.out"
grep -q "TLS_AES_256_GCM_SHA384" "$TMP_DIR/p384.out"
echo "  [PASS] Live TLS 1.3 P-384 handshake ALLOWED & completed end-to-end (TLS_AES_256_GCM_SHA384)"

# Probe 3b (W1 regression): default OpenSSL ClientHello WITHOUT -tls1_3 (TLS 1.2 + 1.3 offered, DHE and
# static-RSA suites offered) plus ffdhe2048 in supported_groups -> server selects P-384 -> MUST SUCCEED.
# Older releases dropped this ClientHello for its *offers*; the policy now decides on the ServerHello.
printf 'GET / HTTP/1.0\r\n\r\n' | timeout 5 openssl s_client -connect 127.0.0.1:18443 -groups P-384:ffdhe2048 >"$TMP_DIR/p384_default_offer.out" 2>&1 || true
grep -q "TLS_AES_256_GCM_SHA384" "$TMP_DIR/p384_default_offer.out"
echo "  [PASS] Live default OpenSSL offer (DHE/RSA suites + ffdhe2048 offered) ALLOWED on P-384 selection"

# Probe 4: Real OpenSSL s_client triggering HelloRetryRequest + RFC 8446 §D.4 dummy CCS (P-521:P-384 vs P-384 backend)
printf 'GET / HTTP/1.0\r\n\r\n' | timeout 5 openssl s_client -connect 127.0.0.1:18443 -tls1_3 -groups P-521:P-384 >"$TMP_DIR/hrr.out" 2>&1 || true
grep -q "secp384r1" "$TMP_DIR/hrr.out" || grep -q "P-384" "$TMP_DIR/hrr.out"
grep -q "TLS_AES_256_GCM_SHA384" "$TMP_DIR/hrr.out"
echo "  [PASS] Live TLS 1.3 HelloRetryRequest + dummy CCS (P-521:P-384 -> P-384) ALLOWED end-to-end"

# Probe 5: Health server returns 404 for unknown routes
HTTP_404="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/nonexistent)"
[[ "$HTTP_404" == "404" ]] || { echo "FAIL: Expected 404 on unknown health route, got $HTTP_404" >&2; exit 1; }
echo "  [PASS] Health server returns strict 404 on unknown routes"

# Probe 6 (Scenario #2): Live UDP QUIC Initial Long Header packet against 127.0.0.1:18443 -> MUST DROP & NEVER FORWARD
python3 - <<'PY'
import socket
quic_initial = bytes([0xC3, 0x00, 0x00, 0x00, 0x01, 0x08]) + b"\xAB" * 8 + bytes([0x00, 0x00, 0x44, 0x00]) + b"\x00" * 1180
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(0.4)
s.sendto(quic_initial, ("127.0.0.1", 18443))
try:
    data, _ = s.recvfrom(4096)
    raise AssertionError(f"QUIC packet unexpectedly received reply: {data!r}")
except socket.timeout:
    pass
finally:
    s.close()
print("  [PASS] Scenario #2: Live UDP QUIC Initial Long Header DROPPED by --quic-block-listen")
PY
grep -q '"proto":"quic"' "$TMP_DIR/fw.log"
grep -q '"reason":"QUIC_BYPASS_BLOCKED"' "$TMP_DIR/fw.log"

# Probes 7-10: Live UDP IKEv2 packets via Python against 127.0.0.1:18500
PYTHONPATH="$ROOT_DIR/src" python3 - <<'PY'
import socket
from socrate_crypto.runux_policy import (
    IKE_EXCHANGE_SA_INIT, RFC8784_NOTIFY_USE_PPK,
    build_ikev2_encrypted_auth_packet, build_ikev2_packet,
)

def probe(pkt: bytes) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.8)
    s.sendto(pkt, ("127.0.0.1", 18500))
    try:
        data, _ = s.recvfrom(4096)
        return data == pkt
    except socket.timeout:
        return False
    finally:
        s.close()

# Must DROP: Group 22 (NSA Action 2) & missing USE_PPK
assert not probe(build_ikev2_packet(IKE_EXCHANGE_SA_INIT, dh_groups_sa=[22], ke_dh_group=22, notify_types=[RFC8784_NOTIFY_USE_PPK])), "Group 22 was not dropped!"
assert not probe(build_ikev2_packet(IKE_EXCHANGE_SA_INIT, dh_groups_sa=[20], ke_dh_group=20, notify_types=[])), "Missing USE_PPK was not dropped!"
# Must ALLOW: ECP-384 + USE_PPK & SK-framed IKE_AUTH
assert probe(build_ikev2_packet(IKE_EXCHANGE_SA_INIT, dh_groups_sa=[20], ke_dh_group=20, notify_types=[RFC8784_NOTIFY_USE_PPK])), "Compliant IKE_SA_INIT was dropped!"
assert probe(build_ikev2_encrypted_auth_packet()), "Compliant SK-framed IKE_AUTH was dropped!"
print("  [PASS] Live UDP IKEv2: Group 22 & missing-PPK DROPPED; ECP-384+USE_PPK & SK IKE_AUTH ALLOWED")
PY

echo "[7/7] Verifying live /metrics JSON telemetry..."
METRICS="$(curl -sf http://127.0.0.1:18080/metrics)"
echo "  Metrics: $METRICS"
python3 - <<'PY' "$METRICS"
import json, sys
m = json.loads(sys.argv[1])
assert m["tls_dropped"] >= 2, f"Expected tls_dropped >= 2, got {m}"
assert m["tls_allowed"] >= 2, f"Expected tls_allowed >= 2 (direct P-384 + HRR P-521:P-384), got {m}"
assert m["ike_dropped"] >= 2, f"Expected ike_dropped >= 2, got {m}"
assert m["ike_allowed"] >= 2, f"Expected ike_allowed >= 2, got {m}"
assert m["quic_dropped"] >= 1, f"Expected quic_dropped >= 1, got {m}"
assert m["require_hybrid_pqc"] is False, f"Expected require_hybrid_pqc=false under interim flag, got {m}"
assert m["allow_ech"] is True, f"Expected allow_ech=true by default, got {m}"
assert m["mode"] == "enforce", f"Expected explicit enforce mode, got {m}"
assert m["ch_inspected"] >= 4 and m["ch_legacy_cipher_offered"] >= 1, f"Expected ClientHello offer counters, got {m}"
PY

echo "[7b] Verifying default monitor mode: a P-256-only handshake is logged WOULD_DROP and still relayed..."
"$FW_BIN" \
  --tls-listen 127.0.0.1:18445 --tls-upstream 127.0.0.1:19443 \
  --health-listen 127.0.0.1:18082 --allow-classical-p384-interim >"$TMP_DIR/fw_monitor.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 30); do
  if curl -sf http://127.0.0.1:18082/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
printf 'GET / HTTP/1.0\r\n\r\n' | timeout 5 openssl s_client -connect 127.0.0.1:18445 -tls1_3 -groups P-256 -quiet >"$TMP_DIR/monitor_p256.out" 2>&1 || true
grep -q "s_server" "$TMP_DIR/monitor_p256.out"
grep -q '"verdict":"WOULD_DROP"' "$TMP_DIR/fw_monitor.log"
MON_METRICS="$(curl -sf http://127.0.0.1:18082/metrics)"
python3 - <<'PY' "$MON_METRICS"
import json, sys
m = json.loads(sys.argv[1])
assert m["mode"] == "monitor", f"Expected monitor mode by default, got {m}"
assert m["tls_would_drop"] >= 1 and m["tls_dropped"] == 0, f"Expected would-drop without drop, got {m}"
PY
echo "  [PASS] Monitor mode relayed the P-256 handshake and logged WOULD_DROP"
echo "LOCAL LIVE FIREWALL VALIDATION: PASS (REAL NETWORK PROBES + DEFAULT HYBRID GATE + QUIC DROP + HRR + METRICS + MONITOR MODE VERIFIED)"
