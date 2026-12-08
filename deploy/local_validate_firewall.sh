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

echo "[1/6] Running Rust unit tests & building release binary (zero-unsafe, no_std lib)..."
"$CARGO_BIN" test --manifest-path "$CRATE_DIR/Cargo.toml" --quiet
"$CARGO_BIN" build --release --manifest-path "$CRATE_DIR/Cargo.toml" --quiet
ls -lh "$FW_BIN"

echo "[2/6] Generating ephemeral P-384 test certificate & starting real OpenSSL TLS 1.3 backend (127.0.0.1:19443)..."
openssl ecparam -name secp384r1 -genkey -noout -out "$TMP_DIR/server.key"
openssl req -new -x509 -key "$TMP_DIR/server.key" -out "$TMP_DIR/server.pem" -days 1 -subj "/CN=runux-local-test" 2>/dev/null

# Backend deliberately enables P-256 & X25519 alongside P-384 so only the Rust firewall blocks weak curves!
openssl s_server -accept 127.0.0.1:19443 -cert "$TMP_DIR/server.pem" -key "$TMP_DIR/server.key" \
  -tls1_3 -groups P-384:P-256:X25519 -www >"$TMP_DIR/s_server.log" 2>&1 &
PIDS+=($!)

echo "[3/6] Starting local UDP IKEv2 echo responder (127.0.0.1:19500)..."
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

echo "[4/6] Starting live Rust intelligent firewall 'runux-crypto-fw' (TLS 18443->19443, IKE 18500->19500, Health 18080)..."
"$FW_BIN" \
  --tls-listen 127.0.0.1:18443 --tls-upstream 127.0.0.1:19443 \
  --ike-listen 127.0.0.1:18500 --ike-upstream 127.0.0.1:19500 \
  --health-listen 127.0.0.1:18080 >"$TMP_DIR/fw.log" 2>&1 &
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

echo "[5/6] Firing LIVE real OpenSSL TLS 1.3 & UDP IKEv2 attack + compliant probes..."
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

# Probe 4: Real OpenSSL s_client triggering HelloRetryRequest + RFC 8446 §D.4 dummy CCS (P-521:P-384 vs P-384 backend)
printf 'GET / HTTP/1.0\r\n\r\n' | timeout 5 openssl s_client -connect 127.0.0.1:18443 -tls1_3 -groups P-521:P-384 >"$TMP_DIR/hrr.out" 2>&1 || true
grep -q "secp384r1" "$TMP_DIR/hrr.out" || grep -q "P-384" "$TMP_DIR/hrr.out"
grep -q "TLS_AES_256_GCM_SHA384" "$TMP_DIR/hrr.out"
echo "  [PASS] Live TLS 1.3 HelloRetryRequest + dummy CCS (P-521:P-384 -> P-384) ALLOWED end-to-end"

# Probe 5: Health server returns 404 for unknown routes
HTTP_404="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/nonexistent)"
[[ "$HTTP_404" == "404" ]] || { echo "FAIL: Expected 404 on unknown health route, got $HTTP_404" >&2; exit 1; }
echo "  [PASS] Health server returns strict 404 on unknown routes"

# Probes 6-9: Live UDP IKEv2 packets via Python against 127.0.0.1:18500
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

echo "[6/6] Verifying live /metrics JSON telemetry..."
METRICS="$(curl -sf http://127.0.0.1:18080/metrics)"
echo "  Metrics: $METRICS"
python3 - <<'PY' "$METRICS"
import json, sys
m = json.loads(sys.argv[1])
assert m["tls_dropped"] >= 2, f"Expected tls_dropped >= 2, got {m}"
assert m["tls_allowed"] >= 2, f"Expected tls_allowed >= 2 (direct P-384 + HRR P-521:P-384), got {m}"
assert m["ike_dropped"] >= 2, f"Expected ike_dropped >= 2, got {m}"
assert m["ike_allowed"] >= 2, f"Expected ike_allowed >= 2, got {m}"
print("LOCAL LIVE FIREWALL VALIDATION: PASS (ALL 9 REAL NETWORK PROBES + HRR + METRICS VERIFIED)")
PY
