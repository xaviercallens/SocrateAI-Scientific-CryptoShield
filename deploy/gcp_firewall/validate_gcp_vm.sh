#!/usr/bin/env bash
set -euo pipefail
# SocrateAI Wave 3 — Live External Cloud Validation & Teardown for GCP `e2-micro` RunuX Firewall

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROJECT="${GCP_PROJECT:-$(gcloud config get-value project 2>/dev/null || echo 'YOUR_GCP_PROJECT')}"
ZONE="${GCP_ZONE:-us-central1-a}"
VM_NAME="${GCP_VM_NAME:-runux-crypto-fw-vm}"
FW_RULE="allow-runux-crypto-fw-validation"

TARGET_IP=""
TEARDOWN=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ip) TARGET_IP="${2:?Missing IP}"; shift 2 ;;
    --teardown) TEARDOWN=true; shift ;;
    *) echo "Usage: $0 --ip <EXTERNAL_IP> | --teardown" >&2; exit 2 ;;
  esac
done

if [[ "$TEARDOWN" == "true" ]]; then
  echo "Deleting GCP VM $VM_NAME ($ZONE) and firewall rule $FW_RULE..."
  gcloud compute instances delete "$VM_NAME" --project="$PROJECT" --zone="$ZONE" --quiet || true
  gcloud compute firewall-rules delete "$FW_RULE" --project="$PROJECT" --quiet || true
  echo "TEARDOWN COMPLETE."
  exit 0
fi

if [[ -z "$TARGET_IP" ]]; then
  echo "Usage: $0 --ip <GCP_VM_EXTERNAL_IP> | --teardown" >&2
  exit 2
fi

echo "=== Live Cloud Platform Validation against GCP VM: $TARGET_IP ==="
curl -sf --max-time 5 "http://${TARGET_IP}:8080/healthz"
echo ""

# 1. P-256 -> MUST DROP
if printf 'GET / HTTP/1.0\r\n\r\n' | timeout 5 openssl s_client -connect "${TARGET_IP}:8443" -tls1_3 -groups P-256 -quiet 2>&1 | grep -q "s_server"; then
  echo "FAIL: P-256 reached GCP backend!" >&2; exit 1
fi
echo "  [PASS] Cloud TLS 1.3 P-256 DROPPED"

# 2. X25519 -> MUST DROP
if printf 'GET / HTTP/1.0\r\n\r\n' | timeout 5 openssl s_client -connect "${TARGET_IP}:8443" -tls1_3 -groups X25519 -quiet 2>&1 | grep -q "s_server"; then
  echo "FAIL: X25519 reached GCP backend!" >&2; exit 1
fi
echo "  [PASS] Cloud TLS 1.3 X25519 DROPPED"

# 3. P-384 -> MUST ALLOW
OUT_P384="$(printf 'GET / HTTP/1.0\r\n\r\n' | timeout 6 openssl s_client -connect "${TARGET_IP}:8443" -tls1_3 -groups P-384 2>&1 || true)"
echo "$OUT_P384" | grep -qE "secp384r1|P-384"
echo "$OUT_P384" | grep -q "TLS_AES_256_GCM_SHA384"
echo "  [PASS] Cloud TLS 1.3 P-384 ALLOWED end-to-end (TLS_AES_256_GCM_SHA384)"

# 4. HRR + RFC 8446 §D.4 dummy CCS (P-521:P-384 -> P-384 backend) -> MUST ALLOW
OUT_HRR="$(printf 'GET / HTTP/1.0\r\n\r\n' | timeout 6 openssl s_client -connect "${TARGET_IP}:8443" -tls1_3 -groups P-521:P-384 2>&1 || true)"
echo "$OUT_HRR" | grep -qE "secp384r1|P-384"
echo "$OUT_HRR" | grep -q "TLS_AES_256_GCM_SHA384"
echo "  [PASS] Cloud TLS 1.3 HRR + dummy CCS (P-521:P-384 -> P-384) ALLOWED end-to-end"

# 5. Live UDP IKEv2 probes against GCP VM :8500
PYTHONPATH="$ROOT_DIR/src" python3 - <<'PY' "$TARGET_IP"
import socket, sys
from socrate_crypto.runux_policy import (
    IKE_EXCHANGE_SA_INIT, RFC8784_NOTIFY_USE_PPK,
    build_ikev2_encrypted_auth_packet, build_ikev2_packet,
)
ip = sys.argv[1]
def probe(pkt: bytes) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    s.sendto(pkt, (ip, 8500))
    try:
        data, _ = s.recvfrom(4096)
        return data == pkt
    except socket.timeout:
        return False
    finally:
        s.close()

assert not probe(build_ikev2_packet(IKE_EXCHANGE_SA_INIT, dh_groups_sa=[22], ke_dh_group=22, notify_types=[RFC8784_NOTIFY_USE_PPK]))
assert not probe(build_ikev2_packet(IKE_EXCHANGE_SA_INIT, dh_groups_sa=[20], ke_dh_group=20, notify_types=[]))
assert probe(build_ikev2_packet(IKE_EXCHANGE_SA_INIT, dh_groups_sa=[20], ke_dh_group=20, notify_types=[RFC8784_NOTIFY_USE_PPK]))
assert probe(build_ikev2_encrypted_auth_packet())
print("  [PASS] Cloud UDP IKEv2: Group 22 & missing-PPK DROPPED; ECP-384+USE_PPK & SK IKE_AUTH ALLOWED")
PY

METRICS="$(curl -sf --max-time 5 "http://${TARGET_IP}:8080/metrics")"
echo "  Cloud Metrics: $METRICS"
echo "GCP CLOUD LIVE FIREWALL VALIDATION: PASS"
