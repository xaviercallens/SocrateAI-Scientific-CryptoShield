#!/usr/bin/env bash
set -euo pipefail
# SocrateAI Wave 3 — Low-Cost GCP `e2-micro` Intelligent Firewall Provisioning Script
# DRY-RUN BY DEFAULT! Pass `--apply` only after confirming GCP project, zone, and billing.
# Target VM: e2-micro (us-central1-a, Debian 12, 10GB pd-standard -> GCP Always-Free eligible / ~$6/mo)
# Firewall rule restricts TCP 8443, UDP 8500, and TCP 8080 strictly to CALLER_IP/32!

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FW_BIN="$ROOT_DIR/patches/wave3/runux_kernel/target/release/runux-crypto-fw"
SVC_FILE="$ROOT_DIR/deploy/gcp_firewall/runux-crypto-fw.service"

PROJECT="${GCP_PROJECT:-$(gcloud config get-value project 2>/dev/null || echo 'YOUR_GCP_PROJECT')}"
ZONE="${GCP_ZONE:-us-central1-a}"
VM_NAME="${GCP_VM_NAME:-runux-crypto-fw-vm}"
MACHINE_TYPE="${GCP_MACHINE_TYPE:-e2-micro}"
PROVISIONING_MODEL="${GCP_PROVISIONING_MODEL:-SPOT}"
FW_RULE="allow-runux-crypto-fw-validation"
APPLY=false

for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=true ;;
    *) echo "Unknown argument: $arg (supported: --apply)" >&2; exit 2 ;;
  esac
done

validate_ipv4() {
  local ip="$1"
  [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  local IFS='.'
  read -r o1 o2 o3 o4 <<<"$ip"
  for o in "$o1" "$o2" "$o3" "$o4"; do
    (( 10#$o >= 0 && 10#$o <= 255 )) || return 1
  done
  [[ "$ip" != "0.0.0.0" ]] || return 1
  return 0
}

CALLER_IP="${CALLER_IP:-$(curl -sS --max-time 5 https://checkip.amazonaws.com 2>/dev/null | tr -d '[:space:]' || true)}"
if ! validate_ipv4 "$CALLER_IP"; then
  CALLER_IP="UNSET"
  echo "WARNING: Could not auto-detect a valid public IPv4; set CALLER_IP=<your_ipv4> before --apply." >&2
fi

echo "=== SocrateAI RunuX Intelligent Firewall — Low-Cost GCP VM Plan ==="
echo "  Project:      $PROJECT"
echo "  Zone:         $ZONE"
echo "  VM Name:      $VM_NAME ($MACHINE_TYPE, $PROVISIONING_MODEL, 10GB pd-standard, Debian 12)"
echo "  Source CIDR:  ${CALLER_IP}/32 (strict single-IP validation rule)"
echo "  Binary:       $FW_BIN"
echo "  Mode:         $([[ "$APPLY" == "true" ]] && echo 'APPLY (LIVE GCP MUTATION)' || echo 'DRY-RUN (no cloud changes)')"

if [[ "$APPLY" != "true" ]]; then
  echo ""
  echo "[DRY-RUN] Commands that will run with --apply:"
  echo "  1) cargo build --release --manifest-path patches/wave3/runux_kernel/Cargo.toml"
  echo "  2) gcloud compute firewall-rules create/update $FW_RULE --project=$PROJECT --target-tags=runux-crypto-fw --source-ranges=${CALLER_IP}/32 --allow=tcp:8443,udp:8500,tcp:8080"
  echo "  3) gcloud compute instances create $VM_NAME --project=$PROJECT --zone=$ZONE --machine-type=$MACHINE_TYPE --provisioning-model=$PROVISIONING_MODEL --instance-termination-action=STOP --image-family=debian-12 --image-project=debian-cloud --boot-disk-size=10GB --boot-disk-type=pd-standard --tags=runux-crypto-fw"
  echo "  4) gcloud compute scp $FW_BIN $SVC_FILE ${VM_NAME}:~/runux-stage/ --project=$PROJECT --zone=$ZONE"
  echo "  5) Install /usr/local/bin/runux-crypto-fw + hardened systemd services (DynamicUser=yes) + P-384 test backend on VM"
  echo ""
  echo "To execute live on GCP: CALLER_IP=${CALLER_IP} bash deploy/gcp_firewall/deploy_gcp_vm.sh --apply"
  exit 0
fi

if ! validate_ipv4 "$CALLER_IP"; then
  echo "ERROR: Invalid or unset CALLER_IP ('$CALLER_IP'). Refusing to mutate GCP firewall. Set CALLER_IP=<your_public_ipv4>." >&2
  exit 1
fi

if [[ ! -x "$FW_BIN" ]]; then
  "${CARGO_BIN:-$HOME/.cargo/bin/cargo}" build --release --manifest-path "$ROOT_DIR/patches/wave3/runux_kernel/Cargo.toml"
fi

if gcloud compute firewall-rules describe "$FW_RULE" --project="$PROJECT" >/dev/null 2>&1; then
  gcloud compute firewall-rules update "$FW_RULE" \
    --project="$PROJECT" \
    --rules=tcp:8443,udp:8500,tcp:8080 \
    --source-ranges="${CALLER_IP}/32" \
    --target-tags=runux-crypto-fw \
    --enable-logging
else
  gcloud compute firewall-rules create "$FW_RULE" \
    --project="$PROJECT" \
    --direction=INGRESS \
    --priority=1000 \
    --network=default \
    --action=ALLOW \
    --rules=tcp:8443,udp:8500,tcp:8080 \
    --source-ranges="${CALLER_IP}/32" \
    --target-tags=runux-crypto-fw \
    --enable-logging
fi

SPOT_ARGS=()
if [[ "$PROVISIONING_MODEL" == "SPOT" ]]; then
  SPOT_ARGS=(--provisioning-model=SPOT --instance-termination-action=STOP)
fi

gcloud compute instances describe "$VM_NAME" --project="$PROJECT" --zone="$ZONE" >/dev/null 2>&1 || \
  gcloud compute instances create "$VM_NAME" \
    --project="$PROJECT" \
    --zone="$ZONE" \
    --machine-type="$MACHINE_TYPE" \
    "${SPOT_ARGS[@]}" \
    --shielded-secure-boot \
    --image-family=debian-12 \
    --image-project=debian-cloud \
    --boot-disk-size=10GB \
    --boot-disk-type=pd-standard \
    --tags=runux-crypto-fw

echo "Waiting for SSH readiness on $VM_NAME..."
for _ in $(seq 1 20); do
  if gcloud compute ssh "$VM_NAME" --project="$PROJECT" --zone="$ZONE" --command="echo ready" >/dev/null 2>&1; then
    break
  fi
  sleep 3
done

# Stage artifacts in caller's private home directory (never world-writable /tmp)
gcloud compute ssh "$VM_NAME" --project="$PROJECT" --zone="$ZONE" --command="mkdir -p ~/runux-stage && chmod 0700 ~/runux-stage"
gcloud compute scp "$FW_BIN" "$SVC_FILE" "${VM_NAME}:~/runux-stage/" --project="$PROJECT" --zone="$ZONE"

gcloud compute ssh "$VM_NAME" --project="$PROJECT" --zone="$ZONE" --command='bash -s' <<'REMOTE_EOF'
set -euo pipefail
sudo install -m 0755 "$HOME/runux-stage/runux-crypto-fw" /usr/local/bin/runux-crypto-fw
sudo install -m 0644 "$HOME/runux-stage/runux-crypto-fw.service" /etc/systemd/system/runux-crypto-fw.service
rm -rf "$HOME/runux-stage"

sudo install -d -m 0755 /usr/local/lib/runux-test
cat <<'PY_EOF' | sudo tee /usr/local/lib/runux-test/udp_echo.py >/dev/null
#!/usr/bin/env python3
import socket

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 9500))
while True:
    data, addr = s.recvfrom(4096)
    s.sendto(data, addr)
PY_EOF
sudo chmod 0755 /usr/local/lib/runux-test/udp_echo.py

cat <<'SH_EOF' | sudo tee /usr/local/lib/runux-test/start_backends.sh >/dev/null
#!/usr/bin/env bash
set -euo pipefail
CERT_DIR="${STATE_DIRECTORY:-/var/lib/runux-test}"
if [[ ! -f "$CERT_DIR/server.pem" ]]; then
  openssl ecparam -name secp384r1 -genkey -noout -out "$CERT_DIR/server.key"
  chmod 0600 "$CERT_DIR/server.key"
  openssl req -new -x509 -sha384 -key "$CERT_DIR/server.key" -out "$CERT_DIR/server.pem" -days 7 -subj "/CN=runux-gcp-e2-micro"
fi
openssl s_server -accept 127.0.0.1:9443 -cert "$CERT_DIR/server.pem" -key "$CERT_DIR/server.key" -tls1_3 -groups P-384:P-256:X25519 -www >/dev/null 2>&1 &
PID1=$!
python3 /usr/local/lib/runux-test/udp_echo.py &
PID2=$!
trap 'kill "$PID1" "$PID2" 2>/dev/null || true' TERM INT
wait -n "$PID1" "$PID2"
SH_EOF
sudo chmod 0755 /usr/local/lib/runux-test/start_backends.sh

cat <<'UNIT_EOF' | sudo tee /etc/systemd/system/runux-test-backends.service >/dev/null
[Unit]
Description=Hardened Ephemeral P-384 TLS + UDP IKEv2 Validation Backends for RunuX Firewall
After=network.target

[Service]
Type=simple
DynamicUser=yes
StateDirectory=runux-test
StateDirectoryMode=0700
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
MemoryMax=128M
ExecStart=/usr/local/lib/runux-test/start_backends.sh
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT_EOF

sudo systemctl daemon-reload
sudo systemctl enable --now runux-test-backends.service runux-crypto-fw.service
sudo systemctl is-active runux-test-backends.service runux-crypto-fw.service
REMOTE_EOF

EXT_IP="$(gcloud compute instances describe "$VM_NAME" --project="$PROJECT" --zone="$ZONE" --format='get(networkInterfaces[0].accessConfigs[0].natIP)')"
echo "DEPLOYED! Run live cloud validation:"
echo "  bash deploy/gcp_firewall/validate_gcp_vm.sh --ip $EXT_IP"
echo "When done, delete VM & firewall rule to keep cost near \$0:"
echo "  bash deploy/gcp_firewall/validate_gcp_vm.sh --teardown"
