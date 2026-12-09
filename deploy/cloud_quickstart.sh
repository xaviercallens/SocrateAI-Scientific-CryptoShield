#!/usr/bin/env bash
set -euo pipefail
# SocrateAI CryptoShield v2.0.0 — 3-Minute Docker & Multi-Cloud First-Level Protection Launcher
#
# DRY-RUN BY DEFAULT: Prints exact, verified deployment plans and runs read-only preflight checks
# for Docker Compose, GCP low-cost e2-micro Spot VM (~$2-$6/mo), AWS ALB/CloudFront Terraform,
# and Kubernetes ingress-nginx + cert-manager. Never mutates live cloud infrastructure without human approval.
#
# Usage:
#   bash deploy/cloud_quickstart.sh --check-only
#   bash deploy/cloud_quickstart.sh --target docker [--scan-dir /abs/path/to/app] [--apply]
#   bash deploy/cloud_quickstart.sh --target gcp
#   bash deploy/cloud_quickstart.sh --target aws
#   bash deploy/cloud_quickstart.sh --target k8s

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TARGET="docker"
SCAN_DIR="."
CHECK_ONLY=false
APPLY=false

usage() {
  echo "Usage: $0 [--target docker|gcp|aws|k8s] [--scan-dir <DIR>] [--check-only] [--apply]" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      [[ $# -ge 2 && -n "${2:-}" ]] || usage
      TARGET="$2"
      shift 2
      ;;
    --scan-dir)
      [[ $# -ge 2 && -n "${2:-}" ]] || usage
      SCAN_DIR="$2"
      shift 2
      ;;
    --check-only)
      CHECK_ONLY=true
      shift
      ;;
    --apply)
      APPLY=true
      shift
      ;;
    -h|--help)
      usage
      ;;
    *)
      usage
      ;;
  esac
done

case "$TARGET" in
  docker|gcp|aws|k8s) ;;
  *)
    echo "ERROR: Unsupported --target '$TARGET' (expected: docker, gcp, aws, k8s)" >&2
    exit 2
    ;;
esac

# Validate SCAN_DIR strictly: reject leading '-', shell/compose metacharacters (including ':'), newlines,
# and ANY symlink along the entire path (intermediate or leaf), then canonicalize to an absolute path.
if [[ "$SCAN_DIR" == -* || "$SCAN_DIR" == *$'\n'* || "$SCAN_DIR" == *$'\r'* ]]; then
  echo "ERROR: Invalid --scan-dir value" >&2
  exit 2
fi
if [[ "$SCAN_DIR" =~ [:\"\'\`\$\;\\] ]]; then
  echo "ERROR: --scan-dir contains forbidden shell or volume-syntax characters (: \" ' \` \$ ; \\)" >&2
  exit 2
fi
while [[ "$SCAN_DIR" != "/" && "$SCAN_DIR" == */ ]]; do
  SCAN_DIR="${SCAN_DIR%/}"
done
if [[ -L "$SCAN_DIR" || ! -d "$SCAN_DIR" ]]; then
  echo "ERROR: --scan-dir must be an existing non-symlink directory: $SCAN_DIR" >&2
  exit 2
fi
LOGICAL_SCAN="$(cd -- "$SCAN_DIR" && pwd -L)"
PHYSICAL_SCAN="$(cd -- "$SCAN_DIR" && pwd -P)"
if [[ "$LOGICAL_SCAN" != "$PHYSICAL_SCAN" ]]; then
  echo "ERROR: --scan-dir traverses a symlinked ancestor directory (refused fail-closed)" >&2
  exit 2
fi
SCAN_DIR="$PHYSICAL_SCAN"

# Validate GCP_PROJECT whenever set (blocks flag/shell injection)
if [[ -n "${GCP_PROJECT:-}" ]]; then
  if [[ ! "$GCP_PROJECT" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]]; then
    echo "ERROR: Invalid GCP_PROJECT format (expected ^[a-z][a-z0-9-]{4,28}[a-z0-9]\$)" >&2
    exit 2
  fi
fi

# Verify core v2.0.0 deployment artifacts exist
COMPOSE_FILE="$ROOT_DIR/sdk/docker/docker-compose.shield-gui.yml"
QUICKSTART_COMPOSE="$ROOT_DIR/sdk/docker/docker-compose.quickstart.yml"
GCP_SCRIPT="$ROOT_DIR/deploy/gcp_firewall/deploy_gcp_vm.sh"
AWS_ALB_TF="$ROOT_DIR/patches/industry_plan_b/b1_webpki_proxies/aws_alb_tls13_pq_policy.tf"
AWS_CF_TF="$ROOT_DIR/patches/industry_plan_b/b1_webpki_proxies/aws_cloudfront_tls13_policy.tf"
K8S_YAML="$ROOT_DIR/patches/industry_plan_b/b1_webpki_proxies/k8s_ingress_p384_tls13.yaml"
FEED_FILE="$ROOT_DIR/feeds/cryptoshield_threat_feed_v1.json"

for req in "$COMPOSE_FILE" "$QUICKSTART_COMPOSE" "$GCP_SCRIPT" "$AWS_ALB_TF" "$AWS_CF_TF" "$K8S_YAML" "$FEED_FILE"; do
  [[ -f "$req" ]] || { echo "ERROR: Missing required v2.0.0 artifact: $req" >&2; exit 1; }
done

# Verify pinned ECDSA-P384 signed threat feed before any deployment
PYTHONPATH="$ROOT_DIR/src${PYTHONPATH:+:$PYTHONPATH}" \
  python3 -m socrate_crypto.cli threat-feed --feed "$FEED_FILE" --verify --require-signed >/dev/null

if [[ "$CHECK_ONLY" == "true" ]]; then
  echo "CLOUD_QUICKSTART_PREFLIGHT: PASS (target=$TARGET, signed_feed=VERIFIED, artifacts=7/7)"
  exit 0
fi

echo "=== SocrateAI CryptoShield v2.0.0 — First-Level Protection Quickstart ($TARGET) ==="
echo "  Signed Threat Feed : VERIFIED (pinned ECDSA-P384 + anti-rollback)"
echo "  Core Security Base : Zero-Unsafe Rust Edge Shield, LimitCORE=0/core=0, Pinned Threat Feed"

case "$TARGET" in
  docker)
    COMPOSE_CMD=""
    if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
      COMPOSE_CMD="docker compose"
    elif command -v docker-compose >/dev/null 2>&1; then
      COMPOSE_CMD="docker-compose"
    fi
    SAFE_SCAN_Q="$(printf '%q' "$SCAN_DIR")"
    echo "  Docker Posture     : Default-ON Hybrid PQC (--require-hybrid-pqc), QUIC UDP:8443 BLOCK, read_only + tmpfs /tmp"
    echo ""
    echo "[Docker Compose — 2-Minute Turnkey Firewall Shield + Web GUI]"
    echo "  1) Generate a >=24-char auth token and launch hardened stack (read_only, cap_drop: ALL, ulimits core=0):"
    echo "       CRYPTOSHIELD_AUTH_TOKEN=\"\$(openssl rand -hex 24)\" \\"
    echo "       SCAN_TARGET=${SAFE_SCAN_Q} \\"
    echo "       ${COMPOSE_CMD:-docker compose} -f sdk/docker/docker-compose.shield-gui.yml up -d --build"
    echo "  2) Edge Shield listens on :8443/tcp (TLS 1.3 Hybrid PQC), :8443/udp (QUIC drop), :8500/udp (IKEv2 PPK)."
    echo "  3) Open local Bilingual FR/EN Risk Console: http://127.0.0.1:8484"
    echo "  4) Sidecar-only alternative (firewall only, 1.12-1.20 MB RSS):"
    echo "       ${COMPOSE_CMD:-docker compose} -f sdk/docker/docker-compose.quickstart.yml up -d --build"
    if [[ "$APPLY" == "true" ]]; then
      if [[ -n "${CRYPTOSHIELD_AUTH_TOKEN:-}" ]]; then
        if [[ "${#CRYPTOSHIELD_AUTH_TOKEN}" -lt 24 || "$CRYPTOSHIELD_AUTH_TOKEN" =~ [[:space:]] ]]; then
          echo "ERROR: CRYPTOSHIELD_AUTH_TOKEN must be >= 24 non-whitespace characters" >&2
          exit 2
        fi
      else
        if command -v openssl >/dev/null 2>&1; then
          CRYPTOSHIELD_AUTH_TOKEN="$(openssl rand -hex 24)"
        else
          CRYPTOSHIELD_AUTH_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
        fi
        export CRYPTOSHIELD_AUTH_TOKEN
        echo "[INFO] Generated ephemeral 48-char CRYPTOSHIELD_AUTH_TOKEN (export your own >=24-char token to persist)."
      fi
      [[ -n "$COMPOSE_CMD" ]] || { echo "ERROR: Neither 'docker compose' nor 'docker-compose' found on PATH" >&2; exit 1; }
      export SCAN_TARGET="$SCAN_DIR"
      if [[ "$COMPOSE_CMD" == "docker compose" ]]; then
        docker compose -f "$COMPOSE_FILE" up -d --build
      else
        docker-compose -f "$COMPOSE_FILE" up -d --build
      fi
    else
      echo "[DRY-RUN] No containers started. Re-run with --apply to launch Docker Compose."
    fi
    ;;

  gcp)
    echo "  GCP Spot Posture   : Zero-Unsafe Rust Edge Shield (systemd 1.2 OK, LimitCORE=0, MemorySwapMax=0, 1.12-1.20 MB RSS)"
    echo ""
    echo "[Google Cloud Platform — 3-Minute Low-Cost e2-micro Spot VM Edge Shield (~\$2-\$6/mo)]"
    echo "  1) Export your authorized GCP project ID and operator IPv4 allowlist:"
    echo "       export GCP_PROJECT=\"<YOUR_GCP_PROJECT_ID>\""
    echo "       export CALLER_IP=\"<YOUR_IPV4_CIDR_OR_IP>\""
    echo "  2) Preview dry-run first, then provision explicitly with --apply:"
    echo "       bash deploy/gcp_firewall/deploy_gcp_vm.sh"
    echo "       bash deploy/gcp_firewall/deploy_gcp_vm.sh --apply"
    echo "  3) Verify live over WAN with 19 real integration & adversarial attack scenarios:"
    echo "       python3 deploy/gcp_firewall/live_attack_suite.py --host <SPOT_VM_IP>"
    echo "  4) Run sealed benchmark report:"
    echo "       python3 scripts/benchmark_wave_spot_vm.py --spot-vm-ip <SPOT_VM_IP> --out reports/benchmarks/custom_spot_bench.json"
    if [[ "$APPLY" == "true" ]]; then
      echo "ERROR: Live GCP VM provisioning requires explicit human confirmation via 'CALLER_IP=<IP> GCP_PROJECT=<ID> bash deploy/gcp_firewall/deploy_gcp_vm.sh --apply'." >&2
      exit 2
    fi
    echo "[DRY-RUN] No GCP resources modified."
    ;;

  aws)
    echo ""
    echo "[Amazon Web Services — 3-Minute ALB PQ TLS 1.3 + CloudFront TLSv1.3_2025 Drop-In]"
    echo "  1) AWS Application Load Balancer (ELBSecurityPolicy-TLS13-1-3-PQ-2025-09 + ACM P-384):"
    echo "       cp patches/industry_plan_b/b1_webpki_proxies/aws_alb_tls13_pq_policy.tf ./infra/"
    echo "  2) AWS CloudFront CDN (minimum_protocol_version = \"TLSv1.3_2025\" + us-east-1 ACM P-384 + HSTS):"
    echo "       cp patches/industry_plan_b/b1_webpki_proxies/aws_cloudfront_tls13_policy.tf ./infra/"
    echo "  3) Preview safely with Terraform:"
    echo "       terraform -chdir=./infra plan"
    echo "  4) Audit your live authorized endpoint against Chrome 164 & NSA PP-26-4956:"
    echo "       PYTHONPATH=src python3 -m socrate_crypto.cli audit-endpoint --host <YOUR_AUTHORIZED_HOST> --port 443"
    if [[ "$APPLY" == "true" ]]; then
      echo "ERROR: AWS Terraform changes require human 'terraform plan && terraform apply' review." >&2
      exit 2
    fi
    ;;

  k8s)
    echo ""
    echo "[Kubernetes — 3-Minute ingress-nginx ConfigMap + cert-manager P-384 + RunuX Sidecar]"
    echo "  1) Inspect hardened ConfigMap (no unsafe CVE-2025-1974 snippet annotations) + cert-manager ECDSA P-384:"
    echo "       kubectl apply --dry-run=client -f patches/industry_plan_b/b1_webpki_proxies/k8s_ingress_p384_tls13.yaml"
    echo "  2) Apply after verifying ClusterIssuer & secretName match your namespace:"
    echo "       kubectl apply -f patches/industry_plan_b/b1_webpki_proxies/k8s_ingress_p384_tls13.yaml"
    echo "  3) Pair with system-wide OpenSSL 3.5+ RFC 10024 hybrid config on worker nodes:"
    echo "       patches/industry_plan_b/b1_webpki_proxies/openssl35_rfc10024_hybrid.cnf"
    if [[ "$APPLY" == "true" ]]; then
      echo "ERROR: Kubernetes manifest application requires human 'kubectl diff && kubectl apply' review." >&2
      exit 2
    fi
    ;;
esac
