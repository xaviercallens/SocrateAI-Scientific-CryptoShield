#!/usr/bin/env bash
set -euo pipefail
# SocrateAI Quick-Win [P0.1] — Internal PKI P-384 Root/Intermediate via smallstep/certificates
# Dry-run by default; pass --apply to initialize in ./step-ca-p384

if [[ "${1:-}" != "--apply" ]]; then
  echo "[DRY-RUN] step ca init --name 'Internal-P384-CA' --key-type EC --curve P-384 --deployment-type standalone"
  exit 0
fi
step ca init --name "Internal-P384-CA" --key-type EC --curve P-384 --deployment-type standalone
