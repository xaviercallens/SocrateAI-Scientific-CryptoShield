#!/usr/bin/env bash
set -euo pipefail
# SocrateAI Quick-Win [P0.1] — Re-issue TLS cert onto P-384 (Let's Encrypt E5/E6 -> ISRG Root X2/X1)
# Dry-run by default; pass --apply <domain> to execute.

DOMAIN="${2:-example.com}"
if [[ "${1:-}" != "--apply" ]]; then
  echo "[DRY-RUN] certbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d ${DOMAIN}"
  echo "[DRY-RUN] Then verify: PYTHONPATH=src python3 -m socrate_crypto audit-pki --pem /etc/letsencrypt/live/${DOMAIN}/fullchain.pem"
  exit 0
fi

certbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d "${DOMAIN}"
