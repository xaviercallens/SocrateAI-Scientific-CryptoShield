#!/usr/bin/env bash
set -euo pipefail
# SocrateAI Quick-Win [P1.1] — WireGuard 256-bit Symmetric PSK Mixing (Zero-PQC HNDL Shield!)
# Generates a fresh 256-bit PresharedKey mixed into WireGuard BLAKE2s Noise state.
# Dry-run by default; pass --generate to emit a fresh PSK to stdout (never commit keys to git!).

if [[ "${1:-}" != "--generate" ]]; then
  echo "[DRY-RUN] Run with --generate or use 'wg genpsk' and inject via KMS/Vault into [Peer] PresharedKey."
  echo "[DRY-RUN] For automated 2-minute PSK rotation, pair with https://github.com/rosenpass/rosenpass"
  exit 0
fi
if command -v wg >/dev/null 2>&1; then
  wg genpsk
else
  openssl rand -base64 32
fi
