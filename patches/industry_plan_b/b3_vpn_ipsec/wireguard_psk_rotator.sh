#!/usr/bin/env bash
set -euo pipefail
# Plan B [P1.1] — Coordinated 256-Bit WireGuard PresharedKey Rotation Utility (DRY-RUN BY DEFAULT)
# Enforces strict interface & 32-byte Base64 peer-key validation, requires an operator-distributed
# 0600 PSK file (`--psk-file`) for coordinated peer rotation (avoiding single-side tunnel lockout),
# and validates non-zero 256-bit PSK formatting before applying.
#
# Usage:
#   wg genpsk > /dev/shm/peer_ab.psk && chmod 0600 /dev/shm/peer_ab.psk   # distribute securely to both peers
#   bash wireguard_psk_rotator.sh --iface wg0 --peer <BASE64_PUBKEY> --psk-file /dev/shm/peer_ab.psk [--apply]

IFACE=""
PEER_PUB=""
PSK_FILE=""
APPLY=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iface) IFACE="${2:?Missing --iface}"; shift 2 ;;
    --peer) PEER_PUB="${2:?Missing --peer}"; shift 2 ;;
    --psk-file) PSK_FILE="${2:?Missing --psk-file}"; shift 2 ;;
    --apply) APPLY=true; shift ;;
    *) echo "Usage: $0 --iface <wg0> --peer <BASE64_PUBKEY> --psk-file <0600_FILE> [--apply]" >&2; exit 2 ;;
  esac
done

if [[ -z "$IFACE" || -z "$PEER_PUB" || -z "$PSK_FILE" ]]; then
  echo "Usage: $0 --iface <wg0> --peer <BASE64_PUBKEY> --psk-file <0600_FILE> [--apply]" >&2
  exit 2
fi

# Reject leading '-' (blocks flag injection into `wg set`) and enforce Linux IFNAMSIZ <= 15
if [[ ! "$IFACE" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,14}$ ]]; then
  echo "ERROR: Invalid WireGuard interface name: $IFACE" >&2
  exit 1
fi

# Exact canonical Base64 regex for 32-byte (256-bit) WireGuard keys/PSKs:
# 42*6 + 4 = 256 bits -> 2 trailing zero bits -> 16 valid 43rd Base64 chars [AEIMQUYcgkosw048]
if [[ ! "$PEER_PUB" =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$ ]]; then
  echo "ERROR: Invalid canonical Base64 32-byte WireGuard public key" >&2
  exit 1
fi

if [[ ! -f "$PSK_FILE" || -L "$PSK_FILE" ]]; then
  echo "ERROR: --psk-file must be an existing regular file (not a symlink): $PSK_FILE" >&2
  exit 1
fi

# GNU coreutils `stat -c '%a'` (Linux) with BSD `stat -f '%Lp'` (macOS/*BSD) fallback
PERM="$(stat -c '%a' "$PSK_FILE" 2>/dev/null || stat -f '%Lp' "$PSK_FILE")"
if [[ "$PERM" != "600" && "$PERM" != "400" ]]; then
  echo "ERROR: Refusing PSK file with insecure permissions ($PERM); require 600 or 400" >&2
  exit 1
fi

PSK_CONTENT="$(tr -d '[:space:]' < "$PSK_FILE")"
if [[ ! "$PSK_CONTENT" =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$ ]]; then
  echo "ERROR: PSK file does not contain a valid canonical 32-byte Base64 WireGuard PSK" >&2
  exit 1
fi
if [[ "$PSK_CONTENT" == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" ]]; then
  echo "ERROR: Refusing all-zero WireGuard PSK" >&2
  exit 1
fi

if [[ "$APPLY" != "true" ]]; then
  echo "[DRY-RUN] Validated iface=$IFACE, peer=$PEER_PUB, and 0600 256-bit PSK file ($PSK_FILE)."
  echo "[DRY-RUN] Command with --apply: wg set $IFACE peer $PEER_PUB preshared-key $PSK_FILE"
  exit 0
fi

command -v wg >/dev/null 2>&1 || { echo "ERROR: wireguard-tools ('wg') not installed" >&2; exit 1; }
wg set "$IFACE" peer "$PEER_PUB" preshared-key "$PSK_FILE"
echo "ROTATED_WG_PSK_OK iface=$IFACE peer=$PEER_PUB"
