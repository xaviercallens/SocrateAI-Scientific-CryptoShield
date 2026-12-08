#!/usr/bin/env bash
set -euo pipefail
# SocrateAI CryptoShield — Turnkey 1-Command Quickstart for Small Companies & Open-Source Projects
# Verifies the sealed threat-intelligence feed, copies it to a runtime state directory (never mutating
# the git-tracked baseline feed by default), and launches the localhost Web GUI Console.
#
# Usage:
#   bash deploy/shield_quickstart.sh [--scan-dir <PATH>] [--port <8484>] [--telemetry-log <JSONL>] [--feed <JSON>] [--check-only]

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCAN_DIR="$REPO_ROOT"
PORT="8484"
TELEMETRY_LOG=""
BASELINE_FEED="$REPO_ROOT/feeds/cryptoshield_threat_feed_v1.json"
RUNTIME_STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/socrateai-cryptoshield"
FEED_PATH=""
CHECK_ONLY=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --scan-dir) SCAN_DIR="${2:?Missing --scan-dir}"; shift 2 ;;
    --port) PORT="${2:?Missing --port}"; shift 2 ;;
    --telemetry-log) TELEMETRY_LOG="${2:?Missing --telemetry-log}"; shift 2 ;;
    --feed) FEED_PATH="${2:?Missing --feed}"; shift 2 ;;
    --check-only) CHECK_ONLY=true; shift ;;
    *) echo "Usage: $0 [--scan-dir PATH] [--port 8484] [--telemetry-log JSONL] [--feed JSON] [--check-only]" >&2; exit 2 ;;
  esac
done

if [[ ! "$PORT" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
  echo "ERROR: Invalid port: $PORT" >&2
  exit 2
fi
if [[ ! -d "$SCAN_DIR" ]]; then
  echo "ERROR: --scan-dir is not an existing directory: $SCAN_DIR" >&2
  exit 2
fi

export PYTHONPATH="$REPO_ROOT/src"

VERIFY_TARGET="${FEED_PATH:-$BASELINE_FEED}"
echo "[1/3] Verifying sealed CryptoShield Threat-Intel Feed ($VERIFY_TARGET)..."
python3 -m socrate_crypto.cli threat-feed --feed "$VERIFY_TARGET" --verify

echo "[2/3] Checking Plan B 42-profile Standard Matcher readiness..."
python3 -m socrate_crypto.cli match-standards --query 1.2.840.10045.3.1.7 >/dev/null
echo "      Standard Matcher OK (42 profiles active)."

if [[ "$CHECK_ONLY" == "true" ]]; then
  echo "[3/3] --check-only requested: SHIELD_QUICKSTART_PREFLIGHT: PASS"
  exit 0
fi

# Isolate runtime feed writes in user state directory so git-tracked baseline feed stays clean
if [[ -z "$FEED_PATH" ]]; then
  mkdir -p "$RUNTIME_STATE_DIR"
  FEED_PATH="$RUNTIME_STATE_DIR/threat_feed.json"
  if [[ ! -f "$FEED_PATH" ]]; then
    cp "$BASELINE_FEED" "$FEED_PATH"
    chmod 0644 "$FEED_PATH"
  fi
fi

echo "[3/3] Launching SocrateAI CryptoShield Web GUI on http://127.0.0.1:${PORT} (Ctrl+C to stop)..."
ARGS=(--host 127.0.0.1 --port "$PORT" --scan-dir "$SCAN_DIR" --feed "$FEED_PATH")
if [[ -n "$TELEMETRY_LOG" ]]; then
  ARGS+=(--telemetry-log "$TELEMETRY_LOG")
fi
exec python3 -m socrate_crypto.cli shield-gui "${ARGS[@]}"
