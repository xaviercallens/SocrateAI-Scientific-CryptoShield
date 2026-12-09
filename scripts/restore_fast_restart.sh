#!/usr/bin/env bash
set -euo pipefail
# SocrateAI-Scientific-CryptoShield — Fail-Closed Fast-Restart Restore Script
#
# Security guarantees (hardened against W5-H1, W5-H2, W5-M1):
#   1. Requires outer `${ARCHIVE}.sha256` sidecar by default (fail-closed unless `--allow-missing-sidecar`)
#      and compares the parsed 64-hex expected digest directly against `sha256sum "$ARCHIVE"`.
#   2. Pre-screens `tar -tvzf` BEFORE extraction to block symlinks, hardlinks, devices/FIFOs,
#      absolute paths, and `..` path traversal.
#   3. Verifies inner `SHA256SUMS.txt` covers EVERY extracted regular file (including `./repo.bundle`
#      and `./bin/runux-crypto-fw` when present) and rejects any symlink dereference.

ARCHIVE=""
DEST=""
ALLOW_MISSING_SIDECAR=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --archive) ARCHIVE="${2:?Missing --archive path}"; shift 2 ;;
    --dest) DEST="${2:?Missing --dest directory}"; shift 2 ;;
    --allow-missing-sidecar) ALLOW_MISSING_SIDECAR=true; shift ;;
    *) echo "Usage: $0 --archive <fast-restart.tar.gz> --dest <clean_target_dir> [--allow-missing-sidecar]" >&2; exit 2 ;;
  esac
done

if [[ -z "$ARCHIVE" || -z "$DEST" ]]; then
  echo "Usage: $0 --archive <fast-restart.tar.gz> --dest <clean_target_dir> [--allow-missing-sidecar]" >&2
  exit 2
fi

if [[ ! -f "$ARCHIVE" ]]; then
  echo "ERROR: Archive not found: $ARCHIVE" >&2
  exit 1
fi

# Normalize ALL trailing slashes so `-L "$DEST"` catches dangling symlinks passed as `--dest /tmp/sym//`
while [[ "$DEST" == */ && "$DEST" != "/" ]]; do
  DEST="${DEST%/}"
done

if [[ -e "$DEST" || -L "$DEST" ]]; then
  echo "ERROR: Destination already exists or is a symlink (refusing to overwrite): $DEST" >&2
  exit 1
fi

# 1. Fail-closed outer SHA-256 verification directly against "$ARCHIVE" (blocks sidecar filename confusion)
SIDECAR="${ARCHIVE}.sha256"
if [[ -f "$SIDECAR" ]]; then
  echo "[1/5] Verifying outer archive SHA-256 directly against $ARCHIVE..."
  LINE_COUNT="$(wc -l < "$SIDECAR" | tr -d '[:space:]')"
  if [[ "$LINE_COUNT" != "1" ]]; then
    echo "ERROR: Sidecar $SIDECAR must contain exactly 1 digest line (found $LINE_COUNT)" >&2
    exit 1
  fi
  EXPECTED_SHA="$(awk '{print tolower($1)}' "$SIDECAR")"
  if [[ ! "$EXPECTED_SHA" =~ ^[0-9a-f]{64}$ ]]; then
    echo "ERROR: Malformed SHA-256 digest in sidecar $SIDECAR" >&2
    exit 1
  fi
  ACTUAL_SHA="$(sha256sum "$ARCHIVE" | awk '{print tolower($1)}')"
  if [[ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
    echo "ERROR: Outer archive SHA-256 mismatch! expected=$EXPECTED_SHA actual=$ACTUAL_SHA" >&2
    exit 1
  fi
  echo "  Outer SHA-256 OK: $ACTUAL_SHA"
elif [[ "$ALLOW_MISSING_SIDECAR" == "true" ]]; then
  echo "[1/5] WARNING: Proceeding without outer .sha256 sidecar (--allow-missing-sidecar specified)."
else
  echo "ERROR: Missing outer SHA-256 sidecar: $SIDECAR (pass --allow-missing-sidecar to override)." >&2
  exit 1
fi

# 2. Pre-screen archive entries BEFORE extraction (block symlinks, hardlinks, devices, absolute paths, '..')
echo "[2/5] Pre-screening tar archive entries for symlinks, devices, and path traversal..."
python3 - <<'PY' "$ARCHIVE"
import sys, tarfile
archive = sys.argv[1]
with tarfile.open(archive, "r:gz") as tf:
    for m in tf.getmembers():
        if m.issym() or m.islnk() or m.isdev() or m.isfifo():
            print(f"ERROR: Forbidden non-regular tar entry (symlink/hardlink/device/fifo): {m.name}", file=sys.stderr)
            sys.exit(1)
        if m.name.startswith("/") or ".." in m.name.replace("\\", "/").split("/"):
            print(f"ERROR: Forbidden path traversal entry in tar archive: {m.name}", file=sys.stderr)
            sys.exit(1)
        if not (m.isfile() or m.isdir()):
            print(f"ERROR: Unsupported tar member type: {m.name}", file=sys.stderr)
            sys.exit(1)
PY

TMP_DIR="$(mktemp -d)"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

echo "[3/5] Extracting pre-screened archive into staging directory..."
tar -xzf "$ARCHIVE" -C "$TMP_DIR" --no-same-owner --no-same-permissions
BUNDLE_ROOT="$TMP_DIR/SocrateAI-CryptoShield-fast-restart"
if [[ ! -f "$BUNDLE_ROOT/SHA256SUMS.txt" || ! -f "$BUNDLE_ROOT/repo.bundle" || -L "$BUNDLE_ROOT/repo.bundle" ]]; then
  echo "ERROR: Malformed fast-restart archive (missing or symlinked SHA256SUMS.txt / repo.bundle)" >&2
  exit 1
fi

echo "[4/5] Verifying inner SHA256SUMS.txt completeness & digests (fail-closed)..."
(
  cd "$BUNDLE_ROOT"
  # Verify EVERY extracted regular file (except SHA256SUMS.txt) is listed in SHA256SUMS.txt
  EXPECTED_FILES="$(find . -type f ! -name 'SHA256SUMS.txt' | sort)"
  LISTED_FILES="$(awk '{print $2}' SHA256SUMS.txt | sort)"
  if [[ "$EXPECTED_FILES" != "$LISTED_FILES" ]]; then
    echo "ERROR: Inner SHA256SUMS.txt file coverage mismatch (omitted or extra files detected)!" >&2
    exit 1
  fi
  if ! grep -qxE '[0-9a-fA-F]{64}[[:space:]]+\./repo\.bundle' SHA256SUMS.txt; then
    echo "ERROR: ./repo.bundle not covered in SHA256SUMS.txt" >&2
    exit 1
  fi
  sha256sum -c SHA256SUMS.txt
)

echo "[5/5] Restoring full Git repository & verified prebuilt firewall binary to $DEST..."
git clone "$BUNDLE_ROOT/repo.bundle" "$DEST"
if [[ -e "$BUNDLE_ROOT/bin/runux-crypto-fw" ]]; then
  if [[ -L "$BUNDLE_ROOT/bin/runux-crypto-fw" || ! -f "$BUNDLE_ROOT/bin/runux-crypto-fw" ]]; then
    echo "ERROR: Refusing non-regular bin/runux-crypto-fw" >&2
    exit 1
  fi
  mkdir -p "$DEST/patches/wave3/runux_kernel/target/release"
  cp "$BUNDLE_ROOT/bin/runux-crypto-fw" "$DEST/patches/wave3/runux_kernel/target/release/runux-crypto-fw"
  chmod 0755 "$DEST/patches/wave3/runux_kernel/target/release/runux-crypto-fw"
fi

echo "[5b] Writing Scenario #4 post-snapshot key/nonce rotation guard sentinel (requires operator/HSM key & AEAD nonce epoch rotation)..."
SENTINEL_FILE="$DEST/.cryptoshield_post_restore_reseed.json"
RESTORE_NONCE_HEX="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
RESTORE_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
python3 - <<'PY' "$SENTINEL_FILE" "$RESTORE_UTC" "$RESTORE_NONCE_HEX"
import json, os, sys

out_path, utc_ts, nonce_hex = sys.argv[1], sys.argv[2], sys.argv[3]
doc = {
    "status": "POST_RESTORE_ROTATION_REQUIRED",
    "scenario": "Scenario #4 Snapshot/VM-Clone Nonce & State Reuse Guard",
    "restored_utc": utc_ts,
    "restore_sentinel_nonce_hex": nonce_hex,
    "warning": (
        "Never reuse prior AES-256-GCM nonces, LMS/XMSS stateful indices, or ephemeral "
        "session keys from a restored snapshot — rotate AEAD keys or prefer AES-256-GCM-SIV (RFC 8452), "
        "then remove this sentinel file to clear the gwaya-gate/auditor block."
    ),
}
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(out_path, flags, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
PY
echo "  POST_RESTORE_ROTATION_REQUIRED -> $SENTINEL_FILE"
echo "  WARNING (Scenario #4 Snapshot-Reuse Warning): Never reuse prior AES-256-GCM nonces, LMS/XMSS stateful indices, or ephemeral session keys from a restored snapshot — rotate AEAD keys or prefer AES-256-GCM-SIV (RFC 8452)!"

echo "FAST_RESTART_RESTORE: PASS -> $DEST"
echo "Next: cd '$DEST' && PYTHONPATH=src python3 examples/community_quickstart_demo.py"
