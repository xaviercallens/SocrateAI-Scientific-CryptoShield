#!/usr/bin/env bash
set -euo pipefail
# SocrateAI-Scientific-CryptoShield (v1.0.0) — Deterministic Fast-Restart Backup Archive Builder
#
# Creates a compact, SHA-256-verified, zero-secret archive outside the git working tree containing:
#   1. Complete Git bundle (`repo.bundle` — all branches, commits & release tags for offline clone)
#   2. Clean workspace source snapshot (`workspace_src.tar.gz` — excludes `.git`, `target/`, caches & secret patterns)
#   3. Prebuilt zero-unsafe `runux-crypto-fw` x86_64 release binary (`bin/runux-crypto-fw`, if present)
#   4. Parameterized GCP Spot VM fast-restart guide (NEVER copies credentials/keys)
#   5. `SHA256SUMS.txt` & `RESTORE_QUICKSTART.txt`

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKUP_DIR="${BACKUP_DIR:-$HOME/SocrateAI-Backups}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
TAG_LABEL="${RELEASE_TAG:-v1.0.0}"
GCP_PROJECT_HINT="${GCP_PROJECT:-YOUR_GCP_PROJECT}"
GCP_ZONE_HINT="${GCP_ZONE:-us-central1-a}"
ARCHIVE_NAME="SocrateAI-CryptoShield-${TAG_LABEL}-fast-restart-${STAMP}.tar.gz"
ARCHIVE_PATH="${BACKUP_DIR}/${ARCHIVE_NAME}"

mkdir -p "$BACKUP_DIR"
chmod 0700 "$BACKUP_DIR"

STAGE_DIR="$(mktemp -d)"
cleanup() { rm -rf "$STAGE_DIR"; }
trap cleanup EXIT

BUNDLE_ROOT="$STAGE_DIR/SocrateAI-CryptoShield-fast-restart"
mkdir -p "$BUNDLE_ROOT/bin"

echo "[1/5] Creating complete Git bundle (all branches & tags)..."
git -C "$ROOT_DIR" bundle create "$BUNDLE_ROOT/repo.bundle" --all
git -C "$ROOT_DIR" bundle verify "$BUNDLE_ROOT/repo.bundle" >/dev/null

echo "[2/5] Creating clean workspace source snapshot (excluding .git, target/, caches & secret files)..."
tar -C "$ROOT_DIR" \
  --exclude='.git' \
  --exclude='__pycache__' \
  --exclude='*.pyc' \
  --exclude='.venv' \
  --exclude='patches/wave3/runux_kernel/target' \
  --exclude='sdk/rust_embed_example/target' \
  --exclude='*.key' \
  --exclude='*.pem' \
  --exclude='*.p12' \
  --exclude='*.pfx' \
  --exclude='.env' \
  --exclude='.env.*' \
  --exclude='*credentials*.json' \
  --exclude='id_rsa*' \
  --exclude='id_ed25519*' \
  -czf "$BUNDLE_ROOT/workspace_src.tar.gz" .

echo "[3/5] Packaging prebuilt zero-unsafe runux-crypto-fw release binary (if available)..."
FW_BIN="$ROOT_DIR/patches/wave3/runux_kernel/target/release/runux-crypto-fw"
if [[ -f "$FW_BIN" && ! -L "$FW_BIN" && -x "$FW_BIN" ]]; then
  cp "$FW_BIN" "$BUNDLE_ROOT/bin/runux-crypto-fw"
  chmod 0755 "$BUNDLE_ROOT/bin/runux-crypto-fw"
fi

echo "[4/5] Writing non-secret fast-restart metadata & restore guide..."
HEAD_SHA="$(git -C "$ROOT_DIR" rev-parse HEAD)"
TAGS_LIST="$(git -C "$ROOT_DIR" tag -l | tr '\n' ' ')"
cat >"$BUNDLE_ROOT/RESTORE_QUICKSTART.txt" <<EOF
SocrateAI-Scientific-CryptoShield — Fast-Restart Backup Archive
Generated UTC : ${STAMP}
Release Label : ${TAG_LABEL}
Git HEAD SHA  : ${HEAD_SHA}
Git Tags      : ${TAGS_LIST}

=== 1-COMMAND RESTORE (VERIFIES OUTER .sha256 + INNER SHA256SUMS.txt FAIL-CLOSED) ===
  bash scripts/restore_fast_restart.sh --archive ${ARCHIVE_PATH} --dest /path/to/restored-repo

=== INSTANT LOCAL VERIFICATION ===
  PYTHONPATH=src python3 examples/community_quickstart_demo.py
  PYTHONPATH=src python3 -W error::SyntaxWarning -m unittest discover -s tests -v
  bash deploy/local_validate_firewall.sh

=== GCP LOW-COST SPOT VM FAST RESTART ===
  GCP_PROJECT="${GCP_PROJECT_HINT}" GCP_ZONE="${GCP_ZONE_HINT}"
  gcloud compute instances start runux-crypto-fw-vm --project="\$GCP_PROJECT" --zone="\$GCP_ZONE"
  EXT_IP=\$(gcloud compute instances describe runux-crypto-fw-vm --project="\$GCP_PROJECT" --zone="\$GCP_ZONE" --format='get(networkInterfaces[0].accessConfigs[0].natIP)')
  bash deploy/gcp_firewall/validate_gcp_vm.sh --ip "\$EXT_IP"
EOF

echo "[5/5] Computing SHA256SUMS.txt & finalizing compressed archive..."
(
  cd "$BUNDLE_ROOT"
  find . -maxdepth 2 -type f ! -name 'SHA256SUMS.txt' | sort | xargs sha256sum > SHA256SUMS.txt
)

tar -C "$STAGE_DIR" -czf "$ARCHIVE_PATH" "SocrateAI-CryptoShield-fast-restart"
chmod 0600 "$ARCHIVE_PATH"
ARCHIVE_SHA="$(sha256sum "$ARCHIVE_PATH" | awk '{print $1}')"
echo "${ARCHIVE_SHA}  ${ARCHIVE_NAME}" > "${ARCHIVE_PATH}.sha256"
chmod 0600 "${ARCHIVE_PATH}.sha256"

# Update stable latest symlinks for fast operator access
ln -sfn "$ARCHIVE_NAME" "${BACKUP_DIR}/latest-fast-restart.tar.gz"
ln -sfn "${ARCHIVE_NAME}.sha256" "${BACKUP_DIR}/latest-fast-restart.tar.gz.sha256"

ls -lh "$ARCHIVE_PATH"
echo "ARCHIVE_SHA256: $ARCHIVE_SHA"
echo "FAST_RESTART_BACKUP: PASS -> $ARCHIVE_PATH"
