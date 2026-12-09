#!/usr/bin/env bash
set -euo pipefail
# Plan B [P1.3 / Wave B5 / REX-003] — Offline Read-Only Custody Sweep Planner (DRY-RUN ONLY)
# Never touches private keys, never connects to live blockchain RPCs, and validates manifest paths fail-closed.
# Usage: bash secp256k1_custody_sweep_dryrun.sh --manifest <CUSTODY_MANIFEST.json>

MANIFEST=""

usage() {
  echo "Usage: $0 --manifest <CUSTODY_MANIFEST.json>" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --manifest)
      [[ $# -ge 2 && -n "${2:-}" ]] || usage
      MANIFEST="$2"
      shift 2
      ;;
    *)
      usage
      ;;
  esac
done

if [[ -z "$MANIFEST" || "$MANIFEST" == -* || "$MANIFEST" == *$'\n'* || "$MANIFEST" == *$'\r'* ]]; then
  echo "ERROR: --manifest must be a safe non-empty file path (no leading '-' or newlines)" >&2
  exit 2
fi

if [[ -L "$MANIFEST" || ! -f "$MANIFEST" ]]; then
  echo "ERROR: --manifest must be an existing regular non-symlink JSON file: $MANIFEST" >&2
  exit 2
fi

# Defense-in-depth ancestor symlink rejection directly in bash (HIGH-1)
CHK_DIR="$(dirname -- "$MANIFEST")"
while [[ "$CHK_DIR" != "/" && "$CHK_DIR" != "." ]]; do
  if [[ -L "$CHK_DIR" ]]; then
    echo "ERROR: Refusing symlinked ancestor directory in --manifest path: $CHK_DIR" >&2
    exit 2
  fi
  NEXT_DIR="$(dirname -- "$CHK_DIR")"
  [[ "$NEXT_DIR" == "$CHK_DIR" ]] && break
  CHK_DIR="$NEXT_DIR"
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_SRC="$(cd -- "$SCRIPT_DIR/../../.." && pwd)/src"
if ! python3 -c "import socrate_crypto" >/dev/null 2>&1; then
  if [[ -d "$REPO_SRC/socrate_crypto" ]]; then
    export PYTHONPATH="${REPO_SRC}${PYTHONPATH:+:$PYTHONPATH}"
  else
    echo "ERROR: socrate_crypto Python package not found (set PYTHONPATH=src or install package)" >&2
    exit 1
  fi
fi

echo "=== Plan B [Wave B5 / REX-003] Offline Read-Only Custody Audit (Zero RPC / Zero Private Keys) ==="
# Fail closed on ANY non-zero exit code from audit-custody (never swallow rc=1 errors!)
python3 -m socrate_crypto.cli audit-custody --manifest "$MANIFEST"
echo "[DRY-RUN] Review immediate_sweep_queue & readiness_summary above; execute sweeps strictly on air-gapped hardware signers."
