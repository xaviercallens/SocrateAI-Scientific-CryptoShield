#!/usr/bin/env bash
# Plan B [Wave B6] — Hardened Fail-Closed CI/CD CBOM Governance & SIEM Export Wrapper
# Strictly read-only on target repository; writes CBOM, governance attestation, CEF, OCSF & Prometheus outputs
# into `--out-dir` (refusing symlinks, trailing-slash symlink bypasses, and leading-hyphen paths fail-closed).
set -euo pipefail

TARGET_DIR=""
OUT_DIR=""
MAX_FORBIDDEN="0"
MAX_DEPRECATED="0"
MAX_AT_RISK_HNDL=""
MIN_READINESS="0.0"

usage() {
  echo "Usage: $0 --dir <repo-dir> --out-dir <artifacts-dir> [--max-forbidden 0] [--max-deprecated 0] [--max-at-risk-hndl N] [--min-readiness 0.0]" >&2
  exit 2
}

strip_trailing_slashes() {
  local s="$1"
  while [[ "$s" == */ && "$s" != "/" ]]; do
    s="${s%/}"
  done
  printf '%s' "$s"
}

check_no_symlinks() {
  local p="$1"
  if [[ -z "$p" || "$p" == -* || "$p" == *$'\n'* || "$p" == *$'\r'* ]]; then
    echo "ERROR: Invalid or leading-hyphen path rejected fail-closed." >&2
    exit 2
  fi
  local probe
  probe="$(strip_trailing_slashes "$p")"
  while true; do
    probe="$(strip_trailing_slashes "$probe")"
    if [[ -L "$probe" ]]; then
      echo "ERROR: Refusing symlink or symlinked ancestor directory: $probe" >&2
      exit 2
    fi
    local parent
    parent="$(dirname -- "$probe")"
    if [[ "$parent" == "$probe" ]]; then
      break
    fi
    probe="$parent"
  done
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir)
      [[ $# -ge 2 ]] || usage
      TARGET_DIR="$2"
      shift 2
      ;;
    --out-dir)
      [[ $# -ge 2 ]] || usage
      OUT_DIR="$2"
      shift 2
      ;;
    --max-forbidden)
      [[ $# -ge 2 ]] || usage
      MAX_FORBIDDEN="$2"
      shift 2
      ;;
    --max-deprecated)
      [[ $# -ge 2 ]] || usage
      MAX_DEPRECATED="$2"
      shift 2
      ;;
    --max-at-risk-hndl)
      [[ $# -ge 2 ]] || usage
      MAX_AT_RISK_HNDL="$2"
      shift 2
      ;;
    --min-readiness)
      [[ $# -ge 2 ]] || usage
      MIN_READINESS="$2"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      usage
      ;;
  esac
done

[[ -n "$TARGET_DIR" && -n "$OUT_DIR" ]] || usage
if [[ ! "$MAX_FORBIDDEN" =~ ^[0-9]+$ ]]; then
  echo "ERROR: --max-forbidden must be a non-negative integer" >&2
  exit 2
fi
if [[ ! "$MAX_DEPRECATED" =~ ^[0-9]+$ ]]; then
  echo "ERROR: --max-deprecated must be a non-negative integer" >&2
  exit 2
fi
if [[ -n "$MAX_AT_RISK_HNDL" && ! "$MAX_AT_RISK_HNDL" =~ ^[0-9]+$ ]]; then
  echo "ERROR: --max-at-risk-hndl must be a non-negative integer" >&2
  exit 2
fi
if [[ ! "$MIN_READINESS" =~ ^(0(\.[0-9]+)?|1(\.0+)?)$ ]]; then
  echo "ERROR: --min-readiness must be a decimal ratio in [0.0, 1.0]" >&2
  exit 2
fi

check_no_symlinks "$TARGET_DIR"
check_no_symlinks "$OUT_DIR"
TARGET_DIR="$(strip_trailing_slashes "$TARGET_DIR")"
OUT_DIR="$(strip_trailing_slashes "$OUT_DIR")"

if [[ ! -d "$TARGET_DIR" ]]; then
  echo "ERROR: Target directory does not exist: $TARGET_DIR" >&2
  exit 2
fi

# Verify socrate_crypto package availability fail-closed (exit 2, never masquerade as rc=1 policy failure)
if ! python3 -c "import socrate_crypto" >/dev/null 2>&1; then
  SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
  REPO_SRC="$(cd -- "${SCRIPT_DIR}/../../.." 2>/dev/null && pwd)/src"
  if [[ -d "${REPO_SRC}/socrate_crypto" ]]; then
    check_no_symlinks "$REPO_SRC"
    export PYTHONPATH="${REPO_SRC}${PYTHONPATH:+:$PYTHONPATH}"
  fi
  if ! python3 -c "import socrate_crypto" >/dev/null 2>&1; then
    echo "ERROR: socrate_crypto Python package not importable (set PYTHONPATH=src or install package)" >&2
    exit 2
  fi
fi

if [[ -e "$OUT_DIR" && ! -d "$OUT_DIR" ]]; then
  echo "ERROR: --out-dir exists and is not a directory: $OUT_DIR" >&2
  exit 2
fi
mkdir -p -- "$OUT_DIR"
check_no_symlinks "$OUT_DIR"

CBOM_PATH="${OUT_DIR}/cbom_cyclonedx16.json"
GATE_PATH="${OUT_DIR}/cbom_governance_attestation.json"
CEF_PATH="${OUT_DIR}/cryptoshield_alerts.cef"
OCSF_PATH="${OUT_DIR}/cryptoshield_findings.ocsf.jsonl"
PROM_PATH="${OUT_DIR}/cryptoshield_metrics.prom"

check_no_symlinks "$CBOM_PATH"
check_no_symlinks "$GATE_PATH"
check_no_symlinks "$CEF_PATH"
check_no_symlinks "$OCSF_PATH"
check_no_symlinks "$PROM_PATH"

python3 -m socrate_crypto.cli cbom --dir "$TARGET_DIR" --out "$CBOM_PATH"
python3 -m socrate_crypto.cli siem-export --dir "$TARGET_DIR" --format cef --out "$CEF_PATH"
python3 -m socrate_crypto.cli siem-export --dir "$TARGET_DIR" --format ocsf --out "$OCSF_PATH"

BUDGET_ARGS=(
  --max-forbidden "$MAX_FORBIDDEN"
  --max-deprecated "$MAX_DEPRECATED"
  --min-readiness "$MIN_READINESS"
)
if [[ -n "$MAX_AT_RISK_HNDL" ]]; then
  BUDGET_ARGS+=(--max-at-risk-hndl "$MAX_AT_RISK_HNDL")
fi

rm -f -- "$GATE_PATH"
set +e
python3 -m socrate_crypto.cli siem-export \
  --cbom "$CBOM_PATH" \
  --gate \
  "${BUDGET_ARGS[@]}" \
  --out "$GATE_PATH"
GATE_RC=$?
set -e

if [[ "$GATE_RC" -ge 2 ]]; then
  echo "ERROR: Wave B6 CBOM Governance Gate operational error (rc=${GATE_RC}); aborting fail-closed." >&2
  exit "$GATE_RC"
fi

python3 -m socrate_crypto.cli siem-export \
  --dir "$TARGET_DIR" \
  --cbom "$CBOM_PATH" \
  --format prometheus \
  "${BUDGET_ARGS[@]}" \
  --out "$PROM_PATH"

if [[ "$GATE_RC" -ne 0 ]]; then
  echo "FAIL-CLOSED: Wave B6 CBOM Governance Gate exited with rc=${GATE_RC} (see ${GATE_PATH})" >&2
  exit "$GATE_RC"
fi
echo "PASS: Wave B6 CBOM Governance Gate & SIEM/Prometheus export completed -> ${OUT_DIR}"
