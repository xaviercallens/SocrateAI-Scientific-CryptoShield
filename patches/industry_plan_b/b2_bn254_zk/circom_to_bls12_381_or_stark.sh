#!/usr/bin/env bash
set -euo pipefail
# Plan B [P0.2 / Wave B2] — Circom / ZK Pairing Emergency Migration Helper (DRY-RUN BY DEFAULT)
# Guides rapid migration off 254-bit pairing curves (STNFS 2^95.4, Botrel ePrint 2026/2831) onto:
#   1) Interim Classical Bridge: Ethereum Pectra EIP-2537 BLS12-381 (precompiles 0x0b..0x11, 120.4b STNFS)
#   2) Permanent Post-Quantum Exit: Hash-Based STARK / FRI (SP1 / Plonky3 / RISC0 — zero pairing assumption)

APPLY=false
TARGET_DIR=""
CIRCUIT_FILE=""

usage() {
  echo "Usage: $0 [--dir <REPO_DIR>] [--circuit <FILE.circom>] [--apply]" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir)
      [[ $# -ge 2 && -n "${2:-}" ]] || usage
      TARGET_DIR="$2"
      shift 2
      ;;
    --circuit)
      [[ $# -ge 2 && -n "${2:-}" ]] || usage
      CIRCUIT_FILE="$2"
      shift 2
      ;;
    --apply)
      APPLY=true
      shift
      ;;
    *)
      usage
      ;;
  esac
done

# Guard against leading-dash option injection & embedded newline/CR path truncation
if [[ -n "$TARGET_DIR" ]]; then
  if [[ "$TARGET_DIR" == -* || "$TARGET_DIR" == *$'\n'* || "$TARGET_DIR" == *$'\r'* ]]; then
    echo "ERROR: --dir must not start with '-' or contain newline characters" >&2
    exit 2
  fi
fi
if [[ -n "$CIRCUIT_FILE" ]]; then
  if [[ "$CIRCUIT_FILE" == -* || "$CIRCUIT_FILE" == *$'\n'* || "$CIRCUIT_FILE" == *$'\r'* ]]; then
    echo "ERROR: --circuit must not start with '-' or contain newline characters" >&2
    exit 2
  fi
fi

echo "=== Plan B [P0.2 / Wave B2] ZK Pairing Emergency Migration Plan ==="
echo "  1) Wrap live on-chain verifiers immediately with 25-bucket rolling timelock guard (patches/wave2/p0_bn254_migration/)."
echo "  2) Recompile Circom circuits explicitly onto the 381-bit pairing prime (never leave default 254-bit prime):"
echo "       circom <circuit.circom> --r1cs --wasm --sym --prime bls12381 -o build_bls12381/"
echo "  3) Re-run Powers-of-Tau ceremony on the 381-bit prime & emit EIP-2537 verifier (precompiles 0x0b..0x11)."
echo "  4) Rust / Go ecosystems: switch Arkworks crate to 'ark-bls12-381', gnark to 'ecc.BLS12_381',"
echo "     or migrate proving stack permanently to hash-based STARK/FRI (SP1 / Plonky3 + StarkBridgeSettlementAdapter.sol)."

if [[ -n "$TARGET_DIR" ]]; then
  while [[ "$TARGET_DIR" != "/" && "$TARGET_DIR" == */ ]]; do
    TARGET_DIR="${TARGET_DIR%/}"
  done
  if [[ -L "$TARGET_DIR" || ! -d "$TARGET_DIR" ]]; then
    echo "ERROR: --dir must be an existing non-symlink directory: $TARGET_DIR" >&2
    exit 2
  fi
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
  echo "[AUDIT] Inspecting workspace '$TARGET_DIR' via SocrateAI Plan B dry-run planner..."
  rc=0
  python3 -m socrate_crypto.cli industry-plan --dir "$TARGET_DIR" || rc=$?
  # Exit code 1 means actionable findings were detected (expected before migration!); fail only on rc >= 2.
  if [[ "$rc" -ge 2 ]]; then
    echo "ERROR: SocrateAI CLI audit failed with exit code $rc" >&2
    exit "$rc"
  fi
fi

if [[ "$APPLY" != "true" ]]; then
  echo "[DRY-RUN] No files modified. Pass --apply with --circuit <FILE.circom> to run local 'circom --prime bls12381'."
  exit 0
fi

if [[ -z "$CIRCUIT_FILE" || -L "$CIRCUIT_FILE" || ! -f "$CIRCUIT_FILE" ]]; then
  echo "ERROR: --apply requires an existing regular non-symlink --circuit <FILE.circom>" >&2
  exit 2
fi
if [[ "$CIRCUIT_FILE" != *.circom ]]; then
  echo "ERROR: --circuit must have a .circom extension" >&2
  exit 2
fi
command -v circom >/dev/null 2>&1 || { echo "ERROR: 'circom' compiler not installed on PATH" >&2; exit 1; }

CIRCUIT_DIR="$(dirname -- "$CIRCUIT_FILE")"
if [[ -L "$CIRCUIT_DIR" ]]; then
  echo "ERROR: Refusing to write inside symlinked circuit directory: $CIRCUIT_DIR" >&2
  exit 2
fi
OUT_DIR="${CIRCUIT_DIR}/build_bls12381"
if [[ -L "$OUT_DIR" ]]; then
  echo "ERROR: Refusing to write into symlinked output directory: $OUT_DIR" >&2
  exit 2
fi
mkdir -p -- "$OUT_DIR"
circom "$CIRCUIT_FILE" --r1cs --wasm --sym --prime bls12381 -o "$OUT_DIR"
echo "CIRCOM_BLS12381_COMPILE: PASS -> $OUT_DIR"
