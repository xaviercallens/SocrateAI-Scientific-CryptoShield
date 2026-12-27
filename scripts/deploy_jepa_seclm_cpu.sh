#!/usr/bin/env bash
# One-command zero-GPU CPU inference launcher for SocrateAI CryptoShield JEPA-SecLM.
#
# Supports two 0-MiB-VRAM CPU modes:
#   1. `--mode native` (default, starts no daemon, 0 downloads, < 20 MiB RAM): runs the pure-Python
#      stdlib P0-projected JEPA-SecLM scorer (`socrate-crypto jepa-sec --backend cpu-native`).
#   2. `--mode ollama` (or `--mode auto` when Ollama + GGUF model tag are present): starts
#      Ollama strictly on loopback 127.0.0.1:11434 with `CUDA_VISIBLE_DEVICES=""` and
#      `OLLAMA_NUM_GPU=0`, checks for `hivemind-jepa-seclm:v4` / `hivemind-jepa-seclm:v2`,
#      and scores target Rust code strictly on CPU (`keep_alive: 0`, `0 MiB` GPU VRAM).
set -euo pipefail

MODE="native"
TARGET_DIR=""
MODEL_TAG="hivemind-jepa-seclm:v4"
FALLBACK_TAG="hivemind-jepa-seclm:v2"

while [ $# -gt 0 ]; do
  case "$1" in
    --mode)
      MODE="${2:-auto}"
      shift 2
      ;;
    --dir)
      TARGET_DIR="${2:-}"
      shift 2
      ;;
    --model)
      MODEL_TAG="${2:-hivemind-jepa-seclm:v4}"
      shift 2
      ;;
    *)
      echo "Usage: $0 [--mode auto|native|ollama] [--dir <rust_dir>] [--model <ollama_tag>]" >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${REPO_ROOT}/src${PYTHONPATH:+:${PYTHONPATH}}"
export CUDA_VISIBLE_DEVICES=""
export OLLAMA_NUM_GPU="0"
export OLLAMA_HOST="127.0.0.1:11434"

SELECTED_BACKEND="cpu-native"
SELECTED_MODEL=""

if [ "$MODE" = "ollama" ] || [ "$MODE" = "auto" ]; then
  if command -v ollama >/dev/null 2>&1; then
    if ! curl -sf http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
      echo "[jepa-sec-cpu] Starting Ollama in strict CPU-only mode (OLLAMA_NUM_GPU=0)..."
      nohup ollama serve >/tmp/jepa_seclm_ollama_cpu.log 2>&1 &
      for _ in $(seq 1 20); do
        curl -sf http://127.0.0.1:11434/api/tags >/dev/null 2>&1 && break
        sleep 0.5
      done
    fi
    if ollama list 2>/dev/null | grep -qE "^${MODEL_TAG}[[:space:]]"; then
      SELECTED_BACKEND="ollama-cpu"
      SELECTED_MODEL="${MODEL_TAG}"
    elif ollama list 2>/dev/null | grep -qE "^${FALLBACK_TAG}[[:space:]]"; then
      SELECTED_BACKEND="ollama-cpu"
      SELECTED_MODEL="${FALLBACK_TAG}"
    elif [ "$MODE" = "ollama" ]; then
      echo "[jepa-sec-cpu] ERROR: Neither ${MODEL_TAG} nor ${FALLBACK_TAG} is installed in local Ollama." >&2
      echo "[jepa-sec-cpu] Wait for the AgoraSwarmHermes T4 run + GGUF export or run with --mode native." >&2
      exit 1
    fi
  elif [ "$MODE" = "ollama" ]; then
    echo "[jepa-sec-cpu] ERROR: ollama not found. Use --mode native for zero-dependency CPU inference." >&2
    exit 1
  fi
fi

echo "[jepa-sec-cpu] Backend=${SELECTED_BACKEND} Model=${SELECTED_MODEL:-cpu-native-p0} GPU_VRAM=0 MiB"

if [ -n "$TARGET_DIR" ]; then
  if [ -n "$SELECTED_MODEL" ]; then
    exec python3 -m socrate_crypto.cli jepa-sec --dir "$TARGET_DIR" --backend "$SELECTED_BACKEND" --model "$SELECTED_MODEL" --format md
  else
    exec python3 -m socrate_crypto.cli jepa-sec --dir "$TARGET_DIR" --backend "$SELECTED_BACKEND" --format md
  fi
else
  exec python3 -m socrate_crypto.cli jepa-sec --eval-heldout --backend cpu-native --format md
fi
