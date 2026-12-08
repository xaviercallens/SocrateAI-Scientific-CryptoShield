#!/usr/bin/env bash
set -euo pipefail

# Mirrors workspace skills, workflows, and agents into ~/.gemini/config/
# Dry-run by default (following rmyndharis/antigravity-skills safety guardrails).
# Pass --apply to perform the copy.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_BASE="${HOME}/.gemini/config"
APPLY=false

if [[ "${1:-}" == "--apply" ]]; then
  APPLY=true
fi

echo "Source: ${REPO_ROOT}/.agents"
echo "Target: ${TARGET_BASE}"

for subdir in skills workflows agents; do
  SRC="${REPO_ROOT}/.agents/${subdir}"
  DST="${TARGET_BASE}/${subdir}"
  if [[ -d "${SRC}" ]]; then
    if [[ "${APPLY}" == "true" ]]; then
      mkdir -p "${DST}"
      cp -R "${SRC}/." "${DST}/"
      echo "[APPLIED] Copied ${subdir} -> ${DST}"
    else
      echo "[DRY-RUN] Would copy ${SRC}/. -> ${DST}/"
      ls -1 "${SRC}"
    fi
  fi
done

if [[ "${APPLY}" == "false" ]]; then
  echo ""
  echo "Dry-run complete. Re-run with '--apply' to install globally into ${TARGET_BASE}."
fi
