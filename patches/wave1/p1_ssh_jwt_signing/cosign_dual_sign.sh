#!/usr/bin/env bash
set -euo pipefail
# SocrateAI Quick-Win [P1.2] — Fail-Closed Dual-Sign Release Artifacts
# Produces BOTH Sigstore Keyless OIDC bundle AND independent HSM/offline P-384 signature + SHA-512.
ARTIFACT="${2:-dist/release.tar.gz}"
HSM_P384_KEY="${HSM_P384_KEY:-}"

if [[ "${1:-}" != "--apply" ]]; then
  echo "[DRY-RUN] cosign sign-blob --yes --bundle ${ARTIFACT}.cosign.bundle ${ARTIFACT}"
  echo '[DRY-RUN] openssl dgst -sha384 -sign "${HSM_P384_KEY}" -out "'"${ARTIFACT}"'.p384.sig" "'"${ARTIFACT}"'"'
  echo "[DRY-RUN] sha512sum ${ARTIFACT} > ${ARTIFACT}.sha512"
  exit 0
fi

if [[ ! -f "${ARTIFACT}" ]]; then
  echo "ERROR: Artifact not found: ${ARTIFACT}" >&2
  exit 1
fi
if [[ -z "${HSM_P384_KEY}" || ! -f "${HSM_P384_KEY}" ]]; then
  echo "ERROR: HSM_P384_KEY must point to an existing P-384 signing key (fail-closed)." >&2
  exit 1
fi

cosign sign-blob --yes --bundle "${ARTIFACT}.cosign.bundle" "${ARTIFACT}"
openssl dgst -sha384 -sign "${HSM_P384_KEY}" -out "${ARTIFACT}.p384.sig" "${ARTIFACT}"
sha512sum "${ARTIFACT}" > "${ARTIFACT}.sha512"
