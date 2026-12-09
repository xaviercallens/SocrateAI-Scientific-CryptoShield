#!/usr/bin/env bash
set -euo pipefail
# Plan B [P1.2] — Smallstep `step-ca` Short-Lived P-384 SSH Certificate Provisioning (DRY-RUN BY DEFAULT)
# Replaces static RSA-2048/P-256 SSH keys with 8-hour short-lived user certs & 720-hour host certs.
# P-384 meets CNSA 1.0 but does NOT mitigate a structural ECDLP advance; the non-ECC hedge is RSA-4096
# (`--kty RSA --size 4096` instead of `--kty EC --crv P-384`, served as rsa-sha2-512/rsa-sha2-256).
# Session confidentiality comes from the hybrid PQ key exchange, not from the host-key curve.
APPLY=false
[[ "${1:-}" == "--apply" ]] && APPLY=true

echo "=== Plan B [P1.2] Short-Lived P-384 SSH CA Plan ==="
if [[ "$APPLY" != "true" ]]; then
  echo "[DRY-RUN] Commands to initialize an SSH CA and issue P-384 host (720h) & user (8h) certificates:"
  echo "  1) step ca init --ssh --name 'Enterprise-P384-SSH-CA' --dns ca.internal --address :9000 --provisioner admin@example.com"
  echo "  2) ssh-keygen -t ecdsa -b 384 -f /etc/ssh/ssh_host_ecdsa_key -N ''"
  echo "  3) step ssh certificate --host --kty EC --crv P-384 --not-after 720h host.internal /etc/ssh/ssh_host_ecdsa_key.pub"
  echo "  4) step ssh certificate --kty EC --crv P-384 --not-after 8h alice@example.com id_ecdsa_p384"
  echo "  5) Configure /etc/ssh/sshd_config:"
  echo "       HostKey /etc/ssh/ssh_host_ecdsa_key"
  echo "       HostCertificate /etc/ssh/ssh_host_ecdsa_key-cert.pub"
  echo "       TrustedUserCAKeys /etc/ssh/ssh_user_key.pub"
  echo "       HostKeyAlgorithms ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp384"
  echo "       KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,<your existing list>"
  echo "       (mlkem768x25519-sha256 needs OpenSSH >= 9.9: check 'ssh -Q kex'; validate with 'sshd -t')"
  echo "  6) Audit live daemon: ssh-audit -j localhost | grep ecdsa-sha2-nistp384"
  exit 0
fi
command -v step >/dev/null 2>&1 || { echo "ERROR: smallstep 'step' CLI not installed" >&2; exit 1; }
step version
