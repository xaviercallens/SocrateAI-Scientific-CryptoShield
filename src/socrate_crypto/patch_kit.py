"""Industry Quick-Win Non-PQC Emergency Patch Kit Generator (Plan B — Wave 1, Hardened Loop 1).

Generates production-grade, dry-run-safe configuration patches and runbooks across
all 5 P0/P1 workstreams without requiring full PQC PKI migration yet:
  - P0.1 WebPKI / TLS (`P-256`/`RSA-2048` -> `P-384` / Let's Encrypt E5/E6 / `RSA-3072+`)
  - P0.2 `BN254` (`alt_bn128`) emergency 48h optimistic Timelock Guard (separated proposer/guardian,
         true per-epoch TVL cap, 2-step guardian transfer, reentrancy lock, vault hook)
  - P1.1 VPN / WireGuard 256-bit `PresharedKey` + `Rosenpass` sidecar + IKEv2 `RFC 8784` PPK
         (using strongSwan `conf.d/ppk.conf`, auth blocks, and `reauth_time`)
  - P1.2 SSH (`P-384`/`RSA-4096` with `RequiredRSASize 3072` & `CASignatureAlgorithms`),
         JWT (`ES384`/`PS384`/`HS384`, `min_rsa_key_bits >= 3072`), `Cosign` dual-signing (fail-closed)
  - P1.3 `secp256k1` zero-hardfork custody policy (`P2WPKH`/fresh EOAs + `Safe`/`EIP-7702`)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List


PATCH_FILES: Dict[str, str] = {
    "p0_webpki_tls/nginx_p384_tls13.conf": """# SocrateAI Industry Quick-Win Patch [P0.1] — TLS 1.3 Hybrid ML-KEM + Compliance Interim Bridge
# Compliance: Chrome 164 (Mar 15, 2027) + CNSA 1.0 + BSI/ANSSI (Dec 18, 2026) precautionary guidance.
# IMPORTANT (P3): P-384/P-521 satisfy compliance only; they do NOT mitigate Shor or a structural ECDLP
# advance (BSI Dec 18, 2026: longer classical curves cannot replace or delay PQC).
# Version gate: X25519MLKEM768 / SecP384r1MLKEM1024 require nginx linked against OpenSSL >= 3.5 (`nginx -V`, then `nginx -t`).
# On OpenSSL < 3.5, temporarily fall back to `secp384r1:secp521r1` while upgrading OpenSSL; never re-enable standalone P-256/X25519 without tracking deprecation.
# Note: Let's Encrypt retired OCSP in 2025; prefer short-lived certs / CRL over OCSP stapling.
# Verification: PYTHONPATH=src python3 -m socrate_crypto audit-pki --dir .

ssl_protocols TLSv1.3;
ssl_prefer_server_ciphers off;
ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:secp384r1:secp521r1;
ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
ssl_session_tickets off;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
""",
    "p0_webpki_tls/certbot_p384_le_e5e6.sh": """#!/usr/bin/env bash
set -euo pipefail
# SocrateAI Quick-Win [P0.1] — Re-issue TLS cert onto P-384 (Let's Encrypt E5/E6 -> ISRG Root X2/X1)
# Dry-run by default; pass --apply <domain> to execute.

DOMAIN="${2:-example.com}"
if [[ "${1:-}" != "--apply" ]]; then
  echo "[DRY-RUN] certbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d ${DOMAIN}"
  echo "[DRY-RUN] Then verify: PYTHONPATH=src python3 -m socrate_crypto audit-pki --pem /etc/letsencrypt/live/${DOMAIN}/fullchain.pem"
  exit 0
fi

certbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d "${DOMAIN}"
""",
    "p0_webpki_tls/cert_manager_p384_issuer.yaml": """# SocrateAI Quick-Win [P0.1] — Kubernetes cert-manager P-384 Certificate (Chrome 164 Safe)
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: edge-tls-p384
  namespace: ingress-nginx
spec:
  secretName: edge-tls-p384-secret
  duration: 720h       # 30-day short-lived leaf rotation
  renewBefore: 240h
  privateKey:
    algorithm: ECDSA
    size: 384
    rotationPolicy: Always
  issuerRef:
    name: letsencrypt-prod-p384
    kind: ClusterIssuer
  dnsNames:
    - example.com
""",
    "p0_webpki_tls/step_ca_p384_init.sh": """#!/usr/bin/env bash
set -euo pipefail
# SocrateAI Quick-Win [P0.1] — Internal PKI P-384 Root/Intermediate via smallstep/certificates
# Dry-run by default; pass --apply to initialize in ./step-ca-p384

if [[ "${1:-}" != "--apply" ]]; then
  echo "[DRY-RUN] step ca init --name 'Internal-P384-CA' --key-type EC --curve P-384 --deployment-type standalone"
  exit 0
fi
step ca init --name "Internal-P384-CA" --key-type EC --curve P-384 --deployment-type standalone
""",
    "p0_bn254_zk/BN254TimelockGuard.sol": """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IBridgeVault {
    function releaseFunds(address recipient, uint256 amount, bytes32 exitId) external;
}

/// @title BN254TimelockGuard — Emergency Optimistic Delay & Rolling 24h Sliding-Window Cap Guard [P0.2]
/// @notice Mitigates Botrel ePrint 2026/2831 STNFS erosion via separated proposer/guardian roles,
///         48h challenge window, strict per-tx AND rolling 24-hour sliding-window TVL cap
///         (25 x 1h buckets spanning [24h, 25h), eliminating midnight 2x boundary bursts and cap-splitting),
///         2-step guardian rotation, 6h unpause grace period, reentrancy lock, and fail-closed vault hook.
contract BN254TimelockGuard {
    uint256 public constant CHALLENGE_DELAY = 48 hours;
    uint256 public constant BUCKET_DURATION = 1 hours;
    uint256 public constant WINDOW_BUCKETS = 24;
    uint256 public constant UNPAUSE_GRACE_PERIOD = 6 hours;

    address public proposer;         // Bridge verifier contract (queues exits ONLY)
    address public guardian;         // Independent multisig (vetoes, pauses, rotates proposer)
    address public pendingGuardian;  // 2-step guardian rotation
    IBridgeVault public immutable vault;

    bool public paused;
    uint256 public unpausedAt;
    uint256 private locked = 1;
    uint256 public immutable maxSingleWithdrawal;
    uint256 public immutable maxRolling24hWithdrawal;

    struct PendingExit {
        address recipient;
        uint256 amount;
        bytes32 proofCommitment;
        uint256 unlockTime;
        uint256 hourBucket;
        bool executed;
        bool vetoed;
    }

    mapping(bytes32 => PendingExit) public pendingExits;
    mapping(uint256 => uint256) public hourlyQueuedAmount;

    event ExitQueued(bytes32 indexed exitId, address indexed recipient, uint256 amount, uint256 unlockTime, uint256 hourBucket);
    event ExitVetoed(bytes32 indexed exitId, address indexed guardian);
    event ExitExecuted(bytes32 indexed exitId, address indexed recipient, uint256 amount);
    event PausedStateChanged(bool paused, uint256 unpausedAt);
    event ProposerUpdated(address indexed oldProposer, address indexed newProposer);
    event GuardianTransferProposed(address indexed currentGuardian, address indexed proposedGuardian);
    event GuardianTransferCancelled(address indexed guardian, address indexed cancelledPending);
    event GuardianTransferred(address indexed oldGuardian, address indexed newGuardian);

    modifier onlyProposer() {
        require(msg.sender == proposer, "NOT_PROPOSER");
        _;
    }

    modifier onlyGuardian() {
        require(msg.sender == guardian, "NOT_GUARDIAN");
        _;
    }

    modifier notPaused() {
        require(!paused, "GUARD_PAUSED");
        _;
    }

    modifier nonReentrant() {
        require(locked == 1, "REENTRANCY");
        locked = 2;
        _;
        locked = 1;
    }

    constructor(
        address _proposer,
        address _guardian,
        address _vault,
        uint256 _maxSingleWithdrawal,
        uint256 _maxRolling24hWithdrawal
    ) {
        require(_proposer != address(0) && _guardian != address(0) && _vault != address(0), "ZERO_ADDRESS");
        require(_proposer != _guardian, "ROLES_MUST_BE_SEPARATE");
        require(_maxSingleWithdrawal > 0 && _maxRolling24hWithdrawal >= _maxSingleWithdrawal, "INVALID_CAPS");
        proposer = _proposer;
        guardian = _guardian;
        vault = IBridgeVault(_vault);
        maxSingleWithdrawal = _maxSingleWithdrawal;
        maxRolling24hWithdrawal = _maxRolling24hWithdrawal;
    }

    /// @notice Conservative rolling window summing the current hour plus the prior 24 full hours
    ///         (25 buckets spanning [24h, 25h)) so NO strict 24-hour interval can ever exceed the cap.
    function rolling24hQueued() public view returns (uint256 total) {
        uint256 currentHour = block.timestamp / BUCKET_DURATION;
        uint256 startHour = currentHour >= WINDOW_BUCKETS ? currentHour - WINDOW_BUCKETS : 0;
        for (uint256 h = startHour; h <= currentHour; h++) {
            total += hourlyQueuedAmount[h];
        }
    }

    function setPaused(bool _paused) external onlyGuardian {
        if (paused && !_paused) {
            unpausedAt = block.timestamp;
        }
        paused = _paused;
        emit PausedStateChanged(_paused, unpausedAt);
    }

    function updateProposer(address _newProposer) external onlyGuardian {
        require(_newProposer != address(0), "ZERO_PROPOSER");
        require(_newProposer != guardian && _newProposer != pendingGuardian, "ROLES_MUST_BE_SEPARATE");
        address old = proposer;
        proposer = _newProposer;
        emit ProposerUpdated(old, _newProposer);
    }

    function proposeGuardian(address _newGuardian) external onlyGuardian {
        require(_newGuardian != address(0) && _newGuardian != proposer, "INVALID_NEW_GUARDIAN");
        pendingGuardian = _newGuardian;
        emit GuardianTransferProposed(guardian, _newGuardian);
    }

    function cancelPendingGuardian() external onlyGuardian {
        require(pendingGuardian != address(0), "NO_PENDING_GUARDIAN");
        address cancelled = pendingGuardian;
        pendingGuardian = address(0);
        emit GuardianTransferCancelled(guardian, cancelled);
    }

    function acceptGuardian() external {
        require(msg.sender == pendingGuardian, "NOT_PENDING_GUARDIAN");
        require(pendingGuardian != proposer, "ROLES_MUST_BE_SEPARATE");
        address old = guardian;
        guardian = pendingGuardian;
        pendingGuardian = address(0);
        emit GuardianTransferred(old, guardian);
    }

    function queueVerifiedExit(
        bytes32 exitId,
        address recipient,
        uint256 amount,
        bytes32 proofCommitment
    ) external onlyProposer notPaused {
        require(exitId != bytes32(0), "ZERO_EXIT_ID");
        require(recipient != address(0), "ZERO_RECIPIENT");
        require(amount > 0 && amount <= maxSingleWithdrawal, "INVALID_AMOUNT");
        require(proofCommitment != bytes32(0), "ZERO_COMMITMENT");
        require(pendingExits[exitId].unlockTime == 0, "ALREADY_QUEUED");

        uint256 hourBucket = block.timestamp / BUCKET_DURATION;
        require(rolling24hQueued() + amount <= maxRolling24hWithdrawal, "EXCEEDS_ROLLING_24H_CAP");
        hourlyQueuedAmount[hourBucket] += amount;

        uint256 unlockTime = block.timestamp + CHALLENGE_DELAY;
        pendingExits[exitId] = PendingExit({
            recipient: recipient,
            amount: amount,
            proofCommitment: proofCommitment,
            unlockTime: unlockTime,
            hourBucket: hourBucket,
            executed: false,
            vetoed: false
        });
        emit ExitQueued(exitId, recipient, amount, unlockTime, hourBucket);
    }

    function _veto(bytes32 exitId) internal {
        PendingExit storage ex = pendingExits[exitId];
        require(ex.unlockTime != 0 && !ex.executed && !ex.vetoed, "INVALID_EXIT");
        ex.vetoed = true;
        hourlyQueuedAmount[ex.hourBucket] -= ex.amount;
        emit ExitVetoed(exitId, msg.sender);
    }

    function vetoExit(bytes32 exitId) external onlyGuardian {
        _veto(exitId);
    }

    /// @notice Non-reverting batch veto: skips already-executed or already-vetoed exits so a
    ///         front-run finalizeExit on one ID cannot DoS the rest of the batch.
    function vetoExitBatch(bytes32[] calldata exitIds) external onlyGuardian returns (uint256 vetoedCount) {
        for (uint256 i = 0; i < exitIds.length; i++) {
            PendingExit storage ex = pendingExits[exitIds[i]];
            if (ex.unlockTime != 0 && !ex.executed && !ex.vetoed) {
                _veto(exitIds[i]);
                vetoedCount += 1;
            }
        }
    }

    /// @notice Atomic pause + non-reverting batch veto for emergency incident response.
    function pauseAndVetoBatch(bytes32[] calldata exitIds) external onlyGuardian returns (uint256 vetoedCount) {
        if (!paused) {
            paused = true;
            emit PausedStateChanged(true, unpausedAt);
        }
        for (uint256 i = 0; i < exitIds.length; i++) {
            PendingExit storage ex = pendingExits[exitIds[i]];
            if (ex.unlockTime != 0 && !ex.executed && !ex.vetoed) {
                _veto(exitIds[i]);
                vetoedCount += 1;
            }
        }
    }

    function finalizeExit(bytes32 exitId) external notPaused nonReentrant {
        PendingExit storage ex = pendingExits[exitId];
        require(ex.unlockTime != 0 && !ex.executed && !ex.vetoed, "UNFINALIZABLE");
        require(block.timestamp >= ex.unlockTime, "CHALLENGE_WINDOW_ACTIVE");
        require(unpausedAt == 0 || block.timestamp >= unpausedAt + UNPAUSE_GRACE_PERIOD, "UNPAUSE_GRACE_ACTIVE");
        ex.executed = true;
        vault.releaseFunds(ex.recipient, ex.amount, exitId);
        emit ExitExecuted(exitId, ex.recipient, ex.amount);
    }
}
""",
    "p1_vpn_psk_ppk/wireguard_psk_patch.sh": """#!/usr/bin/env bash
set -euo pipefail
# SocrateAI Quick-Win [P1.1] — WireGuard 256-bit Symmetric PSK Mixing (Zero-PQC HNDL Shield!)
# Generates a fresh 256-bit PresharedKey mixed into WireGuard BLAKE2s Noise state.
# Dry-run by default; pass --generate to emit a fresh PSK to stdout (never commit keys to git!).

if [[ "${1:-}" != "--generate" ]]; then
  echo "[DRY-RUN] Run with --generate or use 'wg genpsk' and inject via KMS/Vault into [Peer] PresharedKey."
  echo "[DRY-RUN] For automated 2-minute PSK rotation, pair with https://github.com/rosenpass/rosenpass"
  exit 0
fi
if command -v wg >/dev/null 2>&1; then
  wg genpsk
else
  openssl rand -base64 32
fi
""",
    "p1_vpn_psk_ppk/rosenpass_sidecar.toml": """# SocrateAI Quick-Win [P1.1] — Rosenpass Automated WireGuard PSK Sidecar Template
# Injects fresh high-entropy 256-bit PSKs into WireGuard every ~2 minutes with zero WG protocol change.
public_key = "/etc/rosenpass/my.pqpk"
secret_key = "/etc/rosenpass/my.pqsk"
listen = ["0.0.0.0:9999"]
verbosity = "Quiet"

[[peers]]
public_key = "/etc/rosenpass/peer.pqpk"
endpoint = "vpn-peer.example.com:9999"
device = "wg0"
peer = "<WIREGUARD_PEER_PUBLIC_KEY_BASE64>"
""",
    "p1_vpn_psk_ppk/strongswan_rfc8784_ppk.conf": """# SocrateAI Quick-Win [P1.1] — strongSwan swanctl.conf with IETF RFC 8784 PPK + ECP-384
# Compliance: NSA PP-26-4956 Action 2 (zero deprecated IKE groups; 256b symmetric PPK floor)
# Note: Place rotated PPK secrets in /etc/swanctl/conf.d/ppk.conf (chmod 0600, loaded by conf.d/*.conf):
#   secrets { ppk-site-ab { id = site-a-to-site-b-2026q4  secret = 0s<BASE64_256BIT_SECRET> } }
connections {
    corp-vpn-hardened {
        version = 2
        proposals = aes256gcm16-prfsha384-ecp384,aes256gcm16-prfsha384-modp4096
        ppk_id = site-a-to-site-b-2026q4
        ppk_required = yes
        rekey_time = 1h
        reauth_time = 4h
        local {
            auth = pubkey
            certs = site-a-p384.pem
            id = vpn-a.example.com
        }
        remote {
            auth = pubkey
            id = vpn-b.example.com
        }
        children {
            net {
                esp_proposals = aes256gcm16-ecp384,aes256gcm16-modp4096
                rekey_time = 20m
            }
        }
    }
}
""",
    "p1_ssh_jwt_signing/sshd_p384_hardened.conf": """# SocrateAI Quick-Win [P1.2] — OpenSSH Hybrid PQ KEX + Compliance Drop-In (P-384 / RSA>=3072)
# IMPORTANT (P3): P-384 satisfies CNSA 1.0 compliance only and does NOT mitigate a structural ECDLP advance.
# Version gate: mlkem768x25519-sha256 needs OpenSSH >= 9.9 (`ssh -Q kex`); sntrup761x25519-sha512@openssh.com
# needs OpenSSH >= 9.0. Validate with `sshd -t -f sshd_p384_hardened.conf` before reloading.
HostKey /etc/ssh/ssh_host_ecdsa384_key
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512
Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
HostKeyAlgorithms ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256
PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256
CASignatureAlgorithms ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256
RequiredRSASize 3072
TrustedUserCAKeys /etc/ssh/user_ca_p384.pub
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
""",
    "p1_ssh_jwt_signing/jwt_es384_hs384_policy.json": json.dumps(
        {
            "policy_id": "socrate-jwt-emergency-patch-p1.2",
            "public_oidc_jws_algorithms_allowed": ["ES384", "PS384"],
            "min_rsa_key_bits": 3072,
            "min_ec_curve": "P-384",
            "public_oidc_jws_algorithms_blocked": [
                "ES256",
                "ES256K",
                "EdDSA",
                "RS256",
                "PS256",
                "HS256",
                "none",
            ],
            "internal_service_jws_algorithms": ["HS384", "HS512"],
            "internal_service_hmac_restriction": (
                "HS384/HS512 only when the single issuer is also the single verifier (one service, one shared key); "
                "for any token verified by another service use ES384, then PS384, then ML-DSA"
            ),
            "cross_service_jws_algorithms_preference": ["ES384", "PS384", "ML-DSA"],
            "access_token_max_ttl_seconds": 600,
            "refresh_token_rotation": True,
            "jwks_rotation_days": 14,
            "hardware_fido2_compensating_controls": [
                "Bind WebAuthn sessions to TLS 1.3 P-384/RFC10024 transport",
                "Require step-up re-authentication for high-value actions",
                "Enforce <= 60 min idle session expiration",
            ],
        },
        indent=2,
    ) + "\n",
    "p1_ssh_jwt_signing/cosign_dual_sign.sh": """#!/usr/bin/env bash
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
""",
    "p1_secp256k1_custody/secp256k1_custody_policy.json": json.dumps(
        {
            "policy_id": "socrate-secp256k1-zero-hardfork-p1.3",
            "bitcoin": {
                "cold_storage_output_types_allowed": ["P2WPKH", "P2WSH"],
                "cold_storage_output_types_discouraged": ["P2PK", "P2TR_keypath_only"],
                "address_reuse_allowed": False,
                "post_spend_action": "Sweep 100% of remaining balance to fresh unused hash-hidden address",
                "track_upstream_bip": "BIP-360 (Pay-to-Merkle-Root / P2MR)",
            },
            "ethereum": {
                "cold_eoa_rule": "Never transmit outgoing tx from cold treasury EOA until full sweep",
                "active_treasury_architecture": "Safe + EIP-7702 / ERC-4337 M-of-N with SHA-256 commit-reveal + TimelockController",
            },
            "signer_hygiene": {
                "deterministic_nonces": "RFC 6979 mandatory",
                "constant_time_library": "bitcoin-core/secp256k1 audited release",
            },
        },
        indent=2,
    ) + "\n",
}


def generate_patch_kit(out_dir: Path) -> Dict[str, object]:
    """Write all P0/P1 Industry Quick-Win non-PQC patches cleanly to out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written: List[str] = []
    for rel_path, content in PATCH_FILES.items():
        full = out_dir / rel_path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(content, encoding="utf-8")
        if rel_path.endswith(".sh"):
            full.chmod(0o755)
        written.append(rel_path)

    manifest = {
        "kit_version": "0.2.0-wave2",
        "scope": "Industry Quick-Win Non-PQC Emergency Patches (Plan B P0/P1)",
        "file_count": len(written),
        "files": sorted(written),
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def generate_wave2_patch_kit(out_dir: Path) -> Dict[str, object]:
    """Write all Wave 2 BN254 -> EIP-2537/STARK & secp256k1 custody templates cleanly to out_dir."""
    from .bn254_migration import write_bn254_wave2_templates
    from .secp256k1_custody import write_secp256k1_wave2_templates

    out_dir.mkdir(parents=True, exist_ok=True)
    written: List[str] = []
    written.extend(write_bn254_wave2_templates(out_dir))
    written.extend(write_secp256k1_wave2_templates(out_dir))

    # Include upgraded Wave 2 rolling-24h BN254TimelockGuard.sol for self-contained deployment
    guard_rel = "p0_bn254_migration/BN254TimelockGuard.sol"
    guard_path = out_dir / guard_rel
    guard_path.parent.mkdir(parents=True, exist_ok=True)
    guard_path.write_text(PATCH_FILES["p0_bn254_zk/BN254TimelockGuard.sol"], encoding="utf-8")
    written.append(guard_rel)

    manifest = {
        "kit_version": "0.2.0-wave2",
        "scope": "Wave 2 BN254 -> EIP-2537/STARK Migration & secp256k1 Commit-Reveal Custody Kit",
        "file_count": len(written),
        "files": sorted(written),
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest
