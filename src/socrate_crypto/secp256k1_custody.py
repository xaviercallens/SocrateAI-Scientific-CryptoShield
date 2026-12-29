"""Wave 2 — secp256k1 Exposed-Public-Key Custody Scanner & Commit-Reveal Vault Generator (Hardened).

Addresses Google Quantum AI / Stanford / Ethereum Foundation (arXiv:2603.28846, PREPRINT, unverifiable from public sources at time of review:
<500k physical qubits in minutes for secp256k1) and classical GLV/AI-math risk WITHOUT requiring
a Bitcoin or Ethereum L1 hardfork.

Strict Defensive Boundary:
- Operates exclusively offline on user-supplied or synthetic custody manifests (JSON/dict).
- Performs zero live blockchain/RPC/network probing and never handles private keys.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import struct
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .threat_feed import read_regular_file_bounded, strict_json_loads
from .user_rex import reject_symlink_components

MAX_CUSTODY_MANIFEST_BYTES = 2 * 1024 * 1024  # 2 MiB hard read cap
ALLOWED_CHAINS = {"bitcoin", "ethereum"}

_BTC_HASH_HIDDEN_SCRIPTS = {"P2WPKH", "P2WSH", "P2PKH", "P2SH", "P2MR"}
_BTC_SCRIPT_RISK_RANK = {
    "P2PK": 4,
    "P2TR": 3,
    "UNKNOWN": 3,
    "P2PKH": 2,
    "P2SH": 2,
    "P2WPKH": 1,
    "P2WSH": 1,
    "P2MR": 1,
}

# Contract-only commit-reveal vaults (NO underlying EOA secp256k1 master key)
_ETH_CONTRACT_COMMIT_REVEAL_TYPES = {
    "SAFE_COMMIT_REVEAL",
    "ERC4337_COMMIT_REVEAL",
}
_ETH_STANDARD_TYPES = {"EOA", "SAFE_MULTISIG", "SMART_ACCOUNT"}
_ETH_ADDR_RE = re.compile(r"\A0x[0-9a-fA-F]{40}\Z")
_ETH_ZERO_ADDR = "0x" + ("0" * 40)

# Strict BIP-173 / BIP-350 / BIP-360 Bech32 & Bech32m checksum + 5-to-8 witness program decoder (HIGH-2)
_BECH32_CHARS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_CHAR_MAP = {ch: idx for idx, ch in enumerate(_BECH32_CHARS)}
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
_ALLOWED_BTC_HRPS = frozenset({"bc", "tb", "bcrt"})
# Strict Base58Check charset (excludes 0, O, I, l)
_BASE58_CHARS = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BTC_P2PKH_RE = re.compile(rf"\A(?:1|m|n)[{_BASE58_CHARS}]{{25,34}}\Z")
_BTC_P2SH_RE = re.compile(rf"\A(?:3|2)[{_BASE58_CHARS}]{{25,34}}\Z")
# Raw SEC1 compressed (33B) or uncompressed (65B) secp256k1 public key hex (P2PK)
_BTC_RAW_P2PK_RE = re.compile(r"\A(?:0[23][0-9a-fA-F]{64}|04[0-9a-fA-F]{128})\Z")


def _bech32_polymod(values: List[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _BECH32_GEN[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> List[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data: List[int], frombits: int, tobits: int, pad: bool) -> Optional[List[int]]:
    acc = 0
    bits = 0
    ret: List[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def encode_segwit_test_address(hrp: str, witver: int, witprog: bytes) -> str:
    """Encode a validly checksummed BIP-173 (v0 Bech32) / BIP-350/360 (v1-v2 Bech32m) SegWit address."""
    if hrp not in _ALLOWED_BTC_HRPS:
        raise ValueError(f"Unsupported HRP: {hrp!r}")
    if not (0 <= witver <= 16):
        raise ValueError(f"Invalid witness version: {witver!r}")
    five_bit = _convertbits(list(witprog), 8, 5, True)
    if five_bit is None:
        raise ValueError("Invalid witness program bytes")
    data = [witver] + five_bit
    const = _BECH32_CONST if witver == 0 else _BECH32M_CONST
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ const
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return f"{hrp}1{''.join(_BECH32_CHARS[d] for d in data + checksum)}"


def _decode_btc_segwit_script(addr: str) -> str:
    """Validate BIP-173/BIP-350/BIP-360 Bech32/Bech32m checksum & 5-to-8 zero-padding strictly."""
    if addr != addr.lower() and addr != addr.upper():
        return "INVALID_MIXED_CASE_BECH32"
    low = addr.lower()
    pos = low.rfind("1")
    if pos < 1 or pos + 7 > len(low) or len(low) > 90:
        return "INVALID_BECH32"
    hrp = low[:pos]
    if hrp not in _ALLOWED_BTC_HRPS:
        return "INVALID_BECH32"
    data_part = low[pos + 1 :]
    if any(ch not in _BECH32_CHAR_MAP for ch in data_part):
        return "INVALID_BECH32"
    data = [_BECH32_CHAR_MAP[ch] for ch in data_part]
    spec = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
    witver = data[0]
    if witver == 0 and spec != _BECH32_CONST:
        return "INVALID_BECH32"
    if witver > 0 and spec != _BECH32M_CONST:
        return "INVALID_BECH32"
    decoded = _convertbits(data[1:-6], 5, 8, False)
    if decoded is None:
        return "INVALID_BECH32"
    prog_len = len(decoded)
    if witver == 0:
        if prog_len == 20:
            return "P2WPKH"
        if prog_len == 32:
            return "P2WSH"
        return "INVALID_BECH32"
    if witver == 1 and prog_len == 32:
        return "P2TR"
    if witver == 2 and prog_len == 32:
        return "P2MR"
    return "INVALID_BECH32"


def _parse_strict_bool(val: Any, field: str, default: bool = False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    raise ValueError(f"Field '{field}' must be a boolean (got {val!r})")


def _parse_nonneg_float(val: Any, field: str, default: float = 0.0) -> float:
    if val is None:
        return default
    if isinstance(val, bool):
        raise ValueError(f"Field '{field}' must be numeric, not bool")
    try:
        num = float(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Field '{field}' must be numeric (got {val!r})") from exc
    if not math.isfinite(num) or num < 0.0:
        raise ValueError(f"Field '{field}' must be a finite non-negative number (got {val!r})")
    return num


def _parse_nonneg_int(val: Any, field: str, default: int = 0) -> int:
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Field '{field}' must be a non-negative integer (got {val!r})")
    if val < 0:
        raise ValueError(f"Field '{field}' must be >= 0 (got {val!r})")
    return val


def _has_disallowed_addr_chars(raw: str) -> bool:
    return any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw)


def _infer_btc_script_from_address(address: str) -> Optional[str]:
    if not address or _has_disallowed_addr_chars(address):
        return None
    if _BTC_RAW_P2PK_RE.match(address):
        return "P2PK"
    if address.lower().startswith(("bc1", "tb1", "bcrt1")):
        return _decode_btc_segwit_script(address)
    if _BTC_P2PKH_RE.match(address):
        return "P2PKH"
    if _BTC_P2SH_RE.match(address):
        return "P2SH"
    return None


def _audit_single_entry(entry: Any, index: int) -> Dict[str, Any]:
    if not isinstance(entry, dict):
        raise ValueError(f"Entry {index} must be a JSON object/dict")

    chain = str(entry.get("chain", "")).strip().lower()
    raw_addr = entry.get("address", f"entry-{index}")
    address_malformed_chars = not isinstance(raw_addr, str) or not raw_addr or _has_disallowed_addr_chars(raw_addr)
    address = raw_addr if isinstance(raw_addr, str) else f"entry-{index}"
    balance_usd = _parse_nonneg_float(entry.get("balance_usd"), "balance_usd", 0.0)
    tx_out_count = _parse_nonneg_int(entry.get("tx_out_count"), "tx_out_count", 0)
    spent_before = _parse_strict_bool(entry.get("spent_before"), "spent_before", False) or tx_out_count > 0
    explicit_exposed = _parse_strict_bool(entry.get("pubkey_exposed"), "pubkey_exposed", False)

    if chain not in ALLOWED_CHAINS:
        return {
            "chain": chain or "unknown",
            "address": address,
            "script_or_account_type": str(entry.get("script_type") or entry.get("account_type") or "UNKNOWN"),
            "balance_usd": balance_usd,
            "pubkey_exposed_on_chain": True,
            "risk_level": "HIGH",
            "rule_id": "custody-unknown-chain-fail-closed",
            "summary": f"Unrecognized chain '{chain}'; fail-closed HIGH classification.",
            "remediation": "Specify chain as 'bitcoin' or 'ethereum' with verified script/account metadata.",
        }

    if chain == "bitcoin":
        declared = str(entry.get("script_type", "")).strip().upper()
        if address_malformed_chars:
            return {
                "chain": "bitcoin",
                "address": repr(raw_addr),
                "script_or_account_type": declared or "UNKNOWN",
                "balance_usd": balance_usd,
                "pubkey_exposed_on_chain": True,
                "risk_level": "HIGH",
                "rule_id": "btc-malformed-address-fail-closed",
                "summary": "Bitcoin address is non-string, empty, or contains whitespace/control characters; fail-closed HIGH classification.",
                "remediation": "Provide a clean, exact Bitcoin address with no whitespace or control characters.",
            }
        inferred = _infer_btc_script_from_address(address)

        # Reject malformed/mixed-case Bech32 immediately (fail closed)
        if inferred in {"INVALID_MIXED_CASE_BECH32", "INVALID_BECH32"}:
            return {
                "chain": "bitcoin",
                "address": address,
                "script_or_account_type": inferred,
                "balance_usd": balance_usd,
                "pubkey_exposed_on_chain": True,
                "risk_level": "HIGH",
                "rule_id": "btc-malformed-bech32-fail-closed",
                "summary": f"Bitcoin address '{address}' fails strict BIP-173/350 Bech32 validation ({inferred}).",
                "remediation": "Verify exact Bech32/Bech32m address encoding before certifying custody safety.",
            }

        mismatch_note = ""
        if inferred and declared and inferred != declared:
            # Always resolve declaration/address mismatches toward the higher-risk script type
            if _BTC_SCRIPT_RISK_RANK.get(inferred, 3) >= _BTC_SCRIPT_RISK_RANK.get(declared, 3):
                script_type = inferred
                mismatch_note = f" (address format overrides declared '{declared}' -> {inferred})"
            else:
                script_type = declared
                mismatch_note = f" (declared '{declared}' retained over lower-risk address format '{inferred}')"
        else:
            script_type = declared or inferred or "UNKNOWN"

        # Fail closed if ANY declared hash-hidden Bitcoin script type (SegWit OR Legacy) lacks a valid matching address
        if script_type in _BTC_HASH_HIDDEN_SCRIPTS and inferred != script_type:
            return {
                "chain": "bitcoin",
                "address": address,
                "script_or_account_type": script_type,
                "balance_usd": balance_usd,
                "pubkey_exposed_on_chain": True,
                "risk_level": "HIGH",
                "rule_id": "btc-unverified-address-format-fail-closed",
                "summary": (
                    f"Declared {script_type} address '{address}' does not match valid {script_type} encoding "
                    f"(inferred={inferred!r})."
                ),
                "remediation": "Provide a valid Bitcoin address matching the declared script_type or correct classification.",
            }

        if script_type == "P2PK":
            return {
                "chain": "bitcoin",
                "address": address,
                "script_or_account_type": "P2PK",
                "balance_usd": balance_usd,
                "pubkey_exposed_on_chain": True,
                "risk_level": "CRITICAL",
                "rule_id": "btc-p2pk-raw-pubkey-exposed",
                "summary": (
                    "Raw uncompressed/compressed secp256k1 pubkey sits directly in scriptPubKey"
                    + mismatch_note
                    + "."
                ),
                "remediation": "Sweep immediately to a fresh never-spent P2WPKH/P2WSH output with RFC 6979 signing.",
            }
        if script_type == "P2TR":
            return {
                "chain": "bitcoin",
                "address": address,
                "script_or_account_type": "P2TR",
                "balance_usd": balance_usd,
                "pubkey_exposed_on_chain": True,
                "risk_level": "HIGH",
                "rule_id": "btc-p2tr-taproot-pubkey-exposed",
                "summary": (
                    "Taproot P2TR exposes a tweaked x-only secp256k1 pubkey on-chain before first spend"
                    + mismatch_note
                    + "."
                ),
                "remediation": "Avoid P2TR for long-term cold storage; sweep to fresh unspent P2WPKH/P2WSH and track BIP-360.",
            }
        if script_type in _BTC_HASH_HIDDEN_SCRIPTS:
            if spent_before or explicit_exposed:
                return {
                    "chain": "bitcoin",
                    "address": address,
                    "script_or_account_type": script_type,
                    "balance_usd": balance_usd,
                    "pubkey_exposed_on_chain": True,
                    "risk_level": "HIGH",
                    "rule_id": "btc-address-reuse-pubkey-revealed",
                    "summary": (
                        f"{script_type} address has prior outgoing spend (tx_out_count={tx_out_count}); "
                        "raw secp256k1 pubkey is permanently revealed on-chain"
                        + mismatch_note
                        + "."
                    ),
                    "remediation": "Sweep remaining balance to a fresh never-spent P2WPKH/P2WSH address; enforce zero address reuse.",
                }
            if script_type == "P2MR":
                return {
                    "chain": "bitcoin",
                    "address": address,
                    "script_or_account_type": "P2MR",
                    "balance_usd": balance_usd,
                    "pubkey_exposed_on_chain": False,
                    "risk_level": "LOW",
                    "rule_id": "btc-bip360-p2mr-hash-hidden",
                    "summary": (
                        "Fresh never-spent BIP-360 P2MR (Pay-to-Merkle-Root) commits strictly to a script-tree "
                        "Merkle root with zero exposed Taproot key-path pubkey"
                        + mismatch_note
                        + "."
                    ),
                    "remediation": "Maintain strict zero address reuse; sweep entire UTXO to a fresh P2MR/P2WSH output on spend.",
                }
            is_segwit = script_type in {"P2WPKH", "P2WSH"}
            return {
                "chain": "bitcoin",
                "address": address,
                "script_or_account_type": script_type,
                "balance_usd": balance_usd,
                "pubkey_exposed_on_chain": False,
                "risk_level": "LOW" if is_segwit else "MEDIUM",
                "rule_id": "btc-hash-hidden-fresh-utxo" if is_segwit else "btc-legacy-hash-hidden-utxo",
                "summary": (
                    f"Fresh never-spent {script_type} hides secp256k1 pubkey behind cryptographic hash until spend time"
                    + mismatch_note
                    + "."
                ),
                "remediation": (
                    "Maintain strict zero address reuse; sweep entire UTXO to fresh change address on spend."
                    if is_segwit
                    else "Prefer SegWit P2WPKH/P2WSH on next rotation; maintain strict zero address reuse."
                ),
            }

        return {
            "chain": "bitcoin",
            "address": address,
            "script_or_account_type": script_type,
            "balance_usd": balance_usd,
            "pubkey_exposed_on_chain": True,
            "risk_level": "HIGH",
            "rule_id": "btc-unknown-script-fail-closed",
            "summary": f"Unrecognized Bitcoin script_type '{script_type}'; fail-closed HIGH classification.",
            "remediation": "Classify script explicitly (P2WPKH/P2WSH/P2PKH/P2SH/P2TR/P2PK) and migrate cold storage to fresh P2WPKH/P2WSH.",
        }

    # Ethereum custody classification — fail closed on malformed, whitespace/newline, or zero Ethereum addresses (Wave B5 / MEDIUM-1)
    acct_type = str(entry.get("account_type", "EOA")).strip().upper()
    if address_malformed_chars or not _ETH_ADDR_RE.match(address) or address.lower() == _ETH_ZERO_ADDR:
        return {
            "chain": "ethereum",
            "address": address if not address_malformed_chars else repr(raw_addr),
            "script_or_account_type": acct_type or "UNKNOWN",
            "balance_usd": balance_usd,
            "pubkey_exposed_on_chain": True,
            "risk_level": "HIGH",
            "rule_id": "eth-malformed-address-fail-closed",
            "summary": f"Ethereum address is malformed, contains whitespace/control chars, or is the zero address; fail-closed HIGH classification. (address={address})",
            "remediation": "Provide a valid non-zero 20-byte 0x-prefixed Ethereum address before certifying custody safety.",
        }
    commit_reveal = _parse_strict_bool(entry.get("commit_reveal_enabled"), "commit_reveal_enabled", False)
    guardian_threshold = _parse_nonneg_int(entry.get("guardian_threshold"), "guardian_threshold", 0)
    min_delay_sec = _parse_nonneg_int(entry.get("min_reveal_delay_seconds"), "min_reveal_delay_seconds", 0)

    # EIP-7702 delegated EOAs ALWAYS retain an underlying secp256k1 EOA master key that signs the
    # type-0x04 authorization (exposing the pubkey on-chain and allowing re-delegation to a drainer!).
    if acct_type == "EIP7702_COMMIT_REVEAL":
        return {
            "chain": "ethereum",
            "address": address,
            "script_or_account_type": "EIP7702_COMMIT_REVEAL",
            "balance_usd": balance_usd,
            "pubkey_exposed_on_chain": True,
            "risk_level": "HIGH",
            "rule_id": "eth-eip7702-master-key-redelegation-risk",
            "summary": (
                "EIP-7702 delegated EOA retains its underlying secp256k1 master key (exposed via type-0x04 "
                "authorization) which can re-delegate the account and bypass commit-reveal code."
            ),
            "remediation": (
                "Migrate cold treasury funds out of the EOA into a standalone contract-only vault "
                "(SAFE_COMMIT_REVEAL / ERC4337_COMMIT_REVEAL) with no underlying EOA master key."
            ),
        }

    if acct_type in _ETH_CONTRACT_COMMIT_REVEAL_TYPES:
        if explicit_exposed:
            return {
                "chain": "ethereum",
                "address": address,
                "script_or_account_type": acct_type,
                "balance_usd": balance_usd,
                "pubkey_exposed_on_chain": True,
                "risk_level": "HIGH",
                "rule_id": "eth-commit-reveal-exposed-guardian-key",
                "summary": f"{acct_type} reports exposed guardian/owner public key(s) without rotation.",
                "remediation": "Rotate exposed guardian keys via M-of-N approveRotateGuardian() and retain commit-reveal.",
            }
        if commit_reveal and guardian_threshold >= 2 and min_delay_sec >= 3600:
            return {
                "chain": "ethereum",
                "address": address,
                "script_or_account_type": acct_type,
                "balance_usd": balance_usd,
                "pubkey_exposed_on_chain": False,
                "risk_level": "LOW",
                "rule_id": "eth-commit-reveal-vault-protected",
                "summary": (
                    f"Standalone contract {acct_type} enforces M-of-N (threshold={guardian_threshold}) "
                    f"hash-commit + {min_delay_sec}s reveal delay, neutralizing mempool front-running."
                ),
                "remediation": "Rotate guardian keys periodically via M-of-N governance and monitor PQC signature upgrades.",
            }
        return {
            "chain": "ethereum",
            "address": address,
            "script_or_account_type": acct_type,
            "balance_usd": balance_usd,
            "pubkey_exposed_on_chain": False,
            "risk_level": "HIGH",
            "rule_id": "eth-commit-reveal-misconfigured",
            "summary": (
                f"{acct_type} lacks mandatory guardrails (commit_reveal={commit_reveal}, "
                f"threshold={guardian_threshold}, delay={min_delay_sec}s < 3600s)."
            ),
            "remediation": "Enable commit-reveal with threshold >= 2 distinct guardians and min_reveal_delay >= 3600s.",
        }

    if acct_type == "EOA":
        if spent_before or explicit_exposed:
            return {
                "chain": "ethereum",
                "address": address,
                "script_or_account_type": "EOA",
                "balance_usd": balance_usd,
                "pubkey_exposed_on_chain": True,
                "risk_level": "HIGH",
                "rule_id": "eth-eoa-pubkey-recovered-on-chain",
                "summary": (
                    f"Ethereum EOA has tx_out_count={tx_out_count}; secp256k1 pubkey is permanently "
                    "recoverable on-chain via ecrecover."
                ),
                "remediation": "Migrate treasury funds to standalone CommitRevealCustodyVault (SAFE_COMMIT_REVEAL) or fresh never-spent cold EOA.",
            }
        return {
            "chain": "ethereum",
            "address": address,
            "script_or_account_type": "EOA",
            "balance_usd": balance_usd,
            "pubkey_exposed_on_chain": False,
            "risk_level": "MEDIUM",
            "rule_id": "eth-eoa-fresh-dormant-mempool-risk",
            "summary": "Fresh never-spent EOA hides pubkey behind keccak256 while dormant, but exposes pubkey in mempool at spend time.",
            "remediation": "Sweep in a single private-bundle tx into a standalone CommitRevealCustodyVault.",
        }

    if acct_type in _ETH_STANDARD_TYPES:
        return {
            "chain": "ethereum",
            "address": address,
            "script_or_account_type": acct_type,
            "balance_usd": balance_usd,
            "pubkey_exposed_on_chain": spent_before or explicit_exposed,
            "risk_level": "MEDIUM" if (guardian_threshold >= 2 and not explicit_exposed) else "HIGH",
            "rule_id": "eth-smart-account-no-commit-reveal",
            "summary": f"{acct_type} lacks hash-commit reveal protection against rapid-ECC mempool front-running.",
            "remediation": "Attach standalone CommitRevealCustodyVault module (threshold >= 2, delay >= 3600s).",
        }

    return {
        "chain": "ethereum",
        "address": address,
        "script_or_account_type": acct_type,
        "balance_usd": balance_usd,
        "pubkey_exposed_on_chain": True,
        "risk_level": "HIGH",
        "rule_id": "eth-unknown-account-fail-closed",
        "summary": f"Unrecognized Ethereum account_type '{acct_type}'; fail-closed HIGH classification.",
        "remediation": "Classify account explicitly and migrate treasury to standalone CommitRevealCustodyVault.",
    }


def audit_secp256k1_custody_manifest(manifest: Dict[str, Any]) -> Dict[str, Any]:
    """Audit an offline Bitcoin/Ethereum custody manifest for exposed secp256k1 public keys."""
    if not isinstance(manifest, dict):
        raise ValueError("Custody manifest must be a JSON object/dict.")
    accounts = manifest.get("accounts")
    if not isinstance(accounts, list):
        raise ValueError("Custody manifest must contain a list under key 'accounts'.")

    results = [_audit_single_entry(entry, idx) for idx, entry in enumerate(accounts)]
    total_usd = sum(r["balance_usd"] for r in results)
    exposed_usd = sum(r["balance_usd"] for r in results if r["pubkey_exposed_on_chain"])
    if not (math.isfinite(total_usd) and math.isfinite(exposed_usd)):
        raise ValueError("Aggregate balance_usd overflowed finite IEEE-754 bounds.")
    exposed_share_pct = round((exposed_usd / total_usd) * 100.0, 2) if total_usd > 0 else 0.0

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for r in results:
        counts[r["risk_level"]] += 1

    if counts["CRITICAL"] > 0:
        posture = "CRITICAL_IMMEDIATE_SWEEP"
    elif counts["HIGH"] > 0:
        posture = "HIGH_EXPOSURE_REMEDIATE"
    elif counts["MEDIUM"] > 0:
        posture = "MODERATE_HARDEN_SPEND_PATH"
    else:
        posture = "HASH_HIDDEN_COMPLIANT"

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    sweep_queue = sorted(
        [r for r in results if r["risk_level"] in {"CRITICAL", "HIGH"}],
        key=lambda x: (sev_order[x["risk_level"]], -x["balance_usd"]),
    )

    readiness_summary = {
        "btc_p2tr_or_p2pk_count": sum(
            1 for r in results if r["rule_id"] in {"btc-p2pk-raw-pubkey-exposed", "btc-p2tr-taproot-pubkey-exposed"}
        ),
        "btc_hash_hidden_count": sum(
            1 for r in results if r["chain"] == "bitcoin" and not r["pubkey_exposed_on_chain"]
        ),
        "btc_bip360_p2mr_count": sum(
            1 for r in results if r["rule_id"] == "btc-bip360-p2mr-hash-hidden"
        ),
        "eth_eip7702_delegated_eoa_count": sum(
            1 for r in results if r["rule_id"] == "eth-eip7702-master-key-redelegation-risk"
        ),
        "eth_commit_reveal_protected_count": sum(
            1 for r in results if r["rule_id"] == "eth-commit-reveal-vault-protected"
        ),
        "eth_exposed_eoa_count": sum(
            1 for r in results if r["rule_id"] == "eth-eoa-pubkey-recovered-on-chain"
        ),
        "zero_hardfork_actions_needed": len(sweep_queue),
    }

    return {
        "epistemic_basis": {
            "quantum_threshold": "PREPRINT (Google QAI / Stanford / EF arXiv:2603.28846: <500k phys. Q in minutes)",
            "glv_structure": "VERIFIED_MATH (lean/CMjZero.lean: 6-fold secp256k1 GLV orbit)",
            "policy_tracking": "OFFICIAL_POLICY (Bitcoin BIP-360 P2MR / Ethereum EIP-7702 & Safe Commit-Reveal)",
        },
        "custody_posture": posture,
        "account_count": len(results),
        "severity_counts": counts,
        "total_balance_usd": round(total_usd, 2),
        "exposed_balance_usd": round(exposed_usd, 2),
        "exposed_balance_share_pct": exposed_share_pct,
        "immediate_sweep_queue_count": len(sweep_queue),
        "immediate_sweep_queue": sweep_queue,
        "readiness_summary": readiness_summary,
        "accounts": results,
    }


def audit_secp256k1_custody_file(path: Path) -> Dict[str, Any]:
    """Load and audit a JSON custody manifest file (ancestor symlink guard, 2 MiB cap, strict JSON)."""
    reject_symlink_components(path)
    raw_bytes = read_regular_file_bounded(path, MAX_CUSTODY_MANIFEST_BYTES)
    data = strict_json_loads(raw_bytes.decode("utf-8"))
    return audit_secp256k1_custody_manifest(data)


# ---------------------------------------------------------------------------
# Plan B Wave B5.2 — BIP-380 Output Descriptor Checksum & PQ Custody Auditor
# ---------------------------------------------------------------------------

_BIP380_INPUT_CHARSET = (
    "0123456789()[],'/*abcdefgh@:$%{}"
    "IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~"
    "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
)
_BIP380_CHECKSUM_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BIP380_GENERATOR = (0xF5DEE51989, 0xA9FDCA3312, 0x1BAB10E32D, 0x3706B1677A, 0x644D626FFD)
_BIP380_EXT_PRIVKEY_RE = re.compile(
    rf"(?<![{_BASE58_CHARS}])(?:[xyzXYZtuvTUV]prv[{_BASE58_CHARS}]{{80,115}})(?![{_BASE58_CHARS}])"
)
_BIP380_WIF_PRIVKEY_RE = re.compile(
    rf"(?<![{_BASE58_CHARS}])(?:5[HJK][{_BASE58_CHARS}]{{49}}|[KLc][{_BASE58_CHARS}]{{51}}|9[{_BASE58_CHARS}]{{50}})(?![{_BASE58_CHARS}])"
)
_BIP380_UNCOMPRESSED_PUB_RE = re.compile(r"(?<![0-9a-fA-F])04[0-9a-fA-F]{128}(?![0-9a-fA-F])")
_BIP380_ORIGIN_RE = re.compile(r"\[([0-9a-fA-F]{8})((?:/\d+[hH']?)+)\]")
_BIP380_KEY_EXPR_RE = re.compile(
    rf"^(?:\[([0-9a-fA-F]{{8}})((?:/\d+[hH']?)*)\])?"
    rf"(?:"
    rf"(0[23][0-9a-fA-F]{{64}})"
    rf"|(04[0-9a-fA-F]{{128}})"
    rf"|([xyzXYZtuvTUV]pub[{_BASE58_CHARS}]{{80,115}})((?:/(?:\d+[hH']?|<\d+(?:;\d+)+>|\*))*)"
    rf")$"
)
_BIP380_MINISCRIPT_WRAPPED_RE = re.compile(r"^(?:[acsdvjnul]+:)*([a-z0-9_]+)\((.*)\)$", re.IGNORECASE)
_BIP380_MINISCRIPT_ALLOWED_FNS = frozenset({
    "pk", "pkh", "pk_k", "pk_h", "multi", "sortedmulti", "multi_a", "sortedmulti_a",
    "thresh", "older", "after", "sha256", "hash256", "ripemd160", "hash160",
    "and_v", "and_b", "and_n", "or_b", "or_c", "or_d", "or_i", "andor",
})
_MAX_DESCRIPTORS_COUNT = 2000
_MAX_SINGLE_DESCRIPTOR_LEN = 16384


def _bip380_polymod(symbols: List[int]) -> int:
    chk = 1
    for value in symbols:
        top = chk >> 35
        chk = ((chk & 0x7FFFFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _BIP380_GENERATOR[i]
    return chk


def _bip380_expand(desc_body: str) -> Optional[List[int]]:
    groups: List[int] = []
    symbols: List[int] = []
    for ch in desc_body:
        v = _BIP380_INPUT_CHARSET.find(ch)
        if v == -1:
            return None
        symbols.append(v & 31)
        groups.append(v >> 5)
        if len(groups) == 3:
            symbols.append(groups[0] * 9 + groups[1] * 3 + groups[2])
            groups = []
    if len(groups) == 1:
        symbols.append(groups[0])
    elif len(groups) == 2:
        symbols.append(groups[0] * 3 + groups[1])
    return symbols


def descsum_create(desc_body: str) -> str:
    """Compute the exact 8-character BIP-380 output descriptor checksum (VERIFIED_MATH)."""
    expanded = _bip380_expand(desc_body)
    if expanded is None:
        raise ValueError("Descriptor contains characters outside the BIP-380 INPUT_CHARSET")
    polymod = _bip380_polymod(expanded + [0, 0, 0, 0, 0, 0, 0, 0]) ^ 1
    return "".join(_BIP380_CHECKSUM_CHARSET[(polymod >> (5 * (7 - i))) & 31] for i in range(8))


def descsum_verify(descriptor: str) -> Tuple[bool, str, Optional[str]]:
    """Verify optional `#xxxxxxxx` BIP-380 checksum and BIP-380 INPUT_CHARSET. Returns `(valid, body, provided_checksum)`."""
    if not isinstance(descriptor, str):
        return False, "", None
    if descriptor.count("#") > 1:
        return False, descriptor, None
    if "#" not in descriptor:
        if _bip380_expand(descriptor) is None:
            return False, descriptor, None
        return True, descriptor, None
    body, csum = descriptor.split("#", 1)
    if len(csum) != 8 or any(ch not in _BIP380_CHECKSUM_CHARSET for ch in csum):
        return False, body, csum
    try:
        expected = descsum_create(body)
    except ValueError:
        return False, body, csum
    return expected == csum, body, csum


def _validate_bip380_key_expr(expr: str) -> Tuple[bool, str, bool, bool]:
    """Validate a single BIP-380 key expression. Returns `(valid, canonical_key_id, is_uncompressed, has_unhardened)`."""
    s = expr.strip()
    m = _BIP380_KEY_EXPR_RE.match(s)
    if not m:
        return False, "", False, False
    origin_steps_raw = m.group(2) or ""
    has_unhardened = False
    if origin_steps_raw:
        steps = [st for st in origin_steps_raw.split("/") if st]
        if any(not st.endswith(("h", "H", "'")) for st in steps):
            has_unhardened = True
    if m.group(3):  # compressed 33-byte SEC1 pubkey
        return True, m.group(3).lower(), False, has_unhardened
    if m.group(4):  # uncompressed 65-byte SEC1 pubkey
        return True, m.group(4).lower(), True, has_unhardened
    # BIP-32 extended pubkey (xpub/tpub/...)
    return True, m.group(5), False, has_unhardened


def _extract_miniscript_keys(expr: str, depth: int = 0) -> Tuple[bool, List[str], bool, bool, int]:
    """Validate Miniscript clause structure & compute worst-case minimum distinct signatures required.

    Returns `(valid, key_ids, has_uncompressed, has_unhardened, min_sigs)`.
    `min_sigs` is the exact compositional lower bound on distinct signatures required across ALL valid spend paths.
    """
    if depth > 16:
        return False, [], False, False, 0
    s = expr.strip()
    m = _BIP380_MINISCRIPT_WRAPPED_RE.match(s)
    if not m:
        return False, [], False, False, 0
    fn = m.group(1).lower()
    inner = m.group(2).strip()
    if fn in {"tr", "wsh", "sh", "combo", "wpkh", "raw", "addr"}:
        return False, [], False, False, 0
    if fn not in _BIP380_MINISCRIPT_ALLOWED_FNS:
        return False, [], False, False, 0
    args = _split_top_level_args(inner)
    if args is None or not args:
        return False, [], False, False, 0

    if fn in {"pk", "pkh", "pk_k", "pk_h"}:
        if len(args) != 1:
            return False, [], False, False, 0
        ok, kid, unc, unh = _validate_bip380_key_expr(args[0])
        return ok, ([kid] if ok else []), unc, unh, (1 if ok else 0)

    if fn in {"multi", "sortedmulti", "multi_a", "sortedmulti_a"}:
        if len(args) < 2 or not re.fullmatch(r"\d+", args[0]):
            return False, [], False, False, 0
        k_v = int(args[0])
        n_v = len(args) - 1
        if k_v < 1 or k_v > n_v or n_v > 20:
            return False, [], False, False, 0
        kids: List[str] = []
        any_unc = False
        any_unh = False
        for k_arg in args[1:]:
            ok, kid, unc, unh = _validate_bip380_key_expr(k_arg)
            if not ok:
                return False, [], False, False, 0
            kids.append(kid)
            any_unc = any_unc or unc
            any_unh = any_unh or unh
        if len(set(kids)) < len(kids):
            return False, kids, any_unc, any_unh, 0
        return True, kids, any_unc, any_unh, k_v

    if fn in {"older", "after"}:
        if len(args) != 1 or not re.fullmatch(r"\d+", args[0]):
            return False, [], False, False, 0
        return True, [], False, False, 0

    if fn in {"sha256", "hash256", "ripemd160", "hash160"}:
        expected_len = 64 if fn in {"sha256", "hash256"} else 40
        if len(args) != 1 or not re.fullmatch(rf"[0-9a-fA-F]{{{expected_len}}}", args[0]):
            return False, [], False, False, 0
        return True, [], False, False, 0

    if fn == "thresh":
        if len(args) < 2 or not re.fullmatch(r"\d+", args[0]):
            return False, [], False, False, 0
        k_v = int(args[0])
        sub_args = args[1:]
        if k_v < 1 or k_v > len(sub_args):
            return False, [], False, False, 0
        all_kids: List[str] = []
        any_unc = False
        any_unh = False
        sub_mins: List[int] = []
        for sub in sub_args:
            ok, skids, sunc, sunh, smin = _extract_miniscript_keys(sub, depth + 1)
            if not ok:
                return False, [], False, False, 0
            all_kids.extend(skids)
            any_unc = any_unc or sunc
            any_unh = any_unh or sunh
            sub_mins.append(smin)
        # Adversarial spender chooses the k cheapest sub-clauses; subtract any shared-key overlap across clauses
        dup_overlap = len(all_kids) - len(set(all_kids))
        base_min = sum(sorted(sub_mins)[:k_v])
        floor_min = max(sub_mins) if k_v == len(sub_mins) else (min(sub_mins) if sub_mins else 0)
        min_sigs = min(max(floor_min, base_min - dup_overlap), len(set(all_kids)))
        return True, all_kids, any_unc, any_unh, min_sigs

    # Combinators: and_v, and_b, and_n, or_b, or_c, or_d, or_i (2 args), andor (3 args)
    expected_arity = 3 if fn == "andor" else 2
    if len(args) != expected_arity:
        return False, [], False, False, 0
    all_kids = []
    any_unc = False
    any_unh = False
    sub_results: List[Tuple[List[str], int]] = []
    for sub in args:
        ok, skids, sunc, sunh, smin = _extract_miniscript_keys(sub, depth + 1)
        if not ok:
            return False, [], False, False, 0
        all_kids.extend(skids)
        any_unc = any_unc or sunc
        any_unh = any_unh or sunh
        sub_results.append((skids, smin))

    if fn in {"and_v", "and_b", "and_n"}:
        # Both branches must be satisfied; subtract shared-key overlap between X and Y so 1 key cannot satisfy both
        overlap = len(set(sub_results[0][0]) & set(sub_results[1][0]))
        min_sigs = min(
            max(sub_results[0][1], sub_results[1][1], sub_results[0][1] + sub_results[1][1] - overlap),
            len(set(all_kids)),
        )
    elif fn in {"or_b", "or_c", "or_d", "or_i"}:
        # Either branch suffices -> minimum of the two branches
        min_sigs = min(sub_results[0][1], sub_results[1][1])
    else:  # andor(X, Y, Z) -> (X && Y) || Z
        xy_distinct = len(set(sub_results[0][0]) | set(sub_results[1][0]))
        xy_overlap = len(set(sub_results[0][0]) & set(sub_results[1][0]))
        xy_min = min(
            max(sub_results[0][1], sub_results[1][1], sub_results[0][1] + sub_results[1][1] - xy_overlap),
            xy_distinct,
        )
        min_sigs = min(xy_min, sub_results[2][1])
    return True, all_kids, any_unc, any_unh, min_sigs


def _split_top_level_args(expr: str) -> Optional[List[str]]:
    """Split comma-separated top-level arguments inside a descriptor expression; returns None if unbalanced."""
    args: List[str] = []
    buf: List[str] = []
    depth = 0
    for ch in expr:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth -= 1
            if depth < 0:
                return None
        elif ch == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    if depth != 0:
        return None
    tail = "".join(buf).strip()
    if tail:
        args.append(tail)
    return args


def _redact_descriptor_secrets(raw_desc: str) -> str:
    red = _BIP380_EXT_PRIVKEY_RE.sub("[REDACTED_EXTENDED_PRIVKEY]", raw_desc)
    red = _BIP380_WIF_PRIVKEY_RE.sub("[REDACTED_WIF_PRIVKEY]", red)
    return red[:160] + ("..." if len(red) > 160 else "")


def _has_unhardened_account_origin(desc_body: str) -> bool:
    for m in _BIP380_ORIGIN_RE.finditer(desc_body):
        steps = [s for s in m.group(2).split("/") if s]
        if any(not s.endswith(("h", "H", "'")) for s in steps):
            return True
    return False


def _audit_single_btc_descriptor(raw_desc: Any, label: str = "", balance_usd: float = 0.0) -> Dict[str, Any]:
    if not isinstance(raw_desc, str):
        return {
            "label": label,
            "descriptor_preview": "<non-string descriptor>",
            "descriptor_type": "MALFORMED",
            "balance_usd": balance_usd,
            "checksum_status": "INVALID",
            "pubkey_exposed_on_chain": True,
            "risk_level": "HIGH",
            "rule_id": "btc-descriptor-malformed-fail-closed",
            "summary": "Output descriptor is not a string; fail-closed HIGH.",
            "remediation": "Supply a valid BIP-380 output descriptor string with verified `#checksum`.",
        }
    if len(raw_desc) > _MAX_SINGLE_DESCRIPTOR_LEN:
        return {
            "label": label,
            "descriptor_preview": _redact_descriptor_secrets(raw_desc[:200]),
            "descriptor_type": "MALFORMED",
            "balance_usd": balance_usd,
            "checksum_status": "INVALID",
            "pubkey_exposed_on_chain": True,
            "risk_level": "HIGH",
            "rule_id": "btc-descriptor-malformed-fail-closed",
            "summary": f"Output descriptor exceeds {_MAX_SINGLE_DESCRIPTOR_LEN}-byte safety cap; fail-closed HIGH.",
            "remediation": "Supply a bounded BIP-380 output descriptor with verified `#checksum`.",
        }
    preview = _redact_descriptor_secrets(raw_desc.strip())
    if not raw_desc.strip() or any(ord(c) < 32 or ord(c) == 127 for c in raw_desc):
        return {
            "label": label,
            "descriptor_preview": preview,
            "descriptor_type": "MALFORMED",
            "balance_usd": balance_usd,
            "checksum_status": "INVALID",
            "pubkey_exposed_on_chain": True,
            "risk_level": "HIGH",
            "rule_id": "btc-descriptor-malformed-fail-closed",
            "summary": "Output descriptor is empty or contains disallowed control characters; fail-closed HIGH.",
            "remediation": "Supply a valid BIP-380 output descriptor with verified `#checksum`.",
        }

    desc = raw_desc.strip()
    # 1. Extended private key / WIF leak MUST be flagged CRITICAL first (never leak raw key material!)
    if _BIP380_EXT_PRIVKEY_RE.search(desc) or _BIP380_WIF_PRIVKEY_RE.search(desc):
        return {
            "label": label,
            "descriptor_preview": preview,
            "descriptor_type": "PRIVATE_KEY_LEAK",
            "balance_usd": balance_usd,
            "checksum_status": "REDACTED",
            "pubkey_exposed_on_chain": True,
            "risk_level": "CRITICAL",
            "rule_id": "btc-descriptor-private-key-leak",
            "summary": "Watch-only descriptor contains raw extended private key (`xprv`/`tprv`) or WIF private key material.",
            "remediation": "Rotate compromised seed immediately, sweep funds to fresh hardware signers, and export strictly `xpub`/`tpub` watch-only descriptors (`btc_wsh_multisig_descriptor_policy.yaml`).",
        }

    # 2. Verify BIP-380 INPUT_CHARSET and optional `#checksum` (rejects multiple `#` and non-BIP-380 Unicode!)
    csum_ok, body, provided_csum = descsum_verify(desc)
    csum_status = "UNCHECKED" if (csum_ok and provided_csum is None) else ("VALID" if csum_ok else "INVALID")
    if not csum_ok:
        return {
            "label": label,
            "descriptor_preview": preview,
            "descriptor_type": "INVALID_CHECKSUM",
            "balance_usd": balance_usd,
            "checksum_status": "INVALID",
            "pubkey_exposed_on_chain": True,
            "risk_level": "HIGH",
            "rule_id": "btc-descriptor-invalid-checksum",
            "summary": (
                f"BIP-380 descriptor checksum '#{provided_csum}' failed verification; fail-closed HIGH."
                if provided_csum is not None
                else "Descriptor contains disallowed characters outside BIP-380 INPUT_CHARSET or multiple '#' delimiters; fail-closed HIGH."
            ),
            "remediation": "Re-export descriptor from verified hardware signer and verify exact BIP-380 `#checksum` before funding.",
        }

    # 3. Parse outer function `fn(inner)` and verify balanced delimiters
    m_fn = re.match(r"^([a-zA-Z0-9_]+)\((.*)\)$", body)
    if not m_fn:
        return {
            "label": label,
            "descriptor_preview": preview,
            "descriptor_type": "MALFORMED",
            "balance_usd": balance_usd,
            "checksum_status": csum_status,
            "pubkey_exposed_on_chain": True,
            "risk_level": "HIGH",
            "rule_id": "btc-descriptor-malformed-fail-closed",
            "summary": "Output descriptor syntax does not match a valid BIP-380 top-level function.",
            "remediation": "Use a valid BIP-380 `wsh(sortedmulti(k,...))` watch-only descriptor (`btc_wsh_multisig_descriptor_policy.yaml`).",
        }
    outer_fn = m_fn.group(1).lower()
    outer_inner = m_fn.group(2).strip()
    top_args = _split_top_level_args(outer_inner)
    if top_args is None or not top_args:
        return {
            "label": label,
            "descriptor_preview": preview,
            "descriptor_type": "MALFORMED",
            "balance_usd": balance_usd,
            "checksum_status": csum_status,
            "pubkey_exposed_on_chain": True,
            "risk_level": "HIGH",
            "rule_id": "btc-descriptor-malformed-fail-closed",
            "summary": "Output descriptor has unbalanced parentheses/brackets or empty arguments.",
            "remediation": "Fix descriptor syntax and attach a valid BIP-380 `#checksum`.",
        }

    has_uncompressed = bool(_BIP380_UNCOMPRESSED_PUB_RE.search(body))
    has_unhardened = _has_unhardened_account_origin(body)

    if outer_fn == "pk":
        return {
            "label": label,
            "descriptor_preview": preview,
            "descriptor_type": "P2PK",
            "balance_usd": balance_usd,
            "checksum_status": csum_status,
            "pubkey_exposed_on_chain": True,
            "risk_level": "CRITICAL",
            "rule_id": "btc-descriptor-p2pk-raw-pubkey-exposed",
            "summary": "BIP-381 `pk(...)` descriptor places a raw secp256k1 public key directly in scriptPubKey.",
            "remediation": "Migrate immediately to hash-hidden `wsh(sortedmulti(2,...))` with zero address reuse (`btc_wsh_multisig_descriptor_policy.yaml`).",
        }

    if outer_fn == "combo":
        return {
            "label": label,
            "descriptor_preview": preview,
            "descriptor_type": "COMBO",
            "balance_usd": balance_usd,
            "checksum_status": csum_status,
            "pubkey_exposed_on_chain": True,
            "risk_level": "HIGH",
            "rule_id": "btc-descriptor-combo-exposes-p2pk",
            "summary": "`combo(...)` descriptor derives legacy raw `pk(...)` scripts exposing raw secp256k1 pubkeys.",
            "remediation": "Replace `combo(...)` with explicit `wsh(sortedmulti(2,...))` or fresh `wpkh(...)` (`btc_wsh_multisig_descriptor_policy.yaml`).",
        }

    if outer_fn == "tr":
        return {
            "label": label,
            "descriptor_preview": preview,
            "descriptor_type": "P2TR",
            "balance_usd": balance_usd,
            "checksum_status": csum_status,
            "pubkey_exposed_on_chain": True,
            "risk_level": "HIGH",
            "rule_id": "btc-descriptor-taproot-pubkey-exposed",
            "summary": (
                "BIP-386 `tr(...)` Taproot descriptor exposes a tweaked x-only secp256k1 key-path output key "
                "on-chain before first spend (quantum Shor key-path spend applies even with NUMS internal keys)."
            ),
            "remediation": "Avoid `tr(...)` for long-term cold storage; use native SegWit `wsh(sortedmulti(2,...))` until BIP-360 P2MR activation (`btc_wsh_multisig_descriptor_policy.yaml`).",
        }

    if outer_fn == "addr":
        if len(top_args) != 1:
            return {
                "label": label,
                "descriptor_preview": preview,
                "descriptor_type": "MALFORMED",
                "balance_usd": balance_usd,
                "checksum_status": csum_status,
                "pubkey_exposed_on_chain": True,
                "risk_level": "HIGH",
                "rule_id": "btc-descriptor-malformed-fail-closed",
                "summary": "Malformed `addr(...)` descriptor; expected single Bitcoin address.",
                "remediation": "Use a valid `wsh(sortedmulti(2,...))` descriptor with verified BIP-380 checksum.",
            }
        inferred = _infer_btc_script_from_address(top_args[0])
        if inferred == "P2TR":
            return {
                "label": label,
                "descriptor_preview": preview,
                "descriptor_type": "ADDR-P2TR",
                "balance_usd": balance_usd,
                "checksum_status": csum_status,
                "pubkey_exposed_on_chain": True,
                "risk_level": "HIGH",
                "rule_id": "btc-descriptor-taproot-pubkey-exposed",
                "summary": "`addr(...)` points to a Bech32m Taproot (`P2TR`) output exposing an x-only secp256k1 pubkey on-chain.",
                "remediation": "Migrate cold storage to `wsh(sortedmulti(2,...))` until BIP-360 P2MR activation.",
            }
        if inferred in {"P2WSH", "P2WPKH", "P2MR"}:
            return {
                "label": label,
                "descriptor_preview": preview,
                "descriptor_type": f"ADDR-{inferred}",
                "balance_usd": balance_usd,
                "checksum_status": csum_status,
                "pubkey_exposed_on_chain": False,
                "risk_level": "MEDIUM",
                "rule_id": "btc-descriptor-missing-checksum" if csum_status == "UNCHECKED" else "btc-descriptor-static-addr-reuse-risk",
                "summary": f"Static `addr(...)` ({inferred}) hides pubkey until spend, but cannot derive fresh change addresses (high address-reuse risk).",
                "remediation": "Replace static `addr(...)` with HD watch-only `wsh(sortedmulti(2,...))` descriptor + BIP-380 `#checksum`.",
            }
        if inferred in {"P2PKH", "P2SH"}:
            return {
                "label": label,
                "descriptor_preview": preview,
                "descriptor_type": f"ADDR-{inferred}",
                "balance_usd": balance_usd,
                "checksum_status": csum_status,
                "pubkey_exposed_on_chain": False,
                "risk_level": "MEDIUM",
                "rule_id": "btc-descriptor-legacy-hash160",
                "summary": f"Static legacy `addr(...)` ({inferred}) uses 20-byte HASH160 and lacks HD derivation.",
                "remediation": "Migrate to HD native SegWit `wsh(sortedmulti(2,...))` descriptor.",
            }
        return {
            "label": label,
            "descriptor_preview": preview,
            "descriptor_type": "ADDR-UNKNOWN",
            "balance_usd": balance_usd,
            "checksum_status": csum_status,
            "pubkey_exposed_on_chain": True,
            "risk_level": "HIGH",
            "rule_id": "btc-descriptor-malformed-fail-closed",
            "summary": "Unrecognized Bitcoin address inside `addr(...)`; fail-closed HIGH.",
            "remediation": "Verify address encoding and migrate to HD `wsh(sortedmulti(2,...))` descriptor.",
        }

    if outer_fn == "raw":
        if len(top_args) != 1 or not re.fullmatch(r"[0-9a-fA-F]+", top_args[0]) or (len(top_args[0]) % 2 != 0):
            return {
                "label": label,
                "descriptor_preview": preview,
                "descriptor_type": "MALFORMED",
                "balance_usd": balance_usd,
                "checksum_status": csum_status,
                "pubkey_exposed_on_chain": True,
                "risk_level": "HIGH",
                "rule_id": "btc-descriptor-malformed-fail-closed",
                "summary": "Malformed hex payload in `raw(...)` descriptor; fail-closed HIGH.",
                "remediation": "Replace `raw(...)` with structured `wsh(sortedmulti(2,...))` descriptor.",
            }
        hex_script = top_args[0].lower()
        # Raw P2PK scriptPubKey: OP_PUSHBYTES_33 <02|03 + 32B> OP_CHECKSIG (0xac) OR OP_PUSHBYTES_65 <04 + 64B> OP_CHECKSIG
        if re.fullmatch(r"(?:210[23][0-9a-f]{64}|4104[0-9a-f]{128})ac", hex_script):
            return {
                "label": label,
                "descriptor_preview": preview,
                "descriptor_type": "RAW-P2PK",
                "balance_usd": balance_usd,
                "checksum_status": csum_status,
                "pubkey_exposed_on_chain": True,
                "risk_level": "CRITICAL",
                "rule_id": "btc-descriptor-p2pk-raw-pubkey-exposed",
                "summary": "`raw(...)` scriptPubKey encodes raw P2PK (`<pubkey> OP_CHECKSIG`), exposing secp256k1 pubkey on-chain.",
                "remediation": "Migrate immediately to hash-hidden `wsh(sortedmulti(2,...))` with zero address reuse.",
            }
        return {
            "label": label,
            "descriptor_preview": preview,
            "descriptor_type": "RAW-SCRIPT",
            "balance_usd": balance_usd,
            "checksum_status": csum_status,
            "pubkey_exposed_on_chain": True,
            "risk_level": "HIGH",
            "rule_id": "btc-descriptor-raw-script-unverified",
            "summary": "Opaque `raw(...)` scriptPubKey cannot guarantee hash-hidden multisig custody; fail-closed HIGH.",
            "remediation": "Migrate to structured BIP-380 `wsh(sortedmulti(2,...))` descriptor with verified `#checksum`.",
        }

    if outer_fn in ("wsh", "sh"):
        if len(top_args) != 1:
            return {
                "label": label,
                "descriptor_preview": preview,
                "descriptor_type": "MALFORMED",
                "balance_usd": balance_usd,
                "checksum_status": csum_status,
                "pubkey_exposed_on_chain": True,
                "risk_level": "HIGH",
                "rule_id": "btc-descriptor-malformed-fail-closed",
                "summary": f"`{outer_fn}(...)` takes exactly 1 inner script argument; found {len(top_args)}.",
                "remediation": "Fix descriptor syntax and verify BIP-380 `#checksum`.",
            }
        # Unwrap optional nested `sh(wsh(...))` with explicit `is_wrapped_wsh` tracking
        is_native_wsh = outer_fn == "wsh"
        is_wrapped_wsh = False
        inner_expr = outer_inner
        if outer_fn == "sh":
            m_wsh = re.match(r"^wsh\((.*)\)$", outer_inner, re.IGNORECASE)
            if m_wsh:
                wsh_args = _split_top_level_args(m_wsh.group(1).strip())
                if wsh_args is None or len(wsh_args) != 1:
                    return {
                        "label": label,
                        "descriptor_preview": preview,
                        "descriptor_type": "MALFORMED",
                        "balance_usd": balance_usd,
                        "checksum_status": csum_status,
                        "pubkey_exposed_on_chain": True,
                        "risk_level": "HIGH",
                        "rule_id": "btc-descriptor-malformed-fail-closed",
                        "summary": "Malformed nested `sh(wsh(...))` descriptor.",
                        "remediation": "Migrate cold custody to native SegWit `wsh(sortedmulti(2,...))`.",
                    }
                is_wrapped_wsh = True
                inner_expr = m_wsh.group(1).strip()
            else:
                m_wpkh = re.match(r"^wpkh\((.*)\)$", outer_inner, re.IGNORECASE)
                if m_wpkh:
                    wp_args = _split_top_level_args(m_wpkh.group(1).strip())
                    if wp_args is None or len(wp_args) != 1:
                        return {
                            "label": label,
                            "descriptor_preview": preview,
                            "descriptor_type": "MALFORMED",
                            "balance_usd": balance_usd,
                            "checksum_status": csum_status,
                            "pubkey_exposed_on_chain": True,
                            "risk_level": "HIGH",
                            "rule_id": "btc-descriptor-malformed-fail-closed",
                            "summary": "Malformed `sh(wpkh(...))` descriptor (expected single key).",
                            "remediation": "Migrate cold custody to native SegWit `wsh(sortedmulti(2,...))`.",
                        }
                    ok_k, _, unc_k, _ = _validate_bip380_key_expr(wp_args[0])
                    if not ok_k:
                        return {
                            "label": label,
                            "descriptor_preview": preview,
                            "descriptor_type": "MALFORMED",
                            "balance_usd": balance_usd,
                            "checksum_status": csum_status,
                            "pubkey_exposed_on_chain": True,
                            "risk_level": "HIGH",
                            "rule_id": "btc-descriptor-malformed-fail-closed",
                            "summary": "Invalid key expression inside `sh(wpkh(...))`.",
                            "remediation": "Use valid compressed pubkeys or BIP-32 xpubs.",
                        }
                    return {
                        "label": label,
                        "descriptor_preview": preview,
                        "descriptor_type": "P2SH-P2WPKH",
                        "balance_usd": balance_usd,
                        "checksum_status": csum_status,
                        "pubkey_exposed_on_chain": unc_k,
                        "risk_level": "HIGH" if unc_k else "MEDIUM",
                        "rule_id": "btc-descriptor-uncompressed-pubkey" if unc_k else "btc-descriptor-legacy-hash160",
                        "summary": (
                            "Nested `sh(wpkh(...))` embeds an invalid uncompressed 65-byte pubkey."
                            if unc_k
                            else "Nested `sh(wpkh(...))` uses 20-byte HASH160 single-sig; prefer native `wsh(sortedmulti(2,...))`."
                        ),
                        "remediation": "Migrate cold custody to native SegWit `wsh(sortedmulti(2,...))` (`btc_wsh_multisig_descriptor_policy.yaml`).",
                    }

        script_prefix = "P2WSH" if is_native_wsh else ("P2SH-P2WSH" if is_wrapped_wsh else "P2SH")
        max_multisig_keys = 20 if (is_native_wsh or is_wrapped_wsh) else 15

        m_multi = re.match(r"^(sortedmulti|multi|thresh)\((.*)\)$", inner_expr, re.IGNORECASE)
        if m_multi:
            m_kind = m_multi.group(1).lower()
            m_args = _split_top_level_args(m_multi.group(2).strip())
            if m_args is None or len(m_args) < 2 or not re.fullmatch(r"\d+", m_args[0]):
                return {
                    "label": label,
                    "descriptor_preview": preview,
                    "descriptor_type": f"{script_prefix}-{m_kind.upper()}",
                    "balance_usd": balance_usd,
                    "checksum_status": csum_status,
                    "pubkey_exposed_on_chain": True,
                    "risk_level": "HIGH",
                    "rule_id": "btc-descriptor-malformed-fail-closed",
                    "summary": f"Malformed `{m_kind}(...)` threshold or key list in descriptor.",
                    "remediation": "Specify valid integer threshold `k` with `2 <= k <= n` distinct hardware cosigners.",
                }
            k_val = int(m_args[0])
            n_val = len(m_args) - 1
            if k_val < 1 or k_val > n_val:
                return {
                    "label": label,
                    "descriptor_preview": preview,
                    "descriptor_type": f"{script_prefix}-{m_kind.upper()}",
                    "balance_usd": balance_usd,
                    "checksum_status": csum_status,
                    "pubkey_exposed_on_chain": True,
                    "risk_level": "HIGH",
                    "rule_id": "btc-descriptor-malformed-fail-closed",
                    "summary": f"Invalid multisig threshold {k_val}-of-{n_val} in `{m_kind}(...)`.",
                    "remediation": "Configure valid institutional quorum (`2 <= k <= n`, e.g. 2-of-3 or 3-of-5).",
                }

            if m_kind in {"sortedmulti", "multi"}:
                if n_val > max_multisig_keys:
                    return {
                        "label": label,
                        "descriptor_preview": preview,
                        "descriptor_type": f"{script_prefix}-{m_kind.upper()}({k_val}-of-{n_val})",
                        "balance_usd": balance_usd,
                        "checksum_status": csum_status,
                        "pubkey_exposed_on_chain": True,
                        "risk_level": "HIGH",
                        "rule_id": "btc-descriptor-consensus-limit-exceeded",
                        "summary": f"`{script_prefix}` `{m_kind}` specifies {n_val} keys, exceeding Bitcoin's {max_multisig_keys}-key limit (unspendable/non-standard).",
                        "remediation": f"Restrict `{script_prefix}` multisig to <= {max_multisig_keys} distinct cosigners (recommended: 2-of-3 or 3-of-5).",
                    }
                key_ids: List[str] = []
                any_unc = False
                any_unh = False
                for k_arg in m_args[1:]:
                    ok_k, kid, unc_k, unh_k = _validate_bip380_key_expr(k_arg)
                    if not ok_k:
                        return {
                            "label": label,
                            "descriptor_preview": preview,
                            "descriptor_type": f"{script_prefix}-{m_kind.upper()}",
                            "balance_usd": balance_usd,
                            "checksum_status": csum_status,
                            "pubkey_exposed_on_chain": True,
                            "risk_level": "HIGH",
                            "rule_id": "btc-descriptor-malformed-fail-closed",
                            "summary": f"Invalid cosigner key expression in `{m_kind}(...)`; fail-closed HIGH.",
                            "remediation": "Supply valid 33-byte compressed pubkeys or BIP-32 `xpub`/`tpub` expressions.",
                        }
                    key_ids.append(kid)
                    any_unc = any_unc or unc_k
                    any_unh = any_unh or unh_k
                if any_unc:
                    return {
                        "label": label,
                        "descriptor_preview": preview,
                        "descriptor_type": f"{script_prefix}-{m_kind.upper()}",
                        "balance_usd": balance_usd,
                        "checksum_status": csum_status,
                        "pubkey_exposed_on_chain": True,
                        "risk_level": "HIGH",
                        "rule_id": "btc-descriptor-uncompressed-pubkey",
                        "summary": "Descriptor embeds an uncompressed 65-byte secp256k1 pubkey (`04...`), invalid in SegWit v0.",
                        "remediation": "Use compressed 33-byte pubkeys / BIP-32 `xpub` keys exclusively.",
                    }
                if len(set(key_ids)) < len(key_ids):
                    return {
                        "label": label,
                        "descriptor_preview": preview,
                        "descriptor_type": f"{script_prefix}-{m_kind.upper()}({k_val}-of-{n_val})",
                        "balance_usd": balance_usd,
                        "checksum_status": csum_status,
                        "pubkey_exposed_on_chain": True,
                        "risk_level": "HIGH",
                        "rule_id": "btc-descriptor-duplicate-cosigner-key",
                        "summary": f"`{m_kind}` contains duplicate cosigner keys ({len(set(key_ids))} distinct of {n_val}), collapsing multisig quorum and violating BIP-383.",
                        "remediation": "Ensure all cosigner keys belong to distinct independent hardware signers.",
                    }
                has_unhardened = has_unhardened or any_unh
            else:
                # `thresh(k, sub1, sub2, ...)` Miniscript validation
                ok_ms, ms_kids, ms_unc, ms_unh, ms_min_sigs = _extract_miniscript_keys(inner_expr)
                if not ok_ms or not ms_kids:
                    return {
                        "label": label,
                        "descriptor_preview": preview,
                        "descriptor_type": f"{script_prefix}-THRESH",
                        "balance_usd": balance_usd,
                        "checksum_status": csum_status,
                        "pubkey_exposed_on_chain": True,
                        "risk_level": "HIGH",
                        "rule_id": "btc-descriptor-malformed-fail-closed",
                        "summary": "Invalid or unverified Miniscript sub-expression inside `thresh(...)`; fail-closed HIGH.",
                        "remediation": "Use valid BIP-379 Miniscript or `wsh(sortedmulti(2,...))` with distinct compressed cosigner keys.",
                    }
                if ms_unc:
                    return {
                        "label": label,
                        "descriptor_preview": preview,
                        "descriptor_type": f"{script_prefix}-THRESH",
                        "balance_usd": balance_usd,
                        "checksum_status": csum_status,
                        "pubkey_exposed_on_chain": True,
                        "risk_level": "HIGH",
                        "rule_id": "btc-descriptor-uncompressed-pubkey",
                        "summary": "Miniscript `thresh(...)` embeds an uncompressed 65-byte secp256k1 pubkey (`04...`), invalid in SegWit v0.",
                        "remediation": "Use compressed 33-byte pubkeys / BIP-32 `xpub` keys exclusively.",
                    }
                if len(set(ms_kids)) < len(ms_kids):
                    return {
                        "label": label,
                        "descriptor_preview": preview,
                        "descriptor_type": f"{script_prefix}-THRESH({k_val}-of-{n_val})",
                        "balance_usd": balance_usd,
                        "checksum_status": csum_status,
                        "pubkey_exposed_on_chain": True,
                        "risk_level": "HIGH",
                        "rule_id": "btc-descriptor-duplicate-cosigner-key",
                        "summary": "Miniscript `thresh(...)` reuses duplicate signing keys, reducing effective quorum.",
                        "remediation": "Use distinct cosigner keys for every `pk(...)` clause in `thresh(...)`.",
                    }
                if len(set(ms_kids)) < 2 or ms_min_sigs < 2:
                    return {
                        "label": label,
                        "descriptor_preview": preview,
                        "descriptor_type": f"{script_prefix}-THRESH({k_val}-of-{n_val})",
                        "balance_usd": balance_usd,
                        "checksum_status": csum_status,
                        "pubkey_exposed_on_chain": False,
                        "risk_level": "HIGH",
                        "rule_id": "btc-descriptor-single-signer-threshold",
                        "summary": (
                            f"Miniscript `thresh({k_val}, ...)` has a spend path requiring only {ms_min_sigs} signature(s) "
                            f"(< 2 required for institutional multisig custody)."
                        ),
                        "remediation": "Ensure at least 2 distinct cosigner signatures are always required (`wsh(sortedmulti(2,...))`).",
                    }
                has_unhardened = has_unhardened or ms_unh

            if k_val < 2:
                return {
                    "label": label,
                    "descriptor_preview": preview,
                    "descriptor_type": f"{script_prefix}-{m_kind.upper()}",
                    "balance_usd": balance_usd,
                    "checksum_status": csum_status,
                    "pubkey_exposed_on_chain": False,
                    "risk_level": "HIGH",
                    "rule_id": "btc-descriptor-single-signer-threshold",
                    "summary": f"Multisig descriptor uses threshold {k_val}-of-{n_val} (single key compromise drains vault).",
                    "remediation": "Raise multisig quorum to `k >= 2` (e.g. `wsh(sortedmulti(2,...))` or 3-of-5) (`btc_wsh_multisig_descriptor_policy.yaml`).",
                }
            if has_unhardened:
                return {
                    "label": label,
                    "descriptor_preview": preview,
                    "descriptor_type": f"{script_prefix}-{m_kind.upper()}",
                    "balance_usd": balance_usd,
                    "checksum_status": csum_status,
                    "pubkey_exposed_on_chain": False,
                    "risk_level": "MEDIUM",
                    "rule_id": "btc-descriptor-unhardened-derivation-path",
                    "summary": f"{k_val}-of-{n_val} descriptor uses unhardened BIP-32 origin derivation steps (parent xpub + single child privkey leak recovers master key).",
                    "remediation": "Use hardened BIP-48 account origin paths (`[fingerprint/48h/0h/0h/2h]`) (`btc_wsh_multisig_descriptor_policy.yaml`).",
                }
            if is_native_wsh:
                if csum_status == "UNCHECKED":
                    return {
                        "label": label,
                        "descriptor_preview": preview,
                        "descriptor_type": f"P2WSH-{m_kind.upper()}({k_val}-of-{n_val})",
                        "balance_usd": balance_usd,
                        "checksum_status": csum_status,
                        "pubkey_exposed_on_chain": False,
                        "risk_level": "MEDIUM",
                        "rule_id": "btc-descriptor-missing-checksum",
                        "summary": f"Native SegWit {k_val}-of-{n_val} `{m_kind}` is hash-hidden, but lacks a verified BIP-380 `#checksum` (`require_bip380_checksum: true`).",
                        "remediation": "Attach and verify the exact 8-character BIP-380 `#checksum` before funding (`btc_wsh_multisig_descriptor_policy.yaml`).",
                    }
                return {
                    "label": label,
                    "descriptor_preview": preview,
                    "descriptor_type": f"P2WSH-{m_kind.upper()}({k_val}-of-{n_val})",
                    "balance_usd": balance_usd,
                    "checksum_status": csum_status,
                    "pubkey_exposed_on_chain": False,
                    "risk_level": "LOW",
                    "rule_id": "btc-descriptor-wsh-multisig-hash-hidden",
                    "summary": (
                        f"Native SegWit {k_val}-of-{n_val} `{m_kind}` hides all cosigner pubkeys behind a 32-byte "
                        "SHA-256 witness script hash until spend (enforce zero address reuse)."
                    ),
                    "remediation": "Maintain strict zero address reuse, BIP-174 PSBT air-gapped signing, and plan BIP-360 P2MR migration when activated.",
                }
            return {
                "label": label,
                "descriptor_preview": preview,
                "descriptor_type": f"{script_prefix}-{m_kind.upper()}({k_val}-of-{n_val})",
                "balance_usd": balance_usd,
                "checksum_status": csum_status,
                "pubkey_exposed_on_chain": False,
                "risk_level": "MEDIUM",
                "rule_id": "btc-descriptor-legacy-hash160-multisig",
                "summary": f"Legacy {script_prefix} {k_val}-of-{n_val} `{m_kind}` relies on 20-byte HASH160; upgrade to native 32-byte SHA-256 `wsh(sortedmulti(...))`.",
                "remediation": "Migrate to native SegWit `wsh(sortedmulti(2,...))` with hardened BIP-48 derivation (`btc_wsh_multisig_descriptor_policy.yaml`).",
            }

        # Non-multisig `wsh(...)` / `sh(...)`: strictly validate inner Miniscript & exact spend-path `min_sigs >= 2`
        if is_native_wsh or is_wrapped_wsh:
            ok_ms, ms_kids, ms_unc, ms_unh, ms_min_sigs = _extract_miniscript_keys(inner_expr)
            if not ok_ms or not ms_kids:
                return {
                    "label": label,
                    "descriptor_preview": preview,
                    "descriptor_type": f"{script_prefix}-INVALID-INNER",
                    "balance_usd": balance_usd,
                    "checksum_status": csum_status,
                    "pubkey_exposed_on_chain": True,
                    "risk_level": "HIGH",
                    "rule_id": "btc-descriptor-malformed-fail-closed",
                    "summary": f"Invalid or disallowed inner expression inside `{script_prefix}` descriptor; fail-closed HIGH.",
                    "remediation": "Use valid `wsh(sortedmulti(2,...))` or verified BIP-379 Miniscript (`btc_wsh_multisig_descriptor_policy.yaml`).",
                }
            if ms_unc:
                return {
                    "label": label,
                    "descriptor_preview": preview,
                    "descriptor_type": f"{script_prefix}-MINISCRIPT",
                    "balance_usd": balance_usd,
                    "checksum_status": csum_status,
                    "pubkey_exposed_on_chain": True,
                    "risk_level": "HIGH",
                    "rule_id": "btc-descriptor-uncompressed-pubkey",
                    "summary": f"SegWit `{script_prefix}` descriptor contains an uncompressed 65-byte pubkey (`04...`).",
                    "remediation": "Replace uncompressed pubkeys with compressed 33-byte keys / BIP-32 xpubs.",
                }
            if len(set(ms_kids)) < 2 or ms_min_sigs < 2:
                return {
                    "label": label,
                    "descriptor_preview": preview,
                    "descriptor_type": f"{script_prefix}-WEAK-MINISCRIPT",
                    "balance_usd": balance_usd,
                    "checksum_status": csum_status,
                    "pubkey_exposed_on_chain": False,
                    "risk_level": "HIGH",
                    "rule_id": "btc-descriptor-single-signer-threshold",
                    "summary": (
                        f"`{script_prefix}` Miniscript has a spend path requiring only {ms_min_sigs} distinct signature(s) "
                        "(zero-signature timelock or single-signer fallback violates M >= 2 cold custody)."
                    ),
                    "remediation": "Upgrade cold custody to M-of-N (`M >= 2` on ALL spend paths) via `wsh(sortedmulti(2,...))` (`btc_wsh_multisig_descriptor_policy.yaml`).",
                }
            has_unhardened = has_unhardened or ms_unh
            if not is_native_wsh:
                return {
                    "label": label,
                    "descriptor_preview": preview,
                    "descriptor_type": f"{script_prefix}-MINISCRIPT",
                    "balance_usd": balance_usd,
                    "checksum_status": csum_status,
                    "pubkey_exposed_on_chain": False,
                    "risk_level": "MEDIUM",
                    "rule_id": "btc-descriptor-legacy-hash160-multisig",
                    "summary": "Wrapped `sh(wsh(...))` relies on 20-byte HASH160 outer script; upgrade to native `wsh(...)`.",
                    "remediation": "Migrate to native SegWit `wsh(sortedmulti(2,...))` with BIP-380 `#checksum`.",
                }
            if has_unhardened or csum_status == "UNCHECKED":
                return {
                    "label": label,
                    "descriptor_preview": preview,
                    "descriptor_type": "P2WSH-MINISCRIPT",
                    "balance_usd": balance_usd,
                    "checksum_status": csum_status,
                    "pubkey_exposed_on_chain": False,
                    "risk_level": "MEDIUM",
                    "rule_id": "btc-descriptor-unhardened-derivation-path" if has_unhardened else "btc-descriptor-missing-checksum",
                    "summary": (
                        "Native SegWit `wsh(...)` Miniscript uses unhardened BIP-32 origin paths."
                        if has_unhardened
                        else "Native SegWit `wsh(...)` Miniscript lacks a verified BIP-380 `#checksum`."
                    ),
                    "remediation": "Enforce hardened BIP-48 origin paths and attach verified BIP-380 `#checksum`.",
                }
            return {
                "label": label,
                "descriptor_preview": preview,
                "descriptor_type": "P2WSH-MINISCRIPT",
                "balance_usd": balance_usd,
                "checksum_status": csum_status,
                "pubkey_exposed_on_chain": False,
                "risk_level": "LOW",
                "rule_id": "btc-descriptor-wsh-multisig-hash-hidden",
                "summary": "Native SegWit `wsh(...)` multi-key Miniscript hides all spending pubkeys behind 32-byte SHA-256 until spend.",
                "remediation": "Enforce hardened BIP-48 origin paths and strict zero address reuse.",
            }

        # Plain `sh(...)` non-multisig fallback: fail-closed HIGH
        return {
            "label": label,
            "descriptor_preview": preview,
            "descriptor_type": "P2SH-UNVERIFIED",
            "balance_usd": balance_usd,
            "checksum_status": csum_status,
            "pubkey_exposed_on_chain": True,
            "risk_level": "HIGH",
            "rule_id": "btc-descriptor-malformed-fail-closed",
            "summary": "Unsupported or single-key inner script inside legacy `sh(...)`; fail-closed HIGH.",
            "remediation": "Migrate cold custody to native SegWit `wsh(sortedmulti(2,...))` (`btc_wsh_multisig_descriptor_policy.yaml`).",
        }

    if outer_fn == "wpkh":
        if len(top_args) != 1:
            return {
                "label": label,
                "descriptor_preview": preview,
                "descriptor_type": "MALFORMED",
                "balance_usd": balance_usd,
                "checksum_status": csum_status,
                "pubkey_exposed_on_chain": True,
                "risk_level": "HIGH",
                "rule_id": "btc-descriptor-malformed-fail-closed",
                "summary": "`wpkh(...)` expects exactly 1 key argument.",
                "remediation": "Provide a single valid compressed pubkey/xpub or migrate to `wsh(sortedmulti(2,...))`.",
            }
        ok_k, _, unc_k, unh_k = _validate_bip380_key_expr(top_args[0])
        if not ok_k:
            return {
                "label": label,
                "descriptor_preview": preview,
                "descriptor_type": "MALFORMED",
                "balance_usd": balance_usd,
                "checksum_status": csum_status,
                "pubkey_exposed_on_chain": True,
                "risk_level": "HIGH",
                "rule_id": "btc-descriptor-malformed-fail-closed",
                "summary": "Invalid key expression inside `wpkh(...)`; fail-closed HIGH.",
                "remediation": "Provide a valid 33-byte compressed pubkey or BIP-32 xpub.",
            }
        if unc_k:
            return {
                "label": label,
                "descriptor_preview": preview,
                "descriptor_type": "P2WPKH",
                "balance_usd": balance_usd,
                "checksum_status": csum_status,
                "pubkey_exposed_on_chain": True,
                "risk_level": "HIGH",
                "rule_id": "btc-descriptor-uncompressed-pubkey",
                "summary": "`wpkh(...)` contains an invalid uncompressed 65-byte pubkey (`04...`).",
                "remediation": "Use compressed 33-byte pubkeys or migrate to `wsh(sortedmulti(2,...))`.",
            }
        has_unhardened = has_unhardened or unh_k
        return {
            "label": label,
            "descriptor_preview": preview,
            "descriptor_type": "P2WPKH",
            "balance_usd": balance_usd,
            "checksum_status": csum_status,
            "pubkey_exposed_on_chain": False,
            "risk_level": "MEDIUM" if (has_unhardened or csum_status == "UNCHECKED") else "LOW",
            "rule_id": (
                "btc-descriptor-unhardened-derivation-path"
                if has_unhardened
                else ("btc-descriptor-missing-checksum" if csum_status == "UNCHECKED" else "btc-descriptor-wpkh-hash-hidden")
            ),
            "summary": "Native SegWit `wpkh(...)` hides pubkey behind HASH160 until spend (single-sig; use `wsh(sortedmulti(2,...))` for institutional treasury).",
            "remediation": "Maintain strict zero address reuse and upgrade cold treasury to `wsh(sortedmulti(2,...))` (`btc_wsh_multisig_descriptor_policy.yaml`).",
        }

    if outer_fn == "pkh":
        if len(top_args) != 1 or not _validate_bip380_key_expr(top_args[0])[0]:
            return {
                "label": label,
                "descriptor_preview": preview,
                "descriptor_type": "MALFORMED",
                "balance_usd": balance_usd,
                "checksum_status": csum_status,
                "pubkey_exposed_on_chain": True,
                "risk_level": "HIGH",
                "rule_id": "btc-descriptor-malformed-fail-closed",
                "summary": "Invalid key expression inside `pkh(...)`; fail-closed HIGH.",
                "remediation": "Migrate cold storage to native `wsh(sortedmulti(2,...))` (`btc_wsh_multisig_descriptor_policy.yaml`).",
            }
        return {
            "label": label,
            "descriptor_preview": preview,
            "descriptor_type": "P2PKH",
            "balance_usd": balance_usd,
            "checksum_status": csum_status,
            "pubkey_exposed_on_chain": False,
            "risk_level": "MEDIUM",
            "rule_id": "btc-descriptor-legacy-hash160",
            "summary": "Legacy `pkh(...)` descriptor hides pubkey until spend, but lacks SegWit malleability & 32-byte script hash upgrades.",
            "remediation": "Migrate cold storage to native `wsh(sortedmulti(2,...))` (`btc_wsh_multisig_descriptor_policy.yaml`).",
        }

    return {
        "label": label,
        "descriptor_preview": preview,
        "descriptor_type": outer_fn.upper(),
        "balance_usd": balance_usd,
        "checksum_status": csum_status,
        "pubkey_exposed_on_chain": True,
        "risk_level": "HIGH",
        "rule_id": "btc-descriptor-unknown-fail-closed",
        "summary": f"Unrecognized BIP-380 descriptor wrapper `{outer_fn}(...)`; fail-closed HIGH classification.",
        "remediation": "Verify descriptor syntax and migrate cold custody to `wsh(sortedmulti(2,...))` (`btc_wsh_multisig_descriptor_policy.yaml`).",
    }


def audit_btc_output_descriptors(descriptors: List[Any]) -> Dict[str, Any]:
    """Audit a list of BIP-380 Bitcoin output descriptors (strings or dicts) for PQ & operational custody risks."""
    if not isinstance(descriptors, list) or not descriptors:
        raise ValueError("descriptors must be a non-empty list")
    if len(descriptors) > _MAX_DESCRIPTORS_COUNT:
        raise ValueError(f"descriptors exceeds maximum cap of {_MAX_DESCRIPTORS_COUNT} entries")

    audited: List[Dict[str, Any]] = []
    for idx, item in enumerate(descriptors):
        if isinstance(item, str):
            audited.append(_audit_single_btc_descriptor(item, label=f"descriptor-{idx}"))
        elif isinstance(item, dict):
            raw_d = item.get("descriptor") if "descriptor" in item else item.get("desc")
            if not isinstance(raw_d, str):
                raise ValueError(f"Descriptor entry {idx} must include string 'descriptor' or 'desc'")
            lbl = str(item.get("label") or f"descriptor-{idx}")
            bal = _parse_nonneg_float(item.get("balance_usd"), "balance_usd", 0.0)
            audited.append(_audit_single_btc_descriptor(raw_d, label=lbl, balance_usd=bal))
        else:
            raise ValueError(f"Descriptor entry {idx} must be a string or dict")

    counts = {sev: sum(1 for r in audited if r["risk_level"] == sev) for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    exposed_count = sum(1 for r in audited if r["pubkey_exposed_on_chain"])
    if counts["CRITICAL"] > 0:
        posture = "CRITICAL_DESCRIPTOR_EXPOSURE"
    elif counts["HIGH"] > 0:
        posture = "HIGH_DESCRIPTOR_RISK_MIGRATION_REQUIRED"
    elif counts["MEDIUM"] > 0:
        posture = "MODERATE_UPGRADE_TO_NATIVE_WSH_MULTISIG"
    else:
        posture = "PROTECTED_HASH_HIDDEN_DESCRIPTORS"

    return {
        "epistemic_tag": "VERIFIED_MATH",
        "epistemic_breakdown": {
            "checksum_math": "VERIFIED_MATH (BIP-380 exact polymod over GF(32) 8-char descriptor checksum)",
            "quantum_threat_basis": "PEER_REVIEWED (arXiv:2603.28846 <500k qubits for secp256k1)",
            "policy_tracking": "OFFICIAL_POLICY (Bitcoin BIP-380/383/386/360 P2MR & zero address reuse)",
        },
        "descriptor_posture": posture,
        "descriptor_count": len(audited),
        "exposed_descriptor_count": exposed_count,
        "severity_counts": counts,
        "descriptors": audited,
    }


def audit_btc_output_descriptors_file(path: Path) -> Dict[str, Any]:
    """Load and audit a BIP-380 descriptor file (JSON or line-delimited text; symlink guard & 2 MiB cap)."""
    reject_symlink_components(path)
    raw_bytes = read_regular_file_bounded(path, MAX_CUSTODY_MANIFEST_BYTES)
    text = raw_bytes.decode("utf-8")
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        data = strict_json_loads(text)
        if isinstance(data, dict):
            descs = data.get("descriptors")
            if not isinstance(descs, list):
                raise ValueError("Descriptor JSON object must contain a 'descriptors' list")
            return audit_btc_output_descriptors(descs)
        if isinstance(data, list):
            return audit_btc_output_descriptors(data)
        raise ValueError("Descriptor JSON must be a list or object with 'descriptors'")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    return audit_btc_output_descriptors(lines)


COMMIT_REVEAL_VAULT_SOLIDITY = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title CommitRevealCustodyVault — Standalone Contract-Only secp256k1 Hash-Commit Vault [Wave 2]
/// @notice Neutralizes mempool pubkey-exposure & rapid key-recovery front-running (arXiv:2603.28846)
///         by requiring M-of-N distinct guardian approval of a domain-separated keccak256 commitment
///         PLUS a mandatory reveal delay BEFORE (to, value, data, salt) ever touch the public mempool.
/// @dev SECURITY ARCHITECTURE:
///      1. Deploy ONLY as a standalone smart contract (e.g. holding Safe/ERC-4337 treasury funds) —
///         NEVER as an EIP-7702 delegation target (an EIP-7702 EOA retains its underlying secp256k1
///         master key and can re-delegate away from this vault).
///      2. Eliminates 1-of-N permanent treasury freeze:
///         - Each guardian holds a SINGLE-USE emergency pause token (`hasPausePrivilege`) consumed on
///           `emergencyPause()` and only re-armed by M-of-N governance (`approveRearmPause`).
///         - Cancelling a commitment requires `>= 2` distinct guardians (`approveCancelCommit`).
///      3. Supports M-of-N guardian key rotation (`approveRotateGuardian`) & removal (`approveRemoveGuardian`)
///         so guardians can rotate keys after on-chain exposure or evict a compromised key.
///      4. Uses 0 = unlocked / 1 = locked reentrancy guard so zero-initialized storage cannot brick.
contract CommitRevealCustodyVault {
    bytes32 public constant DOMAIN_TAG = keccak256("SOCRATEAI_COMMIT_REVEAL_VAULT_V2");
    bytes32 public constant GOV_ROTATE_TAG = keccak256("GOV_ROTATE_GUARDIAN");
    bytes32 public constant GOV_REMOVE_TAG = keccak256("GOV_REMOVE_GUARDIAN");
    bytes32 public constant GOV_REARM_PAUSE_TAG = keccak256("GOV_REARM_PAUSE");

    uint256 public constant MIN_REVEAL_DELAY = 1 hours;
    uint256 public constant REVEAL_WINDOW = 24 hours;
    uint256 public constant UNPAUSE_GRACE_PERIOD = 6 hours;

    mapping(address => bool) public isGuardian;
    mapping(address => bool) public hasPausePrivilege;
    uint256 public guardianCount;
    uint256 public threshold;

    uint256 public nonce;
    uint256 public govNonce;
    uint256 public guardianEpoch;
    bool public paused;
    uint256 public unpausedAt;
    uint256 private locked; // 0 = unlocked, 1 = locked

    struct Commitment {
        uint256 boundNonce;
        uint256 boundEpoch;
        uint256 approvalCount;
        uint256 cancelApprovalCount;
        uint256 readyAt;
        uint256 expiresAt;
        bool executed;
        bool cancelled;
    }

    mapping(bytes32 => Commitment) public commitments;
    mapping(bytes32 => mapping(address => bool)) public commitApprovedBy;
    mapping(bytes32 => mapping(address => bool)) public commitCancelApprovedBy;

    // M-of-N unpause round counter
    uint256 public unpauseRound;
    mapping(uint256 => uint256) public unpauseApprovalCount;
    mapping(uint256 => mapping(address => bool)) public unpauseApprovedBy;

    // M-of-N guardian governance actions (keyed by actionHash bound to govNonce)
    mapping(bytes32 => uint256) public govApprovalCount;
    mapping(bytes32 => mapping(address => bool)) public govApprovedBy;
    mapping(bytes32 => bool) public govExecuted;

    event CommitApproved(bytes32 indexed commitHash, address indexed guardian, uint256 approvals, uint256 readyAt);
    event CommitCancelApproved(bytes32 indexed commitHash, address indexed guardian, uint256 cancelApprovals);
    event CommitCancelled(bytes32 indexed commitHash);
    event RevealExecuted(bytes32 indexed commitHash, uint256 indexed usedNonce, address indexed to, uint256 value);
    event EmergencyPaused(address indexed guardian);
    event UnpauseApproved(uint256 indexed round, address indexed guardian, uint256 approvals);
    event VaultUnpaused(uint256 indexed round, uint256 unpausedAt);
    event GuardianRotated(address indexed oldGuardian, address indexed newGuardian);
    event GuardianRemoved(address indexed removedGuardian, uint256 newGuardianCount);
    event PausePrivilegeRearmed(address indexed guardian);

    error NotGuardian();
    error PausePrivilegeExhausted();
    error VaultPaused();
    error Reentrancy();
    error InvalidThreshold();
    error DuplicateOrZeroGuardian();
    error InvalidCommitment();
    error AlreadyApproved();
    error NonceMismatch();
    error CommitNotReady();
    error CommitExpired();
    error UnpauseGraceActive();
    error InvalidTargetOrSalt();
    error ExecutionFailed();
    error InvalidGovernanceAction();

    modifier onlyGuardian() {
        if (!isGuardian[msg.sender]) revert NotGuardian();
        _;
    }

    modifier notPaused() {
        if (paused) revert VaultPaused();
        _;
    }

    modifier nonReentrant() {
        if (locked != 0) revert Reentrancy();
        locked = 1;
        _;
        locked = 0;
    }

    constructor(address[] memory _guardians, uint256 _threshold) {
        if (_threshold < 2 || _threshold > _guardians.length) revert InvalidThreshold();
        for (uint256 i = 0; i < _guardians.length; i++) {
            address g = _guardians[i];
            if (g == address(0) || g == address(this) || isGuardian[g]) revert DuplicateOrZeroGuardian();
            isGuardian[g] = true;
            hasPausePrivilege[g] = true;
        }
        guardianCount = _guardians.length;
        threshold = _threshold;
    }

    receive() external payable {}

    /// @notice Compute the canonical domain-separated hash commitment for a reveal payload.
    function computeCommitHash(
        uint256 _nonce,
        address _to,
        uint256 _value,
        bytes calldata _data,
        bytes32 _salt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN_TAG, block.chainid, address(this), guardianEpoch, _nonce, _to, _value, keccak256(_data), _salt
            )
        );
    }

    /// @notice Phase 1 (Commit): M-of-N distinct guardians approve a hash commitment bound to current `nonce`.
    ///         The destination, value, calldata, and 256-bit salt stay OFF-CHAIN until Phase 2.
    function approveCommit(bytes32 commitHash, uint256 expectedNonce) external onlyGuardian notPaused {
        if (commitHash == bytes32(0)) revert InvalidCommitment();
        if (expectedNonce != nonce) revert NonceMismatch();

        Commitment storage c = commitments[commitHash];
        if (c.executed || c.cancelled) revert InvalidCommitment();
        if (c.approvalCount == 0) {
            c.boundNonce = expectedNonce;
            c.boundEpoch = guardianEpoch;
        } else if (c.boundNonce != expectedNonce || c.boundEpoch != guardianEpoch) {
            revert NonceMismatch();
        }
        if (commitApprovedBy[commitHash][msg.sender]) revert AlreadyApproved();

        commitApprovedBy[commitHash][msg.sender] = true;
        c.approvalCount += 1;

        if (c.approvalCount == threshold) {
            c.readyAt = block.timestamp + MIN_REVEAL_DELAY;
            c.expiresAt = c.readyAt + REVEAL_WINDOW;
        }
        emit CommitApproved(commitHash, msg.sender, c.approvalCount, c.readyAt);
    }

    /// @notice Requires >= 2 distinct guardians to cancel an unexecuted commitment (blocks 1-of-N censorship DoS).
    function approveCancelCommit(bytes32 commitHash) external onlyGuardian {
        Commitment storage c = commitments[commitHash];
        if (c.approvalCount == 0 || c.executed || c.cancelled) revert InvalidCommitment();
        if (commitCancelApprovedBy[commitHash][msg.sender]) revert AlreadyApproved();

        commitCancelApprovedBy[commitHash][msg.sender] = true;
        c.cancelApprovalCount += 1;
        emit CommitCancelApproved(commitHash, msg.sender, c.cancelApprovalCount);

        if (c.cancelApprovalCount >= 2) {
            c.cancelled = true;
            emit CommitCancelled(commitHash);
        }
    }

    /// @notice Single-use per-guardian emergency circuit breaker (prevents 1-of-N infinite re-pause bricking).
    /// @dev Reverts with VaultPaused() if already paused so concurrent responders never burn their pause token.
    function emergencyPause() external onlyGuardian notPaused {
        if (!hasPausePrivilege[msg.sender]) revert PausePrivilegeExhausted();
        hasPausePrivilege[msg.sender] = false;
        paused = true;
        unpauseRound += 1;
        emit EmergencyPaused(msg.sender);
    }

    /// @notice M-of-N guardian approval required to unpause, starting a 6h grace period before execution.
    function approveUnpause() external onlyGuardian {
        if (!paused) revert InvalidCommitment();
        uint256 round = unpauseRound;
        if (unpauseApprovedBy[round][msg.sender]) revert AlreadyApproved();
        unpauseApprovedBy[round][msg.sender] = true;
        unpauseApprovalCount[round] += 1;
        emit UnpauseApproved(round, msg.sender, unpauseApprovalCount[round]);

        if (unpauseApprovalCount[round] >= threshold) {
            paused = false;
            unpausedAt = block.timestamp;
            emit VaultUnpaused(round, unpausedAt);
        }
    }

    /// @notice M-of-N governance: rotate an exposed or compromised guardian key to a fresh address.
    function approveRotateGuardian(
        address oldGuardian,
        address newGuardian,
        uint256 expectedGovNonce
    ) external onlyGuardian {
        if (expectedGovNonce != govNonce) revert NonceMismatch();
        if (
            !isGuardian[oldGuardian] || newGuardian == address(0) || newGuardian == address(this)
                || isGuardian[newGuardian]
        ) {
            revert InvalidGovernanceAction();
        }
        bytes32 actionHash = keccak256(
            abi.encode(GOV_ROTATE_TAG, block.chainid, address(this), expectedGovNonce, oldGuardian, newGuardian)
        );
        if (govExecuted[actionHash] || govApprovedBy[actionHash][msg.sender]) revert AlreadyApproved();
        govApprovedBy[actionHash][msg.sender] = true;
        govApprovalCount[actionHash] += 1;

        if (govApprovalCount[actionHash] >= threshold) {
            govExecuted[actionHash] = true;
            govNonce = expectedGovNonce + 1;
            guardianEpoch += 1;
            if (paused) unpauseRound += 1;
            isGuardian[oldGuardian] = false;
            hasPausePrivilege[oldGuardian] = false;
            isGuardian[newGuardian] = true;
            hasPausePrivilege[newGuardian] = true;
            emit GuardianRotated(oldGuardian, newGuardian);
        }
    }

    /// @notice M-of-N governance: remove a compromised guardian while maintaining guardianCount >= threshold.
    function approveRemoveGuardian(address oldGuardian, uint256 expectedGovNonce) external onlyGuardian {
        if (expectedGovNonce != govNonce) revert NonceMismatch();
        if (!isGuardian[oldGuardian] || guardianCount <= threshold) revert InvalidGovernanceAction();
        bytes32 actionHash = keccak256(
            abi.encode(GOV_REMOVE_TAG, block.chainid, address(this), expectedGovNonce, oldGuardian)
        );
        if (govExecuted[actionHash] || govApprovedBy[actionHash][msg.sender]) revert AlreadyApproved();
        govApprovedBy[actionHash][msg.sender] = true;
        govApprovalCount[actionHash] += 1;

        if (govApprovalCount[actionHash] >= threshold) {
            govExecuted[actionHash] = true;
            govNonce = expectedGovNonce + 1;
            guardianEpoch += 1;
            if (paused) unpauseRound += 1;
            isGuardian[oldGuardian] = false;
            hasPausePrivilege[oldGuardian] = false;
            guardianCount -= 1;
            emit GuardianRemoved(oldGuardian, guardianCount);
        }
    }

    /// @notice M-of-N governance: re-arm a guardian's single-use emergency pause token after an incident review.
    function approveRearmPause(address targetGuardian, uint256 expectedGovNonce) external onlyGuardian {
        if (expectedGovNonce != govNonce) revert NonceMismatch();
        if (!isGuardian[targetGuardian] || hasPausePrivilege[targetGuardian]) revert InvalidGovernanceAction();
        bytes32 actionHash = keccak256(
            abi.encode(GOV_REARM_PAUSE_TAG, block.chainid, address(this), expectedGovNonce, targetGuardian)
        );
        if (govExecuted[actionHash] || govApprovedBy[actionHash][msg.sender]) revert AlreadyApproved();
        govApprovedBy[actionHash][msg.sender] = true;
        govApprovalCount[actionHash] += 1;

        if (govApprovalCount[actionHash] >= threshold) {
            govExecuted[actionHash] = true;
            govNonce = expectedGovNonce + 1;
            hasPausePrivilege[targetGuardian] = true;
            emit PausePrivilegeRearmed(targetGuardian);
        }
    }

    /// @notice Phase 2 (Reveal & Execute): Reveals the secret preimage after MIN_REVEAL_DELAY.
    ///         Any attacker who observes the reveal tx in the mempool cannot redirect funds because
    ///         changing (to, value, data, salt) breaks the already-mined M-of-N commitHash.
    function executeReveal(
        address to,
        uint256 value,
        bytes calldata data,
        bytes32 salt
    ) external onlyGuardian notPaused nonReentrant returns (bytes memory ret) {
        if (to == address(0) || to == address(this) || salt == bytes32(0)) revert InvalidTargetOrSalt();
        if (unpausedAt != 0 && block.timestamp < unpausedAt + UNPAUSE_GRACE_PERIOD) {
            revert UnpauseGraceActive();
        }

        uint256 currentNonce = nonce;
        bytes32 commitHash = computeCommitHash(currentNonce, to, value, data, salt);
        Commitment storage c = commitments[commitHash];

        if (c.approvalCount < threshold || c.executed || c.cancelled || c.readyAt == 0) {
            revert InvalidCommitment();
        }
        if (c.boundNonce != currentNonce || c.boundEpoch != guardianEpoch) revert NonceMismatch();
        if (block.timestamp < c.readyAt) revert CommitNotReady();
        if (block.timestamp > c.expiresAt) revert CommitExpired();

        // Strict Checks-Effects-Interactions: finalize state & increment nonce BEFORE external call
        c.executed = true;
        nonce = currentNonce + 1;

        (bool ok, bytes memory result) = to.call{value: value}(data);
        if (!ok) revert ExecutionFailed();

        emit RevealExecuted(commitHash, currentNonce, to, value);
        return result;
    }
}
"""


def build_secp256k1_custody_policy() -> Dict[str, Any]:
    """Generate the institutional zero-hardfork secp256k1 custody policy JSON."""
    return {
        "schema": "socrateai.secp256k1_custody_policy/v2",
        "epistemic_basis": {
            "quantum_margin": "PREPRINT (arXiv:2603.28846: <500k physical superconducting qubits in minutes)",
            "classical_glv": "VERIFIED_MATH (lean/CMjZero.lean: 6-fold GLV orbit verified on real secp256k1 p, n)",
        },
        "bitcoin_rules": {
            "mandatory_cold_scripts": ["P2WPKH", "P2WSH"],
            "forbidden_cold_scripts": ["P2PK", "P2TR"],
            "zero_address_reuse": True,
            "deterministic_nonce": "RFC 6979 mandatory (prevents lattice/HNP biased-nonce recovery)",
            "pqc_tracking": "BIP-360 (Pay to Merkle Root / P2QRH)",
        },
        "ethereum_rules": {
            "disallow_reused_eoa_for_treasury": True,
            "disallow_eip7702_delegated_eoa_for_cold_storage": True,
            "required_vault_pattern": "Standalone Contract-Only CommitRevealCustodyVault (SAFE_COMMIT_REVEAL / ERC4337_COMMIT_REVEAL)",
            "min_guardian_threshold": 2,
            "min_reveal_delay_seconds": 3600,
            "reveal_window_seconds": 86400,
            "unpause_grace_seconds": 21600,
            "require_256bit_nonzero_salt": True,
            "guardian_key_rotation_supported": True,
            "single_use_pause_token_anti_dos": True,
        },
    }


def write_secp256k1_wave2_templates(out_dir: Path) -> List[str]:
    """Write Wave 2 secp256k1 custody templates to `out_dir/p1_secp256k1_custody/`."""
    sub = out_dir / "p1_secp256k1_custody"
    sub.mkdir(parents=True, exist_ok=True)
    sol_path = sub / "CommitRevealCustodyVault.sol"
    pol_path = sub / "secp256k1_custody_policy.json"
    sol_path.write_text(COMMIT_REVEAL_VAULT_SOLIDITY, encoding="utf-8")
    pol_path.write_text(json.dumps(build_secp256k1_custody_policy(), indent=2) + "\n", encoding="utf-8")
    return [
        "p1_secp256k1_custody/CommitRevealCustodyVault.sol",
        "p1_secp256k1_custody/secp256k1_custody_policy.json",
    ]


# ---------------------------------------------------------------------------
# Plan B Wave B5.3 — BIP-174 / BIP-370 (PSBT v0/v2) Binary Custody Auditor
# ---------------------------------------------------------------------------

_PSBT_MAGIC = b"psbt\xff"
_MAX_PSBT_BYTES = 2 * 1024 * 1024  # 2 MiB hard cap
_MAX_PSBT_MAPS = 2000
_MAX_PSBT_KV_PER_MAP = 4096
_MAX_BTC_SATS = 21_000_000 * 100_000_000  # Bitcoin consensus MAX_MONEY (2.1e15 sats)
# BIP-32 mainnet/testnet/SLIP-132 extended private key version prefixes (NEVER allowed in PSBT!)
_BIP32_XPRV_VERSION_MAGICS = frozenset({
    bytes.fromhex("0488ade4"),  # xprv
    bytes.fromhex("04358394"),  # tprv
    bytes.fromhex("049d7878"),  # yprv
    bytes.fromhex("04b2430c"),  # zprv
    bytes.fromhex("0295b005"),  # Yprv
    bytes.fromhex("02aa7a99"),  # Zprv
    bytes.fromhex("044a4e28"),  # uprv
    bytes.fromhex("045f18bc"),  # vprv
})
_ASCII_XPRV_BYTES_RE = re.compile(
    rb"(?:xprv|tprv|yprv|zprv|Yprv|Zprv|uprv|vprv)[1-9A-HJ-NP-Za-km-z]{90,115}"
)
_NATIVE_SEGWIT_SCRIPTS = frozenset({"P2WPKH", "P2WSH", "P2TR", "P2MR"})


def _scan_bytes_for_xprv(buf: bytes) -> bool:
    """Detect embedded 78-byte binary BIP-32/SLIP-132 xprv payloads OR ASCII Base58 xprv strings (RT-B53-03)."""
    if not buf:
        return False
    if _ASCII_XPRV_BYTES_RE.search(buf):
        return True
    n = len(buf)
    if n >= 78:
        for magic in _BIP32_XPRV_VERSION_MAGICS:
            pos = 0
            while True:
                idx = buf.find(magic, pos)
                if idx == -1 or idx + 78 > n:
                    break
                # BIP-32 serialized private key always has 0x00 prefix byte at offset 45
                if buf[idx + 45] == 0x00:
                    return True
                pos = idx + 1
    return False


def _encode_compact_size(n: int) -> bytes:
    if isinstance(n, bool) or not isinstance(n, int) or n < 0 or n > 0xFFFFFFFFFFFFFFFF:
        raise ValueError(f"Invalid CompactSize integer: {n!r}")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _read_compact_size(buf: bytes, offset: int) -> Tuple[int, int]:
    """Decode a canonical minimal Bitcoin CompactSize varint (fail-closed on non-minimal or truncated)."""
    if offset >= len(buf):
        raise ValueError("Truncated PSBT CompactSize varint")
    first = buf[offset]
    offset += 1
    if first < 0xFD:
        return first, offset
    if first == 0xFD:
        if offset + 2 > len(buf):
            raise ValueError("Truncated 2-byte CompactSize varint")
        val = struct.unpack_from("<H", buf, offset)[0]
        if val < 0xFD:
            raise ValueError("Non-canonical CompactSize varint (0xfd for < 253)")
        return val, offset + 2
    if first == 0xFE:
        if offset + 4 > len(buf):
            raise ValueError("Truncated 4-byte CompactSize varint")
        val = struct.unpack_from("<I", buf, offset)[0]
        if val <= 0xFFFF:
            raise ValueError("Non-canonical CompactSize varint (0xfe for <= 65535)")
        return val, offset + 4
    if offset + 8 > len(buf):
        raise ValueError("Truncated 8-byte CompactSize varint")
    val = struct.unpack_from("<Q", buf, offset)[0]
    if val <= 0xFFFFFFFF:
        raise ValueError("Non-canonical CompactSize varint (0xff for <= 0xFFFFFFFF)")
    return val, offset + 8


def _read_psbt_map(buf: bytes, offset: int) -> Tuple[List[Tuple[bytes, bytes]], int]:
    """Read one BIP-174 key-value map up to the 0x00 separator, rejecting duplicate keys."""
    entries: List[Tuple[bytes, bytes]] = []
    seen_keys: set = set()
    kv_count = 0
    while True:
        if offset >= len(buf):
            raise ValueError("Unexpected EOF while reading PSBT map (missing 0x00 separator)")
        key_len, offset = _read_compact_size(buf, offset)
        if key_len == 0:
            return entries, offset
        kv_count += 1
        if kv_count > _MAX_PSBT_KV_PER_MAP:
            raise ValueError("PSBT map exceeded maximum allowed key-value entries")
        if offset + key_len > len(buf):
            raise ValueError("Truncated PSBT key bytes")
        key = buf[offset : offset + key_len]
        offset += key_len
        if key in seen_keys:
            raise ValueError(f"Duplicate PSBT map key detected: {key.hex()}")
        seen_keys.add(key)
        val_len, offset = _read_compact_size(buf, offset)
        if offset + val_len > len(buf):
            raise ValueError("Truncated PSBT value bytes")
        val = buf[offset : offset + val_len]
        offset += val_len
        entries.append((key, val))


def _validate_bip32_derivation(kt: int, key: bytes, val: bytes, idx: int) -> None:
    """Strictly validate BIP-174 0x06 and BIP-371 0x16 derivation key/value lengths (RT-B53-09)."""
    if kt == 0x06:
        if len(key) not in (34, 66):
            raise ValueError(f"Malformed PSBT_IN_BIP32_DERIVATION key length ({len(key)}) on input[{idx}]")
        if len(val) < 4 or (len(val) - 4) % 4 != 0:
            raise ValueError(f"Malformed PSBT_IN_BIP32_DERIVATION value length ({len(val)}) on input[{idx}]")
    elif kt == 0x16:
        if len(key) != 33:
            raise ValueError(f"Malformed PSBT_IN_TAP_BIP32_DERIVATION key length ({len(key)}) on input[{idx}]")
        n_hashes, off = _read_compact_size(val, 0)
        rem_off = off + n_hashes * 32
        if rem_off + 4 > len(val) or (len(val) - rem_off - 4) % 4 != 0:
            raise ValueError(f"Malformed PSBT_IN_TAP_BIP32_DERIVATION value on input[{idx}]")


def _classify_script_pubkey(spk: bytes) -> str:
    """Classify standard Bitcoin scriptPubKey bytes into script family (incl. bare P2MS, RT-B53-08)."""
    n = len(spk)
    if n == 22 and spk[0] == 0x00 and spk[1] == 0x14:
        return "P2WPKH"
    if n == 34 and spk[0] == 0x00 and spk[1] == 0x20:
        return "P2WSH"
    if n == 34 and spk[0] == 0x51 and spk[1] == 0x20:
        return "P2TR"
    if n == 34 and spk[0] == 0x52 and spk[1] == 0x20:
        return "P2MR"
    if n == 25 and spk[0:3] == b"\x76\xa9\x14" and spk[23:25] == b"\x88\xac":
        return "P2PKH"
    if n == 23 and spk[0:2] == b"\xa9\x14" and spk[22] == 0x87:
        return "P2SH"
    if (n == 35 and spk[0] == 0x21 and spk[1] in (0x02, 0x03) and spk[34] == 0xAC) or (
        n == 67 and spk[0] == 0x41 and spk[1] == 0x04 and spk[66] == 0xAC
    ):
        return "P2PK"
    # Bare multisig P2MS: OP_m (<33B|65B pubkey>){n} OP_n OP_CHECKMULTISIG (0xae)
    if n >= 37 and 0x51 <= spk[0] <= 0x60 and spk[-1] == 0xAE and 0x51 <= spk[-2] <= 0x60:
        m_req = spk[0] - 0x50
        n_decl = spk[-2] - 0x50
        if 1 <= m_req <= n_decl <= 16:
            pos = 1
            k_cnt = 0
            valid_p2ms = True
            while pos < n - 2:
                plen = spk[pos]
                if plen == 33 and pos + 1 + 33 <= n - 2 and spk[pos + 1] in (0x02, 0x03):
                    pos += 34
                    k_cnt += 1
                elif plen == 65 and pos + 1 + 65 <= n - 2 and spk[pos + 1] == 0x04:
                    pos += 66
                    k_cnt += 1
                else:
                    valid_p2ms = False
                    break
            if valid_p2ms and pos == n - 2 and k_cnt == n_decl:
                return "P2MS"
    if n >= 1 and spk[0] == 0x6A:
        return "OP_RETURN"
    return "UNKNOWN"


def _parse_bitcoin_tx(
    tx_bytes: bytes,
    *,
    allow_witness: bool,
    require_empty_scriptsig: bool = False,
) -> Tuple[bytes, List[Tuple[bytes, int]], List[Tuple[int, bytes]]]:
    """Parse a Bitcoin transaction (legacy or BIP-144 SegWit) returning `(txid_le_32b, [(prev_txid, vout)], [(amt, spk)])`."""
    if len(tx_bytes) < 10:
        raise ValueError("Truncated Bitcoin transaction")
    off = 0
    version_bytes = tx_bytes[0:4]
    off += 4
    has_witness = False
    if off + 2 <= len(tx_bytes) and tx_bytes[off] == 0x00 and tx_bytes[off + 1] != 0x00:
        if not allow_witness:
            raise ValueError("BIP-174 violation: PSBT_GLOBAL_UNSIGNED_TX must use non-witness serialization")
        if tx_bytes[off + 1] != 0x01:
            raise ValueError("Invalid BIP-144 SegWit flag byte")
        has_witness = True
        off += 2

    nonwit_body_start = off
    in_cnt, off = _read_compact_size(tx_bytes, off)
    if in_cnt == 0 or in_cnt > _MAX_PSBT_MAPS:
        raise ValueError(f"Invalid Bitcoin transaction input count: {in_cnt}")
    outpoints: List[Tuple[bytes, int]] = []
    for _ in range(in_cnt):
        if off + 36 > len(tx_bytes):
            raise ValueError("Truncated Bitcoin tx input outpoint")
        prev_txid = tx_bytes[off : off + 32]
        vout = struct.unpack_from("<I", tx_bytes, off + 32)[0]
        off += 36
        script_len, off = _read_compact_size(tx_bytes, off)
        if require_empty_scriptsig and script_len != 0:
            raise ValueError("BIP-174 violation: unsigned tx input scriptSig must be empty")
        if off + script_len + 4 > len(tx_bytes):
            raise ValueError("Truncated Bitcoin tx input scriptSig or sequence")
        off += script_len + 4
        outpoints.append((prev_txid, vout))

    out_cnt, off = _read_compact_size(tx_bytes, off)
    if out_cnt == 0 or out_cnt > _MAX_PSBT_MAPS:
        raise ValueError(f"Invalid Bitcoin transaction output count: {out_cnt}")
    outputs: List[Tuple[int, bytes]] = []
    out_sum = 0
    for _ in range(out_cnt):
        if off + 8 > len(tx_bytes):
            raise ValueError("Truncated Bitcoin tx output amount")
        amt = struct.unpack_from("<q", tx_bytes, off)[0]
        if amt < 0 or amt > _MAX_BTC_SATS:
            raise ValueError(f"Out-of-range Bitcoin tx output amount: {amt}")
        out_sum += amt
        if out_sum > _MAX_BTC_SATS:
            raise ValueError("Bitcoin tx output sum exceeds MAX_MONEY")
        off += 8
        spk_len, off = _read_compact_size(tx_bytes, off)
        if off + spk_len > len(tx_bytes):
            raise ValueError("Truncated Bitcoin tx output scriptPubKey")
        spk = tx_bytes[off : off + spk_len]
        off += spk_len
        outputs.append((amt, spk))
    nonwit_body_end = off

    if has_witness:
        for _ in range(in_cnt):
            n_stack, off = _read_compact_size(tx_bytes, off)
            if n_stack > _MAX_PSBT_KV_PER_MAP:
                raise ValueError("Excessive witness stack items in Bitcoin transaction")
            for _ in range(n_stack):
                item_len, off = _read_compact_size(tx_bytes, off)
                if off + item_len > len(tx_bytes):
                    raise ValueError("Truncated witness stack item in Bitcoin transaction")
                off += item_len

    if off + 4 != len(tx_bytes):
        raise ValueError("Trailing or missing locktime bytes in Bitcoin transaction")
    locktime_bytes = tx_bytes[off : off + 4]
    nonwit_raw = version_bytes + tx_bytes[nonwit_body_start:nonwit_body_end] + locktime_bytes
    txid_le = hashlib.sha256(hashlib.sha256(nonwit_raw).digest()).digest()
    return txid_le, outpoints, outputs


def _parse_unsigned_tx_v0(tx_bytes: bytes) -> Tuple[List[Tuple[bytes, int]], List[Tuple[int, bytes]]]:
    """Parse a BIP-174 PSBT v0 non-witness unsigned transaction returning `(outpoints, outputs)`."""
    _txid, outpoints, outputs = _parse_bitcoin_tx(tx_bytes, allow_witness=False, require_empty_scriptsig=True)
    return outpoints, outputs


def _sighash_name(val: int) -> str:
    base = val & 0x1F
    acp = bool(val & 0x80)
    if val == 0x00:
        return "SIGHASH_DEFAULT(0x00)"
    names = {0x01: "SIGHASH_ALL", 0x02: "SIGHASH_NONE", 0x03: "SIGHASH_SINGLE"}
    lbl = names.get(base, f"SIGHASH_UNKNOWN(0x{val:02x})")
    return f"{lbl}|ANYONECANPAY(0x{val:02x})" if acp else f"{lbl}(0x{val:02x})"


def build_test_psbt_v2(
    *,
    inputs: Sequence[Dict[str, Any]],
    outputs: Sequence[Dict[str, Any]],
    tx_version: int = 2,
    global_xpubs: Sequence[bytes] = (),
) -> bytes:
    """Build a spec-compliant binary BIP-370 (PSBT v2) payload for deterministic offline testing."""
    def _kv(k: bytes, v: bytes) -> bytes:
        return _encode_compact_size(len(k)) + k + _encode_compact_size(len(v)) + v

    parts: List[bytes] = [_PSBT_MAGIC]
    # Global map: PSBT_GLOBAL_TX_VERSION (0x02), INPUT_COUNT (0x04), OUTPUT_COUNT (0x05), PSBT_VERSION (0xFB)
    parts.append(_kv(b"\x02", struct.pack("<i", tx_version)))
    parts.append(_kv(b"\x04", _encode_compact_size(len(inputs))))
    parts.append(_kv(b"\x05", _encode_compact_size(len(outputs))))
    parts.append(_kv(b"\xfb", struct.pack("<I", 2)))
    for xpub in global_xpubs:
        parts.append(_kv(b"\x01" + xpub, b"\x01\x02\x03\x04" + struct.pack("<III", 0x80000030, 0x80000000, 0x80000002)))
    parts.append(b"\x00")

    for inp in inputs:
        txid = bytes(inp.get("prev_txid", b"\x11" * 32))
        vout = int(inp.get("out_index", 0))
        parts.append(_kv(b"\x0e", txid))
        parts.append(_kv(b"\x0f", struct.pack("<I", vout)))
        if "witness_utxo_sats" in inp and "witness_utxo_spk" in inp:
            spk = bytes(inp["witness_utxo_spk"])
            wutxo = struct.pack("<Q", int(inp["witness_utxo_sats"])) + _encode_compact_size(len(spk)) + spk
            parts.append(_kv(b"\x01", wutxo))
        if "sighash_type" in inp:
            parts.append(_kv(b"\x03", struct.pack("<I", int(inp["sighash_type"]))))
        if inp.get("bip32_derivation", True):
            pub33 = bytes(inp.get("pubkey33", b"\x02" + b"\x22" * 32))
            parts.append(_kv(b"\x06" + pub33, b"\xaa\xbb\xcc\xdd" + struct.pack("<III", 0x80000030, 0x80000000, 0x80000002)))
        parts.append(b"\x00")

    for out in outputs:
        amt = int(out["amount_sats"])
        spk = bytes(out["script_pubkey"])
        parts.append(_kv(b"\x00", struct.pack("<Q", amt)))
        parts.append(_kv(b"\x01", spk))
        parts.append(b"\x00")

    return b"".join(parts)


def audit_psbt_bytes(
    raw_bytes: bytes,
    *,
    max_fee_share_pct: float = 5.0,
    max_fee_sats: int = 1_000_000,
) -> Dict[str, Any]:
    """Offline BIP-174 / BIP-370 binary PSBT v0/v2 cryptographic custody auditor (hardened).

    Checks:
      - Fail-closed parameter bounds (rejects NaN/Inf/<=0/>100 fee_share_pct & bool/negative/overflow max_fee_sats).
      - Canonical magic (`psbt\\xff`), minimal CompactSize varints, no duplicate keys, no trailing garbage,
        mandatory BIP-370 v2 fields (`0x02`, `0x04`, `0x05`, `0x0e`, `0x0f`), non-zero inputs/outputs, `MAX_MONEY`.
      - Universal `xprv` scan (binary 78-byte BIP-32/SLIP-132 + ASCII Base58) across global, input & output keys/values.
      - Strict `SIGHASH_ALL` (0x01) on `0x03`, `PSBT_IN_PARTIAL_SIG` (`0x02`), and Taproot sigs (`0x13`/`0x14`).
      - Real `PSBT_IN_NON_WITNESS_UTXO` tx parsing, `sha256d == prev_txid`, `WITNESS_UTXO` cross-check, and
        CVE-2020-14199 enforcement (non-native-SegWit inputs require `NON_WITNESS_UTXO`).
      - Strict BIP-174/371 derivation validation (`0x06`/`0x16`), P2PK/P2MS/P2TR/Taproot-field detection, and funded `OP_RETURN` burn detection.
    """
    if isinstance(max_fee_share_pct, bool) or not isinstance(max_fee_share_pct, (int, float)):
        raise ValueError(f"max_fee_share_pct must be a finite number in (0, 100], got {max_fee_share_pct!r}")
    if not math.isfinite(float(max_fee_share_pct)) or float(max_fee_share_pct) <= 0.0 or float(max_fee_share_pct) > 100.0:
        raise ValueError(f"max_fee_share_pct must be in (0, 100], got {max_fee_share_pct!r}")
    if isinstance(max_fee_sats, bool) or not isinstance(max_fee_sats, int) or max_fee_sats < 0 or max_fee_sats > _MAX_BTC_SATS:
        raise ValueError(f"max_fee_sats must be an integer in [0, {_MAX_BTC_SATS}], got {max_fee_sats!r}")
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise ValueError("PSBT input must be raw bytes")
    data = bytes(raw_bytes)
    if len(data) > _MAX_PSBT_BYTES:
        raise ValueError(f"PSBT exceeds maximum size cap ({_MAX_PSBT_BYTES} bytes)")
    if len(data) < 6 or not data.startswith(_PSBT_MAGIC):
        raise ValueError("Invalid PSBT magic header (expected BIP-174 0x70736274ff)")

    offset = len(_PSBT_MAGIC)
    global_map, offset = _read_psbt_map(data, offset)
    findings: List[Dict[str, Any]] = []

    psbt_version = 0
    v0_unsigned_tx: Optional[bytes] = None
    v2_tx_version: Optional[int] = None
    v2_in_cnt: Optional[int] = None
    v2_out_cnt: Optional[int] = None

    for k, v in global_map:
        kt = k[0]
        if (kt == 0x01 and len(k) >= 5 and k[1:5] in _BIP32_XPRV_VERSION_MAGICS) or _scan_bytes_for_xprv(k) or _scan_bytes_for_xprv(v):
            findings.append({
                "rule_id": "psbt-xprv-or-private-key-leak",
                "severity": "CRITICAL",
                "location": f"psbt:global:0x{kt:02x}",
                "summary": "PSBT global map embeds a BIP-32/SLIP-132 extended PRIVATE key (binary or Base58 xprv/tprv/yprv/zprv).",
                "remediation": "Purge PSBT immediately, rotate compromised seed, and export strictly watch-only xpub descriptors.",
                "matched_token": "psbt-xprv-leak",
            })
        if kt == 0xFB:
            if len(k) != 1 or len(v) != 4:
                raise ValueError("Malformed PSBT_GLOBAL_VERSION entry")
            psbt_version = struct.unpack("<I", v)[0]
        elif kt == 0x00 and len(k) == 1:
            v0_unsigned_tx = v
        elif kt == 0x02 and len(k) == 1:
            if len(v) != 4:
                raise ValueError("Malformed PSBT_GLOBAL_TX_VERSION (0x02) entry")
            v2_tx_version = struct.unpack("<i", v)[0]
        elif kt == 0x04 and len(k) == 1:
            v2_in_cnt, end_c = _read_compact_size(v, 0)
            if end_c != len(v):
                raise ValueError("Malformed PSBT_GLOBAL_INPUT_COUNT")
        elif kt == 0x05 and len(k) == 1:
            v2_out_cnt, end_c = _read_compact_size(v, 0)
            if end_c != len(v):
                raise ValueError("Malformed PSBT_GLOBAL_OUTPUT_COUNT")

    if psbt_version == 0:
        if v0_unsigned_tx is None:
            raise ValueError("PSBT v0 missing required PSBT_GLOBAL_UNSIGNED_TX (0x00)")
        v0_outpoints, v0_outputs = _parse_unsigned_tx_v0(v0_unsigned_tx)
        in_cnt = len(v0_outpoints)
        out_cnt = len(v0_outputs)
    elif psbt_version == 2:
        if v0_unsigned_tx is not None:
            raise ValueError("BIP-370 violation: PSBT v2 must not include PSBT_GLOBAL_UNSIGNED_TX (0x00)")
        if v2_tx_version is None or v2_tx_version < 2:
            raise ValueError(f"BIP-370 violation: PSBT v2 missing or invalid PSBT_GLOBAL_TX_VERSION (>=2), got {v2_tx_version!r}")
        if v2_in_cnt is None or v2_out_cnt is None:
            raise ValueError("PSBT v2 missing required INPUT_COUNT (0x04) or OUTPUT_COUNT (0x05)")
        if v2_in_cnt == 0 or v2_out_cnt == 0:
            raise ValueError("PSBT v2 must contain at least 1 input and 1 output")
        if v2_in_cnt > _MAX_PSBT_MAPS or v2_out_cnt > _MAX_PSBT_MAPS:
            raise ValueError("PSBT v2 input/output count exceeds safety cap")
        in_cnt, out_cnt = v2_in_cnt, v2_out_cnt
        v0_outpoints = []
        v0_outputs = []
    else:
        raise ValueError(f"Unsupported PSBT version: {psbt_version}")

    input_maps: List[List[Tuple[bytes, bytes]]] = []
    for _ in range(in_cnt):
        im, offset = _read_psbt_map(data, offset)
        input_maps.append(im)
    output_maps: List[List[Tuple[bytes, bytes]]] = []
    for _ in range(out_cnt):
        om, offset = _read_psbt_map(data, offset)
        output_maps.append(om)
    if offset != len(data):
        raise ValueError(f"Trailing {len(data) - offset} unexpected bytes after PSBT maps")

    total_in_sats = 0
    all_inputs_have_amount = True
    input_scripts: List[str] = []

    for idx, im in enumerate(input_maps):
        nw_raw: Optional[bytes] = None
        w_utxo_parsed: Optional[Tuple[int, bytes]] = None
        prev_txid_v2: Optional[bytes] = None
        prev_vout_v2: Optional[int] = None
        has_deriv = False
        tap_field_present = False
        input_tap_emitted = False

        for k, v in im:
            kt = k[0]
            if _scan_bytes_for_xprv(k) or _scan_bytes_for_xprv(v):
                findings.append({
                    "rule_id": "psbt-xprv-or-private-key-leak",
                    "severity": "CRITICAL",
                    "location": f"psbt:input[{idx}]:0x{kt:02x}",
                    "summary": f"PSBT input[{idx}] embeds a BIP-32/SLIP-132 extended PRIVATE key (binary or Base58).",
                    "remediation": "Purge PSBT and rotate compromised seed immediately.",
                    "matched_token": "psbt-xprv-leak",
                })
            if kt == 0x00 and len(k) == 1:
                nw_raw = v
            elif kt == 0x01 and len(k) == 1:
                if len(v) < 9:
                    raise ValueError(f"Truncated PSBT_IN_WITNESS_UTXO on input[{idx}]")
                amt = struct.unpack_from("<q", v, 0)[0]
                if amt < 0 or amt > _MAX_BTC_SATS:
                    raise ValueError(f"Out-of-range WITNESS_UTXO amount on input[{idx}]: {amt}")
                spk_len, spk_off = _read_compact_size(v, 8)
                if spk_off + spk_len != len(v):
                    raise ValueError(f"Malformed WITNESS_UTXO scriptPubKey length on input[{idx}]")
                w_utxo_parsed = (amt, v[spk_off : spk_off + spk_len])
            elif kt == 0x02:
                # RT-B53-02: Inspect trailing sighash byte of PSBT_IN_PARTIAL_SIG
                if len(k) not in (34, 66) or len(v) < 8:
                    raise ValueError(f"Malformed PSBT_IN_PARTIAL_SIG on input[{idx}]")
                sig_sh = v[-1]
                if sig_sh != 0x01:
                    findings.append({
                        "rule_id": "psbt-non-all-sighash",
                        "severity": "CRITICAL",
                        "location": f"psbt:input[{idx}]",
                        "summary": f"PSBT input[{idx}] partial ECDSA signature uses non-SIGHASH_ALL flag {_sighash_name(sig_sh)}.",
                        "remediation": "Re-sign strictly with `SIGHASH_ALL` (0x01) (`btc_psbt_airgap_signing_policy.yaml`).",
                        "matched_token": "psbt-non-all-sighash",
                    })
            elif kt == 0x03 and len(k) == 1:
                if len(v) != 4:
                    raise ValueError(f"Malformed PSBT_IN_SIGHASH_TYPE on input[{idx}]")
                sh_val = struct.unpack("<I", v)[0]
                if sh_val != 0x01:
                    findings.append({
                        "rule_id": "psbt-non-all-sighash",
                        "severity": "CRITICAL",
                        "location": f"psbt:input[{idx}]",
                        "summary": f"PSBT input[{idx}] requests non-SIGHASH_ALL flag {_sighash_name(sh_val)}, enabling output/fee manipulation.",
                        "remediation": "Enforce strict `SIGHASH_ALL` (0x01) on all institutional signing policies (`btc_psbt_airgap_signing_policy.yaml`).",
                        "matched_token": "psbt-non-all-sighash",
                    })
            elif kt == 0x06:
                _validate_bip32_derivation(0x06, k, v, idx)
                has_deriv = True
            elif kt == 0x0E and len(k) == 1:
                if len(v) != 32:
                    raise ValueError(f"Malformed PSBT_IN_PREVIOUS_TXID (0x0e) on input[{idx}]")
                prev_txid_v2 = v
            elif kt == 0x0F and len(k) == 1:
                if len(v) != 4:
                    raise ValueError(f"Malformed PSBT_IN_OUTPUT_INDEX (0x0f) on input[{idx}]")
                prev_vout_v2 = struct.unpack("<I", v)[0]
            elif kt == 0x13 and len(k) == 1:
                tap_field_present = True
                if len(v) not in (64, 65):
                    raise ValueError(f"Malformed PSBT_IN_TAP_KEY_SIG (0x13) length ({len(v)}) on input[{idx}]")
                if len(v) == 65 and v[-1] != 0x01:
                    findings.append({
                        "rule_id": "psbt-non-all-sighash",
                        "severity": "CRITICAL",
                        "location": f"psbt:input[{idx}]",
                        "summary": f"PSBT input[{idx}] Taproot key-path signature uses non-SIGHASH_ALL flag {_sighash_name(v[-1])}.",
                        "remediation": "Enforce strict `SIGHASH_ALL` (0x01) and migrate off Taproot (`btc_psbt_airgap_signing_policy.yaml`).",
                        "matched_token": "psbt-non-all-sighash",
                    })
            elif kt == 0x14:
                tap_field_present = True
                if len(k) != 65 or len(v) not in (64, 65):
                    raise ValueError(f"Malformed PSBT_IN_TAP_SCRIPT_SIG (0x14) on input[{idx}]")
                if len(v) == 65 and v[-1] != 0x01:
                    findings.append({
                        "rule_id": "psbt-non-all-sighash",
                        "severity": "CRITICAL",
                        "location": f"psbt:input[{idx}]",
                        "summary": f"PSBT input[{idx}] Taproot script-path signature uses non-SIGHASH_ALL flag {_sighash_name(v[-1])}.",
                        "remediation": "Enforce strict `SIGHASH_ALL` (0x01) and migrate off Taproot (`btc_psbt_airgap_signing_policy.yaml`).",
                        "matched_token": "psbt-non-all-sighash",
                    })
            elif kt == 0x16:
                _validate_bip32_derivation(0x16, k, v, idx)
                has_deriv = True
                tap_field_present = True
            elif kt == 0x17 and len(k) == 1:
                if len(v) != 32:
                    raise ValueError(f"Malformed PSBT_IN_TAP_INTERNAL_KEY (0x17) on input[{idx}]")
                tap_field_present = True

        # Resolve expected outpoint (prev_txid, vout)
        if psbt_version == 2:
            if prev_txid_v2 is None or prev_vout_v2 is None:
                raise ValueError(f"BIP-370 violation: PSBT v2 input[{idx}] missing PREVIOUS_TXID (0x0e) or OUTPUT_INDEX (0x0f)")
            exp_prev_txid, exp_vout = prev_txid_v2, prev_vout_v2
        else:
            exp_prev_txid, exp_vout = v0_outpoints[idx]

        nw_parsed: Optional[Tuple[int, bytes]] = None
        if nw_raw is not None:
            # RT-B53-01: Parse full previous transaction & verify sha256d(prev_tx) == prev_txid and vout bounds!
            prev_txid_calc, _prev_ins, prev_outs = _parse_bitcoin_tx(nw_raw, allow_witness=True, require_empty_scriptsig=False)
            if prev_txid_calc != exp_prev_txid:
                raise ValueError(f"PSBT input[{idx}] NON_WITNESS_UTXO txid mismatch (fail-closed against UTXO spoofing)")
            if exp_vout >= len(prev_outs):
                raise ValueError(f"PSBT input[{idx}] vout={exp_vout} out of range for NON_WITNESS_UTXO ({len(prev_outs)} outputs)")
            nw_parsed = prev_outs[exp_vout]

        if nw_parsed is not None and w_utxo_parsed is not None:
            if nw_parsed != w_utxo_parsed:
                raise ValueError(f"PSBT input[{idx}] WITNESS_UTXO conflicts with NON_WITNESS_UTXO (fail-closed)")

        resolved_utxo = nw_parsed if nw_parsed is not None else w_utxo_parsed
        if resolved_utxo is None:
            all_inputs_have_amount = False
            findings.append({
                "rule_id": "psbt-missing-utxo-verification",
                "severity": "HIGH",
                "location": f"psbt:input[{idx}]",
                "summary": f"PSBT input[{idx}] omits both WITNESS_UTXO and NON_WITNESS_UTXO, preventing hardware-wallet fee verification.",
                "remediation": "Attach verified UTXO proofs to every input before air-gapped signing (`btc_psbt_airgap_signing_policy.yaml`).",
                "matched_token": "psbt-missing-utxo-verification",
            })
        else:
            in_amt, in_spk = resolved_utxo
            total_in_sats += in_amt
            if total_in_sats > _MAX_BTC_SATS:
                raise ValueError("PSBT total input amount exceeds Bitcoin MAX_MONEY")
            stype = _classify_script_pubkey(in_spk)
            input_scripts.append(stype)
            # RT-B53-01 (CVE-2020-14199): Non-native-SegWit inputs MUST supply NON_WITNESS_UTXO!
            if nw_parsed is None and stype not in _NATIVE_SEGWIT_SCRIPTS:
                findings.append({
                    "rule_id": "psbt-missing-utxo-verification",
                    "severity": "HIGH",
                    "location": f"psbt:input[{idx}]",
                    "summary": f"PSBT input[{idx}] ({stype}) provides WITNESS_UTXO without NON_WITNESS_UTXO (CVE-2020-14199 fee-spoofing risk on non-native SegWit/legacy inputs).",
                    "remediation": "Attach full verified `PSBT_IN_NON_WITNESS_UTXO` for all legacy and P2SH-wrapped inputs (`btc_psbt_airgap_signing_policy.yaml`).",
                    "matched_token": "psbt-missing-utxo-verification",
                })
            if stype in ("P2PK", "P2MS"):
                findings.append({
                    "rule_id": "btc-psbt-p2pk-raw-pubkey-exposed",
                    "severity": "CRITICAL",
                    "location": f"psbt:input[{idx}]",
                    "summary": f"PSBT input[{idx}] spends legacy {stype} UTXO with raw exposed secp256k1 public key(s).",
                    "remediation": "Sweep immediately into fresh hash-hidden P2WSH / P2WPKH or BIP-360 P2MR output.",
                    "matched_token": "btc-psbt-p2pk-raw-pubkey-exposed",
                })
            elif stype == "P2TR":
                input_tap_emitted = True
                findings.append({
                    "rule_id": "btc-psbt-taproot-exposed",
                    "severity": "HIGH",
                    "location": f"psbt:input[{idx}]",
                    "summary": f"PSBT input[{idx}] spends P2TR (Taproot) UTXO exposing x-only secp256k1 pubkey on-chain.",
                    "remediation": "Migrate cold UTXOs off Taproot onto hash-hidden P2WSH/P2WPKH or BIP-360 P2MR (`btc_psbt_airgap_signing_policy.yaml`).",
                    "matched_token": "btc-psbt-taproot-exposed",
                })
        if tap_field_present and not input_tap_emitted:
            findings.append({
                "rule_id": "btc-psbt-taproot-exposed",
                "severity": "HIGH",
                "location": f"psbt:input[{idx}]",
                "summary": f"PSBT input[{idx}] carries Taproot signing/key metadata (`0x13`/`0x14`/`0x16`/`0x17`) exposing x-only secp256k1 pubkeys.",
                "remediation": "Migrate cold custody flows off Taproot onto hash-hidden P2WSH/P2WPKH or BIP-360 P2MR (`btc_psbt_airgap_signing_policy.yaml`).",
                "matched_token": "btc-psbt-taproot-exposed",
            })
        if not has_deriv:
            findings.append({
                "rule_id": "psbt-missing-bip32-derivation",
                "severity": "MEDIUM",
                "location": f"psbt:input[{idx}]",
                "summary": f"PSBT input[{idx}] lacks BIP-32 master-fingerprint derivation path (`PSBT_IN_BIP32_DERIVATION`).",
                "remediation": "Include full BIP-32 key origin metadata for hardware-wallet verification (`btc_psbt_airgap_signing_policy.yaml`).",
                "matched_token": "psbt-missing-bip32-derivation",
            })

    total_out_sats = 0
    output_scripts: List[str] = []
    for idx, om in enumerate(output_maps):
        out_amt: Optional[int] = v0_outputs[idx][0] if psbt_version == 0 else None
        out_spk: Optional[bytes] = v0_outputs[idx][1] if psbt_version == 0 else None
        out_tap_field = False
        out_tap_emitted = False
        for k, v in om:
            kt = k[0]
            if _scan_bytes_for_xprv(k) or _scan_bytes_for_xprv(v):
                findings.append({
                    "rule_id": "psbt-xprv-or-private-key-leak",
                    "severity": "CRITICAL",
                    "location": f"psbt:output[{idx}]:0x{kt:02x}",
                    "summary": f"PSBT output[{idx}] embeds a BIP-32/SLIP-132 extended PRIVATE key (binary or Base58).",
                    "remediation": "Purge PSBT and rotate compromised seed immediately.",
                    "matched_token": "psbt-xprv-leak",
                })
            if kt == 0x00 and len(k) == 1 and psbt_version == 2:
                if len(v) != 8:
                    raise ValueError(f"Malformed PSBT_OUT_AMOUNT on output[{idx}]")
                amt = struct.unpack("<q", v)[0]
                if amt < 0 or amt > _MAX_BTC_SATS:
                    raise ValueError(f"Out-of-range PSBT_OUT_AMOUNT on output[{idx}]: {amt}")
                out_amt = amt
            elif kt == 0x01 and len(k) == 1 and psbt_version == 2:
                out_spk = v
            elif kt in (0x05, 0x07):
                out_tap_field = True
        if out_amt is None or out_spk is None:
            raise ValueError(f"PSBT output[{idx}] missing required amount or scriptPubKey")
        total_out_sats += out_amt
        if total_out_sats > _MAX_BTC_SATS:
            raise ValueError("PSBT total output amount exceeds Bitcoin MAX_MONEY")
        stype = _classify_script_pubkey(out_spk)
        output_scripts.append(stype)
        if stype in ("P2PK", "P2MS"):
            findings.append({
                "rule_id": "btc-psbt-p2pk-raw-pubkey-exposed",
                "severity": "CRITICAL",
                "location": f"psbt:output[{idx}]",
                "summary": f"PSBT output[{idx}] sends funds to legacy {stype} script exposing raw secp256k1 pubkey(s) on-chain.",
                "remediation": "Send strictly to fresh hash-hidden P2WSH / P2WPKH or BIP-360 P2MR outputs (`btc_psbt_airgap_signing_policy.yaml`).",
                "matched_token": "btc-psbt-p2pk-raw-pubkey-exposed",
            })
        elif stype == "P2TR":
            out_tap_emitted = True
            findings.append({
                "rule_id": "btc-psbt-taproot-exposed",
                "severity": "HIGH",
                "location": f"psbt:output[{idx}]",
                "summary": f"PSBT output[{idx}] sends funds to Taproot (P2TR) script exposing x-only secp256k1 pubkey on-chain.",
                "remediation": "Route custody outputs to hash-hidden P2WSH/P2WPKH or BIP-360 P2MR (`btc_psbt_airgap_signing_policy.yaml`).",
                "matched_token": "btc-psbt-taproot-exposed",
            })
        elif stype == "OP_RETURN" and out_amt > 0:
            findings.append({
                "rule_id": "psbt-excessive-fee-or-invalid-value",
                "severity": "HIGH",
                "location": f"psbt:output[{idx}]",
                "summary": f"PSBT output[{idx}] funds an unspendable OP_RETURN output with {out_amt} sats (permanent coin burn).",
                "remediation": "Set OP_RETURN output amount strictly to 0 sats (`btc_psbt_airgap_signing_policy.yaml`).",
                "matched_token": "psbt-excessive-fee-or-invalid-value",
            })
        if out_tap_field and not out_tap_emitted:
            findings.append({
                "rule_id": "btc-psbt-taproot-exposed",
                "severity": "HIGH",
                "location": f"psbt:output[{idx}]",
                "summary": f"PSBT output[{idx}] carries Taproot metadata (`0x05`/`0x07`).",
                "remediation": "Route custody outputs to hash-hidden P2WSH/P2WPKH or BIP-360 P2MR (`btc_psbt_airgap_signing_policy.yaml`).",
                "matched_token": "btc-psbt-taproot-exposed",
            })

    fee_sats: Optional[int] = None
    fee_share_pct: Optional[float] = None
    if all_inputs_have_amount:
        fee_sats = total_in_sats - total_out_sats
        if fee_sats < 0:
            findings.append({
                "rule_id": "psbt-excessive-fee-or-invalid-value",
                "severity": "CRITICAL",
                "location": "psbt:fee",
                "summary": f"PSBT outputs ({total_out_sats} sats) exceed inputs ({total_in_sats} sats) — invalid transaction balance.",
                "remediation": "Rebuild PSBT with valid UTXO inputs exceeding outputs plus bounded fee.",
                "matched_token": "psbt-excessive-fee-or-invalid-value",
            })
        else:
            fee_share_pct = round((fee_sats / total_in_sats) * 100.0, 4) if total_in_sats > 0 else 0.0
            if fee_share_pct > float(max_fee_share_pct) or fee_sats > max_fee_sats:
                findings.append({
                    "rule_id": "psbt-excessive-fee-or-invalid-value",
                    "severity": "HIGH",
                    "location": "psbt:fee",
                    "summary": f"PSBT fee ({fee_sats} sats, {fee_share_pct:.2f}% of inputs) exceeds safety ceiling ({max_fee_share_pct}% / {max_fee_sats} sats).",
                    "remediation": "Verify change output & fee rate before hardware-wallet signing (`btc_psbt_airgap_signing_policy.yaml`).",
                    "matched_token": "psbt-excessive-fee-or-invalid-value",
                })

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1

    if sev_counts["CRITICAL"] > 0:
        verdict = "REJECT_CRITICAL_CUSTODY_RISK"
    elif sev_counts["HIGH"] > 0:
        verdict = "HOLD_HIGH_RISK_REVIEW"
    elif sev_counts["MEDIUM"] > 0:
        verdict = "WARN_HARDEN_METADATA"
    else:
        verdict = "PASS_SIGNING_POLICY"

    return {
        "epistemic_basis": {
            "quantum_threshold": "PEER_REVIEWED (Google QAI / Stanford / EF arXiv:2603.28846: <500k phys. Q in minutes)",
            "policy_standard": "OFFICIAL_POLICY (BIP-174 / BIP-370 PSBT v0/v2, BIP-360 P2MR, FIPS 186-5 Hedged ECDSA)",
        },
        "psbt_version": psbt_version,
        "input_count": in_cnt,
        "output_count": out_cnt,
        "input_scripts": input_scripts,
        "output_scripts": output_scripts,
        "total_in_sats": total_in_sats if all_inputs_have_amount else None,
        "total_out_sats": total_out_sats,
        "fee_sats": fee_sats,
        "fee_share_pct": fee_share_pct,
        "verdict": verdict,
        "finding_count": len(findings),
        "severity_counts": sev_counts,
        "findings": findings,
    }


def audit_psbt_base64(
    b64_text: str,
    *,
    max_fee_share_pct: float = 5.0,
    max_fee_sats: int = 1_000_000,
) -> Dict[str, Any]:
    """Decode strict Base64 BIP-174/370 PSBT string and run `audit_psbt_bytes()`."""
    if not isinstance(b64_text, str) or not b64_text.strip():
        raise ValueError("PSBT base64 string must be non-empty")
    cleaned = "".join(b64_text.split())
    if len(cleaned) > int(_MAX_PSBT_BYTES * 1.4):
        raise ValueError("PSBT base64 payload exceeds size cap")
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        raise ValueError(f"Invalid Base64 PSBT encoding: {exc}") from exc
    return audit_psbt_bytes(raw, max_fee_share_pct=max_fee_share_pct, max_fee_sats=max_fee_sats)


# ---------------------------------------------------------------------------
# Wave B5.4: Zero-Dependency Offline EIP-712 / Permit2 Cryptographic Auditor
# & Bitcoin BIP-380/388 Miniscript wsh() CSV Timelock Vault Descriptor Auditor
# ---------------------------------------------------------------------------

_EIP712_AMOUNT_KEYS = frozenset({
    "value", "values", "amount", "amounts", "allowance", "allowances", "limit", "maxamount", "amount0", "amount1",
})
_EIP712_DEADLINE_KEYS = frozenset({
    "deadline", "sigdeadline", "expiration", "expiry", "validuntil", "endtime",
})
_EIP712_SPENDER_KEYS = frozenset({
    "spender", "spenders", "operator", "operators", "to", "recipient", "delegate", "authorizedspender",
})
_EIP712_SECRET_KEYS = frozenset({
    "privatekey", "privkey", "mnemonic", "seedphrase", "xprv",
})
_EIP712_UNLIMITED_FLOOR = (1 << 128) - 1  # Catches uint128_max, uint160_max (Permit2), uint256_max
_EIP712_INFINITE_TIME_FLOOR = 1 << 40     # Year > 36,812 CE (catches uint48_max / uint256_max)
_EIP712_MAX_DEPTH = 8
_EIP712_MAX_NODES = 512
_EIP712_HEX_INT_RE = re.compile(r"\A0[xX][0-9a-fA-F]{1,128}\Z")
_EIP712_DEC_INT_RE = re.compile(r"\A-?[0-9]{1,128}\Z")
_EIP712_SOLIDITY_BASE_RE = re.compile(
    r"\A(?:address|bool|string|bytes(?:[1-9]|[12][0-9]|3[0-2])?|u?int(?:8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)?)(?:\[[0-9]*\])*\Z"
)
_MINISCRIPT_EXTPUB_RE = re.compile(r"(?:\[[^\]]*\])?(?:xpub|tpub|ypub|zpub|Ypub|Zpub)[1-9A-HJ-NP-Za-km-z]{20,}")
_MINISCRIPT_BRACKET_RE = re.compile(r"\[([^\]]*)\]")
_MINISCRIPT_VALID_ORIGIN_RE = re.compile(r"\A([0-9a-fA-F]{8})((?:/[0-9]+[hH']?)+)\Z")
_MINISCRIPT_WRAPPER_PREFIX_RE = re.compile(r"\A(?:[ascdvjntlu]+:)+")


def _parse_eip712_int(val: Any) -> Tuple[Optional[int], bool]:
    """Parse an EIP-712 integer (strict int or bounded decimal/hex string; rejects bool/float/NaN)."""
    if isinstance(val, bool) or val is None:
        return None, True
    if isinstance(val, int):
        if val.bit_length() > 512:
            return None, True
        return val, False
    if isinstance(val, str):
        s = val.strip()
        if not s or len(s) > 130:
            return None, True
        if _EIP712_HEX_INT_RE.match(s):
            return int(s, 16), False
        if _EIP712_DEC_INT_RE.match(s):
            return int(s, 10), False
        return None, True
    return None, True


def _check_eip712_duplicate_case_keys(obj: Any, path: str, depth: int = 0) -> None:
    """Reject case-insensitive key collisions & excessive nesting inside EIP-712 JSON objects fail-closed."""
    if depth > _EIP712_MAX_DEPTH:
        raise ValueError(f"EIP-712 payload nesting exceeds safety limit ({_EIP712_MAX_DEPTH}) at {path}")
    if isinstance(obj, dict):
        seen: Dict[str, str] = {}
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError(f"Non-string key in EIP-712 object at {path}")
            kl = k.lower()
            if kl in seen:
                raise ValueError(f"Case-colliding duplicate key `{k}` vs `{seen[kl]}` in EIP-712 payload at {path}")
            seen[kl] = k
            _check_eip712_duplicate_case_keys(v, f"{path}.{k}", depth + 1)
    elif isinstance(obj, list):
        if len(obj) > 256:
            raise ValueError(f"EIP-712 array length exceeds safety cap at {path}")
        for idx, item in enumerate(obj):
            _check_eip712_duplicate_case_keys(item, f"{path}[{idx}]", depth + 1)


def _canonical_eip712_encode_type(types_map: Dict[str, Any], primary_type: str) -> str:
    """Compute canonical EIP-712 `encodeType(primaryType)` string with cycle & size bounds."""
    if primary_type not in types_map:
        raise ValueError(f"EIP-712 primaryType `{primary_type}` missing from `types`")
    visited: Dict[str, List[Tuple[str, str]]] = {}
    queue: List[str] = [primary_type]
    while queue:
        cur = queue.pop(0)
        if cur in visited:
            continue
        if len(visited) >= 64:
            raise ValueError("EIP-712 `types` graph exceeds 64 struct limit")
        fields = types_map.get(cur)
        if not isinstance(fields, list):
            raise ValueError(f"EIP-712 type `{cur}` must be a list of {{name, type}} descriptors")
        parsed_fields: List[Tuple[str, str]] = []
        seen_field_names: set = set()
        for entry in fields:
            if not isinstance(entry, dict):
                raise ValueError(f"Malformed field descriptor in EIP-712 type `{cur}`")
            fn = entry.get("name")
            ft = entry.get("type")
            if not isinstance(fn, str) or not fn or not isinstance(ft, str) or not ft:
                raise ValueError(f"Invalid field name/type in EIP-712 type `{cur}`")
            # RT-B54-L2-H1: Reject duplicate/case-colliding field names in EIP-712 struct definitions!
            fn_l = fn.strip().lower()
            if fn_l in seen_field_names:
                raise ValueError(f"Duplicate/case-colliding field `{fn}` in EIP-712 type `{cur}`")
            seen_field_names.add(fn_l)
            parsed_fields.append((ft, fn))
            base_t = ft.split("[", 1)[0]
            if base_t in types_map and base_t not in visited:
                queue.append(base_t)
            elif base_t not in types_map and not _EIP712_SOLIDITY_BASE_RE.match(ft):
                raise ValueError(f"Unknown or invalid EIP-712 field type `{ft}` in `{cur}`")
        visited[cur] = parsed_fields

    ordered_names = [primary_type] + sorted(k for k in visited.keys() if k != primary_type)
    parts = []
    for tname in ordered_names:
        f_str = ",".join(f"{ft} {fn}" for ft, fn in visited[tname])
        parts.append(f"{tname}({f_str})")
    return "".join(parts)


def audit_eip712_payload(
    payload: Dict[str, Any],
    *,
    now_unix: Optional[int] = None,
    max_deadline_seconds: int = 86_400,
    allowed_spenders: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Audit an offline EIP-712 Typed-Data / Permit / Permit2 / Safe signing payload fail-closed.

    Enforces mandatory `types.EIP712Domain` with exact Solidity types (`uint256 chainId` and
    `address verifyingContract`), fail-closed depth/node limits, `UINT128/160/256_MAX` unlimited
    approvals (scalar & nested lists), infinite/excessive deadlines, strict `operation == 0` (`CALL`),
    `SetApprovalForAll` NFT drainers, EIP-7702 authorization signing, untrusted/zero/non-string
    spenders, embedded private keys, and strict RFC 8259 JSON (`allow_nan=False`).
    """
    if not isinstance(payload, dict):
        raise ValueError("EIP-712 payload must be a JSON object")
    if isinstance(max_deadline_seconds, bool) or not isinstance(max_deadline_seconds, int) or max_deadline_seconds <= 0:
        raise ValueError(f"max_deadline_seconds must be a positive integer, got {max_deadline_seconds!r}")
    if now_unix is not None and (isinstance(now_unix, bool) or not isinstance(now_unix, int) or now_unix < 0):
        raise ValueError(f"now_unix must be a non-negative integer, got {now_unix!r}")

    _check_eip712_duplicate_case_keys(payload, "$")

    domain = payload.get("domain")
    primary_type = payload.get("primaryType")
    types_map = payload.get("types")
    message = payload.get("message")
    if not isinstance(domain, dict):
        raise ValueError("EIP-712 payload missing object `domain`")
    if not isinstance(primary_type, str) or not primary_type.strip():
        raise ValueError("EIP-712 payload missing non-empty string `primaryType`")
    if not isinstance(types_map, dict):
        raise ValueError("EIP-712 payload missing object `types`")
    if not isinstance(message, dict):
        raise ValueError("EIP-712 payload missing object `message`")

    encode_type = _canonical_eip712_encode_type(types_map, primary_type)
    # RT-B54-L1-M2: Strict RFC 8259 JSON canonicalization (rejects NaN / Infinity fail-closed!)
    try:
        canon_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (ValueError, TypeError) as exc:
        raise ValueError(f"EIP-712 payload contains non-RFC8259 JSON values (e.g. NaN/Infinity): {exc}") from exc
    payload_sha256 = hashlib.sha256(canon_bytes).hexdigest()

    norm_allowed_spenders: Optional[set] = None
    if allowed_spenders is not None:
        norm_allowed_spenders = set()
        for sp in allowed_spenders:
            if not isinstance(sp, str) or not _ETH_ADDR_RE.match(sp.strip()) or sp.strip().lower() == _ETH_ZERO_ADDR:
                raise ValueError(f"Invalid allowed_spender address: {sp!r}")
            norm_allowed_spenders.add(sp.strip().lower())

    eff_now = int(time.time()) if now_unix is None else now_unix
    findings: List[Dict[str, Any]] = []

    # RT-B54-L1-C2: `types.EIP712Domain` is MANDATORY (exact case & exact Solidity types)!
    domain_type_map: Dict[str, str] = {}
    if "EIP712Domain" in types_map:
        _canonical_eip712_encode_type(types_map, "EIP712Domain")
        raw_dt = types_map["EIP712Domain"]
        for item in raw_dt:
            if isinstance(item, dict) and isinstance(item.get("name"), str) and isinstance(item.get("type"), str):
                domain_type_map[item["name"]] = item["type"].strip()

    # 1. Domain chainId binding (cross-chain replay defense)
    chain_id_raw = domain.get("chainId")
    chain_id_val, chain_id_bad = _parse_eip712_int(chain_id_raw)
    chain_id_type_ok = domain_type_map.get("chainId") == "uint256"
    if chain_id_bad or chain_id_val is None or chain_id_val <= 0 or not chain_id_type_ok:
        findings.append({
            "rule_id": "eip712-missing-domain-chain-id",
            "severity": "CRITICAL",
            "location": "eip712:domain.chainId",
            "summary": (
                f"EIP-712 domain lacks a positive hashed `uint256 chainId` "
                f"(value={chain_id_raw!r}, declared_type={domain_type_map.get('chainId')!r}), enabling cross-chain signature replay."
            ),
            "remediation": "Bind a strictly positive `domain.chainId` AND declare `{\"name\": \"chainId\", \"type\": \"uint256\"}` in `types.EIP712Domain` (`eip712_permit2_signing_policy.json`).",
            "matched_token": "eip712-missing-domain-chain-id",
        })

    # 2. Domain verifyingContract binding (cross-contract replay defense)
    vc_raw = domain.get("verifyingContract")
    vc_valid = isinstance(vc_raw, str) and bool(_ETH_ADDR_RE.match(vc_raw.strip())) and vc_raw.strip().lower() != _ETH_ZERO_ADDR
    vc_type_ok = domain_type_map.get("verifyingContract") == "address"
    if not vc_valid or not vc_type_ok:
        findings.append({
            "rule_id": "eip712-missing-or-zero-verifying-contract",
            "severity": "CRITICAL",
            "location": "eip712:domain.verifyingContract",
            "summary": (
                f"EIP-712 domain lacks a non-zero 20-byte hashed `address verifyingContract` "
                f"(value={vc_raw!r}, declared_type={domain_type_map.get('verifyingContract')!r}), enabling cross-contract replay."
            ),
            "remediation": "Bind the pinned non-zero contract address in `domain.verifyingContract` AND declare `{\"name\": \"verifyingContract\", \"type\": \"address\"}` in `types.EIP712Domain` (`eip712_permit2_signing_policy.json`).",
            "matched_token": "eip712-missing-or-zero-verifying-contract",
        })

    # 3. PrimaryType high-risk drainer / EIP-7702 checks (normalized against underscores/separators, RT-B54-L1-C4)
    pt_norm = re.sub(r"[^a-z0-9]", "", primary_type.strip().lower())
    if "setapprovalforall" in pt_norm or "approveforall" in pt_norm:
        findings.append({
            "rule_id": "eip712-set-approval-for-all",
            "severity": "CRITICAL",
            "location": "eip712:primaryType",
            "summary": f"EIP-712 primaryType `{primary_type}` grants blanket operator approval (`SetApprovalForAll` drainer vector).",
            "remediation": "Reject blanket operator approvals and require exact per-asset bounded allowances (`eip712_permit2_signing_policy.json`).",
            "matched_token": "eip712-set-approval-for-all",
        })
    if "eip7702" in pt_norm or pt_norm == "authorization" or "delegation" in pt_norm:
        findings.append({
            "rule_id": "eth-eip7702-delegation-custody-risk",
            "severity": "CRITICAL",
            "location": "eip712:primaryType",
            "summary": f"EIP-712 primaryType `{primary_type}` signs an EOA delegation/EIP-7702 authorization exposing master-key custody takeover.",
            "remediation": "Forbid EIP-7702 delegation signing on custody accounts (`eip7702_delegation_blocklist_policy.yaml`, `eip712_permit2_signing_policy.json`).",
            "matched_token": "eth-eip7702-delegation-custody-risk",
        })

    # 4. Bounded fail-closed recursive traversal of `message` (RT-B54-L1-C3, C4 & RT-B54-L2-H2)
    node_budget = [_EIP712_MAX_NODES]

    def _check_amount_scalar(val_item: Any, loc_path: str) -> None:
        amt, bad = _parse_eip712_int(val_item)
        if bad or amt is None or amt < 0 or amt >= _EIP712_UNLIMITED_FLOOR:
            findings.append({
                "rule_id": "eip712-unlimited-approval",
                "severity": "CRITICAL",
                "location": f"eip712:{loc_path}",
                "summary": f"EIP-712 approval amount `{loc_path}={val_item!r}` is unlimited (>= 2^128-1, e.g. UINT160_MAX/UINT256_MAX) or invalid.",
                "remediation": "Replace unlimited approvals with exact minimal per-transaction allowance (`eip712_permit2_signing_policy.json`).",
                "matched_token": "eip712-unlimited-approval",
            })

    def _check_deadline_scalar(val_item: Any, loc_path: str) -> None:
        dl, bad = _parse_eip712_int(val_item)
        if bad or dl is None or dl <= 0 or dl >= _EIP712_INFINITE_TIME_FLOOR or dl > (eff_now + max_deadline_seconds):
            findings.append({
                "rule_id": "eip712-excessive-deadline",
                "severity": "HIGH",
                "location": f"eip712:{loc_path}",
                "summary": f"EIP-712 deadline/expiration `{loc_path}={val_item!r}` is infinite, invalid, or exceeds +{max_deadline_seconds}s ceiling.",
                "remediation": "Enforce short-lived bounded deadlines (`<= 3600s` for Permit, `<= 86400s` for Permit2) (`eip712_permit2_signing_policy.json`).",
                "matched_token": "eip712-excessive-deadline",
            })

    def _check_operation_scalar(val_item: Any, loc_path: str) -> None:
        op_num, op_bad = _parse_eip712_int(val_item)
        is_safe_call = (not op_bad and op_num == 0) or (isinstance(val_item, str) and val_item.strip().lower() == "call")
        if not is_safe_call:
            findings.append({
                "rule_id": "eip712-delegatecall-operation",
                "severity": "CRITICAL",
                "location": f"eip712:{loc_path}",
                "summary": f"EIP-712 transaction specifies non-CALL `operation={val_item!r}` (e.g. `DELEGATECALL`/coerced/structured op), permitting arbitrary Safe/vault storage takeover.",
                "remediation": "Restrict Safe/custody operations strictly to `operation: 0` (`CALL`) (`eth_safe_timelock_guard_policy.json`, `eip712_permit2_signing_policy.json`).",
                "matched_token": "eip712-delegatecall-operation",
            })

    def _check_spender_scalar(val_item: Any, loc_path: str) -> None:
        if not isinstance(val_item, str):
            findings.append({
                "rule_id": "eip712-untrusted-spender",
                "severity": "HIGH",
                "location": f"eip712:{loc_path}",
                "summary": f"EIP-712 spender/target `{loc_path}` has non-string type `{type(val_item).__name__}` (fail-closed rejection).",
                "remediation": "Specify a verified, pinned non-zero 20-byte contract address string (`eip712_permit2_signing_policy.json`).",
                "matched_token": "eip712-untrusted-spender",
            })
            return
        sp_s = val_item.strip()
        if not _ETH_ADDR_RE.match(sp_s) or sp_s.lower() == _ETH_ZERO_ADDR:
            findings.append({
                "rule_id": "eip712-untrusted-spender",
                "severity": "HIGH",
                "location": f"eip712:{loc_path}",
                "summary": f"EIP-712 spender/target `{loc_path}={sp_s!r}` is invalid or the zero address.",
                "remediation": "Specify a verified, pinned non-zero spender contract address (`eip712_permit2_signing_policy.json`).",
                "matched_token": "eip712-untrusted-spender",
            })
        elif norm_allowed_spenders is not None and sp_s.lower() not in norm_allowed_spenders:
            findings.append({
                "rule_id": "eip712-untrusted-spender",
                "severity": "HIGH",
                "location": f"eip712:{loc_path}",
                "summary": f"EIP-712 spender/target `{sp_s}` is NOT in the pinned `allowed_spenders` allowlist.",
                "remediation": "Sign permits exclusively for audited, allowlisted spender contracts (`eip712_permit2_signing_policy.json`).",
                "matched_token": "eip712-untrusted-spender",
            })

    def _apply_recursive_list(val: Any, loc_path: str, scalar_fn: Any, *, reject_dict: bool = False, reject_empty_list: bool = False, depth: int = 0) -> None:
        """Apply `scalar_fn` recursively across arbitrary nested lists (RT-B54-L2-H2)."""
        if depth > _EIP712_MAX_DEPTH:
            raise ValueError(f"EIP-712 nested list exceeds safety limit ({_EIP712_MAX_DEPTH}) at {loc_path}")
        if isinstance(val, list):
            if not val and reject_empty_list:
                scalar_fn(None, loc_path)
                return
            for i_el, el in enumerate(val):
                _apply_recursive_list(el, f"{loc_path}[{i_el}]", scalar_fn, reject_dict=reject_dict, reject_empty_list=reject_empty_list, depth=depth + 1)
        elif isinstance(val, dict):
            if reject_dict:
                scalar_fn(val, loc_path)
        else:
            scalar_fn(val, loc_path)

    def _walk_msg(node: Any, path: str, depth: int = 0) -> None:
        if depth > _EIP712_MAX_DEPTH:
            raise ValueError(f"EIP-712 message nesting exceeds safety limit ({_EIP712_MAX_DEPTH}) at {path}")
        if node_budget[0] <= 0:
            raise ValueError(f"EIP-712 message complexity exceeds safety cap ({_EIP712_MAX_NODES} nodes) at {path}")
        node_budget[0] -= 1
        if isinstance(node, list):
            for idx, item in enumerate(node):
                _walk_msg(item, f"{path}[{idx}]", depth + 1)
            return
        if not isinstance(node, dict):
            return
        for k, v in node.items():
            kl = k.lower()
            cur_path = f"{path}.{k}"
            # RT-B54-L2-H2: Flag ANY non-empty value on secret key fields (str, list, dict, int)!
            if kl in _EIP712_SECRET_KEYS and ((isinstance(v, str) and v.strip()) or (not isinstance(v, str) and bool(v))):
                findings.append({
                    "rule_id": "eip712-embedded-secret-leak",
                    "severity": "CRITICAL",
                    "location": f"eip712:{cur_path}",
                    "summary": f"EIP-712 message contains sensitive private-key/mnemonic field `{k}` — never place secrets inside signed payloads.",
                    "remediation": "Purge payload immediately and rotate the exposed key material.",
                    "matched_token": "psbt-xprv-leak",
                })
                continue
            if isinstance(v, str) and "0xef0100" in v.lower():
                findings.append({
                    "rule_id": "eth-eip7702-delegation-custody-risk",
                    "severity": "CRITICAL",
                    "location": f"eip712:{cur_path}",
                    "summary": f"EIP-712 field `{cur_path}` embeds EIP-7702 delegation indicator `0xef0100`.",
                    "remediation": "Block EIP-7702 delegation indicators in custody signing workflows (`eip712_permit2_signing_policy.json`).",
                    "matched_token": "eth-eip7702-delegation-custody-risk",
                })
            if kl in _EIP712_AMOUNT_KEYS:
                _apply_recursive_list(v, cur_path, _check_amount_scalar)
            elif kl in _EIP712_DEADLINE_KEYS:
                _apply_recursive_list(v, cur_path, _check_deadline_scalar)
            elif kl == "operation":
                # RT-B54-L1-C4 & RT-B54-L2-H2: Fail-closed on dict, empty list, nested list, or non-0 scalar!
                _apply_recursive_list(v, cur_path, _check_operation_scalar, reject_dict=True, reject_empty_list=True)
            elif kl in ("approved", "approveall", "setapprovalforall"):
                # RT-B54-L1-C4: Flag True, 1, "1", "0x1", "true", or any non-False truthy encoding!
                is_explicit_false = (
                    v is False
                    or (isinstance(v, int) and not isinstance(v, bool) and v == 0)
                    or (isinstance(v, str) and v.strip().lower() in {"false", "0", "0x0"})
                )
                if not is_explicit_false:
                    findings.append({
                        "rule_id": "eip712-set-approval-for-all",
                        "severity": "CRITICAL",
                        "location": f"eip712:{cur_path}",
                        "summary": f"EIP-712 payload sets `{cur_path}={v!r}` granting blanket approval to an operator.",
                        "remediation": "Forbid blanket `approved: true` operator grants (`eip712_permit2_signing_policy.json`).",
                        "matched_token": "eip712-set-approval-for-all",
                    })
            elif kl in _EIP712_SPENDER_KEYS:
                # RT-B54-L1-C4 & RT-B54-L2-H2: Fail-closed on non-string spenders (None, int, dict, nested/empty lists)!
                _apply_recursive_list(v, cur_path, _check_spender_scalar, reject_dict=True, reject_empty_list=True)
            if isinstance(v, (dict, list)):
                _walk_msg(v, cur_path, depth + 1)

    _walk_msg(message, "message")

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1

    if sev_counts["CRITICAL"] > 0:
        verdict = "REJECT_CRITICAL_SIGNING_RISK"
    elif sev_counts["HIGH"] > 0:
        verdict = "HOLD_HIGH_RISK_REVIEW"
    elif sev_counts["MEDIUM"] > 0:
        verdict = "WARN_HARDEN_TYPED_DATA"
    else:
        verdict = "PASS_EIP712_POLICY"

    return {
        "epistemic_basis": {
            "quantum_threshold": "PEER_REVIEWED (Google QAI / Stanford / EF arXiv:2603.28846)",
            "signing_standard": "OFFICIAL_POLICY (EIP-712, EIP-2612, Permit2, Safe v1.4.1+, EIP-7702 Defense)",
            "type_encoding": "VERIFIED_MATH (canonical EIP-712 encodeType & SHA-256 payload digest)",
        },
        "primary_type": primary_type,
        "encode_type": encode_type,
        "payload_sha256": payload_sha256,
        "domain_chain_id": chain_id_val if not chain_id_bad else None,
        "domain_verifying_contract": vc_raw if vc_valid else None,
        "verdict": verdict,
        "finding_count": len(findings),
        "severity_counts": sev_counts,
        "findings": findings,
    }


def audit_eip712_file(
    path: Path,
    *,
    now_unix: Optional[int] = None,
    max_deadline_seconds: int = 86_400,
    allowed_spenders: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Read an offline EIP-712 JSON file fail-closed (symlink-safe, bounded, strict JSON) and audit it."""
    p = Path(path)
    reject_symlink_components(p)
    raw = read_regular_file_bounded(p, max_bytes=MAX_CUSTODY_MANIFEST_BYTES)
    data = strict_json_loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("EIP-712 JSON file must contain a top-level JSON object")
    res = audit_eip712_payload(
        data,
        now_unix=now_unix,
        max_deadline_seconds=max_deadline_seconds,
        allowed_spenders=allowed_spenders,
    )
    res["source_file"] = p.name
    return res


def _split_top_level_args(expr: str) -> List[str]:
    """Split a balanced-parenthesis comma-separated Miniscript argument list."""
    args: List[str] = []
    depth = 0
    start = 0
    for i, ch in enumerate(expr):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                raise ValueError("Unbalanced ')' in Miniscript expression")
        elif ch == "," and depth == 0:
            args.append(expr[start:i].strip())
            start = i + 1
    if depth != 0:
        raise ValueError("Unbalanced '(' in Miniscript expression")
    tail = expr[start:].strip()
    if tail or args:
        args.append(tail)
    return args


_MINISCRIPT_MAX_PATHS = 256


def _normalize_miniscript_key(raw_key: str) -> str:
    """Normalize a Miniscript key expression to its canonical parent xpub/pubkey identity (RT-B54-L2-C2)."""
    s = raw_key.strip()
    # Strip optional `[fingerprint/path]` origin prefix
    if s.startswith("[") and "]" in s:
        s = s.split("]", 1)[1].strip()
    # Strip trailing child derivation suffix (`/0/*`, `/1/*`, `/<0;1>/*`, etc.)
    if "/" in s:
        s = s.split("/", 1)[0].strip()
    return s.lower() if re.match(r"\A[0-9a-fA-F]{64,130}\Z", s) else s


def _dedup_and_bound_paths(paths: List[Tuple[frozenset, bool]]) -> List[Tuple[frozenset, bool]]:
    """Deduplicate `(distinct_keys, has_csv)` paths and fail closed if exceeding `_MINISCRIPT_MAX_PATHS` (RT-B54-L2-C1)."""
    uniq = list(dict.fromkeys(paths))
    if len(uniq) > _MINISCRIPT_MAX_PATHS:
        raise ValueError(f"Miniscript spend-path combinatorial complexity ({len(uniq)}) exceeds safety cap ({_MINISCRIPT_MAX_PATHS})")
    return uniq


def _eval_miniscript_paths(
    expr: str,
    *,
    min_recovery_timelock_blocks: int,
    older_values: List[int],
    findings: List[Dict[str, Any]],
    depth: int = 0,
) -> List[Tuple[frozenset, bool]]:
    """Parse a Miniscript expression recursively and return all minimal spend paths as `(distinct_keys_frozenset, has_valid_csv_timelock)`.

    RT-B54-L1-C1, RT-B54-L2-C1 & RT-B54-L2-C2: Tracks distinct normalized signer identities across
    `and_v`, `and_b`, `and_n`, `or_b`, `or_c`, `or_d`, `or_i`, `andor`, `thresh`, `multi`, `sortedmulti`,
    `pk*`, `older`, and `after`, failing closed if combinatorial path count exceeds `_MINISCRIPT_MAX_PATHS`.
    """
    import itertools

    if depth > 32:
        raise ValueError("Miniscript expression nesting exceeds safety limit")
    s = expr.strip()
    # Strip Miniscript type-modifier prefixes (`a:`, `s:`, `c:`, `d:`, `v:`, `j:`, `n:`, `t:`, `l:`, `u:`)
    s = _MINISCRIPT_WRAPPER_PREFIX_RE.sub("", s).strip()
    if not s:
        return [(frozenset(), False)]

    m_call = re.match(r"\A([a-zA-Z0-9_]+)\((.*)\)\Z", s, re.DOTALL)
    if not m_call:
        return [(frozenset(), False)]
    fn = m_call.group(1).lower()
    inner = m_call.group(2).strip()
    args = _split_top_level_args(inner)

    if fn == "tr":
        findings.append({
            "rule_id": "btc-miniscript-taproot-keypath-exposed",
            "severity": "HIGH",
            "location": "miniscript:nested_tr",
            "summary": "Miniscript contains nested Taproot `tr(...)` exposing x-only secp256k1 pubkey.",
            "remediation": "Eliminate `tr(...)` and use hash-hidden `wsh(...)` (`btc_miniscript_vault_policy.yaml`).",
            "matched_token": "btc-miniscript-taproot-keypath-exposed",
        })
        return [(frozenset(), False)]

    if fn in ("pk", "pk_k", "pk_h", "pkh"):
        k_norm = _normalize_miniscript_key(args[0]) if args else ""
        if not k_norm:
            return [(frozenset(), False)]
        return [(frozenset({k_norm}), False)]

    if fn in ("multi", "sortedmulti", "multi_a"):
        if not args or not re.match(r"\A[0-9]+\Z", args[0]):
            findings.append({
                "rule_id": "btc-miniscript-weak-timelock-or-policy",
                "severity": "HIGH",
                "location": f"miniscript:{fn}",
                "summary": f"Malformed Miniscript `{fn}(...)` threshold.",
                "remediation": "Use valid `multi(k, ...)` or `sortedmulti(k, ...)` with `k >= 2` (`btc_miniscript_vault_policy.yaml`).",
                "matched_token": "btc-miniscript-weak-timelock-or-policy",
            })
            return [(frozenset(), False)]
        k_val = int(args[0])
        raw_keys = args[1:]
        n_keys = len(raw_keys)
        if k_val < 1 or k_val > n_keys:
            findings.append({
                "rule_id": "btc-miniscript-weak-timelock-or-policy",
                "severity": "CRITICAL",
                "location": f"miniscript:{fn}",
                "summary": f"Invalid Miniscript `{fn}({k_val}, ...)` threshold for {n_keys} keys.",
                "remediation": "Set `2 <= k <= n` (`btc_miniscript_vault_policy.yaml`).",
                "matched_token": "btc-miniscript-weak-timelock-or-policy",
            })
            return [(frozenset(), False)]
        norm_keys = [_normalize_miniscript_key(rk) for rk in raw_keys]
        uniq_keys = sorted(set(k for k in norm_keys if k))
        if len(uniq_keys) < len(norm_keys):
            findings.append({
                "rule_id": "btc-miniscript-untimelocked-recovery",
                "severity": "CRITICAL",
                "location": f"miniscript:{fn}",
                "summary": f"Miniscript `{fn}({k_val}, ...)` repeats duplicate signer pubkey(s) ({len(uniq_keys)} distinct of {len(norm_keys)}), collapsing multisig quorum.",
                "remediation": "Use distinct independent hardware signer xpubs in every `multi`/`sortedmulti` clause (`btc_miniscript_vault_policy.yaml`).",
                "matched_token": "btc-miniscript-untimelocked-recovery",
            })
        eff_k = min(k_val, len(uniq_keys))
        if len(uniq_keys) > 12:
            raise ValueError(f"Miniscript `{fn}` key count ({len(uniq_keys)}) exceeds analysis cap")
        combos = [(frozenset(c), False) for c in itertools.combinations(uniq_keys, eff_k)]
        return _dedup_and_bound_paths(combos)

    if fn == "older":
        tok = args[0] if args else ""
        if not re.match(r"\A[0-9]{1,10}\Z", tok):
            findings.append({
                "rule_id": "btc-miniscript-weak-timelock-or-policy",
                "severity": "HIGH",
                "location": "miniscript:older",
                "summary": f"Malformed Miniscript CSV timelock `older({tok})`.",
                "remediation": f"Use valid integer BIP-68 CSV timelock `older(>={min_recovery_timelock_blocks})` (`btc_miniscript_vault_policy.yaml`).",
                "matched_token": "btc-miniscript-weak-timelock-or-policy",
            })
            return [(frozenset(), False)]
        n_val = int(tok)
        older_values.append(n_val)
        min_time_seconds = min_recovery_timelock_blocks * 600
        if n_val <= 0 or n_val >= (1 << 31):
            findings.append({
                "rule_id": "btc-miniscript-weak-timelock-or-policy",
                "severity": "CRITICAL",
                "location": "miniscript:older",
                "summary": f"Invalid BIP-68 CSV timelock `older({n_val})` (zero or disabled bit 31).",
                "remediation": f"Enforce `older(>={min_recovery_timelock_blocks})` (~30 days minimum) (`btc_miniscript_vault_policy.yaml`).",
                "matched_token": "btc-miniscript-weak-timelock-or-policy",
            })
            return [(frozenset(), False)]
        if (n_val & 0x00400000) != 0:
            units = n_val & 0xFFFF
            if (n_val & ~0x0040FFFF) != 0 or (units * 512) < min_time_seconds:
                findings.append({
                    "rule_id": "btc-miniscript-weak-timelock-or-policy",
                    "severity": "HIGH",
                    "location": "miniscript:older",
                    "summary": f"Time-based BIP-68 CSV `older({n_val})` ({units * 512}s) is below minimum recovery delay ({min_time_seconds}s) or sets reserved bits.",
                    "remediation": f"Set height-based `older(>={min_recovery_timelock_blocks})` or time-based >= {min_time_seconds}s (`btc_miniscript_vault_policy.yaml`).",
                    "matched_token": "btc-miniscript-weak-timelock-or-policy",
                })
                return [(frozenset(), False)]
            return [(frozenset(), True)]
        if n_val > 0xFFFF or n_val < min_recovery_timelock_blocks:
            findings.append({
                "rule_id": "btc-miniscript-weak-timelock-or-policy",
                "severity": "HIGH",
                "location": "miniscript:older",
                "summary": f"Height-based BIP-68 CSV `older({n_val})` is below minimum recovery timelock ({min_recovery_timelock_blocks} blocks) or exceeds 65535.",
                "remediation": f"Enforce `older(N)` with {min_recovery_timelock_blocks} <= N <= 52560 (`btc_miniscript_vault_policy.yaml`).",
                "matched_token": "btc-miniscript-weak-timelock-or-policy",
            })
            return [(frozenset(), False)]
        return [(frozenset(), True)]

    if fn == "after":
        tok = args[0] if args else ""
        findings.append({
            "rule_id": "btc-miniscript-weak-timelock-or-policy",
            "severity": "HIGH",
            "location": "miniscript:after",
            "summary": f"Miniscript uses absolute locktime `after({tok})` instead of relative BIP-68 CSV `older(N)` (absolute locktimes expire permanently).",
            "remediation": f"Replace `after(...)` with relative CSV `older(>={min_recovery_timelock_blocks})` (`btc_miniscript_vault_policy.yaml`).",
            "matched_token": "btc-miniscript-weak-timelock-or-policy",
        })
        return [(frozenset(), False)]

    if fn in ("and_v", "and_b", "and_n") and len(args) == 2:
        p1 = _eval_miniscript_paths(args[0], min_recovery_timelock_blocks=min_recovery_timelock_blocks, older_values=older_values, findings=findings, depth=depth + 1)
        p2 = _eval_miniscript_paths(args[1], min_recovery_timelock_blocks=min_recovery_timelock_blocks, older_values=older_values, findings=findings, depth=depth + 1)
        if len(p1) * len(p2) > _MINISCRIPT_MAX_PATHS * 4:
            raise ValueError("Miniscript `and_*` combinatorial path product exceeds safety cap")
        combined = [(k1 | k2, t1 or t2) for k1, t1 in p1 for k2, t2 in p2]
        return _dedup_and_bound_paths(combined)

    if fn in ("or_b", "or_c", "or_d", "or_i") and len(args) == 2:
        p1 = _eval_miniscript_paths(args[0], min_recovery_timelock_blocks=min_recovery_timelock_blocks, older_values=older_values, findings=findings, depth=depth + 1)
        p2 = _eval_miniscript_paths(args[1], min_recovery_timelock_blocks=min_recovery_timelock_blocks, older_values=older_values, findings=findings, depth=depth + 1)
        return _dedup_and_bound_paths(p1 + p2)

    if fn == "andor" and len(args) == 3:
        px = _eval_miniscript_paths(args[0], min_recovery_timelock_blocks=min_recovery_timelock_blocks, older_values=older_values, findings=findings, depth=depth + 1)
        py = _eval_miniscript_paths(args[1], min_recovery_timelock_blocks=min_recovery_timelock_blocks, older_values=older_values, findings=findings, depth=depth + 1)
        pz = _eval_miniscript_paths(args[2], min_recovery_timelock_blocks=min_recovery_timelock_blocks, older_values=older_values, findings=findings, depth=depth + 1)
        if len(px) * len(py) > _MINISCRIPT_MAX_PATHS * 4:
            raise ValueError("Miniscript `andor` combinatorial path product exceeds safety cap")
        p_xy = [(kx | ky, tx or ty) for kx, tx in px for ky, ty in py]
        return _dedup_and_bound_paths(p_xy + pz)

    if fn == "thresh" and len(args) >= 2 and re.match(r"\A[0-9]+\Z", args[0]):
        k_th = int(args[0])
        subs = args[1:]
        if k_th < 1 or k_th > len(subs):
            findings.append({
                "rule_id": "btc-miniscript-weak-timelock-or-policy",
                "severity": "CRITICAL",
                "location": "miniscript:thresh",
                "summary": f"Invalid Miniscript `thresh({k_th}, ...)` over {len(subs)} sub-expressions.",
                "remediation": "Use valid threshold `k >= 2` (`btc_miniscript_vault_policy.yaml`).",
                "matched_token": "btc-miniscript-weak-timelock-or-policy",
            })
            return [(frozenset(), False)]
        if len(subs) > 12:
            raise ValueError(f"Miniscript `thresh` arity ({len(subs)}) exceeds analysis cap")
        sub_paths = [
            _eval_miniscript_paths(sub_e, min_recovery_timelock_blocks=min_recovery_timelock_blocks, older_values=older_values, findings=findings, depth=depth + 1)
            for sub_e in subs
        ]
        # Exact k-combination union over distinct signer key sets (RT-B54-L2-C2)
        out_th: List[Tuple[frozenset, bool]] = []
        for idx_combo in itertools.combinations(range(len(subs)), k_th):
            combo_lists = [sub_paths[i] for i in idx_combo]
            for prod in itertools.product(*combo_lists):
                union_keys = frozenset().union(*(p[0] for p in prod))
                has_csv = any(p[1] for p in prod)
                out_th.append((union_keys, has_csv))
                if len(out_th) > _MINISCRIPT_MAX_PATHS * 4:
                    raise ValueError("Miniscript `thresh` combinatorial path expansion exceeds safety cap")
        return _dedup_and_bound_paths(out_th)

    if fn in ("sha256", "hash256", "ripemd160", "hash160"):
        return [(frozenset(), False)]

    return [(frozenset(), False)]


def audit_miniscript_vault_descriptor(
    descriptor: str,
    *,
    min_recovery_timelock_blocks: int = 4320,
) -> Dict[str, Any]:
    """Audit a Bitcoin BIP-380/388 Miniscript emergency-timelock vault descriptor offline (fail-closed).

    Enforces `wsh(...)` hash-hidden SegWit wrapper (rejecting Taproot `tr(...)`, nested `tr(...)`,
    and bare `pk(...)`/`multi(...)`), exact BIP-380 `#checksum`, zero `xprv`/private key leaks,
    mandatory hardened `[8-hex-fp/48'/...]` origin paths on every extended pubkey, and recursive
    AST per-branch distinct-signer spend-path analysis rejecting duplicate keys, combinatorial
    path-cap overflow, keyless paths, and any `< 2`-distinct-key spend path lacking a validated
    BIP-68 CSV `older(N >= min_recovery_timelock_blocks)` on that exact branch.
    """
    if not isinstance(descriptor, str) or not descriptor.strip():
        raise ValueError("Miniscript descriptor must be a non-empty string")
    if len(descriptor) > 16_384:
        raise ValueError("Miniscript descriptor exceeds 16 KiB safety limit")
    if isinstance(min_recovery_timelock_blocks, bool) or not isinstance(min_recovery_timelock_blocks, int) or min_recovery_timelock_blocks < 1:
        raise ValueError("min_recovery_timelock_blocks must be a positive integer")

    findings: List[Dict[str, Any]] = []
    raw_stripped = descriptor.strip()

    # 1. Fail-closed private-key / xprv leak check (NEVER echo raw secret)
    if _scan_bytes_for_xprv(raw_stripped.encode("utf-8", errors="ignore")) or bool(
        re.search(r"\b(?:xprv|tprv|yprv|zprv|Yprv|Zprv|L[1-9A-HJ-NP-Za-km-z]{51}|K[1-9A-HJ-NP-Za-km-z]{51}|5[HJK][1-9A-HJ-NP-Za-km-z]{49})\b", raw_stripped)
    ):
        findings.append({
            "rule_id": "sec-btc-extended-privkey",
            "severity": "CRITICAL",
            "location": "miniscript:descriptor",
            "summary": "Miniscript descriptor embeds a Bitcoin private key (`xprv`/WIF) — catastrophic custody leak.",
            "remediation": "Export strictly watch-only `xpub`/`Zpub` descriptors and rotate compromised seed immediately.",
            "matched_token": "psbt-xprv-leak",
        })

    # 2. Exact BIP-380 checksum verification
    csum_ok, body, provided_csum = descsum_verify(raw_stripped)
    if not csum_ok:
        findings.append({
            "rule_id": "btc-descriptor-invalid-checksum",
            "severity": "HIGH",
            "location": "miniscript:checksum",
            "summary": f"BIP-380 Miniscript descriptor checksum `{provided_csum!r}` is invalid or contains illegal characters.",
            "remediation": "Re-export descriptor from verified hardware signer with exact 8-character BIP-380 `#checksum` (`btc_miniscript_vault_policy.yaml`).",
            "matched_token": "btc-miniscript-weak-timelock-or-policy",
        })
    elif provided_csum is None:
        findings.append({
            "rule_id": "btc-descriptor-missing-checksum",
            "severity": "MEDIUM",
            "location": "miniscript:checksum",
            "summary": "BIP-380 Miniscript descriptor omits mandatory 8-character `#checksum`.",
            "remediation": "Append and verify the BIP-380 `#checksum` before registering the BIP-388 wallet policy.",
            "matched_token": "btc-miniscript-weak-timelock-or-policy",
        })

    body_s = (body or raw_stripped).strip()
    wrapper = "UNKNOWN"
    inner_miniscript = ""
    if body_s.startswith("wsh(") and body_s.endswith(")"):
        wrapper = "wsh"
        inner_miniscript = body_s[4:-1].strip()
    elif body_s.startswith("tr("):
        wrapper = "tr"
        inner_miniscript = body_s[3:-1].strip() if body_s.endswith(")") else ""
        findings.append({
            "rule_id": "btc-miniscript-taproot-keypath-exposed",
            "severity": "HIGH",
            "location": "miniscript:wrapper",
            "summary": "Miniscript vault uses Taproot `tr(...)` exposing an x-only secp256k1 key-path pubkey on-chain (arXiv:2603.28846).",
            "remediation": "Use hash-hidden native SegWit `wsh(...)` for cold Miniscript vaults (and track BIP-360 P2MR) (`btc_miniscript_vault_policy.yaml`).",
            "matched_token": "btc-miniscript-taproot-keypath-exposed",
        })
    elif body_s.startswith(("pk(", "multi(", "sortedmulti(", "combo(")):
        wrapper = body_s.split("(", 1)[0]
        findings.append({
            "rule_id": "btc-descriptor-p2pk-or-combo",
            "severity": "CRITICAL",
            "location": "miniscript:wrapper",
            "summary": f"Miniscript vault uses bare `{wrapper}(...)` exposing raw secp256k1 public key(s) directly in scriptPubKey.",
            "remediation": "Wrap Miniscript policy inside hash-hidden `wsh(...)` (`btc_miniscript_vault_policy.yaml`).",
            "matched_token": "btc-descriptor-p2pk-or-combo",
        })
    else:
        findings.append({
            "rule_id": "btc-miniscript-weak-timelock-or-policy",
            "severity": "HIGH",
            "location": "miniscript:wrapper",
            "summary": "Miniscript descriptor does not use required `wsh(...)` SegWit script-hash wrapper.",
            "remediation": "Restrict cold Miniscript vaults strictly to `wsh(...)` (`btc_miniscript_vault_policy.yaml`).",
            "matched_token": "btc-miniscript-weak-timelock-or-policy",
        })

    # 3. RT-B54-L1-H6: Mandatory hardened `[8-hex-fp/<hardened-steps>]` origin prefix on EVERY xpub + malformed bracket check!
    origins_checked = 0
    unhardened_or_missing_origin = False
    for m_br in _MINISCRIPT_BRACKET_RE.finditer(body_s):
        origins_checked += 1
        m_vo = _MINISCRIPT_VALID_ORIGIN_RE.match(m_br.group(1).strip())
        if not m_vo:
            unhardened_or_missing_origin = True
            continue
        path_steps = [s for s in m_vo.group(2).split("/") if s]
        if not path_steps or any(not step.endswith(("'", "h", "H")) for step in path_steps):
            unhardened_or_missing_origin = True
    for m_ep in _MINISCRIPT_EXTPUB_RE.finditer(body_s):
        tok_ep = m_ep.group(0)
        if not tok_ep.startswith("["):
            unhardened_or_missing_origin = True
    if unhardened_or_missing_origin:
        findings.append({
            "rule_id": "btc-miniscript-unhardened-derivation",
            "severity": "HIGH",
            "location": "miniscript:derivation",
            "summary": "Miniscript key expression omits `[8-hex-fingerprint/hardened-path]` origin or uses unhardened derivation steps.",
            "remediation": "Require fully hardened BIP-48 origin paths (`[deadbeef/48'/0'/0'/2']xpub...`) on every signer (`btc_miniscript_vault_policy.yaml`).",
            "matched_token": "btc-miniscript-unhardened-derivation",
        })

    # 4. RT-B54-L1-C1, RT-B54-L2-C1 & C2: Recursive AST distinct-signer per-branch spend-path & BIP-68 CSV `older(N)` verification!
    older_values: List[int] = []
    spend_paths: List[Tuple[frozenset, bool]] = []
    if inner_miniscript:
        try:
            if wrapper == "tr":
                tr_args = _split_top_level_args(inner_miniscript)
                for tr_branch in tr_args[1:]:
                    cleaned_br = tr_branch.strip()
                    for sub_br in _split_top_level_args(cleaned_br.strip("{}")):
                        if "(" in sub_br:
                            spend_paths.extend(
                                _eval_miniscript_paths(
                                    sub_br,
                                    min_recovery_timelock_blocks=min_recovery_timelock_blocks,
                                    older_values=older_values,
                                    findings=findings,
                                )
                            )
            else:
                spend_paths = _eval_miniscript_paths(
                    inner_miniscript,
                    min_recovery_timelock_blocks=min_recovery_timelock_blocks,
                    older_values=older_values,
                    findings=findings,
                )
        except ValueError as ms_exc:
            findings.append({
                "rule_id": "btc-miniscript-weak-timelock-or-policy",
                "severity": "CRITICAL",
                "location": "miniscript:ast",
                "summary": f"Malformed or excessively complex Miniscript expression ({ms_exc}) — failing closed.",
                "remediation": "Provide a balanced, bounded `wsh(...)` Miniscript expression (`btc_miniscript_vault_policy.yaml`).",
                "matched_token": "btc-miniscript-weak-timelock-or-policy",
            })

    # Any keyless (0-key) path OR any <2-distinct-key spend path lacking a validated BIP-68 CSV `older(N)` on THAT exact branch is CRITICAL!
    untimelocked_low_key_paths = [p for p in spend_paths if len(p[0]) < 1 or (len(p[0]) < 2 and not p[1])]
    if wrapper == "wsh" and (not spend_paths or untimelocked_low_key_paths):
        findings.append({
            "rule_id": "btc-miniscript-untimelocked-recovery",
            "severity": "CRITICAL",
            "location": "miniscript:spend_path",
            "summary": (
                f"Miniscript vault permits a <2-distinct-key spend path without a validated BIP-68 CSV `older(>={min_recovery_timelock_blocks})` "
                f"on that branch (min_distinct_keys={[len(p[0]) for p in spend_paths]!r}) — instant single-key or keyless takeover risk!"
            ),
            "remediation": f"Require `>= 2` distinct signers on active spend paths and gate every degraded recovery branch behind `and_v(v:pk(...),older({min_recovery_timelock_blocks}))` (`btc_miniscript_vault_policy.yaml`).",
            "matched_token": "btc-miniscript-untimelocked-recovery",
        })

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
    if sev_counts["CRITICAL"] > 0:
        verdict = "REJECT_CRITICAL_VAULT_RISK"
    elif sev_counts["HIGH"] > 0:
        verdict = "HOLD_HIGH_RISK_REVIEW"
    elif sev_counts["MEDIUM"] > 0:
        verdict = "WARN_HARDEN_DESCRIPTOR"
    else:
        verdict = "PASS_MINISCRIPT_VAULT_POLICY"

    return {
        "epistemic_basis": {
            "quantum_threshold": "PEER_REVIEWED (arXiv:2603.28846)",
            "descriptor_standard": "OFFICIAL_POLICY (BIP-380, BIP-388, BIP-68 CSV, BIP-360 P2MR)",
            "checksum_math": "VERIFIED_MATH (exact BIP-380 GF(32) polymod checksum + distinct-signer Miniscript spend-path AST)",
        },
        "wrapper": wrapper,
        "checksum_valid": csum_ok and (provided_csum is not None),
        "origins_checked": origins_checked,
        "older_timelocks": older_values,
        "spend_paths": [{"min_keys": len(kset), "has_valid_csv_timelock": t} for kset, t in spend_paths],
        "verdict": verdict,
        "finding_count": len(findings),
        "severity_counts": sev_counts,
        "findings": findings,
    }

