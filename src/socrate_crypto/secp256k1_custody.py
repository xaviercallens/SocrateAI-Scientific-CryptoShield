"""Wave 2 — secp256k1 Exposed-Public-Key Custody Scanner & Commit-Reveal Vault Generator (Hardened).

Addresses Google Quantum AI / Stanford / Ethereum Foundation (arXiv:2603.28846, PEER_REVIEWED:
<500k physical qubits in minutes for secp256k1) and classical GLV/AI-math risk WITHOUT requiring
a Bitcoin or Ethereum L1 hardfork.

Strict Defensive Boundary:
- Operates exclusively offline on user-supplied or synthetic custody manifests (JSON/dict).
- Performs zero live blockchain/RPC/network probing and never handles private keys.
"""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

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
            "summary": f"Ethereum address is malformed, contains whitespace/control chars, or is the zero address; fail-closed HIGH classification.",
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
            "quantum_threshold": "PEER_REVIEWED (Google QAI / Stanford / EF arXiv:2603.28846: <500k phys. Q in minutes)",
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
            "quantum_margin": "PEER_REVIEWED (arXiv:2603.28846: <500k physical superconducting qubits in minutes)",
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
