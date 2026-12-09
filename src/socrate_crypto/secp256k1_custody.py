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
from typing import Any, Dict, List, Optional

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
