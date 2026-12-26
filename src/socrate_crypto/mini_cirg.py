"""Wave 4 — Mini-CIRG Fail-Closed Cryptographic CI Gate, Negative Controls, Fleet Scanner & Anomaly Engine.

Implements the four Mini-CIRG pillars with 1-to-1 alignment to `lean/MiniCirgGateSoundness.lean`:
1. `GWAYA` Fail-Closed CI/CD Gate + OASIS SARIF 2.1.0 Exporter (GitHub Code Scanning compatible,
   auto-discovering `.pem`/`.crt`/`.cer` X.509 chains, config, BN254, custody, optional Lean 4
   zero-sorry verification, and optional Dudect timing traces).
2. `AutoevolveAI` Negative-Control Self-Verification Harness (5 live synthetic fault injections).
3. `AMCP` Multi-Repo / Fleet Cryptographic Posture Scanner (monotone fail-closed fleet composition
   with strict `base_dir` path containment and duplicate-target rejection).
4. `TNN-UniversModel` Timing Side-Channel (scale-invariant Dudect Welch's t-test, ePrint 2016/1123)
   & Dilution-Resistant Live Firewall JSONL Telemetry Anomaly Pipeline.
"""

from __future__ import annotations

import hashlib
import json
import math
import platform
import re
import shutil
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ._optional import require_numpy
from .bn254_migration import audit_bn254_directory
from .cbom import build_cyclonedx_cbom
from .runux_policy import (
    IKE_EXCHANGE_SA_INIT,
    RFC8784_NOTIFY_USE_PPK,
    build_ikev2_packet,
    build_tls_handshake_record,
    inspect_ikev2_pp26_4956,
    inspect_tls_handshake_pp26_4956,
)
from .secp256k1_custody import audit_secp256k1_custody_file
from .tls_pki_auditor import audit_config_directory, audit_pem_chain

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
# Threshold choice (documented in docs/detectors-and-feed.md):
#   4.5  -- the TVLA convention (Goodwill et al. 2011); about a 1e-5 two-sided false-positive rate
#           per single Welch test under normality.  This function runs several tests (order 1,
#           order 2 and one per crop percentile), so the family-wise rate is higher, and real
#           timings are not normal.  Use it for synthetic or carefully interleaved data.
#   10.0 -- the dudect reference implementation's "definitely not constant time" level
#           (ePrint 2016/1123 code, t_threshold_moderate).  Recommended for CI gates fed with
#           real wall-clock measurements; it is the default of ``dudect_measure_and_test``.
DUDECT_DEFAULT_T_THRESHOLD = 4.5
DUDECT_STRICT_T_THRESHOLD = 10.0
# dudect-style crop percentiles: p_i = 1 - 0.5 ** (10 * (i + 1) / N), N = 10
# -> 0.5, 0.75, 0.875, ..., 0.999 of the POOLED distribution (upper tail cropped only).
DUDECT_CROP_PERCENTILES = tuple(1.0 - 0.5 ** (10.0 * (i + 1) / 10.0) for i in range(10))
MIN_TIMING_SAMPLES = 10

# Anti-Verification-Facade explicit micro-architectural scope disclosure (see docs/SOUNDNESS_SCOPE.md).
# Motivated by empirical hardware leaks on constant-time-proved code (Symbolic Software, Dec 23, 2026):
# Apple M2 GoFetch DMP leaking ML-KEM-768 decrypted messages even under DIT, and AMD Zen 5 DVFS
# (Hertzbleed-class) frequency/cycle leakage on constant/sparse secret keys.
SILICON_CT_SCOPE_CAVEAT: Dict[str, Any] = {
    "silicon_dependent": True,
    "cross_silicon_proven": False,
    "scope_doc": "docs/SOUNDNESS_SCOPE.md",
    "known_out_of_scope_microarch_channels": [
        "Apple M1/M2/M3 Data Memory-Dependent Prefetcher (GoFetch DMP — persists under DIT on ML-KEM decrypted buffers)",
        "AMD Zen 5 / Intel data-dependent DVFS power/frequency throttling (Hertzbleed-class cycle drift)",
        "Physical EM / power / speculative store-bypass side channels and compiler-reintroduced branches on untested targets",
    ],
    "summary": (
        "PASS_CONSTANT_TIME attests only absence of statistically detectable timing leakage on the measured "
        "host CPU/compiler/workload; it does NOT prove cross-silicon immunity (Apple M2 GoFetch DMP, "
        "AMD Zen 5 DVFS/Hertzbleed) or replace per-target hardware validation."
    ),
}

LEAN_PROOF_SCOPE_CAVEAT: Dict[str, Any] = {
    "scope_doc": "docs/SOUNDNESS_SCOPE.md",
    "certifies": "Mathematical inequalities, algebraic identities, and gate monotonicity formalized inside lean/*.lean.",
    "does_not_certify": [
        "Compiled Rust/C machine code (patches/wave3/runux_kernel/)",
        "Hardware micro-architectural side-channel immunity (GoFetch DMP / Hertzbleed DVFS)",
        "Independent FIPS 140-3 CMVP module validation",
    ],
}

_PEM_DISCOVERY_EXTS = {".pem", ".crt", ".cer"}
_PEM_IGNORE_DIRS = {".git", ".venv", "__pycache__", "node_modules", "target", ".pytest_cache"}
_SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_LOCATION_LINE_RE = re.compile(r"^(.*):([0-9]+)$")


def _host_silicon_attestation() -> Dict[str, Any]:
    """Record host platform identity for silicon-scoped empirical constant-time receipts."""
    return {
        "system": platform.system() or "unknown",
        "machine": platform.machine() or "unknown",
        "processor": platform.processor() or "unknown",
        "cross_silicon_proven": False,
    }


# ---------------------------------------------------------------------------
# Pillar 4A: Dudect Welch's t-test Constant-Time Leakage Detector (ePrint 2016/1123)
# ---------------------------------------------------------------------------

def _validate_timing_trace(seq: Sequence[Any], label: str) -> Any:
    np = require_numpy("socrate_crypto.mini_cirg (Dudect/telemetry statistics)")

    if isinstance(seq, (str, bytes)) or not hasattr(seq, "__len__"):
        raise ValueError(f"{label} must be a 1-D numeric sequence")
    cleaned: List[float] = []
    for item in seq:
        if isinstance(item, bool) or not isinstance(item, (int, float, np.integer, np.floating)):
            raise ValueError(f"{label} contains non-numeric or boolean value: {item!r}")
        val = float(item)
        if not math.isfinite(val) or val < 0.0:
            raise ValueError(f"{label} timings must be finite and non-negative (>= 0.0), got {val!r}")
        cleaned.append(val)
    arr = np.asarray(cleaned, dtype=np.float64)
    if arr.ndim != 1 or arr.size < MIN_TIMING_SAMPLES:
        raise ValueError(f"{label} requires at least {MIN_TIMING_SAMPLES} finite non-negative samples")
    return arr


def _welch_t_normalized(xa: Any, xb: Any, threshold: float) -> Tuple[float, bool, bool]:
    """Compute Welch's two-sample t-statistic on pre-scaled 1-D arrays with fail-closed zero-variance handling."""
    np = require_numpy("socrate_crypto.mini_cirg (Dudect/telemetry statistics)")

    mean_xa = float(np.mean(xa))
    mean_xb = float(np.mean(xb))
    var_xa = float(np.var(xa, ddof=1))
    var_xb = float(np.var(xb, ddof=1))
    se_sq = (var_xa / xa.size) + (var_xb / xb.size)
    diff_s = mean_xa - mean_xb

    if not (math.isfinite(mean_xa) and math.isfinite(mean_xb) and math.isfinite(se_sq)):
        raise ValueError("Non-finite intermediate timing statistics")

    if se_sq == 0.0:
        if diff_s == 0.0:
            return 0.0, False, False
        sentinel = max(999.0, float(threshold) * 10.0)
        return (sentinel if diff_s > 0.0 else -sentinel), True, True

    t_stat = diff_s / math.sqrt(se_sq)
    if not math.isfinite(t_stat):
        raise ValueError("Non-finite Welch t-statistic")
    return t_stat, (abs(t_stat) > float(threshold)), False


def detect_timing_leakage_welch(
    class_a_ns: Sequence[float],
    class_b_ns: Sequence[float],
    threshold: float = DUDECT_DEFAULT_T_THRESHOLD,
) -> Dict[str, Any]:
    """Scale-invariant Order-1, Order-2 & Cropped Dudect Welch's t-test (ePrint 2016/1123).

    Fails closed (raises ValueError) on booleans, strings, negative timings, non-finite inputs,
    insufficient samples (< 10), or non-positive threshold. Rescales inputs by max magnitude before
    variance computation so extreme finite values (e.g. 1e200..1e308) NEVER overflow float64.
    Computes:
      1. Order-1 Welch t-test on raw shifted/scaled traces.
      2. Order-2 centered-variance Welch t-test (`(x - mean)^2`) to detect equal-mean variance leaks.
      3. dudect-style cropped Order-1 Welch t-tests (when `n >= 40`): upper tail cropped at each
         of ``DUDECT_CROP_PERCENTILES`` of the POOLED samples, the same cut for both classes.

    The statistics are only as good as the measurements: collect them with
    ``measure_interleaved`` (random per-measurement class interleaving).  Two block-collected
    traces (all of class A, then all of class B) confound the class with drift, frequency
    scaling and cache state, and flag even ``hmac.compare_digest``.
    """
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not math.isfinite(threshold) or threshold <= 0.0:
        raise ValueError("threshold must be a finite positive number")
    np = require_numpy("socrate_crypto.mini_cirg (Dudect/telemetry statistics)")

    arr_a = _validate_timing_trace(class_a_ns, "class_a_ns")
    arr_b = _validate_timing_trace(class_b_ns, "class_b_ns")

    # Shift-then-scale normalization prevents BOTH float64 overflow (1e308) AND high-offset precision loss (1e16+delta)
    shift = min(float(np.min(arr_a)), float(np.min(arr_b)))
    da = arr_a - shift
    db = arr_b - shift
    scale = max(float(np.max(da)), float(np.max(db)))
    if scale > 0.0:
        sa = da / scale
        sb = db / scale
    else:
        sa = da
        sb = db

    mean_sa = float(np.mean(sa))
    mean_sb = float(np.mean(sb))
    mean_a = shift + (mean_sa * scale if scale > 0.0 else 0.0)
    mean_b = shift + (mean_sb * scale if scale > 0.0 else 0.0)
    diff = (mean_sa - mean_sb) * scale if scale > 0.0 else 0.0

    # 1. Order-1 Welch t-test
    t1, order1_leak, infinite_t1 = _welch_t_normalized(sa, sb, threshold)

    # 2. Order-2 centered variance Welch t-test (equal-mean / different-variance side channels)
    za = (sa - mean_sa) ** 2
    zb = (sb - mean_sb) ** 2
    t2, order2_leak, infinite_t2 = _welch_t_normalized(za, zb, threshold)

    # 3. dudect-style upper-tail cropping at POOLED percentiles: for each threshold computed on the
    #    pooled samples, keep only measurements below it in BOTH classes and rerun Order-1 Welch.
    #    A single common threshold (not per-class two-sided trimming) keeps a rare slow path in one
    #    class visible: it shifts that class's share of samples near the cut.  Report the max |t|.
    tc, cropped_leak, infinite_tc = 0.0, False, False
    crop_details: List[Dict[str, Any]] = []
    if sa.size >= 40 and sb.size >= 40:
        pooled = np.concatenate([sa, sb])
        for pct in DUDECT_CROP_PERCENTILES:
            cut = float(np.quantile(pooled, pct))
            crop_a = sa[sa <= cut]
            crop_b = sb[sb <= cut]
            if crop_a.size < MIN_TIMING_SAMPLES or crop_b.size < MIN_TIMING_SAMPLES:
                continue
            t_k, leak_k, inf_k = _welch_t_normalized(crop_a, crop_b, threshold)
            crop_details.append({"percentile": round(pct, 6), "t": round(t_k, 4)})
            if abs(t_k) > abs(tc) or (leak_k and not cropped_leak):
                tc = t_k
            cropped_leak = cropped_leak or leak_k
            infinite_tc = infinite_tc or inf_k

    has_order1_any = bool(order1_leak or cropped_leak)
    if not (has_order1_any or order2_leak):
        leak_order = "NONE"
    elif has_order1_any and order2_leak:
        leak_order = "MULTI_ORDER"
    elif order1_leak:
        leak_order = "ORDER_1_MEAN"
    elif cropped_leak:
        leak_order = "ORDER_1_CROPPED"
    else:
        leak_order = "ORDER_2_VARIANCE"

    leak_detected = bool(order1_leak or order2_leak or cropped_leak)
    infinite_t = bool(infinite_t1 or infinite_t2 or infinite_tc)

    return {
        "epistemic_tag": "PEER_REVIEWED",
        "reference": "Reparaz, Balasch, Verbauwhede (ePrint 2016/1123, dudect)",
        "samples_a": int(arr_a.size),
        "samples_b": int(arr_b.size),
        "mean_a": round(mean_a, 4) if abs(mean_a) < 1e15 else mean_a,
        "mean_b": round(mean_b, 4) if abs(mean_b) < 1e15 else mean_b,
        "mean_diff": round(diff, 4) if abs(diff) < 1e15 else diff,
        "t_statistic": round(t1, 4),
        "abs_t_statistic": round(abs(t1), 4),
        "order1_t_statistic": round(t1, 4),
        "order2_t_statistic": round(t2, 4),
        "order2_leak_detected": bool(order2_leak),
        "cropped_t_statistic": round(tc, 4),
        "cropped_leak_detected": bool(cropped_leak),
        "cropping": "dudect-style upper-tail crop at pooled percentiles",
        "cropped_tests": crop_details,
        "leak_order": leak_order,
        "infinite_t_zero_variance": infinite_t,
        "threshold": float(threshold),
        "leak_detected": leak_detected,
        "verdict": "FAIL_TIMING_LEAK" if leak_detected else "PASS_CONSTANT_TIME",
        "silicon_scope_caveat": SILICON_CT_SCOPE_CAVEAT,
        "measured_host_platform": _host_silicon_attestation(),
    }


def measure_interleaved(
    fn: Callable[[Any], Any],
    make_input_a: Callable[[], Any],
    make_input_b: Callable[[], Any],
    n_measurements: int,
    *,
    seed: Optional[int] = None,
    warmup: int = 100,
    timer: Optional[Callable[[], int]] = None,
) -> Tuple[List[float], List[float]]:
    """dudect measurement harness: random class per measurement, inputs prepared before timing.

    1. Draw a class (A or B) uniformly at random for each of ``n_measurements`` slots.
    2. Prepare every input BEFORE timing (input generation never falls inside the timed region).
    3. Run ``warmup`` untimed calls, then time ``fn(input)`` slot by slot in the random order.

    Interleaving makes slow drift (thermal/frequency scaling, background load) hit both classes
    equally, which block collection does not.  Pure stdlib; ``seed`` only fixes the class order.
    """
    import random
    import time

    if isinstance(n_measurements, bool) or not isinstance(n_measurements, int) or n_measurements < 2 * MIN_TIMING_SAMPLES:
        raise ValueError(f"n_measurements must be an int >= {2 * MIN_TIMING_SAMPLES}")
    clock = timer or time.perf_counter_ns
    rng = random.Random(seed) if seed is not None else random.SystemRandom()
    classes = [rng.getrandbits(1) for _ in range(n_measurements)]
    inputs = [make_input_b() if c else make_input_a() for c in classes]
    for i in range(min(warmup, n_measurements)):
        fn(inputs[i])
    out_a: List[float] = []
    out_b: List[float] = []
    for c, x in zip(classes, inputs):
        t0 = clock()
        fn(x)
        dt = clock() - t0
        (out_b if c else out_a).append(float(dt))
    return out_a, out_b


def dudect_measure_and_test(
    fn: Callable[[Any], Any],
    make_input_a: Callable[[], Any],
    make_input_b: Callable[[], Any],
    n_measurements: int = 20000,
    *,
    threshold: float = DUDECT_STRICT_T_THRESHOLD,
    seed: Optional[int] = None,
) -> Dict[str, Any]:
    """Interleaved measurement + ``detect_timing_leakage_welch`` at the strict dudect threshold."""
    a, b = measure_interleaved(fn, make_input_a, make_input_b, n_measurements, seed=seed)
    res = detect_timing_leakage_welch(a, b, threshold=threshold)
    res["measurement"] = "random-interleaved (dudect harness)"
    return res


# ---------------------------------------------------------------------------
# Pillar 4B: TNN-UniversModel Dilution-Resistant Firewall Telemetry Anomaly Pipeline
# ---------------------------------------------------------------------------

_TLS_DOWNGRADE_REASONS = {
    "DisallowedGroupOrMissingAllowlist",
    "ForbiddenLegacyGroup",
    "LegacyTlsVersion",
    "ForbiddenCipherSuite",
}
_TLS_SMUGGLING_REASONS = {
    "DuplicateTlsExtension",
    "EXPECTED_CLIENT_HELLO",
    "EXPECTED_SERVER_HELLO",
    "EXPECTED_HRR_CLIENT_HELLO",
    "UNEXPECTED_PIPELINED_CLIENT_BYTES",
    "UNEXPECTED_DOUBLE_HRR_OR_TYPE",
    "MalformedPacket",
}
_TLS_SLOWLORIS_REASONS = {
    "READ_CLIENT_HELLO_FAILED",
    "READ_SERVER_HELLO_FAILED",
    "READ_HRR_CLIENT_HELLO_FAILED",
    "READ_HRR_SERVER_HELLO_FAILED",
    "MAX_CONCURRENT_CONNS",
    "UPSTREAM_CONNECT_FAILED",
}
_IKE_ATTACK_REASONS = {
    "ForbiddenIkeDhGroup",
    "MissingRfc8784Ppk",
    "Rfc8784NoPpkDowngrade",
    "MalformedPacket",
    "MAX_IKE_INFLIGHT",
}


def analyze_firewall_telemetry_anomalies(
    log_lines: Sequence[str],
    baseline_drop_ratio: float = 0.05,
) -> Dict[str, Any]:
    """Detect downgrade sprays, smuggling bursts, Slowloris floods & log tampering in `runux-crypto-fw` JSONL.

    Combines standardized latent rate drift with dilution-resistant absolute count thresholds so
    flooding 10,000 benign `ALLOW` lines CANNOT hide active downgrade/smuggling/log-corruption attacks.
    """
    if isinstance(baseline_drop_ratio, bool) or not isinstance(baseline_drop_ratio, (int, float)) or not math.isfinite(baseline_drop_ratio) or not (0.0 <= baseline_drop_ratio <= 1.0):
        raise ValueError("baseline_drop_ratio must be a finite float in [0.0, 1.0]")

    total_events = 0
    malformed_lines = 0
    allowed = 0
    dropped = 0
    tls_downgrades = 0
    tls_smuggling = 0
    slowloris_or_timeout = 0
    ike_downgrades = 0
    unclassified_drops = 0
    drop_reasons: Dict[str, int] = {}

    for raw in log_lines:
        if not isinstance(raw, str):
            malformed_lines += 1
            continue
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            malformed_lines += 1
            continue
        if not isinstance(obj, dict):
            malformed_lines += 1
            continue
        # Ignore startup lifecycle events (explicitly keyed with "event" and no "verdict")
        if "verdict" not in obj:
            if "event" in obj:
                continue
            malformed_lines += 1
            continue

        verdict = str(obj.get("verdict", "")).upper()
        proto = str(obj.get("proto", "")).lower()
        reason = str(obj.get("reason", ""))
        if verdict == "ALLOW":
            total_events += 1
            allowed += 1
        elif verdict == "DROP":
            total_events += 1
            dropped += 1
            drop_reasons[reason] = drop_reasons.get(reason, 0) + 1
            if proto == "tls":
                if reason in _TLS_DOWNGRADE_REASONS:
                    tls_downgrades += 1
                elif reason in _TLS_SMUGGLING_REASONS:
                    tls_smuggling += 1
                elif reason in _TLS_SLOWLORIS_REASONS:
                    slowloris_or_timeout += 1
                else:
                    unclassified_drops += 1
            elif proto == "ikev2":
                if reason in _IKE_ATTACK_REASONS:
                    ike_downgrades += 1
                else:
                    unclassified_drops += 1
            else:
                unclassified_drops += 1
        else:
            # Unknown/bogus verdict NEVER inflates total_events (blocks denominator dilution)
            malformed_lines += 1

    if total_events == 0:
        if malformed_lines >= 20:
            alert = "CRITICAL_ATTACK"
        elif malformed_lines > 0:
            alert = "ELEVATED"
        else:
            alert = "NO_TELEMETRY"
        return {
            "epistemic_tag": "HYPOTHETICAL_STRESS_TEST",
            "total_events": 0,
            "allowed": 0,
            "dropped": 0,
            "malformed_lines": malformed_lines,
            "drop_ratio": 0.0,
            "anomaly_score": round(malformed_lines / 5.0, 3),
            "alert_level": alert,
            "feature_vector": [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, round(malformed_lines / 5.0, 3)],
            "drop_reasons": {},
        }

    drop_ratio = dropped / total_events
    tls_down_rate = tls_downgrades / total_events
    tls_smug_rate = tls_smuggling / total_events
    slow_rate = slowloris_or_timeout / total_events
    ike_down_rate = ike_downgrades / total_events
    distinct_reasons = len(drop_reasons)
    malformed_ratio = malformed_lines / (total_events + malformed_lines)

    # 8-D latent drift combining normalized rates + absolute burst & log-integrity signals
    z_drop = max(0.0, (drop_ratio - float(baseline_drop_ratio)) / 0.10)
    z_tls_down = max(tls_down_rate / 0.05, tls_downgrades / 10.0)
    z_smug = max(tls_smug_rate / 0.02, tls_smuggling * 3.0)
    z_slow = max(slow_rate / 0.05, slowloris_or_timeout / 10.0)
    z_ike = max(ike_down_rate / 0.05, ike_downgrades / 10.0)
    z_div = max(0.0, (distinct_reasons - 1) / 1.5)
    z_malformed = malformed_lines / 5.0
    z_unclass = unclassified_drops / 10.0
    latent = [z_drop, z_tls_down, z_smug, z_slow, z_ike, z_div, z_malformed, z_unclass]
    anomaly_score = math.sqrt(sum(v * v for v in latent))

    # Dilution-resistant fail-closed alert thresholds (defeats single-bucket AND multi-bucket split dilution!)
    if (
        anomaly_score >= 6.0
        or dropped >= 15
        or tls_smuggling >= 2
        or tls_downgrades >= 10
        or ike_downgrades >= 10
        or slowloris_or_timeout >= 10
        or unclassified_drops >= 10
        or (drop_ratio >= 0.40 and dropped >= 4)
        or malformed_lines >= 20
        or (malformed_lines >= 5 and malformed_ratio >= 0.25)
    ):
        alert_level = "CRITICAL_ATTACK"
    elif anomaly_score >= 2.5 or tls_smuggling >= 1 or dropped >= 2 or malformed_lines > 0:
        alert_level = "ELEVATED"
    else:
        alert_level = "NORMAL"

    return {
        "epistemic_tag": "HYPOTHETICAL_STRESS_TEST",
        "total_events": total_events,
        "allowed": allowed,
        "dropped": dropped,
        "malformed_lines": malformed_lines,
        "drop_ratio": round(drop_ratio, 4),
        "anomaly_score": round(anomaly_score, 3),
        "alert_level": alert_level,
        "feature_vector": [round(v, 3) for v in latent],
        "breakdown": {
            "tls_downgrades": tls_downgrades,
            "tls_smuggling": tls_smuggling,
            "slowloris_or_timeout": slowloris_or_timeout,
            "ike_downgrades": ike_downgrades,
            "unclassified_drops": unclassified_drops,
            "distinct_drop_reasons": distinct_reasons,
        },
        "drop_reasons": drop_reasons,
    }


# ---------------------------------------------------------------------------
# Pillar 2: AutoevolveAI Negative-Control Self-Verification Harness
# ---------------------------------------------------------------------------

def run_autoevolve_negative_controls(inject_blinding_fault: bool = False) -> Dict[str, Any]:
    """Verify every Mini-CIRG detector catches injected synthetic breaks before certifying any repo.

    If ANY negative control fails to trigger, `all_controls_passed` is False and the GWAYA gate
    MUST fail closed (proven in `lean/MiniCirgGateSoundness.lean::gate_fail_closed_on_neg_control_failure`).
    """
    controls: List[Dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="socrate_negctrl_") as td:
        t = Path(td)

        # Control 1: Chrome 164 P-256 CA MUST trigger CRITICAL & non-compliant
        key_p = t / "neg_p256.key"
        pem_p = t / "neg_p256.pem"
        subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_p)],
            check=True, capture_output=True, text=True,
        )
        subprocess.run(
            ["openssl", "req", "-new", "-x509", "-key", str(key_p), "-out", str(pem_p), "-days", "1", "-subj", "/CN=NegCtrl-P256-CA"],
            check=True, capture_output=True, text=True,
        )
        pem_res = audit_pem_chain(pem_p)
        c1_ok = (not inject_blinding_fault) and (not pem_res["chrome_164_mar2027_compliant"]) and any(
            f["severity"] == "CRITICAL" for f in pem_res["findings"]
        )
        controls.append({
            "control_id": "NEG-CTRL-1-CHROME164-P256-CA",
            "expected": "CRITICAL finding & chrome_164_mar2027_compliant=False",
            "passed": bool(c1_ok),
        })

        # Control 2: Active weak TLS 1.2 + P-256 + ffdhe2048 config MUST fire ALL 3 rule IDs (W4-L1-H5)
        cfg_dir = t / "weak_cfg"
        cfg_dir.mkdir()
        (cfg_dir / "nginx.conf").write_text(
            "ssl_protocols TLSv1.2;\nssl_ecdh_curve prime256v1;\nssl_dhparam ffdhe2048;\n",
            encoding="utf-8",
        )
        cfg_res = audit_config_directory(cfg_dir)
        fired_rules = {f["rule_id"] for f in cfg_res["findings"]}
        expected_cfg_rules = {"tls-legacy-protocol", "ecc-p256-standalone", "crypto-deprecated-dh-ike"}
        c2_ok = expected_cfg_rules.issubset(fired_rules)
        controls.append({
            "control_id": "NEG-CTRL-2-PP26-4956-WEAK-TLS-CONFIG",
            "expected": "All 3 rules fire: tls-legacy-protocol, ecc-p256-standalone, crypto-deprecated-dh-ike",
            "passed": bool(c2_ok),
        })

        # Control 3: BN254 ecPairing (precompile 0x08) Solidity call MUST flag bn254_exposed=True
        bn_dir = t / "bn254_ctrl"
        bn_dir.mkdir()
        (bn_dir / "Groth16.sol").write_text(
            "contract NegCtrl { function v() external view { assembly { pop(staticcall(sub(gas(), 2000), 8, 0, 0, 0, 0x20)) } } }\n",
            encoding="utf-8",
        )
        bn_res = audit_bn254_directory(bn_dir)
        c3_ok = bool(bn_res["bn254_exposed"]) and any(
            f["rule_id"] == "bn254-precompile-ecpairing" for f in bn_res["findings"]
        )
        controls.append({
            "control_id": "NEG-CTRL-3-BN254-ECPAIRING-EXPOSURE",
            "expected": "bn254_exposed=True with bn254-precompile-ecpairing",
            "passed": bool(c3_ok),
        })

        # Control 4: RunuX wire filter MUST drop TLS P-256 ServerHello & IKEv2 Group 22
        sh_p256 = build_tls_handshake_record(2, [], key_share_group=0x0017, tls_version=0x0304)
        ike_g22 = build_ikev2_packet(IKE_EXCHANGE_SA_INIT, dh_groups_sa=[22], ke_dh_group=22, notify_types=[RFC8784_NOTIFY_USE_PPK])
        c4_ok = (
            inspect_tls_handshake_pp26_4956(sh_p256)["action"] == "DROP"
            and inspect_ikev2_pp26_4956(ike_g22)["action"] == "DROP"
        )
        controls.append({
            "control_id": "NEG-CTRL-4-RUNUX-WIRE-FILTER",
            "expected": "TLS P-256 & IKEv2 Group 22 both DROP",
            "passed": bool(c4_ok),
        })

        # Control 5: Dudect Welch's t-test detects 50ns leak & passes constant-time null
        np = require_numpy("socrate_crypto.mini_cirg (Dudect/telemetry statistics)")

        rng = np.random.default_rng(20261208)
        base_a = rng.normal(1000.0, 5.0, size=200)
        base_b_ct = rng.normal(1000.0, 5.0, size=200)
        base_b_leak = rng.normal(1050.0, 5.0, size=200)
        res_leak = detect_timing_leakage_welch(base_a, base_b_leak)
        res_ct = detect_timing_leakage_welch(base_a, base_b_ct)
        c5_ok = bool(res_leak["leak_detected"]) and (not bool(res_ct["leak_detected"]))
        controls.append({
            "control_id": "NEG-CTRL-5-DUDECT-TIMING-SENTINEL",
            "expected": "Leaky trace FAIL_TIMING_LEAK & constant-time trace PASS_CONSTANT_TIME",
            "passed": bool(c5_ok),
            "leaky_t": res_leak["abs_t_statistic"],
            "ct_t": res_ct["abs_t_statistic"],
        })

    all_passed = all(c["passed"] for c in controls)
    return {
        "epistemic_tag": "VERIFIED_MATH",
        "controls_total": len(controls),
        "controls_passed": sum(1 for c in controls if c["passed"]),
        "all_controls_passed": all_passed,
        "controls": controls,
    }


# ---------------------------------------------------------------------------
# Pillar 1: GWAYA Fail-Closed CI Gate & OASIS SARIF 2.1.0 Exporter
# ---------------------------------------------------------------------------

def _severity_to_sarif_level(severity: str) -> str:
    sev = severity.upper()
    if sev in ("CRITICAL", "HIGH"):
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def _severity_to_score_str(severity: str) -> str:
    sev = severity.upper()
    if sev == "CRITICAL":
        return "9.0"
    if sev == "HIGH":
        return "7.5"
    if sev == "MEDIUM":
        return "5.0"
    return "2.0"


def _normalize_sarif_uri_and_line(finding: Dict[str, Any], base_dir: Optional[Path]) -> Tuple[str, int]:
    """Extract normalized relative POSIX URI (preserving subdirs, zero host-path leaks) & startLine >= 1."""
    raw_file = finding.get("file")
    raw_loc = finding.get("location")
    line_raw = finding.get("line")
    parsed_line: Optional[int] = None

    if isinstance(line_raw, int) and not isinstance(line_raw, bool) and line_raw >= 1:
        parsed_line = line_raw

    path_str = ""
    if isinstance(raw_file, str) and raw_file.strip():
        path_str = raw_file.strip()
    elif isinstance(raw_loc, str) and raw_loc.strip():
        loc = raw_loc.strip()
        m = _LOCATION_LINE_RE.match(loc)
        if m:
            path_str = m.group(1)
            if parsed_line is None:
                cand_line = int(m.group(2))
                if cand_line >= 1:
                    parsed_line = cand_line
        else:
            path_str = loc

    if not path_str:
        return "cryptographic-target", parsed_line or 1

    # Normalize Windows backslashes to POSIX '/' per OASIS SARIF 2.1.0 §3.4.3 (W4-L2-M4)
    path_str = path_str.replace("\\", "/")

    # Handle relative paths directly without resolving against CWD (W4-L1-C1)
    p = Path(path_str)
    uri: str
    if p.is_absolute():
        if base_dir is not None:
            try:
                uri = p.resolve().relative_to(base_dir.resolve()).as_posix()
            except ValueError:
                uri = p.name or "cryptographic-target"
        else:
            uri = p.name or "cryptographic-target"
    else:
        # Preserve clean subdirectories while stripping any '..' traversal segments
        safe_parts = [part for part in p.parts if part not in ("", ".", "..")]
        uri = "/".join(safe_parts) if safe_parts else "cryptographic-target"

    return uri, parsed_line or 1


def export_sarif_210(
    findings: Sequence[Dict[str, Any]],
    base_dir: Optional[Path] = None,
    tool_version: str = "0.4.0-wave4",
) -> Dict[str, Any]:
    """Convert unified Mini-CIRG findings into valid OASIS SARIF 2.1.0 JSON for GitHub Code Scanning."""
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    rule_max_sev: Dict[str, int] = {}
    results: List[Dict[str, Any]] = []

    for f in findings:
        rule_id = str(f.get("rule_id") or f.get("id") or "socrate-crypto-finding")
        severity = str(f.get("severity", "INFO")).upper()
        sev_rank = _SEVERITY_RANK.get(severity, 0)
        title = str(f.get("title") or f.get("summary") or f.get("message") or rule_id)
        detail = str(f.get("detail") or f.get("remediation") or f.get("summary") or title)
        uri, start_line = _normalize_sarif_uri_and_line(f, base_dir)

        if rule_id not in rules_by_id:
            rule_max_sev[rule_id] = sev_rank
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": title[:200]},
                "fullDescription": {"text": detail[:500]},
                "defaultConfiguration": {"level": _severity_to_sarif_level(severity)},
                "properties": {"security-severity": _severity_to_score_str(severity)},
            }
        elif sev_rank > rule_max_sev[rule_id]:
            # Escalate rule descriptor severity to maximum seen (W4-L1-C1)
            rule_max_sev[rule_id] = sev_rank
            rules_by_id[rule_id]["defaultConfiguration"]["level"] = _severity_to_sarif_level(severity)
            rules_by_id[rule_id]["properties"]["security-severity"] = _severity_to_score_str(severity)

        fp = hashlib.sha256(f"{rule_id}|{uri}|{start_line}|{title}".encode("utf-8")).hexdigest()[:32]
        results.append({
            "ruleId": rule_id,
            "level": _severity_to_sarif_level(severity),
            "message": {"text": f"[{severity}] {title}: {detail}"},
            "partialFingerprints": {"primaryLocationLineHash": fp},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                        "region": {"startLine": start_line},
                    }
                }
            ],
        })

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SocrateAI-CryptoShield-MiniCIRG",
                        "version": tool_version,
                        "informationUri": "https://github.com/xaviercallens/SocrateAI-Scientific-CryptoShield",
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "results": results,
            }
        ],
    }


def _count_severities(findings: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        sev = str(f.get("severity", "INFO")).upper()
        if sev in counts:
            counts[sev] += 1
        else:
            counts["INFO"] += 1
    return counts


def _discover_x509_pem_files(target_dir: Path) -> List[Path]:
    """Safely discover `.pem`/`.crt`/`.cer` files containing X.509 CERTIFICATE blocks inside `target_dir`."""
    root_resolved = target_dir.resolve()
    found: List[Path] = []
    for path in sorted(target_dir.rglob("*")):
        rel = path.relative_to(target_dir)
        if any(part in _PEM_IGNORE_DIRS for part in rel.parts):
            continue
        if path.is_symlink():
            try:
                path.resolve().relative_to(root_resolved)
            except (ValueError, OSError, RuntimeError):
                continue
        if not path.is_file() or path.suffix.lower() not in _PEM_DISCOVERY_EXTS:
            continue
        try:
            head = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if "-----BEGIN " in head and "CERTIFICATE-----" in head:
            found.append(path)
    return found


_LEAN_ALLOWED_AXIOMS = {"propext", "Quot.sound"}
_LEAN_AXIOMS_LINE_RE = re.compile(r"depends on axioms:\s*\[([^\]]*)\]")
_LEAN_CUSTOM_AXIOM_RE = re.compile(r"(?:^|\s)(?:private\s+|protected\s+)?axiom\s+[A-Za-z_]", re.MULTILINE)


def _strip_lean_comments(src: str) -> str:
    """Strip Lean 4 nested `/- ... -/` block comments and `-- ...` line comments."""
    out: List[str] = []
    i = 0
    n = len(src)
    depth = 0
    while i < n:
        if depth == 0 and i + 1 < n and src[i] == "-" and src[i + 1] == "-":
            nl = src.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
            continue
        if i + 1 < n and src[i] == "/" and src[i + 1] == "-":
            depth += 1
            i += 2
            continue
        if depth > 0 and i + 1 < n and src[i] == "-" and src[i + 1] == "/":
            depth -= 1
            i += 2
            continue
        if depth == 0:
            out.append(src[i])
        i += 1
    return "".join(out)


def _verify_lean_dir_zero_sorry(lean_dir: Path) -> Dict[str, Any]:
    """Recursively kernel-check all `.lean` files under `lean_dir` with strict constructive axiom allowlist."""
    if not lean_dir.is_dir():
        return {"passed": False, "reason": f"lean_dir not found: {lean_dir}", "files_checked": 0}
    root_resolved = lean_dir.resolve()
    lean_files: List[Path] = []
    for lf in sorted(lean_dir.rglob("*.lean")):
        if lf.is_symlink():
            try:
                lf.resolve().relative_to(root_resolved)
            except (ValueError, OSError, RuntimeError):
                continue
        if lf.is_file():
            lean_files.append(lf)
    if not lean_files:
        return {"passed": False, "reason": "No .lean files found in lean_dir", "files_checked": 0}
    lean_bin = shutil.which("lean") or str(Path.home() / ".elan/bin/lean")
    if not Path(lean_bin).exists():
        return {"passed": False, "reason": "lean binary not installed (fail-closed)", "files_checked": 0}
    # Lean runs with cwd=lean_dir so elan picks up the repo's ./lean-toolchain pin.
    # Resolve the toolchain once up front: when elan has to fetch the pinned toolchain lazily, its
    # download/progress output must not be mixed into (and fail) the first proof check.
    try:
        warm = subprocess.run([lean_bin, "--version"], cwd=root_resolved, capture_output=True, text=True, timeout=900)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"passed": False, "reason": f"lean toolchain not usable (fail-closed): {exc}", "files_checked": 0}
    if warm.returncode != 0:
        return {
            "passed": False,
            "reason": "lean toolchain not usable (fail-closed)",
            "files_checked": 0,
            "lean_diagnostics": (warm.stdout + warm.stderr)[-2000:],
        }
    for lf in lean_files:
        src_no_comments = _strip_lean_comments(lf.read_text(encoding="utf-8", errors="ignore"))
        if _LEAN_CUSTOM_AXIOM_RE.search(src_no_comments):
            return {"passed": False, "reason": f"Forbidden custom `axiom` declaration in {lf.name}", "files_checked": len(lean_files)}
        proc = subprocess.run([lean_bin, str(lf.resolve())], cwd=root_resolved, capture_output=True, text=True)
        out = proc.stdout + proc.stderr
        if proc.returncode != 0 or "sorryAx" in out or "Classical.choice" in out or "warning:" in out:
            diag = [ln for ln in out.splitlines() if "error" in ln or "warning:" in ln or "sorryAx" in ln or "Classical.choice" in ln]
            return {
                "passed": False,
                "reason": f"Lean check failed on {lf.name}",
                "files_checked": len(lean_files),
                "lean_returncode": proc.returncode,
                "lean_diagnostics": "\n".join(diag[:20])[:4000] or out[-4000:],
            }
        for m in _LEAN_AXIOMS_LINE_RE.finditer(out):
            used = {tok.strip() for tok in m.group(1).split(",") if tok.strip()}
            disallowed = sorted(used - _LEAN_ALLOWED_AXIOMS)
            if disallowed:
                return {"passed": False, "reason": f"Disallowed Lean axioms {disallowed} in {lf.name}", "files_checked": len(lean_files)}
    return {
        "passed": True,
        "files_checked": len(lean_files),
        "proof_scope_caveat": LEAN_PROOF_SCOPE_CAVEAT,
    }


def _extract_custody_findings(cust_rep: Dict[str, Any], manifest_path: Path) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for acc in cust_rep.get("accounts", []):
        sev = str(acc.get("risk_level", "INFO")).upper()
        if sev in ("CRITICAL", "HIGH", "MEDIUM"):
            acct_type = acc.get("script_or_account_type") or acc.get("script_type") or "unknown"
            rule_id = acc.get("rule_id") or "secp256k1-exposed-pubkey-custody"
            summary = acc.get("summary") or "On-chain secp256k1 public key exposure detected"
            remediation = acc.get("remediation") or "Migrate funds to hash-hidden unspent address or CommitRevealCustodyVault."
            out.append({
                "rule_id": rule_id,
                "severity": sev,
                "title": f"{summary} ({acc.get('chain', 'unknown')}/{acct_type})",
                "detail": remediation,
                "file": str(manifest_path),
                "line": 1,
            })
    return out


def _build_custody_minimal_cbom(cust_rep: Dict[str, Any]) -> Dict[str, Any]:
    """Emit a valid CycloneDX 1.6 CBOM when only `--custody-manifest` was supplied (W4-L1-M3, W4-L2-M1)."""
    accounts = cust_rep.get("accounts", [])
    exposed_count = sum(1 for a in accounts if a.get("pubkey_exposed_on_chain"))
    components = [
        {
            "type": "cryptographic-asset",
            "bom-ref": "crypto-algo-secp256k1",
            "name": "secp256k1",
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": "signature",
                    "curve": "secp256k1",
                    "classicalSecurityLevel": 127,
                },
            },
            "properties": [
                {"name": "socrateai:custody_accounts_scanned", "value": str(len(accounts))},
                {"name": "socrateai:exposed_accounts", "value": str(exposed_count)},
            ],
        }
    ]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "SocrateAI-CryptoShield-MiniCIRG",
                        "version": "0.4.0-wave4",
                        "authors": [{"name": "SocrateAI Scientific Cryptography"}],
                    }
                ]
            },
        },
        "components": components,
    }


def run_gwaya_ci_gate(
    target_dir: Optional[Path] = None,
    pem_path: Optional[Path] = None,
    custody_manifest: Optional[Path] = None,
    lean_dir: Optional[Path] = None,
    timing_traces: Optional[Tuple[Sequence[float], Sequence[float]]] = None,
    run_neg_controls: bool = True,
    inject_blinding_fault: bool = False,
    sarif_out: Optional[Path] = None,
    cbom_out: Optional[Path] = None,
) -> Dict[str, Any]:
    """Execute the Lean-verified fail-closed GWAYA Mini-CIRG CI/CD cryptographic release gate.

    Verdict law (1-to-1 with `lean/MiniCirgGateSoundness.lean::evalGate`):
      PASS iff CRITICAL == 0 AND HIGH == 0 AND neg_controls_passed AND lean_zero_sorry AND timing_leak_free.
    """
    if target_dir is None and pem_path is None and custody_manifest is None:
        raise ValueError("GWAYA gate requires at least one scan target (--dir, --pem, or --custody-manifest)")

    unified_findings: List[Dict[str, Any]] = []
    sub_reports: Dict[str, Any] = {}
    discovered_pems: List[Path] = []

    if target_dir is not None:
        if not target_dir.exists() or not target_dir.is_dir():
            raise ValueError(f"target_dir does not exist or is not a directory: {target_dir}")
        cfg_rep = audit_config_directory(target_dir)
        bn_rep = audit_bn254_directory(target_dir)
        sub_reports["config_audit"] = cfg_rep
        sub_reports["bn254_audit"] = bn_rep
        for f in cfg_rep.get("findings", []):
            unified_findings.append(dict(f))
        for f in bn_rep.get("findings", []):
            unified_findings.append(dict(f))

        # Auto-discover X.509 PEM/CRT/CER chains inside target_dir (W4-L1-C2)
        discovered_pems = _discover_x509_pem_files(target_dir)
        pem_dir_audits: List[Dict[str, Any]] = []
        for dpem in discovered_pems:
            rel_pem = dpem.relative_to(target_dir).as_posix()
            try:
                prep = audit_pem_chain(dpem)
                pem_dir_audits.append({"file": rel_pem, "chrome_164_mar2027_compliant": prep["chrome_164_mar2027_compliant"], "findings_count": len(prep["findings"])})
                for f in prep.get("findings", []):
                    item = dict(f)
                    item["file"] = rel_pem
                    item.setdefault("line", 1)
                    unified_findings.append(item)
            except Exception as exc:
                unified_findings.append({
                    "rule_id": "pem-parse-error-fail-closed",
                    "severity": "HIGH",
                    "title": f"Unparseable X.509 PEM artifact: {rel_pem}",
                    "detail": str(exc),
                    "file": rel_pem,
                    "line": 1,
                })
        sub_reports["discovered_pem_audits"] = pem_dir_audits

        # Fail closed on empty/unsupported-only target_dir (W4-L1-C2)
        total_artifacts = int(cfg_rep.get("files_scanned", 0)) + int(bn_rep.get("files_scanned", 0)) + len(discovered_pems)
        if total_artifacts == 0:
            unified_findings.append({
                "rule_id": "minicirg-no-scannable-artifacts",
                "severity": "CRITICAL",
                "title": "No scannable cryptographic configs, contracts, or X.509 PEMs found in target_dir",
                "detail": "Refusing fail-open PASS on empty or unsupported-only target directory.",
                "file": target_dir.name or "target_dir",
                "line": 1,
            })

    pem_valid_for_cbom = False
    if pem_path is not None:
        if not pem_path.exists() or not pem_path.is_file():
            raise ValueError(f"pem_path does not exist or is not a file: {pem_path}")
        try:
            pem_rep = audit_pem_chain(pem_path)
            pem_valid_for_cbom = True
            sub_reports["pem_audit"] = pem_rep
            for f in pem_rep.get("findings", []):
                item = dict(f)
                item["file"] = str(pem_path)
                item.setdefault("line", 1)
                unified_findings.append(item)
        except Exception as exc:
            # Fail closed on corrupt/unparseable explicit PEM without crashing CLI (W4-L2-M2)
            unified_findings.append({
                "rule_id": "pem-parse-error-fail-closed",
                "severity": "HIGH",
                "title": f"Unparseable X.509 PEM artifact: {pem_path.name}",
                "detail": str(exc),
                "file": str(pem_path),
                "line": 1,
            })

    cust_rep = None
    if custody_manifest is not None:
        if not custody_manifest.exists() or not custody_manifest.is_file():
            raise ValueError(f"custody_manifest does not exist or is not a file: {custody_manifest}")
        cust_rep = audit_secp256k1_custody_file(custody_manifest)
        sub_reports["custody_audit"] = cust_rep
        unified_findings.extend(_extract_custody_findings(cust_rep, custody_manifest))

    # Optional Lean 4 zero-sorry check (1-to-1 with lean/MiniCirgGateSoundness.lean)
    lean_zero_sorry = True
    if lean_dir is not None:
        lres = _verify_lean_dir_zero_sorry(lean_dir)
        sub_reports["lean_verification"] = lres
        lean_zero_sorry = bool(lres["passed"])
        if not lean_zero_sorry:
            unified_findings.append({
                "rule_id": "minicirg-lean4-verification-failed",
                "severity": "CRITICAL",
                "title": "Lean 4 constructive zero-sorry proof check failed",
                "detail": str(lres.get("reason", "Lean proof verification failed")),
                "file": lean_dir.name or "lean",
                "line": 1,
            })

    # Optional Dudect timing-leak check (1-to-1 with lean/MiniCirgGateSoundness.lean)
    timing_leak_free = True
    if timing_traces is not None:
        tres = detect_timing_leakage_welch(timing_traces[0], timing_traces[1])
        sub_reports["timing_verification"] = tres
        timing_leak_free = not bool(tres["leak_detected"])
        if not timing_leak_free:
            max_abs_t = max(
                abs(float(tres.get("t_statistic", 0.0))),
                abs(float(tres.get("order2_t_statistic", 0.0))),
                abs(float(tres.get("cropped_t_statistic", 0.0))),
            )
            unified_findings.append({
                "rule_id": "minicirg-dudect-timing-leak",
                "severity": "CRITICAL",
                "title": f"Constant-time leakage detected ({tres.get('leak_order', 'TIMING')}: Welch |t|={round(max_abs_t, 4)} > {tres['threshold']})",
                "detail": "Execution timing depends on secret class; replace with constant-time primitives.",
                "file": "timing-traces",
                "line": 1,
            })

    # Pillar 2: AutoevolveAI Negative-Control Self-Verification
    if run_neg_controls:
        neg_ctrl = run_autoevolve_negative_controls(inject_blinding_fault=inject_blinding_fault)
        neg_passed = bool(neg_ctrl["all_controls_passed"])
    else:
        neg_ctrl = {
            "epistemic_tag": "VERIFIED_MATH",
            "controls_total": 0,
            "controls_passed": 0,
            "all_controls_passed": False,
            "reason": "NEGATIVE_CONTROLS_DISABLED_FAIL_CLOSED",
        }
        neg_passed = False

    if not neg_passed:
        unified_findings.append({
            "rule_id": "minicirg-negative-control-failure",
            "severity": "CRITICAL",
            "title": "AutoevolveAI negative-control self-check failed (possible blinded scanner)",
            "detail": "Refusing to certify repository because synthetic vulnerability controls did not all fire.",
            "file": "minicirg-gate",
            "line": 1,
        })

    sev_counts = _count_severities(unified_findings)
    gate_pass = (
        sev_counts["CRITICAL"] == 0
        and sev_counts["HIGH"] == 0
        and neg_passed
        and lean_zero_sorry
        and timing_leak_free
    )

    # Export SARIF 2.1.0 & CycloneDX 1.6 CBOM
    sarif_doc = export_sarif_210(unified_findings, base_dir=target_dir)
    if sarif_out is not None:
        sarif_out.parent.mkdir(parents=True, exist_ok=True)
        sarif_out.write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")

    cbom_doc = None
    if target_dir is not None or pem_valid_for_cbom:
        cbom_doc = build_cyclonedx_cbom(target_dir=target_dir, pem_path=pem_path if pem_valid_for_cbom else None)
    elif cust_rep is not None:
        cbom_doc = _build_custody_minimal_cbom(cust_rep)
    if cbom_out is not None and cbom_doc is not None:
        cbom_out.parent.mkdir(parents=True, exist_ok=True)
        cbom_out.write_text(json.dumps(cbom_doc, indent=2) + "\n", encoding="utf-8")

    return {
        "gate": "SocrateAI-MiniCIRG-GWAYA",
        "version": "0.4.0-wave4",
        "verdict": "PASS" if gate_pass else "FAIL",
        "exit_code": 0 if gate_pass else 1,
        "severity_counts": sev_counts,
        "negative_controls": neg_ctrl,
        "lean_zero_sorry": lean_zero_sorry,
        "timing_leak_free": timing_leak_free,
        "finding_count": len(unified_findings),
        "findings": unified_findings,
        "sarif_results_count": len(sarif_doc["runs"][0]["results"]),
        "cbom_components_count": len(cbom_doc["components"]) if cbom_doc else 0,
        "sub_reports": sub_reports,
    }


# ---------------------------------------------------------------------------
# Pillar 3: AMCP Multi-Repo / Fleet Cryptographic Posture Scanner
# ---------------------------------------------------------------------------

def scan_amcp_fleet(
    manifest: Dict[str, Any],
    base_dir: Optional[Path] = None,
    run_neg_controls: bool = True,
) -> Dict[str, Any]:
    """Scan a multi-service/multi-repo fleet manifest with monotone fail-closed verdict composition.

    Follows `lean/MiniCirgGateSoundness.lean::evalGate_merge_homomorphism`:
    if ANY service in the fleet fails (or has invalid types, path traversal outside `base_dir`,
    duplicate names, or 0 scannable artifacts), the fleet verdict is FAIL.
    """
    if not isinstance(manifest, dict) or not isinstance(manifest.get("targets"), list) or len(manifest["targets"]) == 0:
        raise ValueError("AMCP fleet manifest must contain a non-empty 'targets' list")

    neg_ctrl = run_autoevolve_negative_controls() if run_neg_controls else {
        "all_controls_passed": False,
        "controls_total": 0,
        "controls_passed": 0,
        "reason": "NEGATIVE_CONTROLS_DISABLED_FAIL_CLOSED",
    }

    total_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    target_results: List[Dict[str, Any]] = []
    passing_targets = 0
    seen_names: set = set()
    base_resolved = base_dir.resolve() if base_dir is not None else None

    def _resolve_contained(raw_val: Any, field_name: str) -> Optional[Path]:
        if raw_val is None:
            return None
        if not isinstance(raw_val, str) or not raw_val.strip():
            raise ValueError(f"Target field '{field_name}' must be a non-empty string")
        p = Path(raw_val)
        if base_resolved is not None:
            cand = (p if p.is_absolute() else (base_resolved / p)).resolve()
            try:
                cand.relative_to(base_resolved)
            except ValueError as exc:
                raise ValueError(f"Path traversal blocked for '{field_name}': {raw_val} escapes base_dir") from exc
            return cand
        return p

    for idx, raw_t in enumerate(manifest["targets"]):
        if not isinstance(raw_t, dict):
            target_results.append({
                "name": f"target-{idx}",
                "verdict": "FAIL",
                "error": "MALFORMED_TARGET_ENTRY",
                "severity_counts": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            })
            total_counts["CRITICAL"] += 1
            continue

        raw_name = raw_t.get("name")
        name = str(raw_name).strip() if isinstance(raw_name, str) and raw_name.strip() else f"target-{idx}"
        if name in seen_names:
            total_counts["CRITICAL"] += 1
            target_results.append({
                "name": name,
                "verdict": "FAIL",
                "error": f"DUPLICATE_TARGET_NAME: {name}",
                "severity_counts": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                "finding_count": 1,
            })
            continue
        seen_names.add(name)

        try:
            t_dir = _resolve_contained(raw_t.get("dir"), "dir")
            t_pem = _resolve_contained(raw_t.get("pem"), "pem")
            t_cust = _resolve_contained(raw_t.get("custody_manifest"), "custody_manifest")

            sub_findings: List[Dict[str, Any]] = []
            if t_dir is None and t_pem is None and t_cust is None:
                raise ValueError("Target specifies no dir, pem, or custody_manifest")
            if t_dir is not None:
                if not t_dir.is_dir():
                    raise ValueError(f"Directory not found: {t_dir}")
                cfg_rep = audit_config_directory(t_dir)
                bn_rep = audit_bn254_directory(t_dir)
                sub_findings.extend(cfg_rep.get("findings", []))
                sub_findings.extend(bn_rep.get("findings", []))
                dpems = _discover_x509_pem_files(t_dir)
                for dpem in dpems:
                    sub_findings.extend(audit_pem_chain(dpem).get("findings", []))
                if int(cfg_rep.get("files_scanned", 0)) + int(bn_rep.get("files_scanned", 0)) + len(dpems) == 0:
                    sub_findings.append({
                        "rule_id": "minicirg-no-scannable-artifacts",
                        "severity": "CRITICAL",
                        "title": f"No scannable artifacts in target '{name}'",
                    })
            if t_pem is not None:
                if not t_pem.is_file():
                    raise ValueError(f"PEM file not found: {t_pem}")
                sub_findings.extend(audit_pem_chain(t_pem).get("findings", []))
            if t_cust is not None:
                if not t_cust.is_file():
                    raise ValueError(f"Custody manifest not found: {t_cust}")
                crep = audit_secp256k1_custody_file(t_cust)
                sub_findings.extend(_extract_custody_findings(crep, t_cust))

            sc = _count_severities(sub_findings)
            for k in total_counts:
                total_counts[k] += sc[k]
            t_pass = (sc["CRITICAL"] == 0 and sc["HIGH"] == 0 and bool(neg_ctrl["all_controls_passed"]))
            if t_pass:
                passing_targets += 1
            target_results.append({
                "name": name,
                "verdict": "PASS" if t_pass else "FAIL",
                "severity_counts": sc,
                "finding_count": len(sub_findings),
            })
        except Exception as exc:  # fail-closed on invalid/missing/traversing target
            total_counts["CRITICAL"] += 1
            target_results.append({
                "name": name,
                "verdict": "FAIL",
                "error": str(exc),
                "severity_counts": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                "finding_count": 1,
            })

    fleet_pass = (
        total_counts["CRITICAL"] == 0
        and total_counts["HIGH"] == 0
        and bool(neg_ctrl["all_controls_passed"])
        and passing_targets == len(target_results)
    )
    readiness_pct = round(100.0 * passing_targets / len(target_results), 1)
    return {
        "scanner": "SocrateAI-MiniCIRG-AMCP-Fleet",
        "version": "0.4.0-wave4",
        "fleet_verdict": "PASS" if fleet_pass else "FAIL",
        "targets_total": len(target_results),
        "targets_passing": passing_targets,
        "fleet_readiness_pct": readiness_pct,
        "aggregate_severity_counts": total_counts,
        "negative_controls": neg_ctrl,
        "targets": target_results,
    }
