"""Phase 5A — Structured AI-Math Claim Signal Taxonomy & Concrete Asymptotic Crossover Engine.

Strictly separates four orthogonal dimensions for late-2026 AI-assisted mathematical claims:
  1. `direct_break_risk` (0.0..100.0): verified direct cryptographic break against deployed sizes.
     Always 0.0 for global number-theory / rank results (BSD over Q, RH/GRH, Tate-Shafarevich)
     and galactic-threshold asymptotic proofs (n >= 2^29 vs deployed n = 256).
  2. `transferable_method_watch`: LOW | MEDIUM | HIGH | LOW_OFFENSIVE_HIGH_SUPPLYCHAIN — whether
     the underlying mathematical framework (e.g., Arithmetic Tensor Geometry) warrants defensive
     monitoring and crypto-agility readiness.
  3. `verification_stage`: EXTERNAL_CLAIM_UNVERIFIED | PREPRINT_UNVERIFIED_MATHEMATICS |
     MACHINE_CHECKED_PARTIAL | MACHINE_CHECKED_STATEMENT | LOCAL_LEAN_COMPILED_STATEMENT |
     AUDITED_PARTIAL_MIXED | HUMAN_DEFINITION_AUDITED | PEER_REVIEWED.
  4. `concrete_parameter_threshold`: explicit concrete parameter boundary vs deployed NIST/CNSA sizes.

Epistemic isolation invariant (M4): Nothing in this module alters composite curve risk scores or
tiers in `socrate_crypto.risk_engine.assess_curve()`. All subexponential crossover scenarios carry
`epistemic_tag = "HYPOTHETICAL"` and explicitly report omitted `o(1)` terms and unit caveats.
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Sequence, Tuple

from .epistemic import (
    EXTERNAL_CLAIM_UNVERIFIED,
    HYPOTHETICAL,
    PREPRINT,
    VERIFIED_MATH,
)

VALID_VERIFICATION_STAGES = frozenset({
    "EXTERNAL_CLAIM_UNVERIFIED",
    "PREPRINT_UNVERIFIED_MATHEMATICS",
    "MACHINE_CHECKED_PARTIAL",
    "MACHINE_CHECKED_STATEMENT",
    "LOCAL_LEAN_COMPILED_STATEMENT",
    "AUDITED_PARTIAL_MIXED",
    "HUMAN_DEFINITION_AUDITED",
    "PEER_REVIEWED",
})

VALID_TRANSFERABLE_WATCH = frozenset({
    "LOW",
    "MEDIUM",
    "HIGH",
    "LOW_OFFENSIVE_HIGH_SUPPLYCHAIN",
})


@dataclass(frozen=True)
class AiMathClaimSignal:
    """Four-axis structured record for an AI-assisted mathematical or cryptanalytic claim."""

    signal_id: str
    title: str
    authors_or_org: str
    published_date: str
    source_url: str
    epistemic_tag: str
    verification_stage: str
    direct_break_risk: float
    transferable_method_watch: str
    concrete_parameter_threshold: str
    affected_families: Tuple[str, ...]
    unaffected_families: Tuple[str, ...]
    operational_guidance: str


AI_MATH_SIGNAL_REGISTRY: Tuple[AiMathClaimSignal, ...] = (
    AiMathClaimSignal(
        signal_id="OPENAI-BSD-RANK-2026-12-19",
        title="On the Birch and Swinnerton-Dyer Conjecture for elliptic curves over Q",
        authors_or_org="OpenAI (math repository, family 386)",
        published_date="2026-12-19",
        source_url="https://www.alphaxiv.org/abs/2612.birch-and-swinnerton-dyer-rank-conjecture",
        epistemic_tag=PREPRINT,
        verification_stage="MACHINE_CHECKED_STATEMENT",
        direct_break_risk=0.0,
        transferable_method_watch="HIGH",
        concrete_parameter_threshold=(
            "N/A for E(F_p) ECDLP: proves global rank(E(Q)) = ord_{s=1} L(E,s) over Q; "
            "supplies no bounded-height lifting oracle from E(F_p) to E(Q). "
            "MIT A. Sutherland reported 48/48 Lean Comparator checks PASS (Dec 20, 2026); "
            "896-page manuscript not yet human peer-reviewed."
        ),
        affected_families=("Classical ECC (strategic watch only)", "Pairing ECC (strategic watch only)"),
        unaffected_families=("FIPS 203 ML-KEM", "FIPS 204 ML-DSA", "FIPS 205 SLH-DSA", "HQC", "AES-256", "SHA-384/512"),
        operational_guidance=(
            "Do NOT perform panic rotations from BSD alone. Keep/accelerate planned hybrid ML-KEM "
            "(X25519MLKEM768 / SecP384r1MLKEM1024), RFC 8784 PPK-256, and BN254 -> STARK exit."
        ),
    ),
    AiMathClaimSignal(
        signal_id="OPENAI-ATG-2026-12-11",
        title="Arithmetic Tensor Geometry (asymptotic tensor spectra & arithmetic complexity)",
        authors_or_org="OpenAI (math repository, family 382/379)",
        published_date="2026-12-11",
        source_url="https://github.com/openai/math/blob/main/history.md",
        epistemic_tag=PREPRINT,
        verification_stage="MACHINE_CHECKED_PARTIAL",
        direct_break_risk=0.0,
        transferable_method_watch="HIGH",
        concrete_parameter_threshold=(
            "General mathematical framework applied to matrix multiplication, VP!=VNP, abc, Vojta, ERH, Beal, BSD; "
            "no finite-field ECDLP or lattice attack published as of 2026-12-25."
        ),
        affected_families=("Classical ECC (transferability watch)", "Pairing ECC / Semaev / Weil descent watch"),
        unaffected_families=("FIPS 205 SLH-DSA", "LMS/XMSS", "AES-256", "ChaCha20-Poly1305", "SHA-384/512"),
        operational_guidance=(
            "Maintain up-to-date CycloneDX 1.6 CBOM and crypto-agility drills; avoid relying solely "
            "on longer classical curves (P-384/P-521) as a substitute for hybrid PQC."
        ),
    ),
    AiMathClaimSignal(
        signal_id="OPENAI-TATE-SHAFAREVICH-2026-12-19",
        title="Finiteness of Tate-Shafarevich groups of abelian varieties over number fields",
        authors_or_org="OpenAI (math repository, family 386)",
        published_date="2026-12-19",
        source_url="https://github.com/openai/math/blob/main/history.md",
        epistemic_tag=PREPRINT,
        verification_stage="MACHINE_CHECKED_STATEMENT",
        direct_break_risk=0.0,
        transferable_method_watch="MEDIUM",
        concrete_parameter_threshold=(
            "Number-field finiteness result (606 pp.); yields no finite-field discrete-log or factoring algorithm."
        ),
        affected_families=("Abelian-variety arithmetic watch",),
        unaffected_families=("Classical ECC (direct)", "FIPS 203 ML-KEM", "FIPS 204 ML-DSA", "FIPS 205 SLH-DSA", "AES-256"),
        operational_guidance="No cryptographic action triggered; monitor peer review.",
    ),
    AiMathClaimSignal(
        signal_id="ZHANG-ECDLP-L-HALF-2026-12-16",
        title="Elliptic Curve Discrete Logarithms in L_q[1/2, sqrt(12)] Time (unreviewed preprint)",
        authors_or_org="kzoacn/math (Hexagon preprint v1)",
        published_date="2026-12-16",
        source_url="https://i10x.ai/news/elliptic-curve-discrete-logarithm-l-half-codex-preprint-p-256-pollard-rho",
        epistemic_tag=PREPRINT,
        verification_stage="PREPRINT_UNVERIFIED_MATHEMATICS",
        direct_break_risk=0.0,
        transferable_method_watch="HIGH",
        concrete_parameter_threshold=(
            "Leading term L_q[1/2, sqrt(12)] gives ~2^151.5 steps at 256 bits (slower than 2^128 Pollard-rho), "
            "crossing below Pollard-rho only above ~388 bits (ignoring unquantified o(1) and unit differences)."
        ),
        affected_families=("Classical ECC (diminishing return for P-384/P-521 if constants fall)",),
        unaffected_families=("FIPS 203 ML-KEM", "FIPS 204 ML-DSA", "FIPS 205 SLH-DSA", "HQC", "AES-256"),
        operational_guidance=(
            "No emergency key rotation from this preprint alone; confirms BSI (Dec 18, 2026) warning that "
            "longer classical curves do not replace hybrid ML-KEM."
        ),
    ),
    AiMathClaimSignal(
        signal_id="ANTHROPIC-LATTICES-2026-11-30",
        title="Quasi-polynomial quantum lattice algorithms (anthropics/formal-math/lattices)",
        authors_or_org="Anthropic / Claude (Lean 4 formalization)",
        published_date="2026-11-30",
        source_url="https://github.com/anthropics/formal-math",
        epistemic_tag=PREPRINT,
        verification_stage="LOCAL_LEAN_COMPILED_STATEMENT",
        direct_break_risk=0.0,
        transferable_method_watch="MEDIUM",
        concrete_parameter_threshold=(
            "Compiled PaperDefs/P01/Cases.lean requires ring dimension n >= 2^29 (536,870,912) for key recovery "
            "and n >= 2^30 (1,073,741,824) for message recovery vs deployed FIPS 203/204 n = 256 (gap >= 2^21x)."
        ),
        affected_families=("Asymptotic structured-lattice theory (non-practical at deployed n=256)",),
        unaffected_families=("FIPS 203 ML-KEM-512/768/1024 (deployed n=256)", "FIPS 204 ML-DSA", "HQC", "FIPS 205 SLH-DSA", "AES-256"),
        operational_guidance=(
            "Continue deploying FIPS 203 ML-KEM and FIPS 204 ML-DSA; pair with algorithmic diversity "
            "(HQC / RFC 8784 PPK-256 / SLH-DSA) for high-assurance long-lived estates."
        ),
    ),
    AiMathClaimSignal(
        signal_id="ANTHROPIC-CRYPTO-NOTES-2026-12-22",
        title="222 AI-authored cryptography notes (anthropics/crypto-notes) & Symbolic Software / UWaterloo audits",
        authors_or_org="Anthropic + Symbolic Software (Dec 23) + M. Rubinstein / UWaterloo (Dec 25)",
        published_date="2026-12-22",
        source_url="https://symbolic.software/blog/2026-12-23-anthropic-crypto-dump/",
        epistemic_tag=PREPRINT,
        verification_stage="AUDITED_PARTIAL_MIXED",
        direct_break_risk=0.0,
        transferable_method_watch="LOW_OFFENSIVE_HIGH_SUPPLYCHAIN",
        concrete_parameter_threshold=(
            "Zero attacks against ECDLP/DLP/RSA/PQC across all 223 folders. Audit exposed Verification Facade "
            "risks (vacuous bounds in 000005/000006/000007, Apple M2 GoFetch DMP & AMD Zen 5 DVFS leaks on "
            "CT-proved 000003, LLM-as-Judge contamination in 000090)."
        ),
        affected_families=("AI-generated crypto supply chain", "Unverified constant-time claims"),
        unaffected_families=("Audited OpenSSL 3.5+", "BoringSSL", "AWS-LC", "liboqs", "RustCrypto audited crates"),
        operational_guidance=(
            "Never deploy AI-generated crypto code solely on a 'proved in Lean' badge; enforce binary ELF CT, "
            "mutation testing, target-CPU dudect, and deterministic non-LLM oracles."
        ),
    ),
    AiMathClaimSignal(
        signal_id="ALPOGE-CLAUDE-RH-GRH",
        title="Claimed Lean 4 formal proof of RH/GRH for Dirichlet L-functions (Alpoge & Claude)",
        authors_or_org="Alpoge & Claude (unverified public claim)",
        published_date="2026-11-20",
        source_url="https://github.com/xaviercallens/SocrateAI-Scientific-CryptoShield",
        epistemic_tag=EXTERNAL_CLAIM_UNVERIFIED,
        verification_stage="EXTERNAL_CLAIM_UNVERIFIED",
        direct_break_risk=0.0,
        transferable_method_watch="LOW",
        concrete_parameter_threshold="Even if RH/GRH holds, direct break risk is 0.0 for all deployed symmetric, ECC, RSA, and PQC schemes.",
        affected_families=("Conditional primality/class-group proofs (made unconditional only)",),
        unaffected_families=("All deployed symmetric, ECC, RSA, and PQC algorithms",),
        operational_guidance="No cryptographic break; retain EXTERNAL_CLAIM_UNVERIFIED marker.",
    ),
)


def list_ai_math_claim_signals() -> List[Dict[str, Any]]:
    """Return all structured AI-math claim signals as plain JSON-serializable dictionaries."""
    return [asdict(s) for s in AI_MATH_SIGNAL_REGISTRY]


def get_ai_math_claim_signal(signal_id: str) -> AiMathClaimSignal:
    """Lookup a single claim signal by exact `signal_id` (fail-closed KeyError if absent)."""
    for sig in AI_MATH_SIGNAL_REGISTRY:
        if sig.signal_id == signal_id:
            return sig
    raise KeyError(f"Unknown AI-math claim signal: {signal_id}")


def _log2_l_notation(bits: float, alpha: float, c: float) -> float:
    """Leading-term log2(L_{2^b}[alpha, c]) = (c / ln 2) * (b * ln 2)^alpha * (ln(b * ln 2))^(1 - alpha)."""
    ln_q = bits * math.log(2.0)
    ln_ln_q = math.log(ln_q)
    return (c / math.log(2.0)) * (ln_q ** alpha) * (ln_ln_q ** (1.0 - alpha))


def compute_asymptotic_crossover(
    alpha: float,
    c: float,
    *,
    deployed_bits: Sequence[int] = (256, 384, 521),
    max_search_bits: int = 100_000,
) -> Dict[str, Any]:
    """Compute concrete bit-security & exact Pollard-rho crossover for a leading-term L_q[alpha, c] model.

    Pure analytical sensitivity tool (`HYPOTHETICAL` — omits unquantified `o(1)` terms and mixes
    asymptotic step models with Pollard-rho group operations). Strictly isolated from `risk_engine`.
    """
    if isinstance(alpha, bool) or not isinstance(alpha, (int, float)) or not math.isfinite(alpha) or not (0.0 < alpha < 1.0):
        raise ValueError(f"alpha must satisfy 0 < alpha < 1, got {alpha!r}")
    if isinstance(c, bool) or not isinstance(c, (int, float)) or not math.isfinite(c) or c <= 0.0:
        raise ValueError(f"c must be a finite positive constant, got {c!r}")
    if not deployed_bits:
        raise ValueError("deployed_bits must be non-empty")

    bits_list: List[int] = []
    for b in deployed_bits:
        if isinstance(b, bool) or not isinstance(b, int) or b < 16:
            raise ValueError(f"Each bit-width must be an int >= 16, got {b!r}")
        bits_list.append(b)

    evaluations: List[Dict[str, Any]] = []
    for b in bits_list:
        l_log2 = _log2_l_notation(float(b), float(alpha), float(c))
        rho_log2 = b / 2.0
        evaluations.append({
            "bits": b,
            "pollard_rho_log2": round(rho_log2, 2),
            "l_notation_leading_log2": round(l_log2, 2),
            "beats_pollard_rho_leading_term": bool(l_log2 < rho_log2),
            "delta_vs_rho_bits": round(l_log2 - rho_log2, 2),
        })

    # Find exact crossover bit-width where L_{2^b}[alpha, c] drops below Pollard-rho (b / 2).
    # For 0 < alpha < 1, L_log2(b) / b -> 0 as b -> inf, so a unique large-b crossover exists.
    def gap(b_val: float) -> float:
        return _log2_l_notation(b_val, float(alpha), float(c)) - (b_val / 2.0)

    crossover_bits: float | None = None
    lo = 16.0
    if gap(lo) <= 0.0:
        crossover_bits = lo
    else:
        hi = 32.0
        while hi <= float(max_search_bits) and gap(hi) > 0.0:
            lo = hi
            hi *= 2.0
        if gap(min(hi, float(max_search_bits))) <= 0.0:
            hi = min(hi, float(max_search_bits))
            for _ in range(80):
                mid = 0.5 * (lo + hi)
                if gap(mid) > 0.0:
                    lo = mid
                else:
                    hi = mid
            crossover_bits = round(hi, 2)

    by_bits = {e["bits"]: e for e in evaluations}
    p384_marginal_gain: float | None = None
    if 256 in by_bits and 384 in by_bits:
        p384_marginal_gain = round(
            by_bits[384]["l_notation_leading_log2"] - by_bits[256]["l_notation_leading_log2"],
            2,
        )

    beats_256 = bool(by_bits[256]["beats_pollard_rho_leading_term"]) if 256 in by_bits else any(
        e["beats_pollard_rho_leading_term"] for e in evaluations
    )
    verdict = (
        "BELOW_POLLARD_RHO_AT_256_HYPOTHETICAL"
        if beats_256
        else "ASYMPTOTIC_ONLY_SLOWER_THAN_RHO_AT_256"
    )

    return {
        "schema": "socrateai.ai_math_asymptotic_crossover/v1",
        "epistemic_tag": HYPOTHETICAL,
        "isolated_from_risk_engine": True,
        "formula": "L_q[alpha, c] = exp(c * (ln q)^alpha * (ln ln q)^(1 - alpha)), o(1) omitted",
        "alpha": float(alpha),
        "c": float(c),
        "crossover_below_pollard_rho_bits": crossover_bits,
        "p384_marginal_gain_over_256_bits": p384_marginal_gain,
        "pollard_rho_p384_marginal_gain_bits": 64.0,
        "verdict": verdict,
        "caveat": (
            "Leading term only (o(1) omitted; compares abstract complexity steps against Pollard-rho group "
            "operations). Demonstrates diminishing marginal gain of P-384/P-521 if a real subexponential "
            "algorithm achieves small c, reinforcing hybrid ML-KEM over classical curve-length bumps."
        ),
        "evaluations": evaluations,
    }


def compute_lattice_threshold_gap(required_n: int, *, deployed_n: int = 256) -> Dict[str, Any]:
    """Quantify the concrete dimension gap between an asymptotic lattice theorem and deployed FIPS 203/204."""
    if isinstance(required_n, bool) or not isinstance(required_n, int) or required_n < 1:
        raise ValueError(f"required_n must be a positive int, got {required_n!r}")
    if isinstance(deployed_n, bool) or not isinstance(deployed_n, int) or deployed_n < 1:
        raise ValueError(f"deployed_n must be a positive int, got {deployed_n!r}")
    ratio = required_n / float(deployed_n)
    log2_gap = round(math.log2(ratio), 4)
    return {
        "epistemic_tag": VERIFIED_MATH,
        "required_n": required_n,
        "deployed_n": deployed_n,
        "factor_above_deployed": round(ratio, 4),
        "log2_factor_above_deployed": log2_gap,
        "practical_break_at_deployed_n": bool(required_n <= deployed_n),
    }


def render_crossover_markdown(report: Dict[str, Any]) -> str:
    """Render asymptotic crossover analysis as GitHub-flavored Markdown."""
    lines = [
        f"# AI-Math Asymptotic Crossover Sensitivity (`L_q[{report['alpha']}, {report['c']:.4f}]`)",
        "",
        f"- **Epistemic Tag:** `{report['epistemic_tag']}` (`isolated_from_risk_engine={report['isolated_from_risk_engine']}`)",
        f"- **Crossover below Pollard-rho (`b/2`):** `{report['crossover_below_pollard_rho_bits']}` bits",
        f"- **Verdict:** `{report['verdict']}`",
    ]
    if report.get("p384_marginal_gain_over_256_bits") is not None:
        lines.append(
            f"- **P-384 marginal gain over P-256:** `+{report['p384_marginal_gain_over_256_bits']} bits` "
            f"(vs `+{report['pollard_rho_p384_marginal_gain_bits']} bits` under Pollard-rho)"
        )
    lines.extend([
        "",
        "| Curve Bits | Pollard-rho (`log2`) | `L_q[alpha,c]` Leading (`log2`) | Delta vs Rho | Beats Pollard-rho? |",
        "| ---: | ---: | ---: | ---: | :---: |",
    ])
    for ev in report["evaluations"]:
        lines.append(
            f"| {ev['bits']} | {ev['pollard_rho_log2']:.2f} | {ev['l_notation_leading_log2']:.2f} | "
            f"{ev['delta_vs_rho_bits']:+.2f} | {'YES' if ev['beats_pollard_rho_leading_term'] else 'NO'} |"
        )
    lines.extend(["", f"> {report['caveat']}", ""])
    return "\n".join(lines)
