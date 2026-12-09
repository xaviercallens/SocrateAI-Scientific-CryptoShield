# Contributing, Reproducing & Joining the Red-Alert Review Team

Thank you for helping make **SocrateAI Scientific CryptoShield `v2.0.0`** a transparent, battle-tested, open-source cryptographic shield for SMEs, open-source maintainers, and enterprise teams!

---

## 1. Reproduce Everything Yourself in 2–5 Minutes

Before trusting any claim in this repository, **reproduce every verification gate locally**:

```bash
# 1. Verify pinned ECDSA-P384 signed threat feed (1 second)
PYTHONPATH=src python3 -m socrate_crypto.cli threat-feed --verify --require-signed

# 2. Run the 10-Scenario Adversarial Leak-Resilience Gate (5 seconds)
PYTHONPATH=src python3 -W error::SyntaxWarning -m socrate_crypto.cli leak-audit --strict

# 3. Verify all 10 historical 1997-1998 NIST/X9.62 drand48 curve seeds bit-for-bit (1 second)
PYTHONPATH=src python3 -m socrate_crypto.cli verify-seeds

# 4. Run zero-unsafe #![no_std] Rust policy core & edge firewall tests (3 seconds)
cargo test --manifest-path patches/wave3/runux_kernel/Cargo.toml
cargo run  --manifest-path sdk/rust_embed_example/Cargo.toml

# 5. Independently kernel-check all 5 constructive Lean 4.36.0 proofs (0 sorry, 0 Classical.choice)
for f in lean/*.lean; do lean "$f"; done

# 6. Run live loopback wire-level firewall validation (TLS 1.3 Hybrid PQC, HRR+CCS, QUIC/ECH/0-RTT, IKEv2 PPK)
bash deploy/local_validate_firewall.sh

# 7. Run the complete Python + Lean + Rust + GUI + CrowdShield + Plan B test suite (65+ tests)
PYTHONPATH=src python3 -W error::SyntaxWarning -m unittest discover -s tests -v

# 8. Run the unified 9-Pillar Release Dress Rehearsal (SHA-256 sealed evidence JSON)
PYTHONPATH=src python3 -m socrate_crypto.cli dress-rehearsal --include-live-local --out /tmp/v2_dress_rehearsal.json
```

---

## 2. How to Contribute & Improve CryptoShield

We welcome high-signal contributions in five areas:
1. **Red-Alert Adversarial Testing & Bypass Discovery:** Submit minimal PoCs breaking a parser, scanner rule, dry-run diff rewriter, Docker/systemd hardening flag, or constant-time invariant — every confirmed finding becomes a permanent regression test in `tests/test_socrate_crypto.py`.
2. **New Plan B Drop-In Templates (`patches/industry_plan_b/`):** Add hardened, zero-self-audit-finding templates for additional proxies, cloud load balancers, HSM/KMS integrations, VPN gateways, or ZK/STARK toolchains.
3. **Standard Algorithm Matcher Profiles (`src/socrate_crypto/standard_matcher.py`):** Expand beyond 43 profiles with exact IANA/OID/RFC/NIST references and strict worst-case risk precedence.
4. **Constructive Lean 4 Formalizations (`lean/`):** Extend formal verification with zero `sorry`, zero `admit`, and zero `Classical.choice`.
5. **Zero-PII CrowdShield Telemetry (`crowd_reports/`):** Share sanitized, opt-in wire-attack signatures (see `.github/workflows/crowd-intel-merge.yml`: max 1 report per PR, zero PII/IPs, protected compliant allowlist enforced fail-closed).

---

## 3. Mandatory Pull Request Quality Bar

Every PR must satisfy all four engineering invariants:
- **Strict Epistemic Separation (`AGENTS.md`):** Clearly distinguish `VERIFIED_MATH`/`PEER_REVIEWED`, `OFFICIAL_POLICY`, `COMMUNITY_TELEMETRY`, and `HYPOTHETICAL_STRESS_TEST`. Never present speculative hypotheses as proven breaks.
- **Zero-Dependency CLI/GUI Startup:** Keep `shield-gui`, `threat-feed`, `standard_matcher`, `crowd_intel`, and `jepa_sec_gwaya` runnable on Python 3.11 stdlib alone (`0` mandatory `numpy` import at startup).
- **Fail-Closed & Zero-Unsafe:** Zero `unsafe` blocks in Rust `runux_kernel`; every new security control must ship with negative-control & adversarial regression tests passing under `-W error::SyntaxWarning`.
- **Independent Red-Team Sign-Off:** Security-critical PRs undergo independent adversarial review (`crypto-redteam-attacker` / Red-Alert team) until `0` CRITICAL/HIGH/MEDIUM findings remain.
