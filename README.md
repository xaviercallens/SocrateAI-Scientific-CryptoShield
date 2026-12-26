# SocrateAI-Scientific-CryptoShield

**Turnkey Open-Source Intelligent Cryptographic Firewall Shield (Default-ON Hybrid PQC + Multi-Record TLS Reassembly + QUIC/0-RTT Blocks, Monitor-by-Default with `--mode enforce`), Real-Time Risk Web GUI, Pinned ECDSA-P384 Signed Threat-Intel Feed, 43-Profile Standard Algorithm Matcher (incl. `AES-256-GCM-SIV`), 10-Scenario Adversarial Leak-Resilience Gate, Constructive Lean 4 Proofs (5 Proofs, 0 `sorry`), and Fail-Closed Mini-CIRG CI/CD Gate — Built for Cryptographers, SMEs/PMEs & Open-Source Projects.**

[![CI](https://github.com/xaviercallens/SocrateAI-Scientific-CryptoShield/actions/workflows/cryptoshield-ci.yml/badge.svg?branch=main)](https://github.com/xaviercallens/SocrateAI-Scientific-CryptoShield/actions/workflows/cryptoshield-ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Lean 4.36.0](https://img.shields.io/badge/Lean_4.36.0_(pinned)-5_Constructive_Proofs_(0_sorry)-brightgreen.svg)](#5-five-constructive-lean-4360-formal-proofs-0-sorryax-0-classicalchoice)
[![Rust Zero-Unsafe](https://img.shields.io/badge/Rust-no__std_%7C_0_unsafe-orange.svg)](#6-live-real-world-validation-local-host--low-cost-gcp-e2-micro-spot-vm)
[![Leak-Shield Gate](https://img.shields.io/badge/10--Scenario_Leak_Gate-10%2F10_(checked_in_CI)-success.svg)](#3b-10-scenario-adversarial-leak-resilience-shield-v160-leak-shield)
[![Release](https://img.shields.io/badge/Release-v2.27.0-blueviolet.svg)](CHANGELOG.md)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/xaviercallens/SocrateAI-Scientific-CryptoShield/badge)](https://scorecard.dev/viewer/?uri=github.com/xaviercallens/SocrateAI-Scientific-CryptoShield)

> **Quick links:** [One-Page Threat Model](docs/THREAT_MODEL.md) · [Small Teams 15-Min Guide](docs/SMALL_TEAMS.md) · [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [Security Policy](SECURITY.md)

> **What the CI badge covers:** every push/PR re-runs the Lean 4 proof check (toolchain pinned in [`lean-toolchain`](lean-toolchain)), the Python/Lean/Rust test suite, `cargo test`, the local firewall validation, the 10-scenario leak gate, the signed threat-feed check and the Mini-CIRG gate ([workflow](.github/workflows/cryptoshield-ci.yml)). Figures labelled *one-off measurement* below (e.g. the GCP Spot VM results) were recorded once and are **not** re-measured by CI.
[![Red-Alert Review](https://img.shields.io/badge/Community-Call_to_Reproduce_%26_Red--Alert_Review-red.svg)](#8-call-to-community-reproduce-improve--red-alert-team-review)

> **Review status.** Until December 2026 every "red-team", "3-loop" or "4-loop" sign-off in this repository was an **internal review by the authors' AI agents** (see [`.agents/agents/`](.agents/agents/)); **no external audit had been performed**. The first external review is the December 2026 independent validation: [`reports/independent_validation_2026-12.md`](reports/independent_validation_2026-12.md), which lists every finding, its severity, and the change that addresses it.

---

## Why CryptoShield? (Protect Small Companies & Open-Source Projects *Today*)

Small businesses (PMEs/startups) and open-source maintainers rarely have a dedicated cryptography team, yet face immediate real-world deadlines and threats:
- **Deadlines cited by this project:** a Google Chrome 164 distrust of `P-256` WebPKI CA chains on **March 15, 2027**, and an **NSA PP-26-4956** advisory banning `TLS < 1.3` and IKEv2 Groups 22–24. Both are *unverifiable from public sources at time of review* (`EXTERNAL_CLAIM_UNVERIFIED`); the published NIST IR 8547 initial public draft (Nov 2024) deprecates 112-bit RSA/ECC after 2030 and disallows RSA/ECC at 128 bits and above after 2035.
- **Evolving AI & Math Discoveries:** preprint figures (`ePrint 2026/280` 1,193 logical qubits on P-256, `arXiv:2603.28846` 480k physical qubits on `secp256k1`, `ePrint 2026/2831` `95.4`-bit classical STNFS on `BN254`; all `PREPRINT`, *unverifiable from public sources at time of review*) would shift cryptographic risk if confirmed.
- **Leaks & Wire Attacks:** Hardcoded private keys, JWT `alg: none`, `ssh-rsa`, `AES-ECB`, TLS downgrade sprays, and pipelined multi-record smuggling hit small teams first.

**SocrateAI CryptoShield** drops in front of any existing application **without rewriting your app or terminating TLS** (`1.12 MB` RSS in a one-off measurement on a GCP `e2-micro` VM), gives you a **zero-dependency bilingual (FR/EN) Web Dashboard** to see alerts and fix risks in minutes, and stays **continuously updatable** through cryptographically verified **Threat-Intelligence Feeds** as new leaks, AI discoveries, and attacks emerge.

```mermaid
flowchart LR
    INET["Internet / Clients"] --> FW["runux-crypto-fw (v2.0.0)<br/>Zero-Unsafe Rust Edge Shield<br/>Hybrid PQC Policy | Multi-Record TLS | QUIC/0-RTT Drop<br/>monitor default, --mode enforce"]
    FW -- "ALLOW: TLS 1.3 RFC 10024 Hybrid PQC<br/>IKEv2 ECP-384 + RFC 8784 PPK" --> APP["Your Existing App / Proxy<br/>Nginx, Caddy, HAProxy, K8s, VPN"]
    FW -- "WOULD_DROP / DROP on server selection: P-256,<br/>Standalone P-384*, QUIC, 0-RTT, Smuggling (JSONL Logs)" --> GUI["CryptoShield Web GUI (:8484)<br/>Alerts, Plan B Scan, 43-Profile Matcher & CBOM"]
    FEED["Pinned ECDSA-P384 Signed Threat Feed<br/>Leaks + AI Discoveries + Wire Signatures<br/>Domain-Separated Sig + Anti-Downgrade + Anti-Rollback"] --> GUI
    REPO["Your Repo / Binary DER / Non-PEM / CBOM<br/>(Read-Only Jailed Scan)"] --> GUI
    CI["GitHub Actions Mini-CIRG + 10-Scenario Leak Gate<br/>SARIF 2.1.0 + CycloneDX 1.6 CBOM + Order-2 Dudect"] --> REPO
```

> **Epistemic Contract (per-output tags, `src/socrate_crypto/epistemic.py`)**  
> Every output of the mathematical models carries one of these tags:
> - **`VERIFIED_MATH`** — recomputed or machine-checked here: curve parameters, algebraic identities in Lean 4.36.0 (`0 sorryAx`, `0 Classical.choice`, `0` custom axioms), and the bit-for-bit `drand48` regeneration of the 1997–1998 NIST/X9.62 seeds.
> - **`PUBLISHED_VALUE`** — numbers copied from peer-reviewed publications (e.g. Häner et al. 2020, Semaev 2004).
> - **`OFFICIAL_POLICY`** — standards with a cited primary source (`FIPS 203/204/205`, `SP 800-208`, `CNSA 2.0`, the Nov 2024 `NIST IR 8547` initial public draft, `RFC 8446/8784/9370/7748`). A CI test requires `source_url` + `retrieved_utc`, or `source_status: "unverifiable_offline"`, for each such source.
> - **`PREPRINT`** — IACR ePrint / arXiv figures (`ePrint 2026/280`, `ePrint 2026/2831`, `arXiv:2603.28846`, `arXiv:2505.15917`, `ePrint 2016/1123`).
> - **`EXTRAPOLATED`** — this repository's own fits or scalings of those anchors to other curves.
> - **`HYPOTHETICAL`** — sensitivity knobs and unanchored constants, such as the cube-root $O(2^{r/3})$ stress term (no classical $O(r^{1/3})$ ECDLP algorithm is known). It is shown in its own column and never changes a risk tier.
> - **`EXTERNAL_CLAIM_UNVERIFIED`** — claims that are *unverifiable from public sources at time of review* and are kept, labelled, rather than deleted: `ePrint 2026/280`, `ePrint 2026/2831`, `arXiv:2603.28846` (also tagged `PREPRINT`), "`RFC 10024`" (its codepoints 0x11EB/0x11EC/0x11ED match the IANA registry regardless), "`NSA PP-26-4956`", the Chrome 164 date, the "Alpöge & Claude RH/GRH" proof claim, and the CIRG quasi-polynomial lattice claim.
>
> Risk scores and tiers are a `MODEL_OUTPUT (hand-weighted)`.

---

## What this tool does and does not protect against if elliptic-curve cryptography weakens

This section summarises the strategic conclusion of the [December 2026 independent validation](reports/independent_validation_2026-12.md).

**Order of exposure** if the elliptic-curve discrete logarithm problem (ECDLP) weakens, whether through a classical structural advance or a quantum computer:
1. **Recorded ECDHE traffic** (harvest now, decrypt later). This is irreversible, so key exchange comes first.
2. **Long-lived ECDSA/EdDSA keys with known public keys**: CAs, code signing, JWKS, SSH CAs, exposed `secp256k1` keys.
3. **Short-lived leaf keys.**

**P-384 is not a mitigation against a structural ECDLP advance.** It is the same problem with a larger parameter: it helps against generic-size attacks only, and is broken by Shor like every other curve. Keep it where CNSA 1.0 compliance requires it, not as a hedge. Diversify away from ECC instead:

| Goal | Recommended | Why |
| :--- | :--- | :--- |
| **Confidentiality** | Hybrid **ML-KEM**: TLS `X25519MLKEM768` / `SecP384r1MLKEM1024`, SSH `mlkem768x25519-sha256`, IKEv2 RFC 9370. Add an independent symmetric layer: **RFC 8784 PPK** for IKEv2 and **WireGuard PSK** | The ML-KEM share protects recorded traffic even if ECDH falls; a PSK/PPK also survives a lattice break |
| **WebPKI authentication (interim)** | **RSA-3072/4096** | The only drop-in WebPKI hedge against a classical-only ECDLP break that clients accept today |
| **Authentication (target)** | **ML-DSA** or **SLH-DSA**, with **LMS/XMSS** (SP 800-208) for firmware, where clients allow | Not based on any discrete-logarithm problem |

**Where CryptoShield genuinely shortens time-to-rotate:** inventory (`industry-plan --dir`, `match-standards`, `cbom`), the fail-closed CI gate with SARIF output, detection of `P-256` and `RSA-2048` CAs (`audit-pki --pem`), policy kept as data, and the Plan B patch templates (once validation findings P1/P2 are fixed). **What it does not do:** it does not make any ECC key safer, it cannot protect traffic that was already recorded, and the inline firewall should run in monitor mode (the default in this release series) until you have measured which clients enforcement would block. Validation findings W1–W5 (browsers and common OpenSSL clients dropped, IKEv2 rekeys failing) are addressed in this release series; see [`docs/wire-policy.md`](docs/wire-policy.md).

---

## 1. Turnkey Deployment in 1–5 Minutes (SMEs & Open-Source Projects)

Choose the deployment path that fits your team — **no enterprise license, no vendor lock-in, ~50 MB total RAM**:

> **Small team or open-source maintainer?** [docs/SMALL_TEAMS.md](docs/SMALL_TEAMS.md) is a 15-minute path: one scan, a committed baseline so only *new* findings fail, a one-step GitHub Action (`action.yml`) with SARIF code-scanning alerts, and a pre-commit hook.

| Deployment Mode | Setup Time | Cost / Footprint | What You Get Immediately | Command / Entry Point |
| :--- | :---: | :---: | :--- | :--- |
| **0. One-Command Quick-Protect (OSS & Enterprise CLI, Zero Dependencies)** | **60 sec** | Python 3.11 stdlib only (`pip install socrate-crypto`, works outside a checkout) | Preflight (`doctor`), full config + secret + X.509 cert (`--dir`) + JDK `java.security` + custody audit, CycloneDX 1.6 CBOM, non-lockout dry-run diffs, Option B strongSwan 5.9/6.0 selection, signed threat-feed verify, and staged rollout bundle | `socrate-crypto quick-protect --dir . --profile oss --out-dir ../cryptoshield-out` |
| **1. Local Web GUI & Risk Console (Zero Dependencies)** | **1 min** | Python 3.11 stdlib only (`0` pip installs) | Bilingual FR/EN Web Dashboard at `http://127.0.0.1:8484`: Live Firewall Alerts, Read-Only Plan B Repo Scan + Dry-Run Diffs, 43-Profile Standard/OID Matcher (incl. `AES-256-GCM-SIV`), CycloneDX 1.6 CBOM Checker, and Pinned ECDSA-P384 Threat-Feed Updater | `bash deploy/shield_quickstart.sh --scan-dir /path/to/project` |
| **2. Docker Compose Turnkey Stack (Firewall + Web GUI)** | **2 min** | ~50 MB RAM total (`read_only`, `cap_drop: ALL`, `ulimits: core=0`) | Monitor-by-default Hybrid PQC `runux-crypto-fw` on `:8443/tcp` (TLS), `:8443/udp` (QUIC block), `:8500/udp` (IKEv2 PPK) + `cryptoshield-gui` dashboard locked to `127.0.0.1:8484` with mandatory Bearer token | [`sdk/docker/docker-compose.shield-gui.yml`](sdk/docker/docker-compose.shield-gui.yml) |
| **3. Multi-Cloud 3-Minute First-Level Shield (GCP / AWS / K8s)** | **3 min** | ~\$2–\$6/mo (`e2-micro` Spot VM; `1.12–1.20 MB` RSS, one-off measurement) or native AWS/K8s | Unified dry-run-by-default launcher for GCP Spot VM (`systemd 1.2 OK`), AWS ALB PQ TLS 1.3 + CloudFront `TLSv1.3_2025` Terraform, and Kubernetes `ingress-nginx` + `cert-manager` P-384 | [`deploy/cloud_quickstart.sh`](deploy/cloud_quickstart.sh) |
| **4. GitHub Actions Fail-Closed CI Gate (SARIF 2.1.0)** | **2 min** | Free (GitHub Actions) | Blocks PRs introducing P-256 CAs, weak TLS/IKE, hardcoded keys, or BN254 precompiles; self-checks with 5 `AutoevolveAI` negative controls | [`sdk/github-action/cryptoshield-gate-template.yml`](sdk/github-action/cryptoshield-gate-template.yml) |
| **5. Embed `#![no_std]` Rust Crate Directly** | **5 min** | Zero `unsafe`, zero heap | Drop-in TLS 1.3 (incl. HRR) & IKEv2/RFC 8784 PPK wire inspection inside any Rust proxy, service, or kernel | [`sdk/rust_embed_example/src/main.rs`](sdk/rust_embed_example/src/main.rs) |

### Quickstart Commands

```bash
# Fastest Path — One-Command Open-Source or Enterprise Quick-Protect (works after `pip install` outside any checkout!)
# Open-source / SME fast CI triage (read-only on target; exits 1 on CRITICAL findings):
socrate-crypto quick-protect --dir . --profile oss --out-dir ../cryptoshield-out --format md
# Enterprise SecOps (strict fail-on HIGH, CycloneDX 1.6 CBOM, non-lockout diffs, strongSwan 5.9/6.0 selection):
socrate-crypto quick-protect --dir /path/to/infra --profile enterprise --out-dir /tmp/cryptoshield-out --fail-on high

# Step 0 — One-Command Environment Preflight (Python, OpenSSL ML-KEM, Docker, Rust, Ports, Signed Feed)
PYTHONPATH=src python3 -m socrate_crypto.cli doctor
# (Machine-readable JSON: `PYTHONPATH=src python3 -m socrate_crypto.cli doctor --json`)

# Option A — Launch the Turnkey Web GUI locally (zero pip dependencies!)
bash deploy/shield_quickstart.sh --scan-dir .
# -> Open http://127.0.0.1:8484 (FR/EN toggle, strict CSP, loopback-only by default)

# Option B — Launch Hardened Firewall Shield + Web GUI via Docker Compose (2 minutes!)
# Monitor-by-default Hybrid PQC + UDP:8443 QUIC block + Core-Dump 0 + read-only non-root containers
bash deploy/cloud_quickstart.sh --check-only
CRYPTOSHIELD_AUTH_TOKEN="$(openssl rand -hex 24)" \
SCAN_TARGET="$(pwd)/your-app" \
docker compose -f sdk/docker/docker-compose.shield-gui.yml up -d --build
# -> Shield protects :8443/tcp (TLS), :8443/udp (QUIC drop), :8500/udp (IKEv2); GUI at http://127.0.0.1:8484

# Option C — Preview 3-Minute Cloud First-Level Protection (GCP Spot VM, AWS ALB/CloudFront, Kubernetes)
bash deploy/cloud_quickstart.sh --target gcp
bash deploy/cloud_quickstart.sh --target aws
bash deploy/cloud_quickstart.sh --target k8s

# Option D — 60-Second End-to-End Interactive CLI Showcase (needs the numpy extra: pip install -e ".[sim]")
PYTHONPATH=src python3 examples/community_quickstart_demo.py
```

---

## 2. Updatable Threat-Intelligence Feed (Leaks, AI Discoveries & New Attacks)

CryptoShield separates its **declarative threat intelligence** ([`feeds/cryptoshield_threat_feed_v1.json`](feeds/cryptoshield_threat_feed_v1.json)) from the compiled firewall binary so small teams can stay current in seconds as new leaks, AI cryptanalysis preprints, or wire attacks appear — **with zero code execution from feed files**:

- **4 Tracked Intelligence Categories:** `LEAK_OR_BREACH`, `AI_MATH_DISCOVERY`, `WIRE_ATTACK_SIGNATURE`, and `POLICY_MANDATE`.
- **Fail-Closed Verification on Every Update:**
  1. **Pinned Offline ECDSA-P384-SHA384 Signature** (`PINNED_FEED_PUBKEY_PEM`) over a domain-separated preimage (`CRYPTOSHIELD-FEED-V1|<alg>|<key_id>|<canonical_body>`) binding `feed_signer_key_id` + canonical SHA-256 (`feed_sha256`), plus optional **HMAC-SHA384** operator trust key via `--feed-hmac-env`.
  2. Strict **monotonic `sequence_number`** anti-rollback AND **anti-downgrade protection** (refuses to overwrite a signed feed with an unsigned feed; remote `--fetch-url` enforces `require_signed=True` by default).
  3. **SSRF-hardened HTTPS fetcher** (blocks `http://`, `file://`, redirects, private/loopback/metadata IPs, and payloads `> 2 MiB`).
  4. **Automatic Telemetry Correlation:** Matches live `runux-crypto-fw` JSONL drop reasons directly against active threat advisories inside the Web GUI.

```bash
# Verify the active sealed & ECDSA-P384 signed threat feed (fail-closed)
PYTHONPATH=src python3 -m socrate_crypto.cli threat-feed --verify --require-signed

# Apply a new verified threat-feed JSON locally (rejects unsigned downgrades)
PYTHONPATH=src python3 -m socrate_crypto.cli threat-feed --apply new_threat_feed.json --require-signed

# Pull the latest signed community feed over HTTPS (enforces require_signed=True by default)
PYTHONPATH=src python3 -m socrate_crypto.cli threat-feed \
  --fetch-url https://raw.githubusercontent.com/xaviercallens/SocrateAI-Scientific-CryptoShield/main/feeds/cryptoshield_threat_feed_v1.json --require-signed
```

---

## 3. Open-Source Collective Defense ("CrowdShield") & Lightweight Open-Weights `GWAYA` / `JEPA-Sec` AI (`v1.4.0`)

Inspired by CrowdStrike / CrowdSec collective defense — but **100% open source, opt-in, zero-PII, and backed by GitHub** — every SME or open-source shield can share verified attack patterns so the entire community is protected within minutes:

```mermaid
flowchart LR
    S1["Shield Node A (SME / OSS)<br/>runux-crypto-fw + JEPA-Sec Micro"] -- "1. Opt-In Zero-PII Report<br/>(No raw IPs, No keys, SHA-256)" --> GH["GitHub Community Repo<br/>crowd_reports/*.json PR / Issue"]
    S2["Shield Node B (Independent)"] -- "2. Independent Confirmation" --> GH
    GH -- "3. CI Gate: Zero-PII + Protected Allowlist<br/>+ Byzantine Quorum (>=2 shields)" --> FEED["Signed Threat-Intel Feed<br/>feeds/cryptoshield_threat_feed_v1.json"]
    FEED -- "4. Pinned-IP TLS 1.3 Pull<br/>+ Anti-Rollback Seq Check" --> S3["All Community Shields Worldwide"]
```

- **Zero-PII & Opt-In Only:** Never phones home automatically. Raw IPv4/IPv6 addresses, emails, private keys, and tokens are blocked fail-closed; optional subnet bucketing uses `HMAC-SHA256` with a mandatory high-entropy secret salt (never a public `YYYY-MM-DD` date) over `/24` or `/48` prefixes.
- **Anti-Sybil Quorum & Outage-Proof Allowlist:** Requires `>= 2` distinct GitHub accounts (`--min-quorum 2`; since v2.25.0 counted from PR author provenance, not self-chosen anon ids; submitting a report reveals your GitHub identity) (`.github/workflows/crowd-intel-merge.yml` enforces max 1 report file per community PR + maintainer review), majority/median voting against rogue inflation, and an **immutable protected allowlist** (`PROTECTED_COMPLIANT_STANDARDS` + catalog cross-check) guaranteeing crowd reports can **never** flag `P-384`, `TLS 1.3`, `AES-256-GCM`, `RFC 8784 PPK`, or `RFC 10024` / `CNSA 2.0` standards. Promoted community entries are strictly tiered as `COMMUNITY_TELEMETRY` (distinct from `OFFICIAL_POLICY`).

### Lightweight Open-Weights Models (`GWAYA` & `JEPA-Sec`) — Defense, Analysis, Both & Safe Adaptation

| Model Profile | Family | Role / Mode | Size & Latency (CPU-Only) | Runtime & Format | Deterministic Safety Guardrail |
| :--- | :---: | :---: | :--- | :--- | :--- |
| **`jepa-sec-micro-v1`** | **JEPA-Sec** | **Defense** (Real-time latent anomaly detection) | **`4 MB` RAM · `0.3 ms`** (8D→6D ref / 1.2M INT8 ONNX scale-up) | **Built-in pure Python live** (`models/jepa_sec_micro_open_weights_v1.json`, `<10 KB` SHA-256 sealed) | Advisory anomaly & CrowdShield trigger only; **cannot** relax deterministic `runux-crypto-fw` DROP rules |
| **`gwaya-codeguard-slm-1.5b`** | **GWAYA** | **Analysis** (Plain FR/EN diagnosis & Plan B patch drafting) | **`~1.4 GB` RAM · `~850 ms`** (Qwen2.5-Coder-1.5B / Llama-3.2-1B / Phi-3.5-mini LoRA) | Optional local `Q4_K_M` GGUF (`llama.cpp` / Ollama, zero cloud API) | Every generated patch **must** pass Lean-verified deterministic `gwaya-gate` before merge (fail-closed) |
| **`jepa-sec-dual-8m`** | **JEPA-Sec** | **Analysis + Defense** (CBOM + live wire prioritization) | **`48 MB` RAM · `4.5 ms`** (8M Dual-Branch INT8 ONNX) | Optional local ONNX Runtime CPU (`<12 MB` weights) | Prioritizes attacks hitting deployed stack without suppressing deterministic `P0`/CRITICAL alerts |
| **`jepa-sec-ema-adapter-v1`** | **JEPA-Sec** | **Adaptation** (Online SME baseline calibration) | **`2 MB` RAM · `0.1 ms`** (6D EMA delta `<4 KB` JSON) | **Built-in pure Python live** (instant rollback to signed anchor) | Strictly **refuses** EMA updates on any window with `DROP` events, malformed lines, or high energy; clamps cumulative drift $\le 0.12$ to block boiling-frog poisoning |

```bash
# Inspect the 4 lightweight open-weights GWAYA & JEPA-Sec model profiles
PYTHONPATH=src python3 -m socrate_crypto.cli jepa-sec --models

# Score live firewall JSONL telemetry with JEPA-Sec Micro (< 1 ms CPU, zero numpy/GPU)
PYTHONPATH=src python3 -m socrate_crypto.cli jepa-sec --telemetry-log /var/log/runux-crypto-fw/events.jsonl

# Generate a zero-PII CrowdShield GitHub report (opt-in reviewable JSON + pre-filled Issue URL)
PYTHONPATH=src python3 -m socrate_crypto.cli crowd-report --telemetry-log /var/log/runux-crypto-fw/events.jsonl --out my_crowd_report.json

# Verify & Byzantine-quorum aggregate community reports into the sealed threat feed
PYTHONPATH=src python3 -m socrate_crypto.cli crowd-report --aggregate crowd_reports --into-feed feeds/cryptoshield_threat_feed_v1.json --min-quorum 2
```

---

## 3b. 10-Scenario Adversarial Leak-Resilience Shield (`v1.6.0-leak-shield`)

Following an adversarial Red-Team audit of all 10 major real-world cryptographic leak vectors against aligned standard profiles, **`v1.6.0-leak-shield`** hardens every software-addressable layer, upgrades every closed-loop CI/Red-Team workflow (`cli.py leak-audit --strict`), and transparently documents hardware/L7 defense-in-depth boundaries (full 4-loop sign-off report: [`reports/redteam_10_scenario_leak_hardening_report.md`](reports/redteam_10_scenario_leak_hardening_report.md)):

| # | Adversarial Leak Vector | `v1.6.0-leak-shield` Hardening | Honest Architectural Boundary |
| :-: | :--- | :--- | :--- |
| **1** | HNDL Downgrade (`P-384` standalone) | `require_hybrid_pqc = true` **by default** (`RFC 10024` `X25519MLKEM768` / `SecP384r1MLKEM1024`); explicit `--allow-classical-p384-interim` opt-out emits auditable HNDL warning | Classical `P-384` interim mode is **not** Shor/HNDL-safe; migrate origins to hybrid PQC |
| **2** | Post-`ServerHello` Weak Cert / `QUIC` / `ECH` | Out-of-band `audit_live_upstream_tls_cert()` + fail-closed `--quic-block-listen` (`UDP:8443/443`) + `TLS ECH` (`0xFE0D`) allowed by default since v2.25.0 (`--block-ech` to drop; policy is enforced on the cleartext ServerHello selection) | Edge proxy performs zero TLS termination (holds zero server private keys) |
| **3** | 2–4 Bit Partial Nonce Leak (LLL HNP) & Single-Fault RFC 6979 | Exact LLL HNP + $E(\mathbb{F}_{65539})$ single-fault verifier; mandates **FIPS 186-5 Hedged ECDSA** + public-key-only post-sign self-verify | Requires hedged signer implementation on upstream signing services |
| **4** | AEAD Nonce Reuse & Post-Snapshot `LMS`/`XMSS` | Exact $\text{GF}(2^{128})$ Forbidden Attack + **RFC 8452 `AES-256-GCM-SIV`** (KAT Appendix C.2 verified, Profile #43) + CI-enforced `.cryptoshield_post_restore_reseed.json` (`0600`, `O_EXCL \| O_NOFOLLOW`) + `crypto-stateful-hashsig-no-hsm` | Stateful `LMS`/`XMSS` requires hardware HSM/TPM monotonic NV counters (or stateless `SLH-DSA`/`ML-DSA-87`) |
| **5** | Order-2 Timing, Cache/GoFetch & PPK Length Leak | **Order-2 variance + 5%-cropped Dudect** (`mini_cirg.py`) + Rust `ct_eq_padded` (64B), `copy_to_fixed` (128B), branchless `ct_eq`, `AtomicUsize` length scrub | Software cannot isolate shared-CPU cache/DMP (*GoFetch*/*KyberSlash*) on multi-tenant Spot VMs — keep long-term signing keys in HSM/KMS/TPM |
| **6** | RAM / Core-Dump / Swap / Python GC Leakage | Rust `SeqCst` Drop zeroize (`bytes` + `ppk_id` + lengths) + `systemd` `LimitCORE=0`/`MemorySwapMax=0` + Python `ZeroizingSecretBuf` + `RLIMIT_CORE=(0,0)` + Linux `prctl(PR_SET_DUMPABLE, 0)` | CPython `os.environ` remains process-scoped until cleared; keep production root secrets in HSM/KMS |
| **7** | Non-PEM Key Exfiltration Bypassing `gwaya-gate` | Extension-agnostic ASN.1/binary container detector (`PKCS#8` any OID incl. PQC, `PBES2`, `SEC1`, `PKCS#1`, `PKCS#12`, `JKS`, `KDBX`), headerless single/multiline standard & URL-safe Base64 (defeats fake `BEGIN CERTIFICATE` banners), `>65 KiB` chunked scan (`O(N)` ReDoS-free), 12–24 word BIP-39 (`1,710` A–Z anchors), `0` FPs on clean certs/SHA-256 | Static CI scanning complements — never replaces — key rotation and pre-commit secret hooks |
| **8** | Shared `HS384` Verifier Blast Radius | Restricts `HS384`/`HS512` to single-issuer/same-trust-domain tokens; mandates asymmetric Hedged `ES384`/`ML-DSA-87` across microservices + `crypto-shared-hmac-blast-radius` rule | Enforced via Plan B standards matrix & CI/CBOM audit |
| **9** | Fragmented PQC `ClientHello` & Delayed TCP / 0-RTT Smuggling | 1-to-1 Python/Rust bounded `1..=4` record `0x16` reassembly (`<= 32 KiB`, `<= 16,384B`/rec), TLS 1.3 `0x002A` early-data drop, dual pre-`ServerHello` smuggling barriers | Protects handshake framing prior to encrypted L7 stream |
| **10** | `Threat-Feed` Supply Chain & L7 Exfiltration | Pinned offline **ECDSA-P384** domain-separated feed signature (`--require-signed` in CI, remote fetch default-ON, anti-downgrade on disk & in-memory) | Transport shield cannot inspect L7 SQLi/SSRF inside valid TLS 1.3 PQC channels (requires WAF/IAM/DLP defense-in-depth) |

---

## 4. Release Wave Architecture (`v1.0.0` → `v2.0.0`)

> In the last column, "internal review" means review by the authors' AI agents; no external audit had been performed before the December 2026 independent validation ([report](reports/independent_validation_2026-12.md)).

| Wave / Release | Tag | Core Deliverables | Internal Review (authors' AI agents) & Live Proof |
| :--- | :---: | :--- | :--- |
| **Wave 1** | `v0.1.0-wave1` | `ChevignardLegendre.lean`, 15-curve risk engine, 10/10 NIST `drand48` seed verification, Plan B Emergency Patch Kit (`patches/wave1/`), CycloneDX 1.6 CBOM, Attacks 1–4 | Internal 3-loop review by the authors' AI agents (23 findings closed) |
| **Wave 2** | `v0.2.0-wave2` | `SemaevS3Root.lean` + `CMjZero.lean`, `BN254` → `EIP-2537` BLS12-381 / STARK verifier kit & 25-bucket rolling `BN254TimelockGuard.sol`, `secp256k1` custody scanner & standalone `CommitRevealCustodyVault.sol`, Attacks 5–6 | Internal 3-loop review by the authors' AI agents (19 findings closed) |
| **Wave 3 (+ Live GCP)** | `v0.3.0-wave3` / `v0.3.1-gcp-live` | `GolayLeechReconciliation.lean` ($G_{24}$ `[24,12,8]` + $E_8$/$\Lambda_{24}$), zero-unsafe `#![no_std]` RunuX Rust crate (`pp26_4956_ebpf_guard`, `esp_rfc8784_ppk` w/ `AtomicU8` `SeqCst` Drop zeroize & `ct_eq`), `runux-crypto-fw` daemon, live GCP `e2-micro` Spot VM deployment & 19-scenario WAN attack suite, Attacks 7–8 | Internal 3-loop review by the authors' AI agents (27 findings closed) + **Live GCP Spot VM `19/19 PASS`**, `1.12 MB` RSS, `systemd-analyze security: 1.2 OK`, `ecdsa-with-SHA384` |
| **Wave 4** | `v0.4.0-wave4` | `MiniCirgGateSoundness.lean` (14 constructive theorems), **Mini-CIRG** (`GWAYA` fail-closed CI gate + OASIS SARIF 2.1.0, `AutoevolveAI` 5 negative controls, `AMCP` fleet scanner, Dudect Welch's $t$-test & telemetry anomaly engine), Open-Source SDK, Attacks 9–10 | Internal 3-loop review by the authors' AI agents (25 findings closed) + full Python/Rust/Lean/GCP CI |
| **Wave 5 (`v1.0.0`)** | `v1.0.0` | Unified 8-pillar Compliance Dress Rehearsal (`cli.py dress-rehearsal` + SHA-256 sealed evidence ledger), Global Executive Whitepaper (`deliverables/v1.0.0/*.{md,docx,pdf}`), Global Press & Disclosure Kit, and SHA-256 Fast-Restart Backup/Restore | Internal 3-loop review by the authors' AI agents (5 findings closed) + 8/8 Dress Rehearsal **PASS** |
| **Plan B Industry** | `v1.1.0-industry-plan-b` | Universal Enterprise & OSS Patch Kit (`patches/industry_plan_b/`: Caddy, HAProxy, Envoy, Apache, K8s ConfigMap + cert-manager, `gnark` BLS12-381, STARK adapter, Libreswan RFC 8784 PPK, WireGuard PSK rotator, Python & Node.js ES384/HS384 JWT guards, `step-ssh` P-384 CA, Cosign dual-sign), read-only dry-run diff planner (`cli.py industry-plan`), and live TLS/CA endpoint auditor (`cli.py audit-endpoint`) | Internal 3-loop review by the authors' AI agents (17 findings closed) + live Node.js & TLS tests |
| **Standard Matcher** | `v1.2.0-standard-matcher` | Deterministic 42-profile Standard Cryptographic Algorithm Matcher & Plan B Migration Matrix (`cli.py match-standards`: OIDs, TLS/IKE/JWS/SSH tokens, native CycloneDX 1.6 CBOM mapping, worst-case precedence, [`reports/plan_b_standard_algorithm_matching_matrix.md`](reports/plan_b_standard_algorithm_matching_matrix.md)) | Internal 3-loop review by the authors' AI agents (13 findings closed) |
| **Turnkey Shield GUI & Threat Feed** | **`v1.3.0-shield-gui`** | Zero-dependency FR/EN Web GUI (`cli.py shield-gui`, strict CSP, zero `innerHTML`, DNS-rebinding Host allowlist, CSRF/Bearer auth, Slowloris semaphore), sealed updatable Threat-Intel Feed (`cli.py threat-feed`, `feeds/cryptoshield_threat_feed_v1.json`, SHA-256 + optional HMAC-SHA384 + strict anti-rollback + pinned-IP TLS 1.3 SSRF protection), 1-click `deploy/shield_quickstart.sh`, and 2-container `sdk/docker/docker-compose.shield-gui.yml` with shared live JSONL telemetry | Internal 3-loop review by the authors' AI agents (19 findings closed) + `49/49` tests & zero-`numpy` stdlib verified |
| **CrowdShield & JEPA-Sec / GWAYA AI** | **`v1.4.0-crowd-shield-jepa`** | Open-source CrowdStrike-style zero-PII GitHub threat sharing + Byzantine quorum feed aggregator (`cli.py crowd-report`, `.github/workflows/crowd-intel-merge.yml`), live pure-Python `JEPA-Sec Micro` latent anomaly engine + poisoning-resistant bounded EMA adapter (`cli.py jepa-sec`, `models/jepa_sec_micro_open_weights_v1.json`), 4-profile open-weights `GWAYA`/`JEPA-Sec` catalog, and Web GUI Tab 4 integration | Internal 3-loop review by the authors' AI agents (21 findings closed) + `51/51` tests & zero-`numpy` stdlib verified |
| **Plan B Emergency Waves B1 & B2** | **`v1.5.0` / `v1.5.1`** | Emergency CloudFront/OpenSSL 3.5 WebPKI & multi-language `BN254` → `EIP-2537` / STARK patching (`circom_to_bls12_381_or_stark.sh`), local + live GCP Spot VM benchmark harness (`scripts/benchmark_wave_spot_vm.py`), and cryptographer validation PDF pipeline | Internal 3-loop review by the authors' AI agents + sealed SHA-256 benchmark artifacts & one-off Spot VM metrics |
| **10-Scenario Leak-Resilience & Closed-Loop Shield** | **`v1.6.0-leak-shield`** | Default-ON `--require-hybrid-pqc`, bounded multi-record PQC TLS `0x16` reassembly (`<= 32 KiB`), `QUIC`/`ECH`/`0x002A` blocks, **43-profile** matcher (+ RFC 8452 `AES-256-GCM-SIV` KAT), FIPS 186-5 Hedged ECDSA + $E(\mathbb{F}_{65539})$ public-key self-verify, Order-2/Cropped Dudect + Rust `ct_eq_padded`/`copy_to_fixed`/`AtomicUsize`, `ZeroizingSecretBuf` + `prctl(PR_SET_DUMPABLE, 0)`, extension-agnostic binary/non-PEM `gwaya-gate`, pinned domain-separated ECDSA-P384 threat feed, **9-pillar** dress rehearsal, and `cli.py leak-audit --strict` | Internal 4-loop review by the authors' AI agents (21 findings locked; no external audit) + **`64/64` tests**, `10/10` Rust, `5/5` Lean 4, `11/11` live firewall probes |
| **v2.0.0 Turnkey Docker & Cloud First-Level Shield** | **`v2.0.0`** | Hardened Docker Compose (`--require-hybrid-pqc`, `--quic-block-listen`, `8443/udp`, `ulimits: core=0`), 3-minute multi-cloud launcher (`deploy/cloud_quickstart.sh` for Docker/GCP/AWS/K8s), `pyproject.toml` `2.0.0`, formal [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), and [`RELEASE_NOTES_v2.0.0.md`](RELEASE_NOTES_v2.0.0.md) with open Call to Reproduce & Red-Alert Team Review | Internal review by the authors' AI agents (no external audit) + **`65/65` tests**, `10/10` Rust, `5/5` Lean 4, `10/10` leak-audit, `9/9` dress rehearsal, `19/19` live GCP Spot VM (one-off run with `require_hybrid_pqc=false`, `strict_client_groups=false`, not the v2 defaults) |

---

## 5. Five Constructive Lean 4.36.0 Formal Proofs (`0 sorryAx`, `0 Classical.choice`)

Every file kernel-checks cleanly under **Lean `v4.36.0`** with zero warnings and zero classical axioms (`56` constructive theorems total).

> **Scope of the proofs.** The Lean files machine-check algebraic identities and CI-gate logic. They do not establish or bound the hardness of any cryptographic problem.
 The toolchain is pinned in [`lean-toolchain`](lean-toolchain); CI installs exactly that version and re-checks all five files on every push and pull request:

| File | Theorems | Cryptographic Role |
| :--- | :---: | :--- |
| [`lean/ChevignardLegendre.lean`](lean/ChevignardLegendre.lean) | 6 | The identity $X^k \equiv x^k$ for Jacobian $X = xZ^2$ (the algebra behind Legendre output compression; not a verification of `ePrint 2026/280`), $S_3$ symmetry, an arithmetic PSK floor lemma |
| [`lean/SemaevS3Root.lean`](lean/SemaevS3Root.lean) | 6 | Exact algebraic root property of Semaev's summation polynomial $S_3$ on short Weierstrass curves |
| [`lean/CMjZero.lean`](lean/CMjZero.lean) | 17 | GLV cube-root identities $\beta^2 + \beta + 1 \equiv 0 \pmod{p}$ and $\lambda^2 + \lambda + 1 \equiv 0 \pmod{n}$ for real `secp256k1`, `BN254`, and `BLS12-381`. That each $(\beta, \lambda)$ pair matches ($\varphi(G) = \lambda G$) was checked numerically, not proved in Lean |
| [`lean/GolayLeechReconciliation.lean`](lean/GolayLeechReconciliation.lean) | 13 | Exhaustive 4096-codeword weight enumerator `(1,759,2576,759,1,0)`, $d_{\min} = 8$ ($t=3$), Leech Construction A floor, and $E_8$ norm divisibility |
| [`lean/MiniCirgGateSoundness.lean`](lean/MiniCirgGateSoundness.lean) | 14 | Fail-closed `GWAYA` release gate soundness, `AutoevolveAI` negative-control absorption, monotone `AMCP` fleet homomorphism, and Dudect $|t| > 4.5$ symmetry |

```bash
# Run from the repository root so elan selects the toolchain pinned in ./lean-toolchain
# (elan downloads it on first use if it is not installed yet).
for f in lean/*.lean; do lean "$f"; done
```

---

## 6. Live Real-World Validation (Local Host + Low-Cost GCP `e2-micro` Spot VM)

> **One-off measurement.** The figures in this section (binary size, RSS, `systemd-analyze` score, 19/19 live scenarios) come from a single manual run on one GCP `e2-micro` Spot VM on 2026-12-08, documented in [`reports/gcp_live_validation_report.md`](reports/gcp_live_validation_report.md). They are not re-measured by CI; CI only re-runs the local part (`bash deploy/local_validate_firewall.sh`).

`runux-crypto-fw` (`582 KB` zero-unsafe x86_64 ELF) was validated live over real TCP/UDP networks both locally (`bash deploy/local_validate_firewall.sh`) and on a low-cost **GCP `e2-micro` Spot VM** (`us-central1-a`, ~\$2–\$3/mo, `1.12 MB` RSS, `systemd-analyze security: 1.2 OK :-)`):

> **Configuration caveat.** The 19/19 run validated the firewall with `require_hybrid_pqc=false` and `strict_client_groups=false` (see [`reports/gcp_live_attack_suite_results.json`](reports/gcp_live_attack_suite_results.json)), **not the v2 defaults** (`require_hybrid_pqc=true`). It does not show how the default configuration behaves on that VM.

- **19/19 Live Cloud Integration & Attack Scenarios PASSED** (one-off run, non-default configuration above; [`reports/gcp_live_validation_report.md`](reports/gcp_live_validation_report.md)):
  - Real OpenSSL 3.0 `P-256` & `X25519` handshakes **DROPPED** at edge even when backend accepts them; `P-384` & **HelloRetryRequest + RFC 8446 §D.4 dummy CCS (`P-521:P-384` → `P-384`)** **ALLOWED** end-to-end (`TLS_AES_256_GCM_SHA384`, `ecdsa-with-SHA384`).
  - Duplicate TLS extension, GREASE+SSL3, TLS 1.3 cipher confusion, direction confusion, **pipelined multi-record smuggling**, Slowloris drip (killed at `6.03s`), and **25× concurrent attack burst** all defeated with `active_conns=0`.
  - IKEv2 NSA Action 2 Group 22/25, missing/malformed `USE_PPK`, cleartext pre-`SK` `IKE_AUTH`, `more_p=0` proposal smuggling all **DROPPED** while 10× concurrent `ECP-384 + USE_PPK` & sole-`SK` `IKE_AUTH` relays echoed `10/10`.

---

## 7. Complete CLI & Verification Reference

```bash
# 1. 10-Scenario Adversarial Leak-Resilience Gate & Pinned Signed Threat Feed (v1.6.0)
PYTHONPATH=src python3 -W error::SyntaxWarning -m socrate_crypto.cli leak-audit --strict
PYTHONPATH=src python3 -m socrate_crypto.cli threat-feed --verify --require-signed

# 2. Turnkey Web GUI Console & Updatable Threat-Intel Feed (v1.3.0 -> v1.6.0)
bash deploy/shield_quickstart.sh --scan-dir .
PYTHONPATH=src python3 -m socrate_crypto.cli shield-gui --host 127.0.0.1 --port 8484 --scan-dir . --feed feeds/cryptoshield_threat_feed_v1.json

# 3. Plan B Standard Algorithm Matcher (43 Profiles, incl. AES-256-GCM-SIV) & CycloneDX 1.6 CBOM Mapping
PYTHONPATH=src python3 -m socrate_crypto.cli match-standards
PYTHONPATH=src python3 -m socrate_crypto.cli match-standards --query AES-256-GCM-SIV
PYTHONPATH=src python3 -m socrate_crypto.cli match-standards --cbom reports/wave1_sample_cbom.json

# 4. General-Industry Plan B Patch Kit, Read-Only Dry-Run Planner & Authorized Live Endpoint Auditor
PYTHONPATH=src python3 -m socrate_crypto.cli industry-patch-kit --out patches/industry_plan_b
PYTHONPATH=src python3 -m socrate_crypto.cli industry-plan --dir path/to/your/repo
PYTHONPATH=src python3 -m socrate_crypto.cli audit-endpoint --host your-authorized-host.example.com --port 443

# 5. Fail-Closed Mini-CIRG CI/CD Gate (Non-PEM/Binary Secret Scanner + OASIS SARIF 2.1.0 + CycloneDX 1.6 CBOM)
PYTHONPATH=src python3 -m socrate_crypto.cli gwaya-gate \
  --dir path/to/your/repo \
  --sarif-out cryptoshield.sarif \
  --cbom-out cryptoshield.cbom.json

# 6. Full Verification Suite (Python/Lean/Rust tests, live local firewall, dress rehearsal)
#    Tests that need an absent tool (pinned Lean, cargo, Chromium/LibreOffice for PDFs, numpy) are
#    skipped locally with the reason printed; CI sets CRYPTOSHIELD_REQUIRE_TOOLCHAINS=1 so none are skipped there.
python3 -m pip install -e ".[sim]"     # numpy is only needed for the numerical simulations
PYTHONPATH=src python3 -W error::SyntaxWarning -m unittest discover -s tests -v
cargo test --manifest-path patches/wave3/runux_kernel/Cargo.toml
cargo run  --manifest-path sdk/rust_embed_example/Cargo.toml
bash deploy/local_validate_firewall.sh
PYTHONPATH=src python3 .agents/skills/crypto-redteam-verifier/scripts/run_attack_sim_selftest.py --selftest
PYTHONPATH=src python3 -m socrate_crypto.cli dress-rehearsal --include-live-local --out reports/v2_0_0_dress_rehearsal_evidence.json

# 7. SHA-256 Fast-Restart Offline Backup & Fail-Closed Restore (with Scenario #4 Rotation Sentinel)
bash scripts/backup_fast_restart.sh
bash scripts/restore_fast_restart.sh --archive ~/SocrateAI-Backups/latest-fast-restart.tar.gz --dest /tmp/cryptoshield-restored

# 8. Quantitative Curve Risk Ranking, 1997-1998 NIST Seed Provenance & 10 Defensive Attack Simulations
PYTHONPATH=src python3 -m socrate_crypto.cli rank-curves
PYTHONPATH=src python3 -m socrate_crypto.cli verify-seeds
PYTHONPATH=src python3 -m socrate_crypto.cli attack-sim
```

---

## 8. Call to Community: Reproduce, Improve & Red-Alert Team Review

**We earn confidence through radical reproducibility and adversarial peer review — not trust-me claims.**  
We invite open-source maintainers, enterprise security engineers, academic cryptographers, and **Red-Alert Teams** to:

1. **Reproduce every single claim in 2–5 minutes** — run `lean` on all 5 proofs (`0 sorry`), `cargo test` (`10/10`), `leak-audit --strict` (`10/10`), `unittest` (full suite), `local_validate_firewall.sh`, and `dress-rehearsal --include-live-local` (`9/9`). Step-by-step instructions: **[`CONTRIBUTING.md`](CONTRIBUTING.md)**.
2. **Attack CryptoShield `v2.0.0` like a Red-Alert Team** — try to smuggle TLS/IKEv2/QUIC/ECH frames past `runux-crypto-fw`, evade our non-PEM/ASN.1 binary key scanner, forge a threat-feed update, or break a Plan B dry-run rewrite. See our threat model, honest hardware/L7 boundaries, and disclosure process in **[`SECURITY.md`](SECURITY.md)**.
3. **Improve & Share Back** — submit PRs for new Plan B templates, algorithm profiles, Lean 4 proofs, or opt-in zero-PII CrowdShield reports. Full changelog & validation scorecard: **[`RELEASE_NOTES_v2.0.0.md`](RELEASE_NOTES_v2.0.0.md)**.

---

## 9. License & Responsible Defensive Use

**MIT License** — see [`LICENSE`](LICENSE) for the full open-source license text (including Python package metadata, Rust crates, Solidity templates, and open-weights JSON). All cryptographic simulations operate strictly on public domain parameters, mathematical complexity models, toy finite fields ($p < 10^6$), self-generated ephemeral PKI fixtures, and explicitly authorized test instances. Never run live probes against third-party systems without explicit authorization.
