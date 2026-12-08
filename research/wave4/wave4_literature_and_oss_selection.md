# Wave 4 Literature, Standards & Open-Source Embeddability Selection (`research/wave4/`)

**Date:** December 8, 2026  
**Wave Scope:** Mini-CIRG (`GWAYA` fail-closed CI gate + `AutoevolveAI` negative controls + `AMCP` fleet scanner + `TNN-UniversModel` timing/TLS anomaly pipeline) + Open-Source Embeddable SDK (`sdk/`, `.github/workflows/`, Docker sidecar, 1-command community showcase).

---

## 1. Peer-Reviewed Cryptanalysis & Verification Sources (`PEER_REVIEWED`)

1. **Reparaz, Balasch & Verbauwhede — *Dude, is my code constant time?* (`ePrint 2016/1123`, DATE 2017):**
   - Establishes Welch's two-sample $t$-test comparing fixed vs. random secret input classes with $|t| > 4.5$ as the reproducible statistical threshold for timing side-channel leakage detection.
   - Reused directly in Wave 4's `src/socrate_crypto/mini_cirg.py` (`detect_timing_leakage_welch`) and formally modeled in `lean/MiniCirgGateSoundness.lean` (`dudect_threshold_symmetric`).
2. **OASIS SARIF 2.1.0 Specification & GitHub Code Scanning Schema (`OFFICIAL_POLICY` / Standard):**
   - Schema: `https://json.schemastore.org/sarif-2.1.0.json`, `version = "2.1.0"`, `runs[].tool.driver.{name, version, rules[]}` and `runs[].results[].{ruleId, level, message.text, locations[].physicalLocation.{artifactLocation.uri, region.startLine}}`.
   - Allows ANY GitHub open-source repository to embed SocrateAI CryptoShield into its PR checks and GitHub Security tab in 10 lines of YAML.
3. **NSA Advisory `PP-26-4956` (Dec 2, 2026), Chrome 164 (Mar 15, 2027 P-256 CA cutoff), NIST IR 8547 (Oct 27, 2026), IETF RFC 8446 / RFC 8784 / RFC 10024 (`OFFICIAL_POLICY`):**
   - Enforced uniformly across `GWAYA` CI gates, `AMCP` fleet scans, and the zero-termination Rust sidecar (`runux-crypto-fw`).

---

## 2. Portfolio & Open-Source Integration Selection

| Component | Source / Pattern Reused | Role in Wave 4 |
| :--- | :--- | :--- |
| **`GWAYA` Fail-Closed Gate** | Fail-closed multi-pillar CI release gate + OASIS SARIF 2.1.0 | Zero-tolerance gate (`0 CRITICAL, 0 HIGH`) emitting GitHub Security SARIF + CycloneDX 1.6 CBOM |
| **`AutoevolveAI` Negative Controls** | Synthetic fault-injection self-audit before certifying any repo | Injects known-broken P-256 CA, `ffdhe2048` TLS, IKEv2 Group 22, BN254 `ecPairing`, and non-constant-time leak; fails closed if ANY control escapes |
| **`AMCP` Fleet Scanner** | Multi-repo / multi-service inventory aggregation | Scans directories, PEM chains, custody manifests, and CBOMs into a single prioritized P0/P1/P2 fleet posture score |
| **`TNN-UniversModel` Anomaly Pipeline** | Dudect Welch's $t$-test + standardized latent feature drift over `runux-crypto-fw` JSON telemetry | Detects constant-time leaks ($|t| > 4.5$) and live TLS/IKEv2 downgrade/Slowloris attack bursts (`NORMAL` / `ELEVATED` / `CRITICAL_ATTACK`) |
| **Embeddable Open-Source SDK (`sdk/`)** | Pure Rust `#![no_std]` crate + GitHub Action + minimal Docker sidecar + 1-command community demo | Lets any OSS project embed cryptographic protection in <5 minutes with zero TLS termination and zero private-key handling |
