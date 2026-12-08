---
name: rmyndharis-security-auditor
description: >-
  Updated security auditor, STRIDE threat-modeling, and multi-agent orchestration
  skill adapted from rmyndharis/antigravity-skills (security-auditor,
  threat-modeling-expert, and agent-orchestration-multi-agent-optimize) for 2026
  elliptic curve cryptography, CNSA 2.0, NIST IR 8547, and PQC architecture reviews.
  Use for threat trees, cryptographic risk prioritization, and multi-agent ECC audits.
---

# Security Auditor & ECC Threat Modeling Expert (2026 Edition)

*Adapted and updated from `rmyndharis/antigravity-skills` (`security-auditor`, `threat-modeling-expert`, `agent-orchestration-multi-agent-optimize`, and `workflow-orchestration-patterns`) to govern end-to-end elliptic curve decryption-risk threat modeling and multi-agent audit orchestration.*

## Capabilities

- **STRIDE & Attack-Tree Modeling for ECC Systems:** Maps threat paths across WebPKI/TLS, NSS/CNSA 2.0 infrastructure, hardware wallets/blockchains, and pairing-based zk-SNARK protocols.
- **Compliance & Governance Mapping:** Aligns engineering findings directly to **NSA Advisory `PP-26-4956` (Dec 2, 2026)**, **CNSA 2.0**, **NIST IR 8547 (Oct 27, 2026)**, **IETF RFC 10024**, and **Chrome 164 (Mar 15, 2027)**.
- **Multi-Agent Orchestration & Guardrails:** Coordinates parallel mathematical cryptanalysis (`ecc-math-cryptanalyst`) and operational infrastructure defense (`cybersecurity-ecc-defender`) with deterministic synthesis and strict safety gates.

## Use this skill when

- Performing a cryptographic architecture review or building STRIDE / attack trees for protocols relying on ECC (`P-256`, `Curve25519`, `secp256k1`, `BN254`, `BLS12-381`, `P-384`).
- Prioritizing remediation investments across classical curve erosion, Harvest-Now-Decrypt-Later (HNDL) quantum threats, and March 2027 browser/NSS compliance deadlines.
- Orchestrating multi-agent security reviews combining mathematical modeling with concrete PKI/config scanning.

## Do not use this skill when

- You lack authorization to audit a target repository or system.
- You need formal third-party legal or FIPS 140-3 laboratory certification.

## Instructions

1. **Define Scope & Trust Boundaries:** Identify all asymmetric primitives (key exchange, CA roots, leaf certs, transaction signatures, zk-SNARK pairings) and data confidentiality horizons (HNDL shelf life).
2. **Load Threat Trees:** Read [references/ecc_threat_trees.md](./references/ecc_threat_trees.md) to classify assets against the 5 active ECC threat paths.
3. **Run Quantitative Risk Verification:** Execute [scripts/threat_score_selftest.py](./scripts/threat_score_selftest.py) to verify deterministic curve-tier scoring:
   ```bash
   python3 .agents/skills/rmyndharis-security-auditor/scripts/threat_score_selftest.py --selftest
   ```
4. **Coordinate Parallel Agents:**
   - Dispatch `ecc-math-cryptanalyst` to quantify classical, pairing, algebraic, and quantum optimization margins.
   - Dispatch `cybersecurity-ecc-defender` to scan codebases, TLS profiles, and X.509 PEM chains.
5. **Reconcile & Prioritize:** Produce an executive risk register separating `PEER_REVIEWED` math, `OFFICIAL_POLICY` deadlines, and `HYPOTHETICAL_STRESS_TEST` scenarios, with phased migrations (`Immediate <90d` -> `2027 CNSA/Chrome` -> `2030 NIST IR 8547`).

## Safety & Authoring Guardrails (from `rmyndharis/antigravity-skills`)

- Always perform read-only discovery and dry-run previews before modifying configurations, keys, or certificate stores.
- Require explicit human confirmation prior to any destructive or production-mutating action (key rotation, CA revocation, Terraform/Kubernetes apply).
- Never store private keys, unredacted credentials, or weaponized exploit payloads inside threat-model artifacts.
