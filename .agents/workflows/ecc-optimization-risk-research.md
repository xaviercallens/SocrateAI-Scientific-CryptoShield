---
name: ecc-optimization-risk-research
description: >-
  Multi-agent mathematical cryptanalysis and threat-modeling workflow built for
  the updated rmyndharis/antigravity-skills suite (ecc-cryptanalysis-auditor &
  rmyndharis-security-auditor). Orchestrates reproducible simulations across
  Chevignard ePrint 2026/280, Google QAI arXiv:2603.28846, Botrel ePrint
  2026/2831 STNFS, Semaev S_3 / Grobner scaling, and Regev/Ekera-Gartner
  extensions to rank which elliptic curves are easiest to optimize and decrypt.
---

# Workflow: Elliptic Curve Optimization & Decryption-Risk Research Pipeline

**Paired Skills:**
- `.agents/skills/ecc-cryptanalysis-auditor/SKILL.md`
- `.agents/skills/rmyndharis-security-auditor/SKILL.md`

**Paired Agents:**
- `.agents/agents/ecc-threat-orchestrator.md` (coordinator)
- `.agents/agents/ecc-math-cryptanalyst.md` (mathematical simulation subagent)
- `.agents/agents/cybersecurity-ecc-defender.md` (operational compliance subagent)

## Objective
Quantitatively determine **which deployed elliptic curves admit the strongest classical, pairing, algebraic, or quantum algorithmic optimizations**—and therefore carry the highest decryption risk—while keeping strict epistemic separation between `VERIFIED_MATH`/`PEER_REVIEWED` findings, `OFFICIAL_POLICY`, and `HYPOTHETICAL_STRESS_TEST` models.

## Multi-Agent Execution Stages

### Stage 1 — Parallel Skill & Mathematical Self-Tests
Verify all mathematical invariants and compliance detectors before analyzing targets:
```bash
python3 .agents/skills/ecc-cryptanalysis-auditor/scripts/run_ecc_risk_pipeline.py --selftest
python3 .agents/skills/rmyndharis-security-auditor/scripts/threat_score_selftest.py --selftest
python3 .agents/skills/cybersecurity/scripts/audit_ecc_compliance.py --selftest
```

### Stage 2 — Mathematical Deep-Dive Simulations (`ecc-math-cryptanalyst`)
Execute all 4 peer-reviewed mechanisms in `socrate_crypto`:
```bash
PYTHONPATH=src python3 -m socrate_crypto simulate-math
```
Inspect and document:
1. **Chevignard, Fouque & Schrottenloher (`ePrint 2026/280`):** Inversion-free Jacobian Legendre-symbol verification (`0` inversions, `0` mismatches) + logical qubit halving (`P-224`: 1,098; `P-256`: 1,193; `P-384`: 1,494; `P-521`: 1,895).
2. **Google Quantum AI / Stanford / EF (`arXiv:2603.28846`):** Surface-code physical footprint (`< 500,000` physical qubits in minutes for 256-bit small-coefficient curves such as `secp256k1`) vs. Gidney RSA-2048 (`arXiv:2505.15917`).
3. **Botrel STNFS *Twisted Towers* (`ePrint 2026/2831`):** Concrete scalar instruction costs (`BN254`: $2^{95.4}$, `BLS12-381`: $2^{120.4}$) plus the `BLS12-381` 255-bit prime-subgroup trap.
4. **Semaev Summation Polynomial $S_3$ & Gröbner Scaling:** Executable toy-curve $E(\mathbb{F}_{251})$ Point Decomposition verification (`100%` group-law accuracy) + Macaulay scaling contrasting prime-field barrier vs. binary extension Weil descent (`K-233`, `B-233`).
5. **Regev (2023) / Ekerå–Gärtner (2024):** Multi-dimensional $d \sim \sqrt{\log_2 r}$ parallel quantum depth reduction vs. $(d+1)$-dimensional LLL/BKZ post-processing.

### Stage 3 — Composite Curve Risk Ranking & Report Generation (`ecc-threat-orchestrator`)
Generate deterministic Markdown and JSON artifacts under `reports/`:
```bash
PYTHONPATH=src python3 -m socrate_crypto generate-report --out reports
```

### Stage 4 — Threat-Tree Reconciliation & Compliance Cross-Check (`cybersecurity-ecc-defender`)
1. Map top-ranked `CRITICAL` and `HIGH` curves (`BN254`, `K-233`, `BLS12-381`, `P-192`, `B-233`, `P-224`, `BLS12-461`) plus `ELEVATED` 256-bit curves (`secp256k1`, `P-256`, `Curve25519`) onto `.agents/skills/rmyndharis-security-auditor/references/ecc_threat_trees.md`.
2. Reconcile mathematical optimization margins with real-world operational cutoffs (`Chrome 164`: Mar 15, 2027; `CNSA 2.0`: Jan 1, 2027 new acquisitions; `NIST IR 8547`: 2030/2035).
3. Run the complete unit test suite (`python3 -m unittest discover -s tests -v`) to guarantee reproducibility.
