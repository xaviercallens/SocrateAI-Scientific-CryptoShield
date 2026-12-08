# SocrateAI Scientific Cryptography

Reproducible mathematical cryptanalysis, elliptic curve optimization & decryption-risk modeling, historical NIST curve seed verification, NSA `PP-26-4956` / CNSA 2.0 / Chrome 164 compliance auditing, and Antigravity multi-agent skills & workflows.

## 1. Antigravity Skills, Workflows & Agents (`.agents/`)

This repository integrates and upgrades **both** upstream Antigravity skill ecosystems for December 2026 ECC & Post-Quantum Cryptography:

| Component | Path | Upstream Lineage & Role |
| :--- | :--- | :--- |
| **Skill: `cybersecurity`** | `.agents/skills/cybersecurity/SKILL.md` | Adapted & updated from `omer-metin/skills-for-antigravity` (`patterns.md`, `sharp_edges.md`, `validations.md`, `scripts/audit_ecc_compliance.py`) for NSA `PP-26-4956`, CNSA 2.0, RFC 10024 hybrids, `BN254`/`BLS12-381`, and Chrome 164 (Mar 15, 2027 `P-256` CA distrust). |
| **Skill: `ecc-cryptanalysis-auditor`** | `.agents/skills/ecc-cryptanalysis-auditor/SKILL.md` | Built in the `rmyndharis/antigravity-skills` operational idiom for mathematical ECC optimization & decryption-risk ranking (`ePrint 2026/280`, `arXiv:2603.28846`, `ePrint 2026/2831`, Semaev $S_3$ / Gröbner scaling, Regev/Ekerå–Gärtner). |
| **Skill: `rmyndharis-security-auditor`** | `.agents/skills/rmyndharis-security-auditor/SKILL.md` | Adapted & updated from `rmyndharis/antigravity-skills` (`security-auditor`, `threat-modeling-expert`, `agent-orchestration-multi-agent-optimize`) with ECC STRIDE attack trees and multi-agent guardrails. |
| **Workflow: `cybersecurity-ecc-audit`** | `.agents/workflows/cybersecurity-ecc-audit.md` | End-to-end defensive PKI/TLS/codebase audit workflow for the `omer-metin` track. |
| **Workflow: `ecc-optimization-risk-research`** | `.agents/workflows/ecc-optimization-risk-research.md` | Multi-agent mathematical simulation & curve-ranking workflow for the `rmyndharis` track. |
| **Agent: `cybersecurity-ecc-defender`** | `.agents/agents/cybersecurity-ecc-defender.md` | Operational defender & compliance auditor (`mainAgent` + `subagent`). |
| **Agent: `ecc-math-cryptanalyst`** | `.agents/agents/ecc-math-cryptanalyst.md` | Mathematical cryptanalysis & simulation specialist (`mainAgent` + `subagent`). |
| **Agent: `ecc-threat-orchestrator`** | `.agents/agents/ecc-threat-orchestrator.md` | Parallel multi-agent coordinator reconciling mathematical risk with operational deadlines. |

Workspace customizations under `.agents/` are automatically discovered at highest priority by Antigravity. To optionally mirror them globally into `~/.gemini/config/`, preview with `bash scripts/install_global_skills.sh` and apply with `--apply`.

## 2. Quickstart CLI Commands

```bash
# 1. Bit-for-bit verification of all 10 historical 1997-1998 drand48 NIST/X9.62 curve seeds
PYTHONPATH=src python3 -m socrate_crypto verify-seeds

# 2. Rank all 15 elliptic curves by optimization surface & decryption risk
PYTHONPATH=src python3 -m socrate_crypto rank-curves

# 3. Run peer-reviewed mathematical verifications (Legendre compression, Semaev S_3 PDP, Grobner scaling, Regev)
PYTHONPATH=src python3 -m socrate_crypto simulate-math

# 4. Audit a PEM certificate chain and/or config directory against NSA PP-26-4956 & Chrome 164 (Mar 15, 2027)
PYTHONPATH=src python3 -m socrate_crypto audit-pki --pem path/to/chain.pem --dir path/to/project

# 5. Generate full reproducible Markdown + JSON reports under reports/
PYTHONPATH=src python3 -m socrate_crypto generate-report --out reports

# 6. Run the full unit test suite (including OpenSSL PEM chain fixtures & skill selftests)
python3 -m unittest discover -s tests -v
```

## 3. Epistemic Discipline
Every module and report explicitly distinguishes `VERIFIED_MATH` / `PEER_REVIEWED` findings from `OFFICIAL_POLICY` (`NSA PP-26-4956`, `CNSA 2.0`, `NIST IR 8547`, `RFC 10024`, Chrome 164) and `HYPOTHETICAL_STRESS_TEST` models (such as unverified December 2026 $O(2^{r/3})$ sensitivity curves).
