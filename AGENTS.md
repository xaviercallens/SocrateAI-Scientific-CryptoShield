# SocrateAI Scientific Cryptography — Workspace Rules (`AGENTS.md`)

## Mission & Defensive Scope
This workspace conducts **reproducible mathematical cryptanalysis, resource estimation, provenance verification, and standards compliance auditing** for Elliptic Curve Cryptography (ECC) and Post-Quantum Cryptography (PQC).

- **Authorized Goal:** Quantify which elliptic curves admit the strongest classical or quantum algorithmic optimizations and carry the highest decryption risk, and audit infrastructure against **NSA Advisory PP-26-4956 (Dec 2, 2026)**, **CNSA 2.0**, **NIST IR 8547 (Oct 27, 2026)**, **IETF RFC 10024**, and **Google Chrome 164 (Mar 15, 2027 P-256 CA distrust)**.
- **Strict Defensive Boundary:** All simulations operate exclusively on public domain parameters, mathematical complexity models, self-generated test PKI fixtures, and toy finite fields ($p < 10^6$). Never generate weaponized exploit tooling targeting live third-party infrastructure or non-authorized keys.

## Epistemic Separation Rules
Every report, code comment, and agent output MUST explicitly distinguish three tiers of evidence:
1. **`VERIFIED_MATH` / `PEER_REVIEWED`**: Proven algebraic identities, bit-for-bit reproducible calculations (e.g., 1997–1998 `drand48` NIST curve seeds), and peer-reviewed publications (`ePrint 2026/280`, `arXiv:2603.28846`, `ePrint 2026/2831`, `arXiv:2505.15917`, CIRG Nov 30, 2026 assessment).
2. **`OFFICIAL_POLICY`**: Published government, browser, and standards mandates (`NSA PP-26-4956`, `CNSA 2.0`, `NIST IR 8547`, `FIPS 203/204/205`, `RFC 10024`, Chrome 164 policy).
3. **`HYPOTHETICAL_STRESS_TEST` / `CONFIDENTIAL_DISCLOSURE`**: Unreleased AI-assisted discoveries (Oct–Dec 2026) and unverified public complexity hypotheses (such as cube-root $O(2^{n/3})$ ECDLP sensitivity models). Never present speculative stress tests as proven breaks.

## Engineering & Verification Standards
- Keep Python modules dependency-light (Python 3.11 stdlib + system `openssl`; `numpy` only as the optional `sim` extra, imported lazily via `socrate_crypto._optional.require_numpy`), deterministic, and covered by `python3 -m unittest discover -s tests -v`.
- Keep all skills under `.agents/skills/` strictly portable (no hardcoded host paths, valid YAML frontmatter, working relative links, and executable `--selftest` scripts).
- Prefer read-only inspection and dry-run previews before modifying external configurations or certificate stores.
