---
name: cybersecurity-ecc-audit
description: >-
  End-to-end defensive workflow for the updated omer-metin cybersecurity skill
  and cybersecurity-ecc-defender agent: inventories ECC usage, checks NSA
  PP-26-4956, CNSA 2.0, NIST IR 8547, RFC 10024 hybrids, and Chrome 164
  (Mar 15, 2027 P-256 CA distrust), verifies NIST drand48 seed provenance,
  and outputs a prioritized migration plan.
---

# Workflow: Cybersecurity ECC & Post-Quantum Compliance Audit

**Paired Skill:** `.agents/skills/cybersecurity/SKILL.md`  
**Paired Agent:** `.agents/agents/cybersecurity-ecc-defender.md`

## Objective
Identify deployed elliptic curves at elevated risk of classical, pairing, or quantum decryption across codebases, TLS endpoints, and X.509 certificate chains, and enforce **NSA Advisory `PP-26-4956` (Dec 2, 2026)**, **CNSA 2.0**, **NIST IR 8547**, **IETF RFC 10024**, and **Google Chrome 164 (Mar 15, 2027)**.

## Deterministic Steps

### Step 1 — Preflight & Reference Verification
1. Load `.agents/skills/cybersecurity/SKILL.md` and consult `references/sharp_edges.md` and `references/validations.md`.
2. Run the skill self-test to confirm the local OpenSSL + Python auditing stack is healthy:
   ```bash
   python3 .agents/skills/cybersecurity/scripts/audit_ecc_compliance.py --selftest
   ```

### Step 2 — NIST Curve Seed Provenance Baseline (Separate Backdoor FUD from Mathematical Risk)
Reproduce all 10 historical 1997–1998 `drand48` curve seeds and FIPS 186-4 SHA-1 checks:
```bash
PYTHONPATH=src python3 -m socrate_crypto verify-seeds
```

### Step 3 — Cryptographic Inventory & Sharp-Edge Scanning (NSA `PP-26-4956` Action 1)
Scan target repositories and configurations (read-only) for `BN254`, `BLS12-381`, standalone `P-256` / `X25519` / `Ed25519` / `secp256k1`, binary curves (`K-233`, `B-233`), legacy TLS `< 1.3`, deprecated IKE groups 22–24, weak hashes, and hardcoded keys:
```bash
PYTHONPATH=src python3 -m socrate_crypto audit-pki --dir <target_dir>
```

### Step 4 — X.509 Certificate Chain & Chrome 164 (Mar 15, 2027) Gate (NSA `PP-26-4956` Action 3)
Inspect every root, cross-signed, and intermediate PEM certificate chain:
```bash
PYTHONPATH=src python3 -m socrate_crypto audit-pki --pem <path_to_chain.pem>
```
Verify:
- `chrome_164_mar2027_compliant == true` (zero `ECDSA P-256` CA keys in chain),
- `nsa_pp26_4956_interim_compliant == true` (minimum `P-384` or `RSA >= 3072` interim root).

### Step 5 — Prioritized Remediation Plan
Map every finding using `.agents/skills/cybersecurity/references/patterns.md`:
1. **Immediate (0–30 days):** Exit `BN254` & binary curves; deploy TLS 1.3 **RFC 10024** hybrid key exchange (`X25519MLKEM768` or `SecP384r1MLKEM1024`).
2. **Urgent (< Mar 15, 2027):** Replace all `ECDSA P-256` root/intermediate CA keys with `P-384` or `RSA-3072+` interim roots; verify Jan 1, 2027 CNSA 2.0 procurement readiness (`ML-KEM-1024` / `ML-DSA-87`).
3. **Full Post-Quantum Transition (2027–2030):** Stand up `ML-DSA-87` CAs and `LMS`/`XMSS` code signing ahead of NIST IR 8547 (2030 deprecation / 2035 disallowance).

> **Safety Gate:** Stop and obtain explicit human confirmation before mutating live TLS configs, rotating production CAs, or revoking certificates.
