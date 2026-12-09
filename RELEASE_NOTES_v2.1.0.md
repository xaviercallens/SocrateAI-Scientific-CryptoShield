# SocrateAI Scientific CryptoShield `v2.1.0` — Release Notes (draft)

**Release Tag:** `v2.1.0` (draft; the maintainer will finalise these notes when the release is cut)
**License:** MIT

`v2.1.0` responds to the first external review of the project, the December 2026 independent
validation ([`reports/independent_validation_2026-12.md`](reports/independent_validation_2026-12.md)).
Earlier "red-team APPROVED" sign-offs were internal reviews by the authors' AI agents; no external
audit had been performed before this validation.

The changes below are **planned in this release series** across four change sets. Each is
developed on its own branch; items are only part of `v2.1.0` once that branch is merged.

## Change set A — wire policy and availability (`fix/wire-policy-availability`), findings W1–W7

Planned in this release series:
- Judge the server's *selection* (ServerHello suite and group) instead of dropping a ClientHello
  that merely offers legacy suites or groups; offered legacy items are logged unless an explicit
  strict flag is set. DHE is no longer described as non-forward-secret (W1).
- Allow ECH extension 0xFE0D by default, since Chrome sends GREASE ECH (W2).
- Remove `--strict-client-groups` from the shipped Docker, quickstart and systemd configurations
  and document it as lab-only (W3).
- Add `--mode monitor|enforce` with would-drop logging and hybrid-offer counters, and document the
  client populations that enforcement blocks (W4).
- Pass IKEv2 CREATE_CHILD_SA, INFORMATIONAL, IKE_INTERMEDIATE and IKE_FOLLOWUP_KE, SKF fragments and
  notify-only responder replies; strip the UDP/4500 non-ESP marker; police ADDKE transforms (W5).
- Enforce per-group key-share lengths, `sid_len <= 32` and key-share/supported-groups consistency;
  separate pure ML-KEM codepoints from hybrid groups (W6).
- Per-IP connection caps, configurable limits, PROXY v2, and HA/bypass guidance (W7).

## Change set B — evidence tiers, mathematics and claims (`fix/evidence-tiers-and-claims`), findings M1–M9, C1–C3

Planned in this release series:
- **Curve metadata:** correct G1 cofactors for BLS12-381 (`0x396c8c005555e1568c00aaab0000aaab`) and
  BLS12-461 (computed from x = −2^77 + 2^50 + 2^33), B-233 `subgroup_bits = 233`, and exact subgroup
  orders for all 15 curves, cross-checked against OpenSSL and the curve polynomials in tests (M1, M2).
- **Risk engine:** remove the BLS12 "subgroup trap" and its score bonus (M3); compute tiers without
  the hypothetical r/3 term, which is reported in its own field and column (M4). `policy_and_stress_score`
  is now `policy_score` and `policy_deadline_score` is now `official_policy_score`, with the stress
  term exposed as `hypothetical_stress_score`. Pollard rho uses the exact log2 r (M6). The BN254
  hard-coded classical score is removed.
- **Per-output epistemic tags** (`VERIFIED_MATH`, `PUBLISHED_VALUE`, `OFFICIAL_POLICY`, `PREPRINT`,
  `EXTRAPOLATED`, `HYPOTHETICAL`, `EXTERNAL_CLAIM_UNVERIFIED`) and a source registry
  (`src/socrate_crypto/epistemic.py`). A CI unit test requires every `PUBLISHED_VALUE` /
  `OFFICIAL_POLICY` source to carry `source_url` + `retrieved_utc` or `source_status: "unverifiable_offline"` (M5).
- **Model fixes:** the Chevignard docstring now matches the 2.68·n + 498 fit; the binary-field factor,
  quartic gate term, Regev constants, Gröbner d_reg and `fb_encoding_barrier` are tagged `HYPOTHETICAL`;
  the extension-degree path requires d | m and the CLI no longer uses d = 8 for degree 233 (M5).
- **Legendre check** reworded as a toy identity check, with measured inversion counts (M7).
- **Lean:** README states that the proofs do not establish or bound cryptographic hardness; the
  `CMjZero.lean` comment no longer claims an unproved φ(G) = λG (M8). Theorem statements are unchanged.
- **Seeds:** independent naive `drand48` regeneration test; "no NSA backdoor" replaced by the accurate
  interpretation; discovery attribution marked unverifiable (M9).
- **Claims:** "Independent Red-Team APPROVED" wording replaced with "internal review by the authors'
  AI agents" (C1); unverifiable items labelled "unverifiable from public sources at time of review"
  without deleting them (C2); configuration caveat on every GCP "19/19" figure and VM address redacted
  from the Markdown report (C3). New README section on what the tool does and does not protect against
  if elliptic-curve cryptography weakens. NIST IR 8547 and CNSA 2.0 statements corrected in the reports.

**Tier changes from change set B** (full tables in the validation report): in `rank-curves`, BN254
and K-233 move CRITICAL → HIGH; BLS12-381, B-233, P-224 and BLS12-461 move HIGH → ELEVATED;
BrainpoolP256r1 moves ELEVATED → INTERIM_STOPGAP. In `evaluate-ai-math`, BN254, binary ECC and
BLS12-381 move CRITICAL → HIGH; P-256, secp256k1 and Curve25519 move HIGH → ELEVATED.

**API changes:** `CurveRiskAssessment.policy_and_stress_score` → `policy_score` (+ `hypothetical_stress_score`,
`hypothetical_stress_composite_delta`, `composite_epistemic_tag`); `AlgorithmAiMathAssessment.policy_deadline_score`
→ `official_policy_score` (+ `hypothetical_stress_score`, `composite_epistemic_tag`); `CurveSpec.subgroup_order`
added; `grobner_basis_pdp_scaling` raises `ValueError` when d does not divide the extension degree.

## Change set C — detectors and threat feed (`fix/detector-and-feed-hardening`), findings D1–D6, F1–F2

Planned in this release series:
- Exact-integer LLL for the HNP demonstration, a candidate check d·G == Q, a parametrised API, and
  "toy-parameter demonstration" documentation (D1).
- Rename or replace the non-RFC 6979 deterministic nonce; document the GCM forbidden-attack scope;
  stop passing AES keys in process arguments (D2, D3).
- A random-interleaving timing harness with dudect-style upper-tail cropping (D4).
- Content sniffing instead of an extension allowlist, PGP/PuTTY/JWK rules, decoding layers before
  ASN.1 sniffing, a bounded tail scan, and fewer false positives (D5, D6).
- Feed expiry, a key set with key-id rotation, `require_signed=True` by default, and an optional
  post-quantum co-signature; quorum counted on distinct GitHub accounts (F1, F2).

## Change set D — planner and recommendations (`fix/planner-recommendations`), findings P1–P6

Planned in this release series:
- SSH: `ssh-rsa` → `rsa-sha2-512,rsa-sha2-256`, and hybrid KEX (`mlkem768x25519-sha256`,
  `sntrup761x25519-sha512@openssh.com`) prepended to KexAlgorithms (P1).
- nginx `X25519MLKEM768:X25519:secp384r1:prime256v1`, version-gated; IKE via RFC 9370 ML-KEM + PPK
  with a `modp3072+` fallback (P2).
- State plainly that P-384 does not mitigate a structural ECDLP advance; RSA-3072/4096 as interim
  WebPKI hedge, ML-DSA/SLH-DSA for internal PKI (P3); HS384 only for single issuer = single verifier (P4).
- Correct NIST IR 8547 and CNSA 2.0 wording in code (P5); CBOM OIDs, version, certificate decoding,
  matcher gaps and full token masking (P6).

## Verification

Run the full suite with `PYTHONPATH=src python3 -W error::SyntaxWarning -m unittest discover -s tests -v`.
The maintainer will record the final test counts for the merged release here.
