# Statut de vérification indépendant — Constats M1 à M9 et C1 à C3 (Change Set B)

- **Commit examiné :** `11138e6` (`origin/main`, `pyproject.toml` `2.25.1`)
- **Rapport de référence :** `reports/independent_validation_2026-12.md` (§4.2 et §4.5, base `v2.0.2`, 9 déc. 2026) et `RELEASE_NOTES_v2.25.0.md` (Change set B)
- **Date de vérification :** 21 décembre 2026
- **Portée de cette PR (`agora/claude/verify-m1-c3`) :** **tests et vérification uniquement** — aucun fichier de `src/`, `patches/`, `lean/`, `reports/` ni `README.md` modifié.
- **Environnement d'exécution :** Python `3.12.16`, `OpenSSL 3.0.13` (Ubuntu 24.04). **Binaire `lean` / `lake` absent sur cette VM** : les fichiers `lean/*.lean` ont été audités statiquement (zéro `sorry` / `admit` / `native_decide` / `axiom` / `Classical.choice`) sans compilation locale du noyau Lean.

---

## 1. Tableau récapitulatif M1–M9 et C1–C3

| ID | Sévérité | Statut sur `11138e6` | Commits principaux | Fichiers & lignes vérifiés |
| :--- | :---: | :---: | :--- | :--- |
| **M1** | MAJOR | **corrigé** | `edbbdc1`, `94d48c4`, `1b8a929` | `src/socrate_crypto/curves.py:170,286,395-424` (cofacteurs G1 `BLS12-381` et `BLS12-461` recalculés depuis les polynômes générateurs + ordres exacts `_SUBGROUP_ORDERS`) |
| **M2** | MINOR | **corrigé** | `edbbdc1`, `94d48c4` | `src/socrate_crypto/curves.py:149-150,400` (`B-233`: `subgroup_bits = 233`, `cofactor = 2`, `subgroup_order.bit_length() == 233`) |
| **M3** | MAJOR | **corrigé** | `edbbdc1`, `94d48c4` | `src/socrate_crypto/risk_engine.py:110-111`; `src/socrate_crypto/curves.py:182-183`; `src/socrate_crypto/ai_math_risk.py:118,127-128` (bonus « subgroup trap » supprimé ; `BLS12-381` classé `ELEVATED` à `60.9`) |
| **M4** | CRITICAL | **corrigé** | `edbbdc1`, `a5f8c96`, `94d48c4` | `src/socrate_crypto/risk_engine.py:45-54,127-155,206-208`; `src/socrate_crypto/ai_math_risk.py:43-44,61-68,382-387`; `reports/ecc_risk_matrix.json`; `reports/ai_math_algorithm_risk.json` (terme hypothétique $r/3$ exclu des scores et tiers) |
| **M5** | MAJOR | **partiel** | `edbbdc1`, `94d48c4` | `src/socrate_crypto/epistemic.py:1-337`; `src/socrate_crypto/classical_models.py:35-184,345-434`; `src/socrate_crypto/quantum_models.py:1-249`; `src/socrate_crypto/risk_engine.py:90-91`; `src/socrate_crypto/cli.py:143-146` *(corrigé dans les 5 modules math ; écarts résiduels : 0 source horodatée dans `epistemic.py` et tags `"PEER_REVIEWED"` dans 6 modules hors-math dont `threat_feed.py:805,818,831` — voir `verification/ISSUES_M1_C3.md` Issue #3)* |
| **M6** | MINOR | **corrigé** | `edbbdc1`, `94d48c4` | `src/socrate_crypto/curves.py:48-50`; `src/socrate_crypto/classical_models.py:49-51,98-108,115-117,160,165` ($\log_2(r)$ exact pour Pollard $\rho$, constantes USD étiquetées `HYPOTHETICAL`) |
| **M7** | MINOR | **corrigé** | `edbbdc1`, `94d48c4` | `src/socrate_crypto/quantum_models.py:17-19,258-266,332-397` (vérification Legendre reformulée en identité jouet ; inversions mesurées via `_InversionCounter`) |
| **M8** | Note | **corrigé** *(dérive post-v2.25.0 notée)* | `edbbdc1`, `a5f8c96`, `94d48c4` | `README.md:236`; `SECURITY.md:14`; `lean/CMjZero.lean:22-25` *(note : `lean/` compte désormais 9 fichiers vs « 5 » dans `README.md`/`SECURITY.md`, et `lean/PqcQuantumResistanceBounds.lean` ajouté post-v2.25.0 n'a pas de `#print axioms` — voir `ISSUES_M1_C3.md` Note #4)* |
| **M9** | Note | **corrigé** | `edbbdc1`, `a5f8c96`, `94d48c4` | `src/socrate_crypto/nist_seeds.py:13-24,42-54,273-290` (régénération `drand48` naïve 10/10, borne $< 2^{-115}$, « No NSA backdoor » retiré, attribution marquée `EXTERNAL_CLAIM_UNVERIFIED`) |
| **C1** | MAJOR | **partiel** | `a5f8c96`, `94d48c4` | `README.md:18,213,217-228`; `SECURITY.md:8,49`; `RELEASE_NOTES_v2.0.0.md`; `reports/gcp_live_validation_report.md:3` *(corrigé dans la documentation principale ; mais 17 fichiers `reports/benchmarks/wave_*_meta.json` et `reports/redteam_10_scenario_leak_hardening_report.md:36` conservent « Independent Red-Team APPROVED / sign-off » — voir `verification/ISSUES_M1_C3.md` Issue #1)* |
| **C2** | Note | **corrigé** | `edbbdc1`, `a5f8c96`, `94d48c4` | `src/socrate_crypto/epistemic.py:226-302`; `README.md:25-26,49`; `src/socrate_crypto/curves.py`; `src/socrate_crypto/ai_math_risk.py` (les 8 affirmations C2 sont conservées et étiquetées `unverifiable from public sources at time of review`) |
| **C3** | Note | **partiel** | `a5f8c96`, `94d48c4` | `reports/gcp_live_validation_report.md:7,12,38,51,55`; `README.md:219,228,257,261,263`; `reports/gcp_live_attack_suite_results.json:2`; `reports/benchmarks/wave_*_meta.json` *(IP masquée dans le Markdown et réserve ajoutée en §6, mais `README.md:219` et 13 fichiers `benchmarks/*_meta.json` citent `19/19 PASS` sans la réserve de configuration, et `gcp_live_attack_suite_results.json:2` conserve l'IP publique brute — voir `verification/ISSUES_M1_C3.md` Issue #2)* |

---

## 2. Analyse détaillée par constat

### M1 (MAJOR) et M2 (MINOR) — **corrigés**
- **Commit :** `edbbdc1` (fusionné via `94d48c4` → `1b8a929`).
- **Vérification indépendante sur `11138e6` :**
  - Recalcul direct depuis les paramètres polynomiaux BLS12 :
    - `BLS12-381` ($x = -\text{0xd201000000010000}$) : $h_1 = (x - 1)^2 / 3 = \text{0x396c8c005555e1568c00aaab0000aaab}$ ($\approx 2^{125.84}$), $(p + 1 - t) = h_1 \cdot r$ exact.
    - `BLS12-461` ($x = -2^{77} + 2^{50} + 2^{33}$) : $h_1 = \text{0x1555554ffffd55aaab01556aaa7fffeaaaaaaab}$ ($\approx 2^{152.4}$), $(p + 1 - t) = h_1 \cdot r$ exact.
  - `B-233` (`curves.py:149-150,400`) : `subgroup_bits = 233`, `cofactor = 2`, `subgroup_order.bit_length() == 233`.
  - Les ordres et cofacteurs des 7 courbes nommées vérifiées par `openssl ecparam -param_enc explicit -text` concordent bit à bit avec `CURVE_CATALOG`.

### M3 (MAJOR) et M4 (CRITICAL) — **corrigés**
- **Commits :** `edbbdc1`, `a5f8c96`.
- **Vérification indépendante sur `11138e6` :**
  - `risk_engine.py:110-111` n'attribue plus aucun bonus d'écart champ/sous-groupe aux courbes BLS12 (`BLS12-381` : `algebraic_optimization_score = 80.0`, `ELEVATED`, `60.9` ; l'augmentation isolée de `field_bits` à `512` laisse `algebraic_optimization_score` invariant).
  - Dans `risk_engine.py:149-155` et `ai_math_risk.py:382-387`, le terme hypothétique $r/3$ est exposé séparément (`hypothetical_stress_score`, `hypothetical_stress_composite_delta`) et n'entre ni dans `policy_score` / `official_policy_score`, ni dans `composite_risk_score`, ni dans `risk_tier`. Une perturbation forcée de `hypothetical_cube_root_bits` à `1.0` ou `500.0` laisse tous les classements et scores strictement invariants.
  - Le forçage `classical_score = 100.0` de `BN254` a été retiré (`risk_engine.py:90-91` : `classical_peer_score = 98.0`, `HIGH` `77.9`).
  - Les rapports régénérés `reports/ecc_risk_matrix.json` (15 courbes) et `reports/ai_math_algorithm_risk.json` (16 algorithmes) concordent sans aucun écart (`0` mismatch) avec le calcul vivant sur `11138e6`.

### M5 (MAJOR) — **partiel**
- **Ce qui est corrigé (`edbbdc1`) :**
  - Taxonomie granulaire à 8 étiquettes et registre `SOURCE_REGISTRY` dans `src/socrate_crypto/epistemic.py` (zéro violation `source_entry_problems`).
  - Zéro tag historique `"PEER_REVIEWED"` dans les 5 modules mathématiques (`curves.py`, `classical_models.py`, `quantum_models.py`, `risk_engine.py`, `ai_math_risk.py`).
  - Docstring Chevignard alignée sur `2.68 * n + 498` (`quantum_models.py:112-115`), facteur binaire `0.88` et terme quartique étiquetés `HYPOTHETICAL`, Google QAI hors `secp256k1` étiqueté `EXTRAPOLATED` (+ surcoût `1.12` / `code_distance_growth` `HYPOTHETICAL`), Regev `depth_reduction_factor_vs_shor` étiqueté `HYPOTHETICAL`, STNFS `BLS12-461` étiqueté `EXTRAPOLATED`, avertissement `60-78b` `BN254` et revendication RH/GRH étiquetés `EXTERNAL_CLAIM_UNVERIFIED`, Gröbner `d_reg` et `fb_encoding_barrier_log2` étiquetés `HYPOTHETICAL`.
  - Divisibilité `extension_degree_d | field_bits` imposée dans `classical_models.py:365-369` (`d = 8` sur degré `233` lève `ValueError`) et corrigée dans `cli.py:146` (`extension_degree_d=233`).
- **Écarts résiduels (consignés dans `verification/ISSUES_M1_C3.md` Issue #3) :**
  1. Toutes les entrées `PUBLISHED_VALUE` / `OFFICIAL_POLICY` de `epistemic.py` restent à `source_status: "unverifiable_offline"` (0 `retrieved_utc`, déjà mentionné au §7 du rapport de validation).
  2. Six modules hors-math (`threat_feed.py:805,818,831`, `attack_sim.py:773`, `bn254_migration.py:672,698,1841`, `leak_resilience_loop.py:556`, `mini_cirg.py:204`, `standard_matcher.py:437,975,1044`) et `AGENTS.md` conservent le tag historique `"PEER_REVIEWED"` — notamment `threat_feed.py:805,818,831` qui classe encore `ePrint 2026/2831`, `2026/280` et `arXiv:2603.28846` en `"PEER_REVIEWED"`.

### M6 (MINOR) et M7 (MINOR) — **corrigés**
- **Commit :** `edbbdc1`.
- **M6 :** `curves.py:48-50` (`subgroup_order_log2 = math.log2(self.subgroup_order)`) et `classical_models.py:115-117` calculent Pollard $\rho$ sur $\log_2(r)$ exact (écart vérifié sur `BrainpoolP256r1` et `BN254` par rapport à $\lceil \log_2 r \rceil$) ; les constantes USD (`ILLUSTRATIVE_ASIC_OPS_PER_USD_LOG2`, `ILLUSTRATIVE_GPU_OPS_PER_USD_LOG2`) sont explicitement déclarées illustratives et étiquetées `HYPOTHETICAL`.
- **M7 :** `quantum_models.py:332-397` qualifie explicitement le contrôle Legendre d'identité jouet $(X/p) = (x/p)$ (*« not a verification of ePrint 2026/280 »*) et mesure réellement les inversions via `_InversionCounter` (témoin vérifié : l'injection d'une inversion dans `_jacobian_add` incrémente bien `inversions_used_in_jacobian_walk`).

### M8 (Note) et M9 (Note) — **corrigés**
- **M8 :** `README.md:236` et `SECURITY.md:14` précisent explicitement que les fichiers Lean vérifient des identités algébriques et la logique CI mais *« do not establish or bound the hardness of any cryptographic problem »*. `lean/CMjZero.lean:22` précise explicitement *« The matching phi(G) = lambda*G is not proved here. »* L'audit statique des 9 fichiers `lean/*.lean` confirme zéro `sorry`, `admit`, `native_decide`, `axiom` ou `Classical.choice` (non compilés localement faute de binaire `lean` sur la VM). *(Dérive post-v2.25.0 notée dans `ISSUES_M1_C3.md` Note #4 : 9 fichiers dans `lean/` contre « 5 » dans `README.md`/`SECURITY.md`, et `lean/PqcQuantumResistanceBounds.lean` sans `#print axioms`.)*
- **M9 :** Régénération pas à pas indépendante (sans saut LCG) des 10/10 graines NIST/X9.62 via `srand48`/`drand48` + validation SHA-1 $b^2 c \equiv -27 \pmod p$, borne $< 2^{-115}$ (`SEARCH_SPACE_LOG2 = 45`), mention « No NSA backdoor » absente de `src/`, `README.md` et `SECURITY.md`, et attribution étiquetée `EXTERNAL_CLAIM_UNVERIFIED`.

### C1 (MAJOR), C2 (Note), C3 (Note)
- **C1 — partiel :** corrigé dans `README.md`, `SECURITY.md`, `RELEASE_NOTES_v2.0.0.md`, `reports/gcp_live_validation_report.md` et `reports/wave1..4_attack_loops.md`, mais **17 fichiers** `reports/benchmarks/wave_*_meta.json` et `reports/redteam_10_scenario_leak_hardening_report.md:36` conservent l'intitulé « Independent [Adversarial] Red-Team Sign-Off (`APPROVED`) » (`ISSUES_M1_C3.md` Issue #1).
- **C2 — corrigé :** les 8 éléments non vérifiables (`ePrint 2026/280`, `2026/2831`, `arXiv:2603.28846`, `RFC 10024`, `NSA PP-26-4956`, `Chrome 164`, `Alpöge & Claude RH/GRH`, `CIRG quasi-polynomial lattice`) sont tous conservés et étiquetés `unverifiable from public sources at time of review` dans `epistemic.py` et `README.md`.
- **C3 — partiel :** corrigé dans `reports/gcp_live_validation_report.md` (IP masquée + réserve de configuration) et `README.md:228,257,261,263`, mais `README.md:219` (ligne Wave 3) et **13 fichiers** `reports/benchmarks/wave_*_meta.json` citent encore `19/19 PASS` sans la réserve `require_hybrid_pqc=false, strict_client_groups=false`, et `reports/gcp_live_attack_suite_results.json:2` conserve l'IP publique brute (`35.239.115.37`) (`ISSUES_M1_C3.md` Issue #2).

---

## 3. Résultats de la vérification indépendante & des mutants

- **Suite ajoutée :** `tests/test_verify_m1_c3_nonregression.py` (`9/9` tests PASS en `0,28 s`, témoins négatifs et compteurs de non-vacuité inclus ; `0` alerte `sec-*` à l'auto-scan).
- **Suites combinées du lot B** (`test_verify_m1_c3_nonregression.py` + `test_validation_math_{curves,seeds,sources,tiers}.py`) : **52/52 tests PASS en `3,32 s`** (`0` skip).
- **Mutants (`verification/mutants_m1_c3.py`, exclusivement sur copies temporaires isolées) :**
  - Baseline complète dans copie isolée : **PASS** (`9/9` tests)
  - Score : **16 mutants / 16 tués** (`5,82 s`) — couvrant chaque constat `M1` (M01–M02), `M2` (M03), `M3` (M04), `M4` (M05–M06), `M5` (M07–M09), `M6` (M10), `M7` (M11), `M8` (M12), `M9` (M13), `C1` (M14), `C2` (M15) et `C3` (M16).
- **Contrôle épistémique :** tous les marqueurs `EXTERNAL_CLAIM_UNVERIFIED` et `PREPRINT` + `unverifiable from public sources at time of review` restent intacts dans `src/socrate_crypto/epistemic.py`. Aucune affirmation externe non vérifiée n'a été ajoutée.
