# Issues locales — Constats partiels détectés lors de la vérification M1–M9 et C1–C3

*Commit examiné : `11138e6` (`main`, `pyproject.toml` `2.25.1`). Date : 21 déc. 2026.*
*Conformément à la règle de vérification indépendante (tests et vérification seulement), aucun fichier de `src/`, `patches/`, `lean/`, `reports/` ni `README.md` n'a été modifié pour corriger ces écarts dans cette PR.*

Neuf constats du lot B (**M1**, **M2**, **M3**, **M4**, **M6**, **M7**, **M8**, **M9**, **C2**) sont **corrigés** sur `11138e6`. Trois constats (**C1**, **C3**, **M5**) restent **partiels** et sont consignés ci-dessous avec leur reproduction minimale vérifiée, suivis d'une note factuelle sur la dérive post-`v2.25.0` de `lean/`.

---

## Issue #1 — C1 (MAJOR, partiel) : « Independent Red-Team APPROVED / sign-off » encore présent dans 17 fichiers `reports/benchmarks/wave_*_meta.json` et `reports/redteam_10_scenario_leak_hardening_report.md:36`

- **Constat d'origine (`reports/independent_validation_2026-12.md`, §4.5 C1) :** « "Independent Red-Team APPROVED" and "3-Loop APPROVED (N findings closed)" described review by the authors' own AI agents. »
- **Ce qui est corrigé (`a5f8c96`) :** `README.md`, `SECURITY.md`, `RELEASE_NOTES_v2.0.0.md`, `reports/gcp_live_validation_report.md` et `reports/wave1..4_attack_loops.md` attribuent désormais explicitement ces revues aux agents IA internes des auteurs (*« internal review by the authors' AI agents »*).
- **Ce qui reste sur `11138e6` :**
  1. **17 fichiers** `reports/benchmarks/wave_*_meta.json` (ex. `wave_b1_3_meta.json` à `wave_b6_3_meta.json`, `wave_b4_meta.json`, `wave_b5_meta.json`, `wave_b5_4_meta.json`) affichent encore : `3-Loop Independent [Adversarial] Red-Team Sign-Off (APPROVED, ...)` ou `independent Red-Team APPROVED sign-off`.
  2. `reports/redteam_10_scenario_leak_hardening_report.md:36` indique encore `independent Red-Team sign-off before any tag or merge` pour les workflows d'agents internes `.agents/agents/crypto-redteam-attacker.md`.
- **Reproduction minimale :**
  ```bash
  git grep -in "Independent.*Red-Team.*APPROVED\|independent Red-Team sign-off" reports/
  ```
- **Résultat observé sur `11138e6` :** 18 occurrences (17 fichiers dans `reports/benchmarks/` + `reports/redteam_10_scenario_leak_hardening_report.md:36`).

---

## Issue #2 — C3 (Note, partiel) : chiffres `19/19 PASS` sans réserve de configuration dans `README.md:219` et 13 benchmarks, et IP publique brute dans `reports/gcp_live_attack_suite_results.json:2`

- **Constat d'origine (`reports/independent_validation_2026-12.md`, §4.5 C3 ; `RELEASE_NOTES_v2.25.0.md:56`) :** « The GCP live report validated `require_hybrid_pqc=false, strict_client_groups=false`, not the v2 defaults; the "19/19" figures need that caveat. The report published the VM's public IP. »
- **Ce qui est corrigé (`a5f8c96`) :** `reports/gcp_live_validation_report.md` masque l'IP (`<VM public IP, redacted>`) et porte la réserve de configuration (`lines 12, 55`), tout comme `README.md:228,257,261,263` et `RELEASE_NOTES_v2.0.0.md`.
- **Ce qui reste sur `11138e6` :**
  1. `README.md:219` (ligne **Wave 3** du tableau) affiche encore `Live GCP Spot VM 19/19 PASS` sans la réserve `require_hybrid_pqc=false, strict_client_groups=false`.
  2. **13 fichiers** `reports/benchmarks/wave_*_meta.json` citent `19/19 PASS` sans cette réserve.
  3. `reports/gcp_live_attack_suite_results.json:2` contient toujours l'IP publique brute `"target": "35.239.115.37 (tls:8443, ike:8500, health:8080)"` (point déjà noté au §7 ligne 162 du rapport de validation).
- **Reproduction minimale :**
  ```bash
  sed -n '219p' README.md
  head -n 3 reports/gcp_live_attack_suite_results.json
  python3 -c 'from pathlib import Path; print(len([p for p in Path("reports/benchmarks").glob("*.json") if "19/19" in p.read_text() and "require_hybrid_pqc=false" not in p.read_text()]))'
  ```
- **Résultat observé sur `11138e6` :** `README.md:219` sans réserve, IP `35.239.115.37` présente en ligne 2 du JSON, et `13` fichiers de benchmarks `19/19` sans réserve.

---

## Issue #3 — M5 (MAJOR, partiel) : sources `epistemic.py` non récupérées/horodatées et tags historiques `"PEER_REVIEWED"` dans 6 modules hors-math (dont `threat_feed.py`)

- **Constat d'origine (`reports/independent_validation_2026-12.md`, §4.2 M5 et §7 lignes 157, 160) :** remplacer les tags génériques `PEER_REVIEWED` par des étiquettes par sortie adossées à un registre de sources vérifiées.
- **Ce qui est corrigé (`edbbdc1`) :** tous les modules mathématiques (`curves.py`, `classical_models.py`, `quantum_models.py`, `risk_engine.py`, `ai_math_risk.py`, `epistemic.py`) utilisent la taxonomie à 8 étiquettes avec zéro `"PEER_REVIEWED"` résiduel et `d | m` vérifié dans `grobner_basis_pdp_scaling` / `cli.py:146`.
- **Ce qui reste sur `11138e6` :**
  1. Toutes les entrées `PUBLISHED_VALUE` / `OFFICIAL_POLICY` de `src/socrate_crypto/epistemic.py:71-225` restent à `source_status: "unverifiable_offline"` (aucun `retrieved_utc` renseigné ; conforme au garde-fou CI hors-ligne, mais la récupération primaire reste à faire, cf. §7 ligne 157).
  2. Six modules hors-math conservent l'étiquette historique `"PEER_REVIEWED"` :
     - `src/socrate_crypto/threat_feed.py:805,818,831` (et `feeds/cryptoshield_threat_feed_v1.json`) étiquettent encore `ePrint 2026/2831`, `ePrint 2026/280` et `arXiv:2603.28846` en `"PEER_REVIEWED"`, en contradiction avec leur étiquette `PREPRINT` + `unverifiable from public sources at time of review` dans `epistemic.py:226-243` ;
     - `src/socrate_crypto/attack_sim.py:773`, `bn254_migration.py:672,698,1841`, `leak_resilience_loop.py:556`, `mini_cirg.py:204`, `standard_matcher.py:437,975,1044` (et `AGENTS.md`).
- **Reproduction minimale :**
  ```bash
  git grep -n '"PEER_REVIEWED"' src/socrate_crypto/
  PYTHONPATH=src python3 -c 'from socrate_crypto.epistemic import SOURCE_REGISTRY, SOURCED_TAGS; print("retrieved_utc count:", sum(1 for v in SOURCE_REGISTRY.values() if v["tag"] in SOURCED_TAGS and v.get("retrieved_utc")))'
  ```
- **Résultat observé sur `11138e6` :** 13 occurrences de `"PEER_REVIEWED"` dans 6 modules Python, et `retrieved_utc count: 0`.

---

## Note #4 (dérive post-`v2.25.0`, connexe à M8 / discipline Lean) : 9 fichiers `lean/*.lean` vs « 5 » documentés et absence de `#print axioms` dans `lean/PqcQuantumResistanceBounds.lean`

- Le constat **M8** d'origine (avertissement de portée Lean dans `README.md:236` / `SECURITY.md:14` et correction du commentaire `phi(G) = lambda*G` dans `lean/CMjZero.lean:22`) est **corrigé**.
- Depuis `v2.25.0`, 4 fichiers Lean supplémentaires ont été ajoutés (`ThreatFeedAntiRollback.lean`, `CatQubitCryptanalysisThresholds.lean`, `PqcQuantumResistanceBounds.lean`, `RunuxPqcEnvelopeAndAiThresholds.lean`), portant le total à **9 fichiers** alors que `README.md:232-245` et `SECURITY.md:14` indiquent encore « 5 ».
- En outre, l'audit statique sur `11138e6` relève que `lean/PqcQuantumResistanceBounds.lean` (16 théorèmes) ne contient **aucune directive `#print axioms`** (contrairement aux 8 autres fichiers `lean/*.lean` qui en contiennent de 6 à 24).
- **Reproduction minimale :**
  ```bash
  ls -1 lean/*.lean | wc -l
  git grep -c "#print axioms" lean/ || true
  ```
