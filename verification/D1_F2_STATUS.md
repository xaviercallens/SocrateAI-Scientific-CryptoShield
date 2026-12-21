# Statut de vérification indépendant — Constats D1 à D6 et F1 à F2 (Change Set C)

- **Commit examiné :** `11138e6` (`origin/main`, `pyproject.toml` `2.25.1`)
- **Rapport de référence :** `reports/independent_validation_2026-12.md` (§4.3, base `v2.0.2`, 9 déc. 2026) et `RELEASE_NOTES_v2.25.0.md` (Change set C)
- **Date de vérification :** 21 décembre 2026
- **Portée de cette PR (`agora/claude/verify-d1-f2`) :** **tests et vérification uniquement** — aucun fichier de `src/`, `patches/` ni `feeds/` modifié.
- **Environnement d'exécution :** Python `3.12.16` (`numpy 2.5.5`), `OpenSSL 3.0.13` (Ubuntu 24.04).

---

## 1. Tableau récapitulatif D1–D6 et F1–F2

| ID | Sévérité | Statut sur `11138e6` | Commits principaux | Fichiers & lignes vérifiés |
| :--- | :---: | :---: | :--- | :--- |
| **D1** | MAJOR | **corrigé** | `431dd97`, `95d7d55`, `7d94836`, `1b8a929` | `src/socrate_crypto/hnp_lattice.py:157-245,271-412`; `src/socrate_crypto/leak_resilience_loop.py:183-193,316-350`; `docs/detectors-and-feed.md:8-44` |
| **D2** | MINOR | **partiel** | `431dd97`, `95d7d55`, `7d94836` | `src/socrate_crypto/hnp_lattice.py:115-151`; `src/socrate_crypto/leak_resilience_loop.py:196-212,362,381,439-440`; `docs/detectors-and-feed.md:45-56` *(reliquat `_rfc6979_toy_nonce` dans `src/socrate_crypto/attack_sim.py:89-95` — voir `verification/ISSUES_D1_F2.md` Issue #3)* |
| **D3** | MINOR | **corrigé** | `431dd97`, `95d7d55`, `7d94836` | `src/socrate_crypto/_aes_ref.py:1-88`; `src/socrate_crypto/leak_resilience_loop.py:98-109`; `docs/detectors-and-feed.md:58-68` *(zéro appel `openssl enc -K` dans `src/`)* |
| **D4** | MAJOR | **corrigé** | `431dd97`, `95d7d55`, `a053ea8`, `7d94836` | `src/socrate_crypto/mini_cirg.py:51-56,113-281`; `docs/detectors-and-feed.md:70-103` |
| **D5** | MAJOR | **corrigé** | `48a8078`, `95d7d55`, `7d94836` | `src/socrate_crypto/rules/binary_secrets.py:36-41,95-176,330-415,436-468`; `src/socrate_crypto/tls_pki_auditor.py:183-203,1643-2154,2285-2366`; `docs/detectors-and-feed.md:104-133` |
| **D6** | MINOR | **partiel** | `48a8078`, `9eec8af`, `9b7b221`, `7d94836` | `src/socrate_crypto/rules/binary_secrets.py:42-49,179-328,417-438`; `src/socrate_crypto/_bip39_english.py`; `src/socrate_crypto/tls_pki_auditor.py:1650-1688,1840-1842,1926-1929,2645-2647,2690-2716`; `src/socrate_crypto/leak_resilience_loop.py:615` *(filtre de chemins omis dans la boucle inline `tls_pki_auditor.py:2690-2716` — voir `verification/ISSUES_D1_F2.md` Issue #2)* |
| **F1** | MAJOR | **partiel** | `a31893c`, `95d7d55`, `7d94836` | `src/socrate_crypto/threat_feed.py:67-71,276-290,462-561,578-765,776-1071,1218-1273`; `src/socrate_crypto/cli.py:970-1025`; `src/socrate_crypto/shield_gui.py:158-237`; `feeds/cryptoshield_threat_feed_v1.json:296-300`; `docs/detectors-and-feed.md:135-203` *(feed livré `NO_EXPIRY_LEGACY`, `TRUSTED_FEED_PQ_KEYS` vide, paramètres PQ absents de `load`/`apply`/`fetch`/CLI — voir `verification/ISSUES_D1_F2.md` Issue #1)* |
| **F2** | MINOR | **corrigé** | `a31893c`, `95d7d55`, `7d94836` | `src/socrate_crypto/crowd_intel.py:159-183,534-544,621-798`; `.github/workflows/crowd-intel-merge.yml:1-144`; `docs/detectors-and-feed.md:204-235` |

---

## 2. Analyse détaillée par constat

### D1 (MAJOR) — **corrigé**
- **Commits :** `431dd97` (*fix(detectors): exact-integer HNP lattice, real RFC 6979, in-process AES, dudect harness*), `95d7d55`, fusionnés via `7d94836` puis PR #6 (`1b8a929`).
- **Comportement vérifié sur `11138e6` :**
  - `src/socrate_crypto/hnp_lattice.py:157-224` remplace le LLL `float64` par un LLL exact en entiers Python (Cohen, Algorithme 2.6.7, $\delta = 3/4$), avec backend optionnel `fpylll` (`lines 227-245`).
  - API paramétrée complète : `hnp_samples_from_ecdsa_msb_leak` (`lines 271-294`), `build_hnp_lattice` (`lines 297-316`), `recover_key_hnp` (`lines 323-359`) et `simulate_msb_leak_recovery` (`lines 362-412`).
  - Vérification systématique des candidats par cohérence de tous les échantillons (`_consistent`, `lines 319-320`) et par `d * G == Q` (`lines 355-357`) ; retourne `None` lorsque la fuite est sous-déterminée (64 × 3 sur `secp256k1`) ou si `Q` ne correspond pas.
  - `src/socrate_crypto/leak_resilience_loop.py:183-193,316-350` délègue `_lll_reduce` à `lll_reduce_exact`, documente explicitement le cas 17 bits comme *« toy-parameter demonstration »*, et exécute aussi le cas réel `secp256k1` 128 × 3 vérifié par `d·G == Q`.

### D2 (MINOR) — **partiel**
- **Commits :** `431dd97`, `95d7d55`.
- **Ce qui est corrigé :**
  - `src/socrate_crypto/hnp_lattice.py:115-151` implémente authentiquement RFC 6979 §3.2 (vérifié bit à bit contre les vecteurs officiels RFC 6979 Annexe A.2.5 P-256/SHA-256 pour `"sample"` et `"test"` ainsi que contre OpenSSL déterministe) et §3.6 (`extra` pour le mode hedged).
  - `src/socrate_crypto/leak_resilience_loop.py:362,381` utilise `rfc6979_nonce` dans le scénario S3 (`k_det` et mode hedged).
  - `src/socrate_crypto/leak_resilience_loop.py:196-212` (`gcm_forbidden_attack_single_block`) documente explicitement la portée restreinte (1 bloc de 16 octets, longueurs égales, aucune AAD) et lève `ValueError` si `len_block != 128` ou `c1 == c2`.
- **Écart résiduel (consigné dans `verification/ISSUES_D1_F2.md` Issue #3) :**
  - `src/socrate_crypto/attack_sim.py:89-95` (`_rfc6979_toy_nonce`) conserve toujours `HMAC-SHA256(d, z) mod (q - 1) + 1` sous l'étiquette *« RFC 6979 style »* / *« PATCHED: RFC 6979 deterministic distinct nonces »* (`line 121`).

### D3 (MINOR) — **corrigé**
- **Commit :** `431dd97`.
- **Comportement vérifié sur `11138e6` :**
  - `src/socrate_crypto/_aes_ref.py:1-88` implémente AES-128/192/256 FIPS 197 (sens direct, usage vérification/test uniquement, clairement documenté non temps-constant), vérifié contre les vecteurs FIPS 197 Annexes C.1, C.2 et C.3.
  - `src/socrate_crypto/leak_resilience_loop.py:98-109` exécute `_aes256_ecb_block` en mémoire via `_aes_ref.aes_encrypt_block` (zéro appel `subprocess`).
  - L'audit AST statique de tous les fichiers `.py` sous `src/socrate_crypto/` confirme l'absence complète d'invocation `openssl enc` / `-K`.

### D4 (MAJOR) — **corrigé**
- **Commits :** `431dd97`, `95d7d55`, `a053ea8`.
- **Comportement vérifié sur `11138e6` :**
  - `src/socrate_crypto/mini_cirg.py:228-265` ajoute `measure_interleaved()` (tirage aléatoire de la classe par mesure, préparation des entrées avant chronométrage, appels de chauffe non chronométrés), éliminant les faux positifs de dérive temporelle observés en collecte par blocs.
  - `src/socrate_crypto/mini_cirg.py:55-56,171-186` remplace le rognage bilatéral par classe par le rognage dudect sur la queue supérieure aux 10 percentiles combinés (`p_i = 1 - 0.5^(10(i+1)/10)`), capturant un chemin lent rare (3 %, `+200 ns`) noyé dans du bruit à queue lourde.
  - `dudect_measure_and_test()` (`lines 268-281`) fixe le seuil strict par défaut à `DUDECT_STRICT_T_THRESHOLD = 10.0`.

### D5 (MAJOR) — **corrigé**
- **Commits :** `48a8078`, `95d7d55` (préservé après l'extraction modulaire dans `src/socrate_crypto/rules/binary_secrets.py`).
- **Comportement vérifié sur `11138e6` :**
  - Détection par contenu (sans liste blanche d'extensions) dans `_analyze_blob()` / `_sniff_text()` / `_find_der_key_container()` / `_scan_tail_window()` (`tls_pki_auditor.py:1643-2154,2285-2366`, `rules/binary_secrets.py:95-468`) : fichiers sans extension (`id_rsa`, `deploy_key`), prose/formats textes (`.md`, `.html`, `.ipynb`, `.tfvars`), UTF-16 LE/BE (avec ou sans BOM), flux gzip bornés à 2 MiB, DER encodé en hexadécimal, Base32, double Base64, DER préfixé de jusqu'à 16 octets parasites, fenêtre de fin bornée (`2 MiB` tête + `1 MiB` queue).
  - Règles dédiées OpenPGP (`sec-pgp-private-key-block`), PuTTY `.ppk` avec `Private-Lines` (`sec-putty-private-key`), JWK privé `"d"` / `"k"` (`sec-jwk-private-key`).
  - Masquage strict par longueur uniquement (`_mask_secret_token` → `[REDACTED:<N> chars]`, `rules/binary_secrets.py:436-438`).
  - Les règles d'inventaire conservent la portée code/configuration (`README.md` mentionnant `prime256v1` ne génère pas d'alerte d'inventaire).

### D6 (MINOR) — **partiel**
- **Commits :** `48a8078`, `9eec8af`, `9b7b221`.
- **Ce qui est corrigé :**
  - Analyse BER des SafeBags PKCS#12 (`rules/binary_secrets.py:179-328`, `tls_pki_auditor.py:1650-1688`) : un truststore certificats-seuls produit `INFO` (`pki-pkcs12-certificates-only`), un conteneur chiffré opaque produit `HIGH` (`sec-pkcs12-opaque-contents`), et un conteneur à clés privées reste `CRITICAL`.
  - Exclusion `_NONSECRET_SEED_CTX_RE` (`RANDOM_SEED`, `rng_seed`, `test_seed`) active sur les deux boucles (`tls_pki_auditor.py:1840-1842,2645-2647`), tandis que `WALLET_SEED` / `master_seed` restent `CRITICAL`.
  - Liste BIP-39 anglaise officielle complète (2048 mots, SHA-256 vérifié dans `_bip39_english.py`) + validation de somme de contrôle (`_bip39_verdict`, `rules/binary_secrets.py:417-433`), éliminant les faux positifs sur la prose anglaise.
  - Les mentions « 0 false positives » dans `leak_resilience_loop.py:615` et `reports/redteam_10_scenario_leak_hardening_report.md:23` sont bornées aux certificats et empreintes SHA-256 ; `docs/detectors-and-feed.md:118-133` documente les limites.
- **Écart résiduel (consigné dans `verification/ISSUES_D1_F2.md` Issue #2) :**
  - Le filtre anti-faux-positifs sur les chemins de fichiers (`tls_pki_auditor.py:1926-1929`, documenté dans `docs/detectors-and-feed.md:115`) n'a pas été reporté dans la boucle inline de `audit_config_directory()` (`tls_pki_auditor.py:2690-2716`) pour les fichiers listés dans `SCANNABLE_EXTENSIONS` (`.py`, `.yaml`, `.conf`, `.env`, `.txt`, etc.), provoquant un faux positif `CRITICAL` sur des assignations de chemins en minuscules d'entropie `>= 4.2` dans `.py`.

### F1 (MAJOR) — **partiel**
- **Commits :** `a31893c`, `95d7d55`.
- **Ce qui est corrigé :**
  - `require_signed: bool = True` par défaut sur `verify_threat_feed`, `load_threat_feed`, `apply_threat_feed_update`, `fetch_and_apply_remote_feed` (`threat_feed.py:586,980,1020,1224`) et la CLI (`cli.py:981`).
  - Un feed forgé non signé à `seq+1` est rejeté par défaut ; l'anti-downgrade empêche de remplacer un feed signé sur disque par un feed non signé même avec `require_signed=False`.
  - Jeu de clés épinglées avec rotation et révocation (`TRUSTED_FEED_KEYS`, `REVOKED_FEED_KEY_IDS`, `feed_signer_key_id` signé), fraîcheur `expires_utc` (borne max 180 jours, tolérance 10 min) et primitives optionnelles de co-signature PQ ML-DSA-87 / SLH-DSA-SHA2-256s.
- **Écarts résiduels (consignés dans `verification/ISSUES_D1_F2.md` Issue #1) :**
  1. Le feed livré `feeds/cryptoshield_threat_feed_v1.json` et le feed embarqué `build_default_threat_feed()` n'ont toujours pas d'`expires_utc` (`freshness == "NO_EXPIRY_LEGACY"`).
  2. `TRUSTED_FEED_PQ_KEYS` est vide (`{}`), `require_pq_cosignature` est `False` par défaut, le feed livré reste uniquement ECDSA-P384, et sur Ubuntu 24.04 (`OpenSSL 3.0.13`) `pq_cosignature_supported()` retourne `False`.
  3. `load_threat_feed()`, `apply_threat_feed_update()`, `fetch_and_apply_remote_feed()`, `shield_gui.py` et `cli.py threat-feed` n'acceptent ni ne transmettent `trusted_pq_keys` / `require_pq_cosignature` à `verify_threat_feed()`.

### F2 (MINOR) — **corrigé**
- **Commits :** `a31893c`, `95d7d55`.
- **Comportement vérifié sur `11138e6` :**
  - Le quorum CrowdShield (`src/socrate_crypto/crowd_intel.py:621-798`) compte strictement par compte GitHub distinct (`submitter_by_file`, insensible à la casse, `quorum_basis == "GITHUB_PR_SUBMITTER"`), ignore les rapports sans provenance par défaut et rejette les comptes bots (`name[bot]`) via `_GITHUB_LOGIN_RE` (`lines 171-183`).
  - `build_github_issue_share_bundle()` (`lines 534-544`) inclut `SUBMISSION_IDENTITY_NOTICE` (`lines 163-167`) signalant que la soumission associe publiquement le compte GitHub au rapport.
  - `.github/workflows/crowd-intel-merge.yml` transmet `PR_AUTHOR` via `env:` (sans interpolation directe dans le shell), interroge l'API GitHub pour les PRs déjà fusionnées, appelle `--submitters-json`, et restreint les permissions à `contents: read` et `pull-requests: read`.

---

## 3. Résultats de la vérification indépendante & des mutants

- **Suite ajoutée :** `tests/test_verify_d1_f2_nonregression.py` (9 tests indépendants couvrant D1–D6, F1–F2, témoins négatifs, compteurs de non-vacuité et intégrité des marqueurs `EXTERNAL_CLAIM_UNVERIFIED` dans `src/socrate_crypto/epistemic.py`).
- **Auto-scan du fichier de test :** 0 alerte `CRITICAL` / `sec-*` par `audit_config_directory` (aucune clé ni en-tête PEM littéral dans le fichier).
- **Mutants (`verification/mutants_d1_f2.py`, exclusivement sur copies temporaires isolées) :**
  - Baseline complète dans copie isolée : **PASS** (9/9 tests)
  - Score : **15 mutants / 15 tués** (`15,04 s`) — couvrant `D1` (M01–M02), `D2` (M03–M04), `D3` (M05), `D4` (M06–M07), `D5` (M08–M09), `D6` (M10–M12), `F1` (M13–M14) et `F2` (M15).
- **Contrôle épistémique :** tous les marqueurs `EXTERNAL_CLAIM_UNVERIFIED` (`NSA-PP-26-4956`, `CHROME-164-P256-CA`, `RFC10024`, `NIST-IR-8547-2026`, `ALPOGE-CLAUDE-RH-GRH`, `CIRG-2026-LATTICE`) et `PREPRINT` + `unverifiable from public sources at time of review` (`ePrint2026/280`, `ePrint2026/2831`, `arXiv:2603.28846`) restent intacts dans `src/socrate_crypto/epistemic.py`. Aucune affirmation externe non vérifiée n'a été ajoutée.
