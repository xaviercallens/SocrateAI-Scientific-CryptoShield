# Issues locales — Constats partiels détectés lors de la vérification D1–D6 et F1–F2

*Commit examiné : `11138e6` (`main`, `pyproject.toml` `2.25.1`). Date : 21 déc. 2026.*
*Conformément à la règle de vérification indépendante (tests et vérification seulement), aucun fichier de `src/`, `patches/` ni `feeds/` n'a été modifié pour corriger ces écarts dans cette PR.*

Cinq constats du lot C (**D1**, **D3**, **D4**, **D5**, **F2**) sont **corrigés** sur `11138e6`. Trois constats (**D2**, **D6** et **F1**) restent **partiels** et sont consignés ci-dessous avec leur reproduction minimale vérifiée.

---

## Issue #1 — F1 (MAJOR, partiel) : feed livré sans `expires_utc` (`NO_EXPIRY_LEGACY`), `TRUSTED_FEED_PQ_KEYS` vide et options PQ non exposées dans les API haut niveau / CLI

- **Constat d'origine (`reports/independent_validation_2026-12.md`, §4.3 F1) :** « The threat feed has no expiry, a single pinned key without rotation, `require_signed=False` as library default, and accepts a forged unsigned feed with seq+1 under those defaults; signatures are ECDSA only. »
- **Ce qui est corrigé (`a31893c`) :**
  - `require_signed=True` par défaut sur `verify_threat_feed`, `load_threat_feed`, `apply_threat_feed_update`, `fetch_and_apply_remote_feed` (`src/socrate_crypto/threat_feed.py:586,980,1020,1224`) et la CLI (`src/socrate_crypto/cli.py:981`).
  - Rejet par défaut d'un feed non signé forgé à `seq+1` et protection anti-downgrade sur disque (`threat_feed.py:719-723,1068-1071`).
  - Jeu de clés épinglées avec rotation et révocation par identifiant signé (`TRUSTED_FEED_KEYS`, `REVOKED_FEED_KEY_IDS`, `threat_feed.py:67-70,276-290,724-736`).
  - Logique de vérification `expires_utc` (`MAX_FEED_VALIDITY_DAYS = 180`, tolérance 10 min, `require_expiry_for_apply`, `threat_feed.py:624-642,1005-1009`).
  - Primitives optionnelles de co-signature post-quantique ML-DSA-87 / SLH-DSA-SHA2-256s (`sign_feed_pq`, `verify_feed_pq_cosignature`, `threat_feed.py:462-561,744-750`).
- **Ce qui manque sur `11138e6` :**
  1. **Le feed livré et le feed embarqué n'ont toujours pas d'`expires_utc` :** `feeds/cryptoshield_threat_feed_v1.json` et `build_default_threat_feed()` (`src/socrate_crypto/threat_feed.py:776-972`) portent `expires_utc = None` (`freshness == "NO_EXPIRY_LEGACY"`). Leur chargement réussit sans borne de fraîcheur (la protection contre l'attaque par gel / rejeu indéfini n'est donc pas encore active sur l'artefact livré), et `apply_threat_feed_update()` refuse le feed livré sans `--allow-legacy-no-expiry` (point documenté dans `docs/detectors-and-feed.md:164-176`).
  2. **Co-signature PQ non déployée :** `TRUSTED_FEED_PQ_KEYS` est vide (`{}` à `src/socrate_crypto/threat_feed.py:71`), `require_pq_cosignature` vaut `False` par défaut (`line 590`), le feed livré reste exclusivement signé `ECDSA-P384-SHA384`, et sur Ubuntu 24.04 (`OpenSSL 3.0.13`) `pq_cosignature_supported()` retourne `False` (les 3 tests PQ de `tests/test_validation_feed_signing.py` sont ignorés).
  3. **Paramètres PQ non câblés dans les fonctions haut niveau ni dans la CLI :** seule `verify_threat_feed()` accepte `trusted_pq_keys` et `require_pq_cosignature` (`threat_feed.py:589-590`). Ni `load_threat_feed()` (`line 975`), ni `apply_threat_feed_update()` (`line 1011`), ni `fetch_and_apply_remote_feed()` (`line 1218`), ni `src/socrate_crypto/shield_gui.py:159-236`, ni `src/socrate_crypto/cli.py:970-1025` ne les acceptent ou ne les transmettent. Même sur un hôte OpenSSL 3.5+, un opérateur passant par ces points d'entrée ne peut pas activer `require_pq_cosignature=True`.
  4. *Remarque connexe (hors F1 strict) :* comme `feeds/cryptoshield_threat_feed_v1.json` n'a pas été re-signé après le lot B, ses entrées historiques (`CS-POL-2026-001`, `CS-AI-2026-002..004`) conservent leurs anciens tags `OFFICIAL_POLICY` / `PEER_REVIEWED` pour des éléments désormais classés `EXTERNAL_CLAIM_UNVERIFIED` / `PREPRINT` dans `src/socrate_crypto/epistemic.py`.
- **Reproduction minimale :**
  ```bash
  PYTHONPATH=src python3 -c '
  import inspect
  from pathlib import Path
  from socrate_crypto import threat_feed as tf
  _, s = tf.load_threat_feed(Path("feeds/cryptoshield_threat_feed_v1.json"))
  print("shipped_feed:", {"freshness": s["freshness"], "expires_utc": s["expires_utc"], "pq_cosignature_verified": s["pq_cosignature_verified"]})
  print("TRUSTED_FEED_PQ_KEYS:", tf.TRUSTED_FEED_PQ_KEYS)
  for fn in (tf.verify_threat_feed, tf.load_threat_feed, tf.apply_threat_feed_update, tf.fetch_and_apply_remote_feed):
      ps = list(inspect.signature(fn).parameters)
      print(fn.__name__, "trusted_pq_keys=", "trusted_pq_keys" in ps, "require_pq_cosignature=", "require_pq_cosignature" in ps)
  '
  ```
- **Résultat observé sur `11138e6` :**
  ```text
  shipped_feed: {'freshness': 'NO_EXPIRY_LEGACY', 'expires_utc': None, 'pq_cosignature_verified': False}
  TRUSTED_FEED_PQ_KEYS: {}
  verify_threat_feed trusted_pq_keys= True require_pq_cosignature= True
  load_threat_feed trusted_pq_keys= False require_pq_cosignature= False
  apply_threat_feed_update trusted_pq_keys= False require_pq_cosignature= False
  fetch_and_apply_remote_feed trusted_pq_keys= False require_pq_cosignature= False
  ```

---

## Issue #2 — D6 (MINOR, partiel) : filtre anti-faux-positifs sur les chemins omis dans la boucle inline des fichiers de code/config (`tls_pki_auditor.py:2690-2716`)

- **Constat d'origine (`reports/independent_validation_2026-12.md`, §4.3 D6 ; `docs/detectors-and-feed.md:115`) :** réduction des faux positifs du scanner de secrets, y compris l'exclusion des jetons en forme de chemin de fichier (*« Lower-case path tokens, and absolute paths with three or more `/`, are no longer reported as "Base64 secrets in assignment context". »*).
- **Ce qui est corrigé (`48a8078`, `9eec8af`) :** PKCS#12 SafeBag typing (truststores certificats-seuls en `INFO`), exclusion `RANDOM_SEED` / `rng_seed` / `test_seed` portée sur les deux chemins d'exécution (`tls_pki_auditor.py:1840-1841` et `2645-2646`), liste BIP-39 officielle 2048 mots + checksum, masquage de longueur uniquement, et portée « 0 FP » bornée.
- **Ce qui manque sur `11138e6` :** le filtre d'exclusion des chemins dans la règle `_SECRET_B64_RE` est présent dans `_scan_text_content()` (`src/socrate_crypto/tls_pki_auditor.py:1926-1929`, utilisé pour les extensions hors liste blanche telles que `.md`), mais a été **omis dans la boucle dupliquée** de `audit_config_directory()` (`src/socrate_crypto/tls_pki_auditor.py:2690-2716`, utilisée pour tous les fichiers listés dans `SCANNABLE_EXTENSIONS` : `.py`, `.yaml`, `.conf`, `.env`, `.txt`, `.sh`, etc.) lors du rebase (`9eec8af` n'ayant reporté que `_NONSECRET_SEED_CTX_RE`). Une assignation contenant un chemin tout en minuscules d'entropie `>= 4.2` est donc ignorée dans `.md` mais signalée en `CRITICAL` (`sec-headerless-base64-key`) dans `.py`.
- **Reproduction minimale :**
  ```bash
  PYTHONPATH=src python3 -c '
  import tempfile
  from pathlib import Path
  from socrate_crypto.tls_pki_auditor import audit_config_directory
  line = "PSK_PATH = \"patches/wave3/runux_kernel/src/esp_rfc8784_ppk_helper_module_v1\"\n"
  with tempfile.TemporaryDirectory() as td:
      p = Path(td)
      (p / "cfg.py").write_text(line, encoding="utf-8")
      (p / "cfg.md").write_text(line, encoding="utf-8")
      rep = audit_config_directory(p)
      print([(f["location"], f["rule_id"], f["severity"], f["matched_token"]) for f in rep["findings"]])
  '
  ```
- **Résultat observé sur `11138e6` :**
  ```python
  [('cfg.py:1', 'sec-headerless-base64-key', 'CRITICAL', '[REDACTED:63 chars]')]
  ```
  (`cfg.md` : 0 alerte grâce à `tls_pki_auditor.py:1926-1929` ; `cfg.py` : faux positif `CRITICAL` car le filtre manque entre les lignes `2695` et `2696`.)

---

## Issue #3 — D2 (MINOR, partiel) : reliquat `_rfc6979_toy_nonce` (`HMAC(d, z) mod (q-1) + 1`) conservé dans `attack_sim.py:89-95`

- **Constat d'origine (`reports/independent_validation_2026-12.md`, §4.3 D2) :** « `k_det` is HMAC(d, z) mod (q−1)+1, not RFC 6979; the GCM forbidden-attack scope (one block, equal length, no AAD) is not documented. »
- **Ce qui est corrigé (`431dd97`) :** `src/socrate_crypto/hnp_lattice.py:115-151` implémente véritablement RFC 6979 §3.2 (+ §3.6 `extra`), `src/socrate_crypto/leak_resilience_loop.py:362,381` l'utilise pour `k_det` et le mode hedged, et `gcm_forbidden_attack_single_block()` (`leak_resilience_loop.py:196-212`) documente et vérifie strictement la portée mono-bloc sans AAD.
- **Ce qui reste sur `11138e6` :** dans `src/socrate_crypto/attack_sim.py:89-95`, la fonction `_rfc6979_toy_nonce(priv_d, msg_hash, q)` — appelée par `sim_ecdsa_nonce_reuse_vs_rfc6979()` (`lines 121-123`) sous le commentaire `# PATCHED: RFC 6979 deterministic distinct nonces` — conserve exactement la formule simplifiée `HMAC-SHA256(d, z) mod (q - 1) + 1` (et diverge de `hnp_lattice.rfc6979_nonce()`).
- **Reproduction minimale :**
  ```bash
  PYTHONPATH=src python3 -c '
  import hashlib
  from socrate_crypto import attack_sim, hnp_lattice
  d, z, q = 300, 123, 881
  h1 = hashlib.sha256(z.to_bytes(4, "big")).digest()
  k_toy = attack_sim._rfc6979_toy_nonce(d, z, q)
  k_rfc = hnp_lattice.rfc6979_nonce(d, q, h1, "sha256")
  print(f"_rfc6979_toy_nonce={k_toy}, rfc6979_nonce={k_rfc}, equal={k_toy == k_rfc}")
  '
  ```
- **Résultat observé sur `11138e6` :**
  ```text
  _rfc6979_toy_nonce=217, rfc6979_nonce=833, equal=False
  ```
