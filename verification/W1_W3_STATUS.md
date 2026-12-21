# Statut de vérification indépendante — Constats Wire Policy W1 à W7

- **Dépôt :** `xaviercallens/SocrateAI-Scientific-CryptoShield`
- **Commit examiné (`HEAD` de `main`) :** `11138e6` (*Merge pull request #44*, version `pyproject.toml` : `2.25.1`)
- **Rapport de référence :** `reports/independent_validation_2026-12.md` (§4.1, base `v2.0.2`, 9 déc. 2026) et `RELEASE_NOTES_v2.25.0.md` (Change set A)
- **Date de vérification :** 21 décembre 2026
- **Portée de cette PR (`agora/claude/verify-w1-w3`) :** **tests et vérification uniquement** — aucun fichier de `src/` ni de `patches/` modifié.

---

## 1. Tableau récapitulatif W1 à W7

| ID | Sévérité | Statut sur `11138e6` | Commits principaux | Fichiers & lignes vérifiés |
| :--- | :---: | :---: | :--- | :--- |
| **W1** | CRITICAL | **corrigé** | `78face8`, `778e7f9`, `d4df2d2`, `1b8a929` | `src/socrate_crypto/runux_policy.py:59-61,91-94,249-273,450-481,502-573`; `patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs:112-142,173-175,436-442,585-598,669-691,703-758`; `patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs:116-133,514-522,558-611,989-990,1021-1022`; `docs/wire-policy.md:10-38` |
| **W2** | CRITICAL | **corrigé** | `78face8`, `d4df2d2`, `1b8a929` | `src/socrate_crypto/runux_policy.py:151,253,388-391`; `patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs:20,120,125,288,534-538`; `patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs:16,103,992,1024-1025`; `docs/wire-policy.md:58-63` |
| **W3** | CRITICAL | **corrigé** | `78face8`, `d4df2d2`, `1b8a929` | `sdk/docker/Dockerfile.runux-crypto-fw:8-9,28`; `sdk/docker/docker-compose.quickstart.yml:25-43`; `sdk/docker/docker-compose.shield-gui.yml:45-63`; `deploy/systemd/runux-crypto-fw.service:39-46`; `deploy/gcp_firewall/runux-crypto-fw.service:38-43`; `deploy/cloud_quickstart.sh:98-143`; `deploy/shield_quickstart.sh:1-70`; `deploy/local_validate_firewall.sh:69-106,230-232`; `patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs:989-990,1108-1112` |
| **W4** | MAJOR | **corrigé** | `78face8`, `d4df2d2`, `1b8a929` | `src/socrate_crypto/runux_policy.py:585-604`; `patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs:60-88,136-153,231-257,492-511,680-685,838-890,987,1010-1018`; `docs/wire-policy.md:72-111` |
| **W5** | MAJOR | **partiel** | `78face8`, `d4df2d2`, `1b8a929` | `src/socrate_crypto/runux_policy.py:108-134,771-782,800-802,834-835,860-885,895-897,910-958`; `patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs:28-41,249-265,820-832,867-887,934-936,970-1031`; `patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs:104,754-760,1027`; `docs/wire-policy.md:113-140` *(manque `N(NO_PROPOSAL_CHOSEN)` en notify-only — voir `verification/ISSUES_W1_W3.md`)* |
| **W6** | MINOR | **corrigé** | `78face8`, `d4df2d2`, `1b8a929` | `src/socrate_crypto/runux_policy.py:54-57,65-82,147,327-328,431-432,467-473,542-556`; `patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs:12-13,179-200,218-237,403-405,625-627,683-689,719-747` |
| **W7** | MAJOR | **partiel** | `78face8`, `ffa398d`, `d3c1900`, `1b8a929` | `patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs:43-51,105-112,260-288,688-691,715-729,994-999,1028-1066`; `docs/wire-policy.md:142-172` *(PROXY protocol v1/v2 non implémenté ; `RELEASE_NOTES_v2.25.0.md:29` le cite à tort — voir `verification/ISSUES_W1_W3.md`)* |

---

## 2. Analyse détaillée par constat

### W1 (CRITICAL) — **corrigé**
- **Correction introduite dans :** commit `78face8` (*fix(wire-policy): decide on the server's selection, allow ECH, add monitor mode, fix IKEv2 availability*, 9 déc. 2026) et test HRR `778e7f9` (14 déc. 2026), fusionnés via `d4df2d2` puis PR #6 (`1b8a929`).
- **Comportement vérifié sur `11138e6` :**
  - Les groupes hérités (`P-192`, `P-224`, `ffdhe2048` `0x0100`) et les suites héritées (`< 0x0100`, dont les suites DHE à confidentialité persistante `TLS_DHE_PFS_CIPHERS = {0x0033, 0x0039, 0x0067, 0x006B, 0x009E, 0x009F}`) simplement **offerts** dans un `ClientHello` sont enregistrés dans `observations` (`legacy_groups_offered`, `legacy_cipher_suites_offered`, `dhe_cipher_suites_offered`) et journalisés (`OBSERVE / LEGACY_OFFER(...)` dans `runux_crypto_fw.rs:514-522`), sans déclencher de rejet sauf option labo explicite (`strict_client_groups=True` ou `strict_client_ciphers=True`).
  - La décision porte sur le **ServerHello / HelloRetryRequest** (`runux_policy.py:450-481`, `pp26_4956_ebpf_guard.rs:669-691`) : TLS 1.3 (`0x0304`), suite TLS 1.3 (`0x1301..0x1303`), groupe sélectionné dans la liste autorisée (`X25519MLKEM768` / hybrides / ML-KEM pur par défaut).
  - Un `ClientHello` qui n'offre *aucun* groupe autorisé (ou une version TLS 1.0/1.1, ou TLS 1.2 seul en mode hybride) est toujours rejeté en mode `enforce`.
  - *Remarque factuelle :* les suites DHE ne sont plus qualifiées de « non-PFS » (`runux_policy.py:91-93`, `pp26_4956_ebpf_guard.rs:171-175`).

### W2 (CRITICAL) — **corrigé**
- **Correction introduite dans :** `78face8` (fusionnée via `d4df2d2` → `1b8a929`).
- **Comportement vérifié sur `11138e6` :**
  - Extension ECH `0xFE0D` autorisée par défaut : `allow_ech: bool = True` (`runux_policy.py:253,388-391`), `allow_ech: true` dans `TlsPolicy::new` (`pp26_4956_ebpf_guard.rs:125,288,534-538`) et dans `Config` (`runux_crypto_fw.rs:992`).
  - L'observation `ech_present` est renseignée ; le blocage reste possible sur opt-in explicite (`allow_ech=False` / `--block-ech`, `runux_crypto_fw.rs:1025`).

### W3 (CRITICAL) — **corrigé**
- **Correction introduite dans :** `78face8` (fusionnée via `d4df2d2` → `1b8a929`).
- **Configurations livrées vérifiées (8 fichiers, aucune occurrence active de `--strict-client-groups` ni `--strict-client-ciphers`) :**
  1. `sdk/docker/Dockerfile.runux-crypto-fw:28` — `CMD` utilise `--require-hybrid-pqc --mode monitor` (commentaire ligne 9 rappelle l'usage labo uniquement).
  2. `sdk/docker/docker-compose.quickstart.yml:25-43` — `--mode ${RUNUX_FW_MODE:-monitor}`, commentaire ligne 41 lab-only.
  3. `sdk/docker/docker-compose.shield-gui.yml:45-63` — `--mode ${RUNUX_FW_MODE:-monitor}`, commentaire ligne 61 lab-only.
  4. `deploy/systemd/runux-crypto-fw.service:42-46` — `ExecStart` avec `--require-hybrid-pqc --mode monitor`, commentaire ligne 40 lab-only.
  5. `deploy/gcp_firewall/runux-crypto-fw.service:40-43` — `ExecStart` avec `--mode enforce` (VM de validation dédiée), sans `--strict-client-groups`.
  6. `deploy/cloud_quickstart.sh:98-143` — lance les compose ci-dessus sans `--strict-client-groups`.
  7. `deploy/shield_quickstart.sh:1-70` — lance uniquement la GUI locale, sans `--strict-client-groups`.
  8. `deploy/local_validate_firewall.sh:69-106,230-232` — aucune activation de `--strict-client-groups`.

### W4 (MAJOR) — **corrigé**
- **Correction introduite dans :** `78face8` (fusionnée via `d4df2d2` → `1b8a929`).
- **Comportement vérifié sur `11138e6` :**
  - Mode par défaut : `Mode::Monitor` (`runux_crypto_fw.rs:987`) ; journalise `WOULD_DROP` et relaie (`policy_gate`, lignes 492-511 ; `RELAYED_IN_MONITOR_MODE`, ligne 681). Parité Python via `apply_firewall_mode(decision, mode="monitor")` (`runux_policy.py:585-604`).
  - Compteurs `/metrics` ajoutés (`runux_crypto_fw.rs:136-153,838-890`) : `tls_would_drop`, `ike_would_drop`, `ch_inspected`, `ch_hybrid_offered`, `ch_pq_or_hybrid_offered`, `ch_legacy_group_offered`, `ch_legacy_cipher_offered`, `ch_ech_present`, `sh_hybrid_selected`, `sh_pq_or_hybrid_selected`.
  - Populations clients bloquées en `--mode enforce` documentées dans `docs/wire-policy.md:86-96` (OpenSSL < 3.5, Go < 1.24, JVM sans hybride ML-KEM, piles mobiles/IoT, anciens navigateurs).

### W5 (MAJOR) — **partiel** *(issue locale ouverte dans `verification/ISSUES_W1_W3.md`)*
- **Correction introduite dans :** `78face8` (fusionnée via `d4df2d2` → `1b8a929`).
- **Corrigé :** échanges chiffrés `CREATE_CHILD_SA` (36), `INFORMATIONAL` (37), `IKE_INTERMEDIATE` (43), `IKE_FOLLOWUP_KE` (44) (`runux_policy.py:110-123,910-923`, `pp26_4956_ebpf_guard.rs:32-35,263-265,988-994`) ; fragments `SKF` RFC 7383 (`runux_policy.py:771-782`, `pp26_4956_ebpf_guard.rs:820-832`) ; marqueur non-ESP UDP/4500 (`--ike-udp-encap`, `runux_policy.py:928-958`, `pp26_4956_ebpf_guard.rs:998-1031`, `runux_crypto_fw.rs:754-760`) ; filtrage RFC 9370 `ADDKE1..7` contre `{0, 36, 37}` (`runux_policy.py:130-134,834-835,895-897`, `pp26_4956_ebpf_guard.rs:251-259,934-936,980-982`) ; réponses notify-only `N(INVALID_KE_PAYLOAD)` (17) et `N(COOKIE)` (16390).
- **Non corrigé :** les réponses notify-only `N(NO_PROPOSAL_CHOSEN)` (14) sur `IKE_SA_INIT` sont toujours rejetées (`MISSING_SA_OR_KE_PAYLOAD` en Python / `MalformedPacket` en Rust), comme noté dans `docs/wire-policy.md:139-140`.

### W6 (MINOR) — **corrigé**
- **Correction introduite dans :** `78face8` (fusionnée via `d4df2d2` → `1b8a929`).
- **Comportement vérifié sur `11138e6` :**
  - Longueurs `key_share` par groupe (`TLS_KEY_SHARE_LENGTHS` / `tls_key_share_len`), `legacy_session_id <= 32` (`runux_policy.py:327-328`, `pp26_4956_ebpf_guard.rs:403-405`), cohérence `key_share ⊆ supported_groups` (`runux_policy.py:551-556`, `pp26_4956_ebpf_guard.rs:730-747`), plafond de 16 key shares.
  - Séparation explicite de `TLS_HYBRID_GROUPS` (`{0x11EB, 0x11EC, 0x11ED}`) et `TLS_PURE_MLKEM_GROUPS` (`{0x0201, 0x0202}`), avec union `TLS_PQ_OR_HYBRID_GROUPS` (`runux_policy.py:54-57`, `pp26_4956_ebpf_guard.rs:179-200`).

### W7 (MAJOR) — **partiel** *(issue locale ouverte dans `verification/ISSUES_W1_W3.md`)*
- **Corrections introduites dans :** `78face8` (plafond par IP + limites configurables + timeout 300 s + guide HA/fail-open), `ffa398d` & `d3c1900` (borne dure `max_tracked_ips` sur la table `per_ip`).
- **Corrigé :** `--max-conns` (256), `--max-conns-per-ip` (32, `0` désactive), `--max-ike-inflight` (64), `--handshake-timeout-secs` (5), `--idle-timeout-secs` (300 s configurable / `0` désactive, remplaçant le 30 s fixe), guide HA et fail-open (`docs/wire-policy.md:142-172`).
- **Non corrigé :** **PROXY protocol (v1/v2)** n'est **pas implémenté** dans `patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs` (confirmé par `docs/wire-policy.md:157-159`), et `RELEASE_NOTES_v2.25.0.md:29` présente une divergence en mentionnant encore « PROXY v2 ».

---

## 3. Méthode de génération des `ClientHello` (W1, W2, témoins)

- **OpenSSL installé sur la machine de vérification :** `OpenSSL 3.0.13 30 Jan 2024` (provider `default`).
- **Ce qui a été fait :**
  1. **`openssl s_client -msg` en direct (boucle locale `127.0.0.1:0`) :** fonctionne sur cette machine. `openssl s_client -groups X25519MLKEM768:ffdhe2048` échoue sur OpenSSL 3.0.13 (`group 'X25519MLKEM768' cannot be set`, ce groupe hybride ayant été introduit dans OpenSSL 3.5). En revanche, `tests/test_verify_w1_w3_nonregression.py` capture en direct :
     - un vrai `ClientHello` OpenSSL 3.0.13 via `openssl s_client -msg -groups P-384:ffdhe2048` (offrant TLS 1.2+1.3, les suites DHE + RSA statiques et `ffdhe2048`), testé **tel quel** en mode intérimaire P-384 **et** après insertion documentée (`splice_x25519mlkem768_into_client_hello`) de `X25519MLKEM768` (`0x11EC`, 1216 o) en tête de `supported_groups` et `key_share` en mode hybride par défaut ;
     - un vrai `ClientHello` faible TLS 1.2 via `openssl s_client -msg -tls1_2 -groups P-256` comme témoin négatif.
     - Si la suite est exécutée sur un hôte disposant d'OpenSSL ≥ 3.5, elle tente d'abord la capture native `openssl s_client -msg -groups X25519MLKEM768:ffdhe2048`.
  2. **Octets construits à la main et documentés :** `build_documented_client_hello` et `build_documented_server_hello` dans `tests/test_verify_w1_w3_nonregression.py` construisent de manière déterministe et hors-ligne les trames RFC 8446 / RFC 9849 exactes (`ffdhe2048` `0x0100` + `X25519MLKEM768` `0x11EC` + 20 suites OpenSSL 3.x par défaut ; GREASE ECH `0xFE0D` de 186 octets ; `ServerHello` conforme `0x11EC` 1120 o et faibles `0x0100` / `0x0017` ; témoin TLS 1.2 pur sans `supported_versions`).

---

## 4. Fuzz (60 000 entrées du rapport §3)

- **Résultat :** **aucune commande ni aucun harnais de fuzzing n'existe dans le dépôt** (vérifié dans `scripts/`, `tests/`, `patches/`, `src/`, `.github/`, `pyproject.toml` et l'ensemble de l'historique Git `git log --all -- "*fuzz*"`). Les 60 000 entrées mentionnées dans `reports/independent_validation_2026-12.md:35` ont été exécutées hors dépôt lors de la revue externe du 9 déc. 2026 et ne sont pas rejouables par une commande existante du projet.

---

## 5. Résultats d'exécution & Mutation testing

- **Suite de non-régression ajoutée :** `PYTHONPATH=src python3 -W error::SyntaxWarning -m unittest tests/test_verify_w1_w3_nonregression.py -v`
  - **5/5 tests PASS** en `0.174 s` (contrôles de non-vacuité actifs sur W1 ≥ 5 cas, W2 ≥ 4 cas, W3 = 8 configurations livrées, témoins ≥ 4 cas).
- **Suite de validation existante + Rust :**
  - `tests/test_validation_wire_policy.py` + `tests/test_validation_wire_vectors.py` + `tests/test_validation_math_sources.py` : **38/38 OK**.
  - `cargo test --manifest-path patches/wave3/runux_kernel/Cargo.toml` : **44 lib + 8 bin + 1 wire_vectors (63+ vecteurs) OK**.
- **Mutants (`python3 -W error::SyntaxWarning verification/mutants_w1_w3.py`, exécutés sur copies temporaires isolées, jamais sur le dépôt) :**
  - Baseline (copie non modifiée) : **PASS**
  - Score : **10 mutants / 10 tués** (`4.0 s`) :
    - `M1_W1_DROP_FFDHE2048_OFFER` (W1) — **KILLED**
    - `M2_W1_DROP_DHE_LEGACY_CIPHER_OFFER` (W1) — **KILLED**
    - `M3_W1_ALLOW_WEAK_SERVER_GROUP` (W1) — **KILLED**
    - `M4_W2_PYTHON_ECH_DEFAULT_FALSE` (W2) — **KILLED**
    - `M5_W2_RUST_GUARD_ECH_DEFAULT_FALSE` (W2) — **KILLED**
    - `M6_W3_DOCKER_COMPOSE_STRICT_GROUPS` (W3) — **KILLED**
    - `M7_W3_SYSTEMD_STRICT_GROUPS` (W3) — **KILLED**
    - `M8_W3_DOCKERFILE_STRICT_GROUPS` (W3) — **KILLED**
    - `M9_WITNESS_ENFORCE_FORWARDS_WEAK` (Témoin enforce) — **KILLED**
    - `M10_WITNESS_ALLOW_TLS12_NO_HYBRID` (Témoin TLS 1.2) — **KILLED**

---

## 6. Préservation des marqueurs épistémiques (`EXTERNAL_CLAIM_UNVERIFIED`)

Vérifié par lecture directe et par `test_external_claim_unverified_markers_remain_intact` (`src/socrate_crypto/epistemic.py:226-266`) :
- `NSA-PP-26-4956` et `CHROME-164-P256-CA` restent marqués `EXTERNAL_CLAIM_UNVERIFIED` avec la note `"unverifiable from public sources at time of review"`.
- `ePrint2026/280`, `ePrint2026/2831` et `arXiv:2603.28846` restent marqués `source_status: "unverifiable_offline"` avec la note `"unverifiable from public sources at time of review"`.
- Aucune nouvelle affirmation externe non vérifiée n'a été ajoutée.
