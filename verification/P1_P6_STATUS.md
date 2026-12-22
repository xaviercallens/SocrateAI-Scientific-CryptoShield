# Statut indépendant — Change Set D (`P1–P6` : Planificateur, réécritures, recommandations, matcher et CBOM)

- **Dépôt :** `xaviercallens/SocrateAI-Scientific-CryptoShield` (`v2.25.1`)
- **Commit examiné (`origin/main`) :** `11138e6405b72b750001a32350cd8731e9617958` (`Merge pull request #44 from xaviercallens/feat/pqc-rust-hqc-chacha-wots-sp800227`)
- **Commits correctifs du Change Set D examinés :** `2225a0d`, `dd701f7`, `bd0b78c`, `d1aaaf1`, `b8609d5`, `c0fd876`, `f1e210c` (intégrés via `7be3892` → `1cdda25` → `1b8a929`, complétés par `f60a62a`, `811f9ca`, `46fdf33`)
- **Source de référence :** `reports/independent_validation_2026-12.md` (§4.4, constats `P1` à `P6`)
- **Branche de vérification :** `agora/claude/verify-p1-p6` (**tests et vérification uniquement** — aucun fichier de `src/`, `patches/`, `docs/`, `reports/`, `feeds/`, `lean/` ou `README.md` modifié)
- **Date de vérification :** 2026-12-21

---

## Tableau de synthèse (`P1–P6`)

| ID | Sévérité rapport | Constat résumé (§4.4) | Statut sur `11138e6` | Commits correctifs | Fichiers & lignes vérifiés |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **P1** | MAJEUR | Réécriture SSH `ssh-rsa` → `ecdsa-sha2-nistp384` (lockout sur clés hôtes RSA) et `KexAlgorithms` sans préfixe hybride PQ | **corrigé** | `2225a0d`, `b8609d5`, `c0fd876` | `src/socrate_crypto/industry_plan_b.py:8089-8146`, `patches/industry_plan_b/b4_ssh_jwt_supplychain/sshd_pqc_hybrid_p384.conf` |
| **P2** | MAJEUR | Groupes TLS/IKE cassants : Nginx sans fallbacks classiques, IKE `modp2048` réécrit vers `ecp384`, gabarit strongSwan `ke1_` incompatible 5.9 LTS | **corrigé** | `2225a0d`, `b8609d5`, `f1e210c`, `1cdda25` | `src/socrate_crypto/industry_plan_b.py:8021-8042,8063-8087,10148-10178`, `patches/industry_plan_b/b3_vpn_ipsec/strongswan_rfc8784_ppk_swanctl.conf`, `patches/industry_plan_b/b3_vpn_ipsec/strongswan6_mlkem_ppk_swanctl.conf` |
| **P3** | MAJEUR | Recommandation de P-384 comme « défense » contre une avancée structurelle sur ECDLP | **partiel** | `2225a0d`, `dd701f7`, `c0fd876` | Corrigé dans `src/socrate_crypto/standard_matcher.py:1059-1083`, `docs/planner-and-matcher.md:15-24`, `README.md:64-70` ; **résiduel** dans `src/socrate_crypto/patch_kit.py:23-35,358-373`, `patches/wave1/p0_webpki_tls/nginx_p384_tls13.conf:8-9`, `patches/wave1/p1_ssh_jwt_signing/sshd_p384_hardened.conf:4-5` (voir [Issue 1](ISSUES_P1_P6.md#issue-1-p3-majeur--partiel--les-gabarits-wave-1-patch_kitpy-et-patcheswave1-recommandent-encore-p-384-seul-avec-le-commentaire-obsolète-128b-at-r3-et-sans-hybride-ml-kem)) |
| **P4** | MAJEUR | `HS384`/`HS512` conseillé pour les JWT inter-services (toute partie vérificatrice peut forger) + garde-fou JWT non progressif | **corrigé** | `2225a0d`, `a5f8c96`, `dd701f7` | `src/socrate_crypto/standard_matcher.py:700-701,1362-1383`, `patches/wave1/p1_ssh_jwt_signing/jwt_es384_hs384_policy.json`, `patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py:30-45,174-212`, `patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.mjs:10-23` |
| **P5** | MINEUR | Erreurs normatives : `NIST IR 8547 (Oct 27, 2026)` / date 2030 pour >= 128 bits, `CNSA 2.0` attribuant `SLH-DSA`, `secp384r1:X448` qualifié de « hardened classical » | **partiel** | `2225a0d`, `dd701f7`, `edbbdc1` | Corrigé dans `src/socrate_crypto/standard_matcher.py:66-69`, `src/socrate_crypto/ai_math_risk.py:343-353`, `docs/planner-and-matcher.md:24,109-113` ; **résiduel** dans `src/socrate_crypto/siem_governance.py:1470,1476-1477`, `src/socrate_crypto/industry_plan_b.py:4000`, `patches/industry_plan_b/b6_cbom_siem_governance/cbom_governance_policy.json:9`, `docs/PQC_RUNUX_AND_QC_RESISTANCE.md:16` (voir [Issue 2](ISSUES_P1_P6.md#issue-2-p5-mineur--partiel--siem_governancepy-la-politique-cbom-et-la-doc-pqc-citent-encore-nist-ir-8547-oct-27-2026-et-léchéance-before-2030-pour-les-actifs-at_risk_hndl--128-bits)) |
| **P6** | MINEUR | Lacunes CBOM & matcher : absence d'`oid`, version figée `2.0.0`, certificats non décodés sous `--dir`, statut HNDL de P-384, OIDs/noms manquants + identifiants génériques, fuite de préfixe au masquage | **partiel** | `2225a0d`, `bd0b78c`, `f60a62a`, `811f9ca`, `46fdf33` | 6 sous-points initiaux corrigés dans `src/socrate_crypto/cbom.py:107-154,315-405,505-611`, `src/socrate_crypto/cli.py:704-730`, `src/socrate_crypto/standard_matcher.py:72-120,1625-1661`, `src/socrate_crypto/rules/binary_secrets.py:436-438` ; **résiduel** dans `src/socrate_crypto/cbom.py:189-200` (`Curve25519`/`Curve448`/`BrainpoolP384r1` sans OID) et `src/socrate_crypto/cbom.py:656-721` (secrets D5 non-PEM mappés en `protocol`/`ike` + `UNMAPPED`) (voir [Issue 3](ISSUES_P1_P6.md#issue-3-p6-mineur--partiel--oids-manquants-pour-curve25519curve448brainpoolp384r1-en-scan-de-config-et-secrets-non-pem-d5-classés-en-protocolike--unmapped-dans-le-cbom)) |

**Bilan :** `3 corrigés` (`P1`, `P2`, `P4`), `3 partiels` (`P3`, `P5`, `P6` — 3 issues locales reproductibles dans `verification/ISSUES_P1_P6.md`), `0 non corrigé`.

---

## Détail des constats vérifiés

### P1 (`corrigé`) — Réécriture OpenSSH sans lockout et KEX hybrides en tête
- `src/socrate_crypto/industry_plan_b.py:8089-8116` : `ssh-rsa` (et `ssh-rsa-cert-v01@openssh.com`) est réécrit en `rsa-sha2-512,rsa-sha2-256` (et variantes `-cert-v01@openssh.com`, RFC 8332), jamais en `ecdsa-sha2-nistp384` ; `ssh-dss` est retiré avec repli sûr vers `rsa-sha2-512,rsa-sha2-256` si la liste devient vide ; les formes négatives (`-ssh-rsa`) sont laissées intactes.
- `src/socrate_crypto/industry_plan_b.py:8118-8146` : `KexAlgorithms` préfixe `mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com` tout en conservant les entrées classiques en repli ; les opérateurs `+`/`-` ne sont pas touchés ; les KEX SHA-1 ne sont retirés que si un repli non-SHA-1 demeure.

### P2 (`corrigé`) — Nginx hybride + fallbacks, IKE `modp3072` et Option B strongSwan 5.9/6.0
- `src/socrate_crypto/industry_plan_b.py:8021-8042` : `ssl_ecdh_curve` place `X25519MLKEM768` en tête devant `X25519:secp384r1:prime256v1` (en conservant les groupes additionnels tels que `secp521r1`, en retirant `ffdhe2048` et en ajoutant une note `OpenSSL >= 3.5`) ; les listes déjà conformes ou `secp384r1` seul ne sont pas modifiées.
- `src/socrate_crypto/industry_plan_b.py:8063-8087` : les propositions IKE/ESP réécrivent `modp768..2048` / RFC 5114 / `dh1..24` vers `modp3072` (ou `dh15` pour Libreswan), jamais vers `ecp384` ; `ppk=no` passe en mode progressif `ppk=permit` (jamais `ppk=insist`) ; la prose n'est pas touchée.
- `src/socrate_crypto/industry_plan_b.py:10148-10178` : `select_strongswan_template()` sélectionne par défaut le gabarit compatible 5.9 LTS `patches/industry_plan_b/b3_vpn_ipsec/strongswan_rfc8784_ppk_swanctl.conf` (aucun jeton `ke1_` actif, `ppk_required = yes`), et n'active `patches/industry_plan_b/b3_vpn_ipsec/strongswan6_mlkem_ppk_swanctl.conf` (`ke1_mlkem1024` + `ppk_required = yes`) que lorsque strongSwan `>= 6.0` est confirmé.

### P3 (`partiel`) — Statut de P-384 vis-à-vis d'ECDLP
- **Corrigé :** `standard_matcher.py:1059-1083` (`NIST-P384` : `quantum_resistant_or_hndl_safe=False`, mention explicite *« does NOT mitigate a structural ECDLP advance »*), `docs/planner-and-matcher.md:15-24` et `README.md:64-70` (hybride ML-KEM en échange de clés, RSA-3072/4096 pour WebPKI intermédiaire, ML-DSA/SLH-DSA/LMS en interne/firmware).
- **Résiduel (Issue 1) :** `src/socrate_crypto/patch_kit.py:23-35,358-373` ainsi que les fichiers générés `patches/wave1/p0_webpki_tls/nginx_p384_tls13.conf:8-9` et `patches/wave1/p1_ssh_jwt_signing/sshd_p384_hardened.conf:4-5` conservent le commentaire `128b at r/3` et des configurations purement ECDH P-384/P-521 sans hybride ML-KEM ni avertissement ECDLP.

### P4 (`corrigé`) — JWT `HS384`/`HS512` strictement mono-émetteur = mono-vérificateur et garde-fou progressif
- `src/socrate_crypto/standard_matcher.py:700-701,1362-1383` et `patches/wave1/p1_ssh_jwt_signing/jwt_es384_hs384_policy.json` restreignent `HS384`/`HS512` au cas unique *single issuer = single verifier* et prescrivent `ES384 → PS384 → ML-DSA` pour tout jeton inter-services.
- `patches/industry_plan_b/b4_ssh_jwt_supplychain/jwt_es384_hs384_guard.py:30-45,174-212` (et son pendant Node `jwt_es384_hs384_guard.mjs:10-23`) implémentent les trois étapes `migrate` / `target` / `pqc-only` et rejettent `none`, `HS256`, `HS384` et `HS512` en fail-closed dans le chemin asymétrique.

### P5 (`partiel`) — Citations normatives (`NIST IR 8547`, `CNSA 2.0`, `secp384r1:X448`)
- **Corrigé :** `standard_matcher.py:66-69` (`IR8547_IPD = "NIST IR 8547 ipd (initial public draft, Nov 2024)"`), `ai_math_risk.py:343-353` (CNSA 2.0 liste LMS/XMSS et non SLH-DSA), `docs/planner-and-matcher.md:24,109-113` ; aucune occurrence dans `src/` ni `patches/` ne recommande `secp384r1:X448` ni « hardened classical ».
- **Résiduel (Issue 2) :** `src/socrate_crypto/siem_governance.py:1470,1476-1477` cite encore `NIST IR 8547 (Oct 27, 2026)` et impose `before 2030` aux actifs `AT_RISK_HNDL` >= 128 bits (ex. `X25519`), tandis que `industry_plan_b.py:4000`, `cbom_governance_policy.json:9` et `docs/PQC_RUNUX_AND_QC_RESISTANCE.md:16` conservent la date `Oct 27, 2026` / `Oct 2026`.

### P6 (`partiel`) — CBOM CycloneDX 1.6, matcher et masquage
- **Corrigé sur les 6 sous-points initiaux :** `cbom.py:107-154,315-405,505-611` (OIDs & `parameterSetIdentifier` extraits du DER, version dynamique `2.25.1` depuis les métadonnées/pyproject, décodage PEM/DER/keystore/K8s sous `--dir`, `socrate:quantum_safe="false"` + `socrate:ecdlp_note` sur P-384), `cli.py:704-730` (`audit-pki --dir` décode les certificats), `standard_matcher.py:72-120,1625-1661` (12 OIDs SLH-DSA `.20–.31`, ML-KEM/ML-DSA, SSH KEX, `modp3072`, identifiants génériques `ecdsa-with-SHA384` / `rsaEncryption` cédant la place aux paramètres explicites), `rules/binary_secrets.py:436-438` (`_mask_secret_token` ne divulgue aucun caractère).
- **Résiduel (Issue 3) :** `_CURVE_OID_BY_NAME` (`cbom.py:189-200`) omet `Curve25519`, `Curve448` et `BrainpoolP384r1` ; la branche `cbom.py:656-721` ne mappe que `sec-hardcoded-private-key` en `related-crypto-material` (`state: compromised`), renvoyant les autres secrets D5 (`sec-raw-hex-private-key`, etc.) vers `assetType: "protocol"` (`type: "ike"`) et `unmapped_count = 1`.

---

## Vérifications exécutées

| Contrôle | Commande | Résultat |
| :--- | :--- | :--- |
| Suite indépendante `P1–P6` | `PYTHONPATH=src python3 -W error::SyntaxWarning -m unittest tests/test_verify_p1_p6_nonregression.py -v` | **7/7 PASS** (`0,97 s`, 0 skip) |
| Suites combinées Change Set D (`P1–P6` + `planner_{cbom,matcher,rewrites,templates}` + `audit_pki_dir`) | `PYTHONPATH=src python3 -W error::SyntaxWarning -m unittest tests/test_verify_p1_p6_nonregression.py tests/test_validation_planner_cbom.py tests/test_validation_planner_matcher.py tests/test_validation_planner_rewrites.py tests/test_validation_planner_templates.py tests/test_validation_audit_pki_dir.py -v` | **83/83 PASS** (`10,97 s`, 0 skip) |
| Harnais de mutation isolé (sur copies temporaires) | `python3 -W error::SyntaxWarning verification/mutants_p1_p6.py` | **15 mutants / 15 tués** (`11,36 s`, baseline PASS) |
| Intégrité épistémique (`EXTERNAL_CLAIM_UNVERIFIED` / `PREPRINT`) | `test_epistemic_external_unverified_markers_intact` | **PASS** — tous les marqueurs conservés intacts dans `src/socrate_crypto/epistemic.py` |
| Auto-scan secrets (`sec-*`) sur les nouveaux fichiers | `audit_config_directory` sur les 4 fichiers livrés | **0 alerte `sec-*`** |
| Garde périmètre (`src/`, `patches/`, `docs/`, `reports/`, `README.md`) | `git diff --name-only origin/main` | **0 fichier suivi modifié** |

### Détail des 15 mutants (`verification/mutants_p1_p6.py`)

| Mutant | Constat | Régression injectée (sur copie isolée) | Statut |
| :--- | :--- | :--- | :--- |
| `M01` | `P1` | Réécriture `ssh-rsa` → `ecdsa-sha2-nistp384` (lockout) | **TUÉ** |
| `M02` | `P1` | Préfixage `SSH_HYBRID_KEX_PREPEND` désactivé dans `KexAlgorithms` | **TUÉ** |
| `M03` | `P2` | Suppression des fallbacks classiques dans Nginx `ssl_ecdh_curve` | **TUÉ** |
| `M04` | `P2` | Réécriture IKE `modp2048` → `ecp384` | **TUÉ** |
| `M05` | `P2` | Sélection strongSwan 6.0 (`ke1_`) par défaut sans version confirmée | **TUÉ** |
| `M06` | `P3` | `NIST-P384` marqué `quantum_resistant_or_hndl_safe=True` | **TUÉ** |
| `M07` | `P4` | `HS384`/`HS512` acceptés dans `KNOWN_ASYMMETRIC_ALGS` du garde-fou JWT | **TUÉ** |
| `M08` | `P4` | Suppression de la restriction `single issuer / single verifier` sur `JWS-HS384-HS512` | **TUÉ** |
| `M09` | `P5` | Retour de `IR8547_IPD` à `"NIST IR 8547 (Oct 27, 2026)"` | **TUÉ** |
| `M10` | `P5` | `ai_math_risk.py` affirme que CNSA 2.0 liste SLH-DSA | **TUÉ** |
| `M11` | `P6` | Omission de `cryptoProperties["oid"]` dans le CBOM | **TUÉ** |
| `M12` | `P6` | Retour de `_package_version()` à `"2.0.0"` figé | **TUÉ** |
| `M13` | `P6` | Ignorance de `_iter_certificate_sources()` sous `--dir` dans le CBOM | **TUÉ** |
| `M14` | `P6` | `ecdsa-with-SHA384` / `rsaEncryption` ne cèdent plus devant un paramètre explicite | **TUÉ** |
| `M15` | `P6` | Fuite des 4 premiers caractères dans `_mask_secret_token()` | **TUÉ** |
