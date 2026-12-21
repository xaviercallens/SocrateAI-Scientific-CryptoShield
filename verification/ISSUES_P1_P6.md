# Issues locales — Change Set D (`P1–P6`)

- **Dépôt :** `xaviercallens/SocrateAI-Scientific-CryptoShield`
- **Commit examiné (`origin/main`) :** `11138e6405b72b750001a32350cd8731e9617958` (`v2.25.1`)
- **Branche de vérification :** `agora/claude/verify-p1-p6` (tests et vérification uniquement — **aucun correctif applicatif** dans cette PR)
- **Référence :** `reports/independent_validation_2026-12.md` (§4.4, constats `P1–P6`)

Chaque entrée ci-dessous documente un écart résiduel observé sur `11138e6` pour les constats classés **`partiel`** (`P3`, `P5`, `P6`), accompagné d'une reproduction minimale vérifiée sur la base courante.

---

## Issue 1 (`P3`, MAJEUR — `partiel`) : les gabarits Wave 1 (`patch_kit.py` et `patches/wave1/`) recommandent encore P-384 seul avec le commentaire obsolète `128b at r/3` et sans hybride ML-KEM

### Constat vérifié sur `11138e6`
Bien que `standard_matcher.py`, `industry_plan_b.py`, `ai_math_risk.py`, `docs/planner-and-matcher.md:15-24` et `README.md:64` avertissent désormais explicitement que **P-384 est un choix de conformité (CNSA 1.0 / Chrome 164) et non une protection contre une avancée structurelle sur ECDLP**, le générateur Wave 1 (`src/socrate_crypto/patch_kit.py`) et les fichiers déjà générés sous `patches/wave1/` n'ont pas été mis à jour :

- `src/socrate_crypto/patch_kit.py:23-35` et `patches/wave1/p0_webpki_tls/nginx_p384_tls13.conf:8-9` :
  ```nginx
  # Pure non-PQC NSA PP-26-4956 interim curve list (P-384: 192b Pollard-rho, 128b at r/3; P-521: 260b/174b):
  ssl_ecdh_curve secp384r1:secp521r1;
  ```
  Ce commentaire cite encore la borne spéculative `128b at r/3` (retirée partout ailleurs lors de la révision Change Set B / D), omet le groupe hybride `X25519MLKEM768` et les fallbacks classiques, et ne porte aucun avertissement indiquant que P-384 ne protège ni contre HNDL ni contre une avancée structurelle ECDLP.
- `src/socrate_crypto/patch_kit.py:358-373` et `patches/wave1/p1_ssh_jwt_signing/sshd_p384_hardened.conf:4-5` :
  ```text
  # On OpenSSH 9.0+, optionally prepend sntrup761x25519-sha512@openssh.com for built-in HNDL protection:
  KexAlgorithms ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512
  ```
  Le gabarit OpenSSH Wave 1 continue de proposer des KEX ECDH purs sans hybride actif (`mlkem768x25519-sha256` / `sntrup761x25519-sha512@openssh.com`), contrairement à `patches/industry_plan_b/b4_ssh_jwt_supplychain/sshd_pqc_hybrid_p384.conf` et au réécrivain `industry_plan_b.py:8118-8146`.

### Reproduction minimale
```bash
PYTHONPATH=src python3 -c '
from socrate_crypto import patch_kit as PK
for key in ("p0_webpki_tls/nginx_p384_tls13.conf", "p1_ssh_jwt_signing/sshd_p384_hardened.conf"):
    print("===", key, "===")
    for ln in PK.PATCH_FILES[key].splitlines():
        if any(k in ln for k in ("ssl_ecdh_curve", "192b Pollard-rho", "KexAlgorithms")):
            print(" ", ln)
'
```
Sortie observée sur `11138e6` :
```text
=== p0_webpki_tls/nginx_p384_tls13.conf ===
  # Pure non-PQC NSA PP-26-4956 interim curve list (P-384: 192b Pollard-rho, 128b at r/3; P-521: 260b/174b):
  ssl_ecdh_curve secp384r1:secp521r1;
=== p1_ssh_jwt_signing/sshd_p384_hardened.conf ===
  KexAlgorithms ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512
```

### Piste de correction (PR applicative ultérieure)
Aligner `patch_kit.py` et les deux fichiers `patches/wave1/` sur `docs/planner-and-matcher.md:15-24` (retirer `128b at r/3`, documenter le rôle strictement conformité de P-384 et proposer les groupes/KEX hybrides ML-KEM en tête avec fallbacks classiques).

---

## Issue 2 (`P5`, MINEUR — `partiel`) : `siem_governance.py`, la politique CBOM et la doc PQC citent encore `NIST IR 8547 (Oct 27, 2026)` et l'échéance `before 2030` pour les actifs `AT_RISK_HNDL` >= 128 bits

### Constat vérifié sur `11138e6`
`standard_matcher.py:66-69` et `docs/planner-and-matcher.md:109-111` ont bien corrigé la citation vers `NIST IR 8547 ipd (initial public draft, Nov 2024)` (112 bits dépréciés après 2030, >= 128 bits interdits après 2035), mais plusieurs modules de gouvernance et de documentation conservent l'ancienne formulation erronée :

- `src/socrate_crypto/siem_governance.py:1470` : commentaire `# 3. NIST IR 8547 (Oct 27, 2026 — Transition to Post-Quantum Cryptography)` (date non vérifiable).
- `src/socrate_crypto/siem_governance.py:1476-1477` : dans `evaluate_compliance_frameworks()`, tout actif classé `AT_RISK_HNDL` (ce qui inclut des courbes 128 bits comme `X25519`) émet :
  `"{hndl} AT_RISK_HNDL asset(s) require RFC 10024 ML-KEM / FIPS 203-205 migration before 2030."`
  Or le projet initial `NIST IR 8547 ipd` (nov. 2024) fixe l'échéance 2030 pour les systèmes 112 bits et **2035** pour la suppression des algorithmes asymétriques >= 128 bits.
- `src/socrate_crypto/industry_plan_b.py:4000`, `patches/industry_plan_b/b6_cbom_siem_governance/cbom_governance_policy.json:9` et `docs/PQC_RUNUX_AND_QC_RESISTANCE.md:16` citent encore `"NIST IR 8547 (Oct 27, 2026)"` / `NIST IR 8547 Oct 2026`.

### Reproduction minimale
```bash
PYTHONPATH=src python3 -c '
import tempfile
from pathlib import Path
from socrate_crypto import cbom as CBOM, siem_governance as SG

with tempfile.TemporaryDirectory() as td:
    (Path(td) / "app.conf").write_text("ssl_ecdh_curve X25519;\n", encoding="utf-8")
    doc = CBOM.build_cyclonedx_cbom(target_dir=Path(td))
    fw = SG.evaluate_compliance_frameworks(doc)
    nist = next(f for f in fw["frameworks"] if f["framework_id"] == "NIST-IR-8547")
    print(nist["gaps"])
'
```
Sortie observée sur `11138e6` :
```text
['1 AT_RISK_HNDL asset(s) require RFC 10024 ML-KEM / FIPS 203-205 migration before 2030.', 'Zero FIPS 203/204/205 / RFC 10024 PQC-compliant assets inventoried yet.']
```

### Piste de correction (PR applicative ultérieure)
Importer `IR8547_IPD` depuis `standard_matcher.py` dans `siem_governance.py`, distinguer l'échéance 2030 (112 bits) de l'échéance 2035 (>= 128 bits), et harmoniser `industry_plan_b.py:4000`, `cbom_governance_policy.json:9` et `docs/PQC_RUNUX_AND_QC_RESISTANCE.md:16`.

---

## Issue 3 (`P6`, MINEUR — `partiel`) : OIDs manquants pour `Curve25519`/`Curve448`/`BrainpoolP384r1` en scan de config, et secrets non-PEM D5 classés en `protocol`/`ike` + `UNMAPPED` dans le CBOM

### Constat vérifié sur `11138e6`
Tous les 6 sous-points initiaux de `P6` (OIDs sur certificats et courbes NIST/secp256k1/BrainpoolP256r1, version package dynamique `2.25.1`, décodage `--dir` PEM/DER/keystore/K8s, statut HNDL sur P-384, couverture OID/noms du matcher + identifiants génériques, masquage de secrets sans fuite de préfixe) sont bien corrigés. Deux lacunes résiduelles restent toutefois présentes dans `src/socrate_crypto/cbom.py` :

1. **OIDs absents sur les courbes X25519/Ed25519, Curve448 et BrainpoolP384r1 issues des fichiers de configuration (`src/socrate_crypto/cbom.py:189-200`)** :
   `_CURVE_OID_BY_NAME` ne contient pas `Curve25519` (`1.3.101.110` / `1.3.101.112`), `Curve448` (`1.3.101.111` / `1.3.101.113`) ni `BrainpoolP384r1` (`1.3.36.3.3.2.8.1.1.11`). Ainsi, une ligne Nginx `ssl_ecdh_curve prime256v1:X25519;` produit `oid="1.2.840.10045.3.1.7"` et `parameterSetIdentifier="256"` pour `P-256`, mais `oid=None` et `parameterSetIdentifier=None` pour `Curve25519`.
2. **Secrets D5 non-PEM émis comme `assetType="protocol"` (`type="ike"`) et `UNMAPPED` au matching (`src/socrate_crypto/cbom.py:656-721`)** :
   Seul `rule_id == "sec-hardcoded-private-key"` est émis en `assetType: "related-crypto-material"` (`type: "private-key", state: "compromised"`). Toutes les autres règles secrets introduites par Change Set C (`sec-raw-hex-private-key`, `sec-jwk-private-key`, `sec-headerless-base64-key`, `sec-bip39-mnemonic`, etc.) tombent dans la branche `else:` (`cbom.py:692-721`), deviennent `assetType: "protocol"` avec `protocolProperties: {"type": "ike"}`, et ressortent en `unmapped_count = 1` dans `standard_matcher.match_cbom_to_plan_b()` au lieu d'activer le garde-fou `state == "compromised"` (`standard_matcher.py:1745`). Le masquage du jeton (`[REDACTED:66 chars]`) reste quant à lui sûr (aucune fuite de caractère).

### Reproduction minimale
```bash
PYTHONPATH=src python3 -c '
import hashlib, tempfile
from pathlib import Path
from socrate_crypto import cbom as CBOM, standard_matcher as SM

# 3a: Curve25519 sans OID ni parameterSetIdentifier
with tempfile.TemporaryDirectory() as td:
    (Path(td) / "nginx.conf").write_text("ssl_ecdh_curve prime256v1:X25519;\n", encoding="utf-8")
    doc = CBOM.build_cyclonedx_cbom(target_dir=Path(td))
    for c in doc["components"]:
        print("3a:", c["name"], "oid=", c["cryptoProperties"].get("oid"),
              "param=", c["cryptoProperties"].get("algorithmProperties", {}).get("parameterSetIdentifier"))

# 3b: secret non-PEM D5 mappe en protocol/ike et UNMAPPED
with tempfile.TemporaryDirectory() as td:
    # Fixture synthetique generee a la volee (aucune cle reelle)
    synth = hashlib.sha256(b"verify-p6-fixture").hexdigest()
    (Path(td) / "wallet.env").write_text(f"ETH_PRIVATE_KEY=0x{synth}\n", encoding="utf-8")
    doc = CBOM.build_cyclonedx_cbom(target_dir=Path(td))
    matched = SM.match_cbom_to_plan_b(doc)
    for c in doc["components"]:
        print("3b:", c["name"], "assetType=", c["cryptoProperties"]["assetType"],
              "proto=", c["cryptoProperties"].get("protocolProperties"))
    print("3b: unmapped_count=", matched["unmapped_count"])
'
```
Sortie observée sur `11138e6` :
```text
3a: P-256 oid= 1.2.840.10045.3.1.7 param= 256
3a: Curve25519 oid= None param= None
3b: sec-raw-hex-private-key ([REDACTED:66 chars]) assetType= protocol proto= {'type': 'ike'}
3b: unmapped_count= 1
```

### Piste de correction (PR applicative ultérieure)
1. Compléter `_CURVE_OID_BY_NAME` (et la distinction `key-agree` vs `signature` pour `X25519`/`Ed25519` et `X448`/`Ed448`) ainsi que `_CURVE_PARAM_BITS` dans `src/socrate_crypto/cbom.py`.
2. Étendre la branche `elif rule_id == "sec-hardcoded-private-key":` (`cbom.py:656`) à tous les `rule_id.startswith("sec-")` (ou à une liste explicite de règles de matériel secret D5) afin qu'ils soient émis en `related-crypto-material` avec `state: "compromised"`.
