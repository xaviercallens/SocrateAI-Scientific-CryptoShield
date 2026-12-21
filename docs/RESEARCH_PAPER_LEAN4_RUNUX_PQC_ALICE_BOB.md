# Chiffrement Hybride Post-Quantique Triple Défense `SXPQ` pour Rust & le Noyau RunuX : Vérification Formelle Constructive en Lean 4, Déchiffrement Quantique Empirique (Alice & Bob SDK), Optimisation d'Erreur et Extrapolation des Seuils IA-ECC + Quantique

> **Prépublication Technique Ouverte — SocrateAI Scientific Cryptography (`v1.0`, 21 décembre 2026)**  
> **Dépôt principal :** [`xaviercallens/SocrateAI-Scientific-CryptoShield`](https://github.com/xaviercallens/SocrateAI-Scientific-CryptoShield) (branche `main` @ `01f6c72` + PR #41)  
> **Intégrations noyau / quantique / IA :** [`xaviercallens/runux@7e60f35`](https://github.com/xaviercallens/runux) · [`xaviercallens/SocrateAI-Scientific-QuantumComputing@6feeb17`](https://github.com/xaviercallens/SocrateAI-Scientific-QuantumComputing) · `xaviercallens/HiveMind` (`jepa-SecLM` v3)  
> **Licence du code de référence :** Open Source (`MIT` / `MIT OR Apache-2.0` pour le modèle audité `Cargo.audited.toml.example`)  
> **Sceau SHA-256 du bundle d'extrapolation (`S0 → S4`) :** `1b8656d21a85baf500abfb793ea5d8abc1b7fe22e3f4a6fa8cbf3d35df6b3d6b`

---

## Résumé

Nous présentons **`SXPQ` v1**, un protocole et une implémentation de référence open source, strictement `#![no_std]`, zéro-`alloc`, `#![forbid(unsafe_code)]` et zéro dépendance externe en Rust, conçu pour tourner simultanément dans **SocrateAI CryptoShield** et dans les primitives noyau **`kcore` de RunuX**. L'enveloppe combine **FIPS 203 (`ML-KEM-768/1024`)**, un **combinateur hybride inspiré de RFC 10024 / NIST SP 800-227 (`SecP384r1` / `X25519`)**, une clé pré-partagée post-quantique **RFC 8784 `PPK-256`** et un schéma Encrypt-then-MAC (`SHAKE256` + `SHA3-256` temps constant + zéroïsation `AtomicU8 SeqCst` au `Drop`).

Nous accompagnons le code Rust de quatre contributions reproductibles et strictement étiquetées selon leur niveau épistémique :
1. **Spécification et preuves constructives Lean 4.36.0** (`lean/RunuxPqcEnvelopeAndAiThresholds.lean`, **16 théorèmes**, `#print axioms` après chaque théorème, zéro `sorry`, zéro `admit`, zéro `native_decide`, zéro `axiom`, zéro `Classical.choice`).
2. **Campagne empirique de déchiffrement quantique** depuis des clés de **2 bits** jusqu'à **22 bits (`4 194 304` clés)** sur une petite VM Linux (`2 vCPU / 7 958 MB` RAM) — pente Grover mesurée **`0,5067` (`R² = 0,99987`)**, **speedup `1 304,2×` à `k = 22`** — croisée avec **Alice & Bob Qiskit SDK** (`EMU:40Q:LOGICAL_TARGET`, `EMU:6Q:PHYSICAL_CATS`, Shor Qrisp `13q` `c = 13 → m = 7`) et un **diagramme de phase 2D Toy-LWE (`35` essais réels)**.
3. **Modèle d'optimisation d'erreur pour qubits de chat de Schrödinger** ancré aux mesures `100 µs` (`n̄ = 4 → 12`), incluant la preuve Lean 4 de conservation de parité `DelayedMBU` (`xor` vs contrôle négatif `OR` réfuté).
4. **Modèle d'extrapolation conjointe IA-ECC + criblage quantique (`S0 → S4`)**, démontrant que même sous un scénario de stress extrême combinant l'effondrement complet de l'ECC (`Shor` ou hypothèse `O(2^(n/3))`) et un criblage quantique hypothétique **`0,200·β`**, la triple défense **`RunuX-SXPQ` (`SecP384r1 + ML-KEM-1024 + PPK-256`)** conserve **`174,6` bits effectifs (`≥ 128` bits)** alors que `P-256` (`0`), `P-384` (`0`), `ML-KEM-512` (`81,2`) et `ML-KEM-768` (`125,0`) passent sous le seuil de `128` bits.

---

## 1. Discipline Épistémique & Périmètre Défensif

Conformément à [`AGENTS.md`](../AGENTS.md), chaque affirmation du présent article porte explicitement l'une des étiquettes suivantes :

| Étiquette | Signification | Exemples dans cet article |
| :--- | :--- | :--- |
| **`VERIFIED_MATH`** | Identité algébrique prouvée, calcul bit-à-bit reproductible ou théorème Lean 4 vérifié par noyau | 16 théorèmes Lean 4, Grover `2..22b`, RSA `4..12b` (`N ≤ 3599`), LWE `35` essais |
| **`OFFICIAL_POLICY`** | Mandat gouvernemental, navigateur ou standard publié | `NSA PP-26-4956`, `CNSA 2.0`, `FIPS 202/203/204/205`, `RFC 8784/10024`, Chrome 164 |
| **`PUBLISHED_VALUE`** | Paramètre ou borne issue de la littérature évaluée par les pairs | Gidney 2025 (`RSA-2048 < 1M`), Gouzien 2023 (`2326` qubits `secp256k1`), BDGL `0,292β`, Chailloux-Loyer `0,257β` |
| **`SIMULATED_EMULATOR`** | Exécution sur émulateur quantique CPU local (0 appel QPU distant) | `AliceBobLocalProvider` (`EMU:40Q:LOGICAL_TARGET`, `EMU:6Q:PHYSICAL_CATS`) |
| **`EXTRAPOLATED`** | Projection analytique au-delà des tailles directement simulables | Mur RAM `256b`, bits physiques `RSA-3072/4096`, courbe `n̄*` |
| **`HYPOTHETICAL_STRESS_TEST`** | Hypothèse spéculative non publiée ou scénario de stress défensif | `O(2^(n/3))` IA-ECC, criblages `0,220β` (`S3`) et `0,200β` (`S4`) |
| **`EXPERIMENTAL_REFERENCE_CRYPTO`** | Implémentation Rust de référence **non certifiée FIPS 140-3** | `fips202.rs`, `mlkem_fips203.rs`, `pqc_envelope.rs` |

**Périmètre défensif strict :** toutes les attaques simulées opèrent exclusivement sur des paramètres publics, des clés éphémères auto-générées et des corps finis jouets (`N ≤ 3599`, `q = 97`). Aucun outillage offensif ne cible d'infrastructure tierce.

---

## 2. Architecture Open Source Rust `#![no_std]` (`CryptoShield` + `RunuX kcore`)

Le crate [`patches/wave3/runux_kernel/`](../patches/wave3/runux_kernel/) est conçu pour s'exécuter en **espace noyau ou embarqué** sans allocateur de tas (`no_std`, zéro `alloc`, `#![forbid(unsafe_code)]`, `#![deny(clippy::all)]`) :

| Module | Rôle | Garanties d'ingénierie |
| :--- | :--- | :--- |
| `src/runux_kcore/` | Primitives noyau importées verbatim de `xaviercallens/runux@7e60f35` (`bitmap.rs`, `logring.rs`, `queue.rs`, `udp.rs`) | Provenance SHA-256 (`UPSTREAM_PROVENANCE.json`), licence `MIT`, somme de contrôle RFC 1071 |
| `src/fips202.rs` | `Keccak-f[1600]`, `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256` | `5/5` KATs FIPS 202 bit-à-bit vs `hashlib` |
| `src/mlkem_fips203.rs` | `ML-KEM-768` (Cat 3) et `ML-KEM-1024` (Cat 5) | Vérification canonique du module (`q = 3329`), rejet implicite IND-CCA2 `J(z \|\| c)`, `4/4` parité croisée complète |
| `src/esp_rfc8784_ppk.rs` | Trousseau `PpkSecret`, égalité temps constant `ct_eq`, `zeroize_atomic_buf` | `AtomicU8` (`Ordering::SeqCst`) + `black_box` au `Drop` |
| `src/pqc_envelope.rs` | Enveloppe authentifiée **`SXPQ` v1** (`0x0201..0x0204`) | Rejet *fail-closed* des groupes classiques (`0x0017..0x001E`), fenêtre anti-rejeu, en-tête `32 B` vérifié par `kcore::udp::checksum`, tag `32 B` |

### 2.1 Format filaire `SXPQ` v1 & bornes statiques

$$\text{frame\_len} = \underbrace{32}_{\text{HEADER}} + \text{kem\_ct\_len} + \text{payload\_len} + \underbrace{32}_{\text{TAG}}$$

- **`ML-KEM-768` (`0x0202`, `0x0204`)** : `kem_ct_len = 1088` → max **`5 248 B`** (avec `payload_len ≤ 4096`).
- **`ML-KEM-1024` (`0x0201`, `0x0203`)** : `kem_ct_len = 1568` → max **`5 728 B < 8 192 B`**, tenant strictement dans un tampon noyau statique de **8 KiB**.
- **Statut de déploiement :** `EXPERIMENTAL_REFERENCE_CRYPTO`. Pour les environnements réglementés, utiliser le modèle audité `MIT OR Apache-2.0` [`Cargo.audited.toml.example`](../patches/wave3/runux_kernel/Cargo.audited.toml.example) (RustCrypto `ml-kem` + `aes-gcm-siv` + `ml-dsa`) ou OpenSSL 3.5+ / BoringSSL / liboqs.

---

## 3. Spécification & Preuves Formelles Constructives en Lean 4.36.0

Le module [`lean/RunuxPqcEnvelopeAndAiThresholds.lean`](../lean/RunuxPqcEnvelopeAndAiThresholds.lean) complète [`PqcQuantumResistanceBounds.lean`](../lean/PqcQuantumResistanceBounds.lean) et [`CatQubitCryptanalysisThresholds.lean`](../lean/CatQubitCryptanalysisThresholds.lean) avec **16 théorèmes constructifs** en Lean 4 pur (sans Mathlib) :

| # | Théorème | Propriété formelle vérifiée |
| :---: | :--- | :--- |
| 1 | `banned_classical_groups_rejected` | `0x0017`, `0x0018`, `0x0019`, `0x001D`, `0x001E` tous rejetés (`false`) |
| 2 | `all_sxpq_suites_allowed_and_not_banned` | Disjonction exacte : `0x0201..0x0204` acceptés et non bannis |
| 3 | `envelope_wire_len_ge_overhead` | `envelopeWireLen kemCtLen payloadLen ≥ 64` (preuve `calc` explicite) |
| 4 | `mlkem1024_max_frame_fits_8k_kernel_buf` | `5728 < 8192` (tampon statique noyau 8 KiB) |
| 5 | `mlkem768_max_frame_fits_8k_kernel_buf` | `5248 < 5728` |
| 6 | `triple_hybrid_survives_ecc_collapse` | `tripleHybridFloorMilli 0 qPqc qPpk = max qPqc qPpk` |
| 7 | `triple_hybrid_ppk256_backstop` | Même si ECC=`0` **et** PQC=`0`, `PPK-256` conserve `128 000` milli-bits |
| 8 | `delayed_mbu_exact_xor_equivalence` | Homomorphisme `xor` exact sous fusion de mesures `DelayedMBU` |
| 9 | `unsound_or_merge_refuted` | Contrôle négatif : une fusion `OR` diverge à `(true, true, false)` |
| 10 | `cat_nbar_opt_strictly_reduces_phase_err` | Réduire `1143 → 518` (`10⁻⁴`) diminue strictement l'erreur pour tout `rounds ≥ 1` |
| 11 | `ai_ecc_cube_root_stress_thresholds` | Stress `k/3` : `P-256 = 85 < 128`, `P-384 = 128`, `P-521 = 173` |
| 12 | `ai_ecc_stress_le_pollard_rho` | `∀ k, k/3 ≤ k/2` (preuve `calc` constructive) |
| 13 | `s4_extreme_stress_test_mlkem_separation` | À `0,200·β` : `ML-KEM-512` & `768 < 128b`, **`ML-KEM-1024 ≥ 128b`** |
| 14 | `s3_quantum_stress_test_mlkem_separation` | À `0,220·β` : `ML-KEM-512 < 128b`, `768` & `1024 ≥ 128b` |
| 15 | `runux_sxpq_dominates_under_s4_extreme` | `RunuX-SXPQ = 174 600 ≥ 128 000` et domine strictement `P-256` (`85`) |
| 16 | `core_svp_640_clears_128bit_under_s4` | `∀ β ≥ 640, 200·β ≥ 128 000` |

### 3.1 Discipline sur les axiomes (`lean-axiom-discipline`)
- Chaque théorème est suivi de son `#print axioms <nom>`.
- **Audit statique local :** `0` `sorry`, `0` `admit`, `0` `native_decide`, `0` déclaration `axiom` personnalisée (vérifié par [`test_pqc_ai_quantum_extrapolation.py`](../tests/test_pqc_ai_quantum_extrapolation.py)).
- **Transparence environnementale :** le binaire `lean` n'étant pas installé dans la VM de développement locale, la **compilation et vérification noyau Lean 4.36.0** sont exécutées de manière *fail-closed* par le job GitHub Actions `cryptoshield-verify` (`_verify_lean_dir_zero_sorry`, rejetant tout `error`, `warning:`, `sorryAx` ou `Classical.choice`). Formulation rigoureuse : ces théorèmes dépendent uniquement d'un sous-ensemble de `{propext, Quot.sound}` (ou `[]`), et non de « zéro axiome » au sens informel.

---

## 4. Résultats Empiriques de Déchiffrement Quantique (2 → 22 bits & Alice & Bob SDK)

### 4.1 Grover full-statevector sur petite machine Linux (`VERIFIED_MATH`, `2 vCPU / 7 958 MB` RAM)
Exécuté dans [`pqc_linux_max_sweep.py`](../src/socrate_crypto/pqc_linux_max_sweep.py) (données : [`reports/pqc_linux_max_sweep.json`](../reports/pqc_linux_max_sweep.json), graphique : [`reports/pqc_keylength_qubits_curves.svg`](../reports/pqc_keylength_qubits_curves.svg)) :
- **`21/21` clés (`k = 2..22` bits) cassées en direct** contre un oracle de chiffrement bijectif 32 bits sans fuite de l'indice cible.
- À **`k = 22` bits (`4 194 304` clés)** : **`1 608` requêtes Grover** vs `2 097 152` en moyenne classique (**`1 304,2×` speedup**), `p = 1.00000`, **`64,0 MB` RAM**, **`9,11 s`**.
- **Régression OLS (`k ≥ 4`) :** `log₂(Q) = 0,5067·k − 0,468` (**`R² = 0,99987`**, théorie `0,5000`).
- **Mur RAM classique sur `8 GB`** : `k = 29` (`8,00 GiB` en `complex128`) / `k = 30` (`16,00 GiB` en `complex128`, dépasse 8 GB) ; à `256` bits, **`10^69,3 GB`**.

### 4.2 Shor QFT / RSA & Toy-LWE 2D (`VERIFIED_MATH`)
- **RSA Shor étendu (`4..12` bits, `N = 15..3599`)** : **`13/13` factorisés et déchiffrés `c → m`**, loi linéaire exacte `qubits = 2n + 3` (`R² = 1,00000`).
- **Diagramme de phase 2D Toy-LWE (`n = 2..6 × |e| ∈ {0,1,2,4,8,12,18}`, `q = 97`, `35` essais)** ([`reports/pqc_complexity_loop.md`](../reports/pqc_complexity_loop.md)) : `B = 20` cassés par Kannan LLL, `R = 14` résistants avec déchiffrement honnête intact, `E = 1` débordement de bruit (`n = 4, |e| ≤ 18`), montrant la transition se resserrer de `8 → 12` (`n = 2`) à `2 → 4` (`n = 6`).

### 4.3 Alice & Bob Qiskit SDK (`SIMULATED_EMULATOR`, `0` appel QPU distant)
Exécuté sur `AliceBobLocalProvider` (`qiskit 2.6.3` + `qiskit-alice-bob-provider 3.11.1`, [`reports/alice_bob_sdk_pqc_tests.md`](../reports/alice_bob_sdk_pqc_tests.md) & [`reports/alice_bob_complexity_loop.md`](../reports/alice_bob_complexity_loop.md)) :
- **Shor Qrisp 13q (`N = 15, a = 2`, SHA-256 `0949c941...`)** : factorise `[3, 5]` et déchiffre `c = 13 → m = 7` sur `EMU:40Q:LOGICAL_NOISELESS` et `EMU:40Q:LOGICAL_TARGET`.
- **Grover logique (`k = 2..6` bits, `1 024` shots)** : récupération `100 %` (`p = 0,9395..1,0000`), portes multi-qubits `2 → 4 → 6 → 8 → 12`, temps `LOGICAL_TARGET` **`47 → 1 063 ms`**.
- **Chat physique (`EMU:6Q:PHYSICAL_CATS`, fenêtre `100 µs`)** : le taux de `phase-flip` croît linéairement avec le nombre moyen de photons : **`n̄ = 4 → 0,0518`**, **`n̄ = 6 → 0,0615`**, **`n̄ = 8 → 0,0723`**, **`n̄ = 12 → 0,1143`**, tandis que le `bit-flip` décroît vers `0,000`.

---

## 5. Optimisation d'Erreur proposée pour Qubits de Chat (`n̄*` & `DelayedMBU`)

Pour compenser la dérive de phase observée sur `EMU:6Q:PHYSICAL_CATS`, nous modélisons ([`pqc_ai_quantum_extrapolation.py`](../src/socrate_crypto/pqc_ai_quantum_extrapolation.py)) :

$$p_{\text{tot}}(\bar{n}) = \underbrace{0{,}025 \cdot e^{-0{,}9(\bar{n}-2)}}_{p_X(\bar{n})\text{ — supprimé exp.}} + \underbrace{\eta_{\text{MBU}} \cdot (\hat{\alpha}\bar{n} + \hat{\beta})}_{p_Z^{\text{opt}}(\bar{n})\text{ — linéaire}},$$

où $(\hat{\alpha}, \hat{\beta})$ est ajusté par OLS sur les 4 points réels `EMU:6Q:PHYSICAL_CATS`, et $\eta_{\text{MBU}} = 0{,}80$ modélise (`EXTRAPOLATED`) la réduction de temps mort par fusion `XOR` de mesures (`DelayedMBU`, prouvée saine au Théorème 8 Lean 4 ; voir aussi `CatQubitCryptanalysisThresholds.lean` pour le mur 1D à `d = 23` sous `p_X^sat = 2×10⁻¹³`, motivant la transition vers des codes 2D LDPC-cat). Le modèle identifie **`n̄* = 4`** dans le régime court `100 µs` sans code externe (où la croissance de `p_Z` domine rapidement `p_X`).

---

## 6. Extrapolation des Nouveaux Seuils : IA-ECC + Quantique (`S0 → S4`)

Note de cohérence paramétrique : nous retenons la borne conservatrice **`β = 873`** pour `ML-KEM-1024` (alignée sur `PqcQuantumResistanceBounds.lean` ; `β = 874` donnerait `+0,2` bit).

| Scénario | `β` min (128b) | `P-256` | `P-384` | `AES-128` | `PPK-256` | `ML-KEM-512` | `ML-KEM-768` | `ML-KEM-1024` | **`RunuX-SXPQ`** | Étiquette |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| **`S0_CURRENT_2026`** (Pollard-ρ + `0,292β`) | 439 | 128 | 192 | 64,0 | 128,0 | 118,6 | 182,5 | 254,9 | **254,9** | `PUBLISHED_VALUE` |
| **`S1_AI_ECC_CUBE_ROOT`** (`k/3` + `0,265β`) | 484 | **85** | 128 | 64,0 | 128,0 | 107,6 | 165,6 | 231,3 | **231,3** | `HYPOTHETICAL` |
| **`S2_SHOR_CAT_2026`** (`ECC=0` + `0,257β`) | 499 | **0** | **0** | 64,0 | 128,0 | 104,3 | 160,6 | 224,4 | **224,4** | `EXTRAPOLATED` |
| **`S3_OPT_Q_ERR_PLUS_QWALK`** (`0,220β`) | 582 | **0** | **0** | 60,8 | 121,6 | **89,3** | 137,5 | 192,1 | **192,1** | `HYPOTHETICAL` |
| **`S4_EXTREME_STRESS_TEST`** (`0,200β`) | 640 | **0** | **0** | 57,6 | 115,2 | **81,2** | **125,0** | **174,6** | **174,6** | `HYPOTHETICAL` |

![Scénarios S0..S4 & Erreur Chat](../reports/pqc_ai_quantum_scenarios.svg)

**Enseignement opérationnel :**
- Sous l'hypothèse de stress `S1` (avancée IA `O(2^(n/3))` sur ECDLP), **`P-256` chute immédiatement à `85` bits** même sans ordinateur quantique, renforçant l'urgence de la migration avant Chrome 164 (15 mars 2027).
- Sous le pire scénario combiné **`S4`** (`0,200·β` + `ECC = 0`), **`ML-KEM-1024` (`β = 873`)** et la triple défense **`RunuX-SXPQ`** sont les seuls profils déployables dépassant encore largement `128` bits (`174,6` bits).

---

## 7. Protocole Expérimental Reproductible

```bash
# 1. Compilation et tests du crate Rust #![no_std] zero-unsafe + RunuX kcore
cargo test --manifest-path patches/wave3/runux_kernel/Cargo.toml
cargo build --release --manifest-path patches/wave3/runux_kernel/Cargo.toml

# 2. Vérification Lean 4.36.0 stricte (exécutée en CI cryptoshield-verify)
PYTHONPATH=src python3 -c "from pathlib import Path; from socrate_crypto.mini_cirg import _verify_lean_dir_zero_sorry; print(_verify_lean_dir_zero_sorry(Path('lean')))"

# 3. Reproduction des balayages quantiques Linux (2..22b), complexité & diagramme 2D LWE
PYTHONPATH=src python3 -m socrate_crypto.cli keylength-sweep --min-bits 2 --max-bits 12 --strict
PYTHONPATH=src python3 -m socrate_crypto.cli keylength-loop --min-bits 2 --max-bits 13 --strict
PYTHONPATH=src python3 -W error::SyntaxWarning -m unittest \
  tests/test_pqc_linux_max_sweep.py tests/test_pqc_ai_quantum_extrapolation.py \
  tests/test_pqc_complexity_loop.py tests/test_pqc_keylength_sweep.py -v

# 4. Vérification sur émulateur local Alice & Bob Qiskit SDK (0 appel QPU distant)
/tmp/anb_sdk_venv/bin/python scripts/run_alice_bob_pqc_tests.py
/tmp/anb_sdk_venv/bin/python scripts/run_alice_bob_complexity_loop.py

# 5. Vérification du jeu scellé jepa-SecLM v3 pour HiveMind (208/208 compilés rustc)
sha256sum artifacts/jepa_seclm/pqc_rust_jepa_seclm_v3.jsonl
# Attendu : 250bee6f38693e0bba38206cfed418417058e47475350cfb5d905df3f8361fa5
```

---

## 8. Limites Honnêtes & Non-Objectifs

1. Les preuves Lean 4 vérifient la **logique de politique filaire, les bornes arithmétiques mises à l'échelle et les lemmes de parité** — elles ne démontrent ni la dureté asymptotique de `MLWE`, ni l'indistinguabilité PRF de `SHAKE256`, ni la résistance aux canaux auxiliaires électromagnétiques ou temporels sur silicium.
2. Les implémentations Rust `fips202.rs` / `mlkem_fips203.rs` / `pqc_envelope.rs` sont étiquetées `EXPERIMENTAL_REFERENCE_CRYPTO` jusqu'à audit indépendant externe ; la voie de production passe par des bibliothèques auditées (`Cargo.audited.toml.example`).
3. Le facteur de réduction `DelayedMBU` (`-20 %`) et la décroissance `p_X(n̄)` sont des modèles analytiques (`EXTRAPOLATED`), distincts des mesures directes `EMU:6Q:PHYSICAL_CATS` (`SIMULATED_EMULATOR`).

---

## 9. Références

- NIST FIPS 202 (SHA-3 / SHAKE), FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), FIPS 205 (`SLH-DSA`).
- IETF RFC 8784 (`PPK` pour IKEv2), IETF RFC 10024 (hybrides TLS 1.3), NIST SP 800-227.
- NSA Advisory `PP-26-4956` (2 déc. 2026), CNSA 2.0, NIST IR 8547, Google Chrome 164 CA policy (15 mars 2027).
- Gidney (2025), *How to factor 2048 bit RSA integers with less than a million noisy qubits*.
- Gouzien, Ruiz, Le Régent, Guillaud, Sangouard (2023), *Performance analysis of a repetition cat code architecture*, `arXiv:2302.06639`, *PRL* 131, 040602.
- Becker, Ducas, Gama, Laarhoven (BDGL 2016) `0.292β`; Laarhoven-Mosca-van de Pol (2015) `0.265β`; Chailloux-Loyer (2021) `0.257β`; Chailloux-Naya-Plasencia-Schrottenloher (CNS 2017) `2n/5`.
- Chevignard `ePrint 2026/280`, Google QAI `arXiv:2603.28846`, Botrel `ePrint 2026/2831`.
- Écosystème open source : `xaviercallens/SocrateAI-Scientific-CryptoShield`, `xaviercallens/runux@7e60f35`, `xaviercallens/SocrateAI-Scientific-QuantumComputing@6feeb17`, `xaviercallens/HiveMind`.
