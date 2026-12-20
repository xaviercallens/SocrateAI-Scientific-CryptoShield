# Boucle Empirique Chiffrement → Déchiffrement Quantique → Complexité (à partir de 2 bits)

> **All Gates Passed:** `True`  |  **Schema:** `socrateai.cryptoshield.pqc_complexity_loop/v1`  
> Live encryption/decryption and complexity regression runs execute strictly on toy parameters (`VERIFIED_MATH`, `N <= 143`, `q = 97`, `k = 2..13` bits). High-bit projections are tagged `EXTRAPOLATED`; NIST parameters are `PUBLISHED_VALUE` / `OFFICIAL_POLICY`.

## Synthèse des Exposants de Complexité Mesurés (`VERIFIED_MATH`)

| Algorithme | Modèle Empirique Mesuré | Théorie | `R²` | Conclusion |
| :--- | :--- | :--- | ---: | :--- |
| **Grover (`k = 4..13` bits)** | `log₂(Q) = 0.5136·k + -0.525` | `0.5000·k` | `0.99945` | Accélération quadratique exacte → **`256` bits min** |
| **Grover (`k = 2..13` bits)** | `log₂(Q) = 0.5334·k + -0.717` | `0.5000·k` | `0.99545` | Effet discret visible à `k=2,3` |
| **Force brute classique** | `log₂(Q) = 1.0000·k - 1.000` | `1.0000·k` | `1.00000` | Référence exponentielle classique |
| **Shor RSA (qubits)** | `qubits = 2.0000·n + 3.00` | `2.0000·n + 3` | `1.00000` | Croissance linéaire → **aucune taille RSA sûre** |

## 1. Boucle Symétrique Grover (`2..13` bits, pas de `+1` bit)

| Bits | Espace `2^k` | Grover `Q` | `log₂(Q)` | Prob | Sim (ms) | Classique moy. | Speedup | Déchiffré |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| 2 | 4 | 1 | 0.00 | 1.0000 | 0.17 | 2 | 2.00× | YES |
| 3 | 8 | 2 | 1.00 | 0.9453 | 0.08 | 4 | 2.00× | YES |
| 4 | 16 | 3 | 1.58 | 0.9613 | 0.04 | 8 | 2.67× | YES |
| 5 | 32 | 4 | 2.00 | 0.9992 | 0.07 | 16 | 4.00× | YES |
| 6 | 64 | 6 | 2.58 | 0.9966 | 0.13 | 32 | 5.33× | YES |
| 7 | 128 | 8 | 3.00 | 0.9956 | 0.27 | 64 | 8.00× | YES |
| 8 | 256 | 12 | 3.58 | 0.9999 | 0.61 | 128 | 10.67× | YES |
| 9 | 512 | 17 | 4.09 | 0.9994 | 1.60 | 256 | 15.06× | YES |
| 10 | 1024 | 25 | 4.64 | 0.9995 | 3.72 | 512 | 20.48× | YES |
| 11 | 2048 | 35 | 5.13 | 1.0000 | 9.27 | 1024 | 29.26× | YES |
| 12 | 4096 | 50 | 5.64 | 0.9999 | 26.95 | 2048 | 40.96× | YES |
| 13 | 8192 | 71 | 6.15 | 0.9999 | 71.02 | 4096 | 57.69× | YES |

## 2. Projections de Résistance Quantique (à partir de la pente empirique `EXTRAPOLATED`)

| Cible `log₂(requêtes quantiques)` | Clé estimée (pente mesurée) | Clé théorique `2×cible` |
| ---: | ---: | ---: |
| `2^20` | **`39` bits** | `40` bits |
| `2^40` | **`77` bits** | `80` bits |
| `2^64` | **`122` bits** | `128` bits |
| `2^96` | **`182` bits** | `192` bits |
| `2^128` | **`242` bits** | `256` bits |
| `2^192` | **`362` bits** | `384` bits |

## 3. Diagramme de Phase 2D Toy-LWE (`q = 97`, `VERIFIED_MATH`)

> Légende : **`B`** = cassé en direct par Kannan LLL · **`R`** = résiste à LLL **et** déchiffrement honnête OK · **`E`** = débordement du bruit (nécessite un plus grand `q`, ex. `ML-KEM q = 3329`).

| Dim `n` (`m=2n`) | `|e|≤0` | `|e|≤1` | `|e|≤2` | `|e|≤4` | `|e|≤8` | `|e|≤12` | `|e|≤18` | Transition `max B cassé → min B sûr` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `n=2` (`m=4`) | **B** | **B** | **B** | **B** | **B** | **R** | **R** | `8` → `12` |
| `n=3` (`m=6`) | **B** | **B** | **B** | **B** | **R** | **R** | **R** | `4` → `8` |
| `n=4` (`m=8`) | **B** | **B** | **B** | **B** | **R** | **R** | **E** | `4` → `8` |
| `n=5` (`m=10`) | **B** | **B** | **B** | **B** | **R** | **R** | **R** | `4` → `8` |
| `n=6` (`m=12`) | **B** | **B** | **B** | **R** | **R** | **R** | **R** | `2` → `4` |

> **Total essais :** `35` (`B=20` cassés, `R=14` résistants avec déchiffrement honnête intact).
