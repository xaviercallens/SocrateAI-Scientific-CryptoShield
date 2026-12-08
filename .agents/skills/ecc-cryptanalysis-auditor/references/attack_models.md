# Mathematical Cryptanalysis & Curve Optimization Models (2025–2026)

This reference grounds the `ecc-cryptanalysis-auditor` skill in exact peer-reviewed mechanisms and separates proven mathematics from confidential/hypothetical models.

---

## 1. Chevignard, Fouque & Schrottenloher — EUROCRYPT 2026 (`ePrint 2026/280`) [`PEER_REVIEWED`]
- **Mechanism:** Replaces full projective-to-affine modular inversion in Shor's ECDLP circuit with **Legendre-symbol single-bit output compression**, paired with Residue Number System (RNS) binary-tree arithmetic and measurement-based uncomputation ("spooky pebbling").
- **Why Jacobian Coordinates Eliminate Modular Inversion (`VERIFIED_MATH`):**
  For a Jacobian point $(X : Y : Z)$ representing affine $x = X / Z^2 \pmod p$:
  $$\left(\frac{X}{p}\right) = \left(\frac{x \cdot Z^2}{p}\right) = \left(\frac{x}{p}\right)\left(\frac{Z}{p}\right)^2 = \left(\frac{x}{p}\right)$$
  No modular inversion is ever required to extract the Legendre bit distinguishing points up to sign!
- **Exact Published Logical Qubits (vs. Häner et al. 2020):**
  - `P-224`: **1,098** (vs. ~1,860)
  - `P-256`: **1,193** (vs. ~2,124)
  - `P-384`: **1,494** (vs. ~3,151)
  - `P-521`: **1,895** (vs. ~4,258)
- **Trade-off:** ~2× fewer logical qubits at the cost of quartic gate scaling.

---

## 2. Google Quantum AI, Stanford & Ethereum Foundation (`arXiv:2603.28846`, Mar 2026) [`PEER_REVIEWED`]
- **Authors:** Babbush, Zalcman, Gidney, Broughton, Khattar, Neven, Bergamaschi, Drake, Boneh.
- **Target:** `secp256k1` (ECDLP-256), leveraging small curve coefficients ($a = 0, b = 7$).
- **Resource Thresholds (~10× Optimization):**
  - *Low-qubit variant:* $\le 1,200$ logical qubits, $\le 90\text{M}$ Toffoli gates.
  - *Low-gate variant:* $\le 1,450$ logical qubits, $\le 70\text{M}$ Toffoli gates.
  - *Physical superconducting footprint:* **< 500,000 physical qubits**, runtime in **minutes**.
- **Verification Method:** Explicit circuit blueprints withheld; verified via `SP1` zkVM + `Groth16` SNARK.

---

## 3. Gautam Botrel — *Twisted Towers* (`ePrint 2026/2831`, Late 2026) [`PEER_REVIEWED`]
- **Target:** Pairing-friendly curves with embedding degree $k = 12$ and tower shape $(6,2)$ over $\mathbb{F}_{p^{12}}^*$ via Special Tower Number Field Sieve (STNFS), partially formalized in **Lean 4**.
- **Complete-Run 64-bit ARM Scalar Instruction Ledgers:**
  - **`BN254` (`alt_bn128`):** **$2^{95.4}$ scalar instructions** (Dec 2026 Ethereum Foundation warnings place effective classical margin around **60–78 bits**; immediate retirement advised).
  - **`BLS12-381`:** **$2^{120.4}$ scalar instructions** — compounded by its **255-bit prime subgroup order $r$** (despite the 381-bit base field).

---

## 4. Semaev Summation Polynomials & Gröbner-Basis ($F_4/F_5$) Scaling [`VERIFIED_MATH` / `PEER_REVIEWED`]
- **Algebraic Relation:** On $y^2 = x^3 + ax + b$ over $\mathbb{F}_p$, Semaev's 3rd summation polynomial:
  $$S_3(x_1, x_2, x_3) = (x_1 - x_2)^2 x_3^2 - 2\bigl((x_1 + x_2)(x_1 x_2 + a) + 2b\bigr)x_3 + (x_1 x_2 - a)^2 - 4b(x_1 + x_2)$$
  vanishes mod $p$ iff $\pm P_1 \pm P_2 \pm P_3 = \mathcal{O}$.
- **Why Binary/Extension Curves (`K-233`, `B-233`) Are Most Exposed:** Over extension fields $\mathbb{F}_{q^d}$, Weil restriction splits $S_{m+1}$ into $d$ multivariate equations over a linear factor-base subspace, enabling Gaudry–Diem / Petit–Quisquater Gröbner-basis index calculus. Over prime fields $\mathbb{F}_p$ ($d = 1$), factor-base membership lacks a low-degree polynomial encoding—the classical prime-field barrier.

---

## 5. Regev (2023) / Ekerå–Gärtner (2024) Curve Extensions [`PEER_REVIEWED`]
- Splits discrete-log recovery into $d \approx \lceil \sqrt{\log_2 r} \rceil$ independent shallower quantum runs followed by $(d+1)$-dimensional classical LLL/BKZ lattice post-processing.
- Conditional on number-theoretic conjectures; curves with small coefficients (`Curve25519`, `secp256k1`, `K-233`) obtain the cleanest quantum arithmetic depth reductions.

---

## 6. Dec 2026 Confidential Disclosure & Hypothetical $O(2^{r/3})$ Stress Test [`HYPOTHETICAL_STRESS_TEST`]
- **Confirmed (`OFFICIAL_POLICY`):** NSA `PP-26-4956` (Dec 2, 2026) and Chrome 164 (Mar 15, 2027) separate 256-bit curves (`P-256`, `Curve25519`/`Ed25519`, and 255-bit-subgroup pairings) from `P-384`/`P-521` and `RSA-3072+`.
- **Unverified Hypothesis (`HYPOTHETICAL_STRESS_TEST`):** Public discussion of a cube-root complexity shift $O(2^{r/3})$ maps 256-bit subgroups (`P-256`, `secp256k1`, `Curve25519`, `BN254`, `BLS12-381`) to **~85 bits** while leaving `P-384` at **128 bits**. Always label this model as an unverified sensitivity test until peer-reviewed proofs are published.
