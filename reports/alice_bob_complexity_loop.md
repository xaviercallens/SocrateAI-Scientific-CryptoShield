# Alice & Bob Qiskit SDK — Boucle de Complexité Quantique (`2..6` bits) & Bruit de Chat Physique

> **Epistemic Tag:** `SIMULATED_EMULATOR` (`AliceBobLocalProvider`, CPU-only, `0` appel QPU distant, `1024` shots/circuit)  
> **All Gates Passed:** `True`  |  **Elapsed:** `2.71s`  
> **Pente empirique itérations Grover :** `log₂(iters) = 0.6170·k + -1.034` (`R² = 0.97297`, théorique `0.5000`)  
> **Pente empirique profondeur circuit :** `log₂(depth) = 0.6197·k + 2.347` (`R² = 0.95532`)

## 1. Croissance Empirique Grover Logique (`2..6` bits)

| Bits | Espace `2^k` | Iters | Profondeur | Portes multi-q | `NOISELESS` prob (ms) | `TARGET` prob (ms) | Déchiffré |
| ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: |
| 2 | 4 | 1 | 10 | 2 | 1.0000 (156 ms) | 1.0000 (47 ms) | YES |
| 3 | 8 | 2 | 22 | 4 | 0.9502 (11 ms) | 0.9541 (121 ms) | YES |
| 4 | 16 | 3 | 32 | 6 | 0.9678 (12 ms) | 0.9561 (434 ms) | YES |
| 5 | 32 | 4 | 42 | 8 | 0.9990 (16 ms) | 1.0000 (658 ms) | YES |
| 6 | 64 | 6 | 62 | 12 | 0.9971 (38 ms) | 0.9961 (1063 ms) | YES |

## 2. Sensibilité au Bruit de Phase — Qubit de Chat Physique (`EMU:6Q:PHYSICAL_CATS`)

| Photons moyens `n̄` | Probabilité `phase-flip` | Fidélité `|+⟩` | Temps (ms) |
| ---: | ---: | ---: | ---: |
| 4.0 | 0.0518 | 0.9482 | 31 |
| 6.0 | 0.0615 | 0.9385 | 17 |
| 8.0 | 0.0723 | 0.9277 | 17 |
| 12.0 | 0.1143 | 0.8857 | 18 |
