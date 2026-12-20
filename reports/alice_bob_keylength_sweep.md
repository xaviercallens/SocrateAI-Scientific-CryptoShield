# Alice & Bob Qiskit SDK — Step-by-Step Grover Key-Length Sweep (`2..6` bits)

> **Epistemic Tag:** `SIMULATED_EMULATOR` (`AliceBobLocalProvider`, CPU-only, `0` remote QPU calls, `1024` shots/circuit)  
> **All Gates Passed:** `True`  |  **Elapsed:** `2.86s`

| Key Bits | Space `2^k` | Target | Iters | `LOGICAL_NOISELESS` Prob | `LOGICAL_TARGET` Prob | Decoy Prob (No Oracle) | Plaintext Match |
| ---: | ---: | :--- | ---: | ---: | ---: | ---: | :---: |
| 2 | 4 | `10` | 1 | 1.0000 | 1.0000 | 0.2412 | YES |
| 3 | 8 | `101` | 2 | 0.9395 | 0.9473 | 0.1230 | YES |
| 4 | 16 | `1011` | 3 | 0.9629 | 0.9668 | — | YES |
| 5 | 32 | `10110` | 4 | 1.0000 | 0.9980 | — | YES |
| 6 | 64 | `101101` | 6 | 1.0000 | 0.9980 | — | YES |
