# Open-Source Rust PQC + Quantum Resistance + `jepa-SecLM` Loop Summary

- **Overall Verdict:** `PASS`
- **RunuX `kcore` Provenance:** `7e60f35` (`4/4` SHA-256 verified)
- **FIPS 202 Cross-Language KATs:** `5` cases, `all_matched=True`
- **FIPS 203 Cross-Language KATs (`ML-KEM-768/1024`):** `4` vectors, `all_matched=True`
- **Live Rust Adversarial Checks:** `12/12` passed
- **Release Timings (µs):** `ML-KEM-768` `152.14/186.72/156.71` · `ML-KEM-1024` `232.95/278.63/249.64`
- **Toy Shor RSA Breaks:** `3/3` broken (`N=35,77,143`)
- **Toy LWE Subgroup Holds:** `False` (`6/6` bounded-error matches)
- **`jepa-SecLM` Shard (`HiveMind`):** `48` candidates (`24 pass / 24 fail`), `length_auroc=0.5573`, `max_test_train_jaccard=0.3046`, `sha256=7a5f00b0cc9d080a...`

> **Epistemic Notice:** Rust FIPS 202/203 modules are tagged `EXPERIMENTAL_REFERENCE_CRYPTO` (not FIPS 140-3 validated). Pair with audited OpenSSL 3.5+ / BoringSSL / liboqs / RustCrypto `ml-kem` in regulated production.
