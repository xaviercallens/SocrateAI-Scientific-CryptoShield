# Attack detectors, secret scanner and threat feed: what changed and where the limits are

This note covers the changes made after an independent validation of the attack and leak
detectors (D1–D6) and of the threat feed and CrowdShield (F1–F2). Every number quoted here was
measured on synthetic data with keys generated at run time. No real key is involved, and none is
stored in the repository.

## Lattice attack on leaked ECDSA nonces (HNP)

`socrate_crypto.hnp_lattice` replaces the previous float64 LLL, which lost precision beyond about
2^26 and recovered no key at secp256k1 size, even with 128 leaked bits per signature.

- **Exact arithmetic.** `lll_reduce_exact` is the textbook integral LLL (Cohen, Algorithm 2.6.7,
  delta = 3/4). It uses only Python integers, so 256-bit entries lose no precision. If `fpylll` is
  importable, `backend="auto"` uses it instead. It is optional and not a dependency.
- **Parametrised API.**
  - `hnp_samples_from_ecdsa_msb_leak(n, signatures, leaked_bits, known_msbs)` turns ECDSA
    signatures `(r, s, z)` whose nonces leak their top bits into HNP samples.
  - `recover_key_hnp(n, samples, bound, curve=..., public_point=...)` builds a recentred Kannan
    embedding and runs LLL.
  - `simulate_msb_leak_recovery(curve, leaked_bits, num_signatures)` runs the whole demonstration
    end to end on a freshly generated key.
- **No false recoveries.** A candidate key is returned only if it satisfies every sample and, when
  a public key is given, `d·G == Q`. Otherwise the result is `None`.

Measured on one laptop core (pure Python, exact backend, secp256k1 unless noted):

| leaked bits × signatures | dimension | result | time |
|---|---|---|---|
| 128 × 3 | 5 | recovered (every seed tried) | ~0.04 s |
| 64 × 6 | 8 | recovered (every seed tried), P-256 too | ~0.33 s |
| 32 × 10 | 12 | recovered | ~2.4 s |
| 16 × 18 | 20 | recovered | ~19 s |
| 8 × 36 | 38 | **not recovered** (LLL is too weak) | ~200 s |
| 64 × 3 | 5 | correctly `None` (192 < 256 bits of information) | <0.1 s |

**Limits.** The module provides LLL only: no BKZ, sieving or Fourier (Bleichenbacher) methods.
LLL works when the leaked information comfortably exceeds the group size, roughly
`signatures × leaked_bits ≳ bits(n) + margin`, and the margin grows with the dimension. Leaks of
1 to 4 bits per signature at 256-bit need many signatures plus BKZ or sieving. This tool cannot
show that such leaks are exploitable, and a negative result from it proves nothing. The 17-bit
instance in leak scenario S3 is a toy-parameter demonstration. S3 now also runs the real-size
128 × 3 secp256k1 case and checks `d·G == Q`.

## Deterministic nonces and the GCM forbidden attack

- `hnp_lattice.rfc6979_nonce` implements RFC 6979 Section 3.2, including its Section 3.6
  additional-data input used for hedged signing. A test checks it against OpenSSL's deterministic
  ECDSA (through `cryptography`, used in tests only). Scenario S3 now uses the real RFC 6979 nonce.
  The previous `k_det` was `HMAC(d, z) mod (q-1) + 1`, which is not RFC 6979.
- `leak_resilience_loop.gcm_forbidden_attack_single_block` is the Joux forbidden attack in its
  narrow form. It needs two messages under the same nonce, each exactly one 16-byte ciphertext
  block, with no associated data. Its inputs are checked and it raises `ValueError` outside that
  scope. Multi-block messages, AAD or unequal lengths give a higher-degree polynomial in H that
  needs root finding over GF(2^128). That general solver is not implemented. A test forges a tag
  that real AES-256-GCM accepts.

## In-process AES (no key in the process list)

The AES-GCM-SIV known-answer self-test used to call `openssl enc -aes-256-ecb -K <hex key>`. That
put the key in the process argument list, which other local users can read with `ps`. Python's
`cryptography` package is not a project dependency, so we did not add it. The block cipher now
runs in process as a pure-Python FIPS 197 reference (`socrate_crypto._aes_ref`). It is checked
against the FIPS 197 vectors and against `cryptography` when that is installed.

It is **for verification only**: it is slow and not constant-time, because its S-box lookups are
indexed by secret data. Every caller in this project encrypts public known-answer data or demo keys
it generated itself. Do not use it to protect real data.

## Constant-time testing (dudect)

`socrate_crypto.mini_cirg` keeps the Welch statistics. They were already correct. The changes are
to how measurements are taken and how they are cropped.

- **Measure with interleaving.** `measure_interleaved(fn, make_input_a, make_input_b, n)` gives
  each measurement a random class. It prepares all inputs before any timing and runs untimed warm-up
  calls. `dudect_measure_and_test(...)` combines that harness with the test.
  - Without interleaving, collecting all class A timings and then all class B timings ties the class
    to clock drift, frequency scaling and cache state. `hmac.compare_digest` was flagged 4 times in
    10 that way.
  - A test with a drifting virtual clock shows the block-collection false positive and shows that
    interleaving removes it.
- **Cropping as in dudect.** The cropped test now cuts the upper tail at percentiles of the
  **pooled** samples, `p_i = 1 − 0.5^(10(i+1)/10)`, which gives 0.5, 0.75, …, 0.999. The same cut
  applies to both classes, and the result reports the largest |t|, with every percentile listed in
  `cropped_tests`.
  - The old per-class, two-sided 5% trimming removed a rare slow path from the class that had it.
  - In a test with heavy-tailed OS noise and a 3% +200 ns slow path at n = 20,000, pooled cropping
    gives |t| > 10. The raw test and the old trimming both stay below 10.
- **Thresholds: 4.5 versus 10.**
  - `DUDECT_DEFAULT_T_THRESHOLD = 4.5` is the TVLA convention. For a single Welch test under
    normality it means about a 1e-5 two-sided false-positive rate. The detector runs up to 12 tests
    (order 1, order 2 and 10 crops) on non-normal real timings, so the family-wise rate is higher.
    Keep 4.5 for synthetic data.
  - `DUDECT_STRICT_T_THRESHOLD = 10.0` is the "definitely not constant time" level of the dudect
    reference code, and it is the default of `dudect_measure_and_test`. Use it for gates fed with
    real wall-clock timings.
  - Measured with interleaving on this machine over 20,000 measurements: an early-exit compare was
    flagged 10/10 times at either threshold. `hmac.compare_digest` was flagged 3/10 times at 4.5 and
    0/10 at 10.
- A PASS means "no leak detected at this sample size on this machine". It is not a proof of
  constant-time behaviour.

## Secret scanner (`audit_config_directory`, `gwaya-gate`): content sniffing and decoding layers

### What changed
- **Content sniffing, not file names.** Secret rules (`sec-*`) run on every file under the target directory whose *content* is text (UTF-8, or UTF-16 with or without a BOM), a gzip stream, or a DER / PKCS#12 / JKS / KDBX container. Extensionless files such as `id_rsa`, `id_ed25519` or `server_key`, and keys inside `.md`, `.html`, `.ipynb`, `.tfvars`, `.cs`, `.rb`, `.php`, `.kt` or any other text file, are now found. Binary files (NUL bytes in the first 4 KiB that do not look like UTF-16) are not scanned as text.
- **Inventory rules keep their scope.** The crypto-inventory rules (curves, TLS versions, ciphers, DH groups) still apply only to code and configuration files (`SCANNABLE_EXTENSIONS` / `SCANNABLE_BASENAMES`), so prose such as a README that mentions `prime256v1` does not create inventory findings.
- **New rules:** OpenPGP secret-key blocks (`sec-pgp-private-key-block`), PuTTY `.ppk` files with a `Private-Lines` section (`sec-putty-private-key`), JSON Web Keys with a private member (`"d"` for EC/OKP/RSA, `"k"` for `oct`; `sec-jwk-private-key`), any `-----BEGIN … PRIVATE KEY-----` armor (upper or lower case, CRLF), hex-encoded DER keys (`sec-hex-der-private-key`), Base32-encoded PEM/DER keys (`sec-base32-private-key`), and double-Base64-encoded keys.
- **Decoding before ASN.1 sniffing:** UTF-16 (BOM and BOM-less, LE and BE), gunzip (decompressed output capped at 2 MiB, so gzip bombs are bounded), hex, Base32 and a second Base64 layer. DER containers are also recognised after up to 16 leading junk bytes, provided the declared DER length ends within 64 bytes of the end of the file.
- **Bounded tail scan.** Files up to 3 MiB are read in full. Larger files are scanned in a 2 MiB head window plus a 1 MiB tail window; line numbers in the tail are exact (newlines are counted by streaming) for files up to 256 MiB. Work per file is bounded and total work is linear in the bytes read.
- **PKCS#12 SafeBag typing.** PFX files are parsed (pure-Python BER walker, no password). A store with a `keyBag`, `pkcs8ShroudedKeyBag` or `secretBag` is CRITICAL. A certificates-only trust store is reported as INFO (`pki-pkcs12-certificates-only`), not as a key. A store whose contents are password-encrypted (`encryptedData`) with no visible key bag is reported as HIGH (`sec-pkcs12-opaque-contents`): its bag types cannot be seen without the password, so it is neither silently passed nor called a key leak. Common tools (OpenSSL, Java keytool, Windows export) put private keys in a visible shrouded key bag and encrypt only the certificates, so key-bearing stores are still CRITICAL. A PFX that cannot be parsed is still treated as holding keys.
- **BIP-39.** The full official English 2048-word list is embedded (`socrate_crypto/_bip39_english.py`). The test suite checks it against the SHA-256 of the official `english.txt` (`2f5eed53…24dbda`) and the reference vectors. Without a seed-phrase field name, a 12/15/18/21/24-word run is flagged only if every word is in the list **and** the BIP-39 checksum is valid. Inside a field named like a seed phrase (`mnemonic`, `seed_phrase`, `recovery_phrase`, `wallet_seed`, `bip39`, `seed`, ...), at most one word may be outside the list and the checksum is reported but not required: a phrase with one wrong word can be brute-forced in about 2048 × n tries.
- **Seed constants.** `RANDOM_SEED = "<sha256 hex>"`, `rng_seed`, `test_seed`, `np_seed` and similar are no longer reported as raw hex private keys. `wallet_seed` and `master_seed` still are.
- **Path-shaped tokens.** Lower-case path tokens, and absolute paths with three or more `/`, are no longer reported as "Base64 secrets in assignment context". An example is `src/esp_rfc8784_ppk`, as found in `.d` dependency files and in this repository's own sources.
- **Masking.** `matched_token` for secrets now holds only the length (`[REDACTED:44 chars]`, or `[REDACTED BIP-39 mnemonic: 12 words]`). Earlier versions kept the first 6–12 characters of the secret, and the first two mnemonic words.

### Measured on the validation corpus (synthetic, ephemeral keys)
| group | before | after |
|---|---|---|
| positives flagged | 25 / 38 | 37 / 38 |
| bypasses flagged | 5 / 20 | 19 / 20 |
| negatives flagged (false positives) | 4 / 30 | 0 / 30 |

The two remaining misses cannot be decided without context, and that is by design. One is a random 32-byte hex value assigned to `K`, which cannot be told apart from a SHA-256 digest. The other is a random 32-byte Base64 string in a JavaScript array literal with no field name. Flagging either would bring back the digest and data-URI false positives.

On real code, content sniffing brought no new secret findings in this repository. CRITICAL secret findings went from 25 to 20, all five removed ones being false positives (path tokens and BIP-39), and the scan covered 236 files instead of 135. The installed `pip`, `certifi`, `cryptography`, `setuptools` and `numpy` packages also gave no new findings: about 1,800 files, roughly 750 more than before. On a large third-party tree including `node_modules` and virtualenvs (28,170 files against 19,800 before), the count went from 16 to 14. Three BIP-39 false positives disappeared. One new false positive appeared: the generic "Base64 secret in an assignment" rule matched in an extensionless `METADATA` file. That rule already raised the same class of false positive in translated TypeScript diagnostics.

### Limits (state them when you quote the numbers)
- For files larger than 3 MiB, the bytes between the 2 MiB head window and the 1 MiB tail window are not read.
- Archives other than gzip (zip, jar, tar, 7z) are not unpacked. Encrypted PKCS#12 contents are not decrypted.
- A wordlist-only run of words with no field name has a 2^-(n/3) chance of passing the BIP-39 checksum by accident (1/16 for 12 words, 1/256 for 24 words).
- Keys split across string concatenations are found only when the Base64 body lines remain intact.

## Threat feed: signatures, key rotation and freshness

### What changed

- **Signatures are required by default.** `verify_threat_feed`, `load_threat_feed`,
  `apply_threat_feed_update` and `fetch_and_apply_remote_feed` now all default to
  `require_signed=True`. A feed that carries only a self-computed `feed_sha256` is rejected,
  including the "copy the feed, bump `sequence_number` by one, re-hash it" forgery. To read an
  unsigned lab feed you must say so: `require_signed=False` in Python, `--allow-unsigned` on the
  CLI. The `--require-signed` CLI flag is still accepted, but it no longer changes anything.
- **Pinned key set with key ids.** A signature is checked against the key named by the signed
  `feed_signer_key_id` field, looked up in `TRUSTED_FEED_KEYS` (key id to P-384 public key). The
  existing key keeps its id, `socrateai-feed-p384-2026`. Ids listed in `REVOKED_FEED_KEY_IDS`, or
  passed as `revoked_key_ids=` (CLI `--revoked-key-id`), are rejected. You can supply your own key
  set with `trusted_keys=` (CLI `--trusted-keys-file keys.json`, a JSON object
  `{"key-id": "-----BEGIN PUBLIC KEY-----..."}`). The key id is part of the signed bytes, so
  relabelling a signature with another trusted id breaks it.
- **Freshness (`expires_utc`).** A feed may carry a signed `expires_utc` timestamp
  (`YYYY-MM-DDTHH:MM:SSZ`). Once that time has passed, the feed is rejected on every load, verify
  and apply. This stops a mirror or attacker from serving an old, validly signed feed forever (the
  freeze attack). The checks also reject an `expires_utc` that is not later than `published_utc`,
  an `expires_utc` more than 180 days after `published_utc`, and a `published_utc` more than
  10 minutes in the future.
- **Rollback and replay.** These protections are unchanged and are now tested against signed
  feeds. A lower `sequence_number` is rejected. The same `sequence_number` with different content
  is rejected. Re-applying the identical active feed is a no-op until that feed expires.

### The shipped feed and the upgrade path

`feeds/cryptoshield_threat_feed_v1.json` and the built-in default feed were signed before
`expires_utc` existed. They have not been changed or re-signed, and no new signing key has been
created. They still verify under the pinned key set and report `"freshness": "NO_EXPIRY_LEGACY"`.

- **Reading** a legacy feed (load, verify, the GUI, the CLI `--verify`) works as before.
- **Applying** a legacy feed as an update is refused with an error that explains why. Without an
  expiry, nothing bounds how long the feed can be replayed. To accept it anyway for one update,
  pass `allow_legacy_no_expiry=True` (CLI `--allow-legacy-no-expiry`).
- **Upgrade:** the feed maintainer re-signs the next feed release with the existing offline key,
  adding `expires_utc`. Use a default validity of 30 days, and never more than 180. From then on,
  updates need no flag. Operators who pull the feed on a schedule should refresh it well before
  `expires_utc`. A deployment whose active feed has expired fails closed on load until it gets a
  fresh feed.

### Key rotation procedure

1. Generate the next P-384 key offline and publish its public key in a release, under a new id in
   `TRUSTED_FEED_KEYS` (for example `socrateai-feed-p384-2027`).
2. Sign new feeds with the new key and id. Clients that trust both ids accept either signature.
3. In a later release, remove the old id from `TRUSTED_FEED_KEYS` and add it to
   `REVOKED_FEED_KEY_IDS`. Feeds signed by the old key are then rejected, even with a higher
   sequence number.

### Optional post-quantum co-signature

A feed may also carry a second signature, either ML-DSA-87 (FIPS 204) or SLH-DSA-SHA2-256s
(FIPS 205), in the fields `feed_pq_sig_alg`, `feed_pq_signer_key_id` and `feed_pq_signature_b64`.
This adds no Python dependency: signing and verification call the system `openssl`, which supports
these algorithms from OpenSSL 3.5. When the PQ key id is pinned in `trusted_pq_keys` /
`TRUSTED_FEED_PQ_KEYS`, a bad co-signature is rejected. Pass `require_pq_cosignature=True` to make
the co-signature mandatory.

Limits:

- No PQ feed key has been published yet, so `TRUSTED_FEED_PQ_KEYS` is empty and the co-signature
  is off by default. The ECDSA P-384 signature is still always required.
- On systems with an older OpenSSL (Ubuntu 24.04 ships 3.0), the co-signature cannot be verified.
  The related tests are skipped there.
- Publishing a PQ feed key and making the co-signature mandatory is future work for the maintainer.

## CrowdShield: what the community quorum counts

- A crowd alert is promoted into the feed only when at least `min_quorum` (default 2) **distinct
  GitHub accounts** have submitted a report with the same attack fingerprint. The account for each
  report is the author of the pull request that added it. The merge workflow
  (`.github/workflows/crowd-intel-merge.yml`) builds this provenance:
  - for the pull request under review, it takes the author from the GitHub event (passed through an
    environment variable, never pasted into a shell script);
  - for reports already merged, it asks the GitHub API which merged pull request added each file.

  The workflow passes the result to `crowd-report --aggregate --submitters-json`.
- The `reporter_anon_id` in a report is chosen by the reporter, and anyone can create as many as
  they like, so it no longer counts towards quorum. One GitHub account that submits several reports
  under different anonymous ids counts once. A report with no provenance is validated and listed
  (`unattributed_report_files`) but does not vote. Bot accounts (`name[bot]`) do not vote either.
- For local use by a single operator on their own fleet, `--allow-unattributed-reports` /
  `allow_unattributed_reports=True` counts anonymous ids instead. The result then says
  `"quorum_basis": "ANON_ID_UNATTRIBUTED_LOCAL"`. This mode is not Sybil-resistant, and the merge
  workflow never uses it.
- Limit: the quorum is as strong as GitHub account creation plus maintainer review. It is not a
  proof that the observations are independent.
- An aggregated feed candidate carries `expires_utc` (30 days). It is unsigned until the maintainer
  signs it, and clients reject it by default until then.

### Privacy: submitting reveals your GitHub identity

The report itself contains no IP addresses, host names, e-mail addresses, keys or payloads.
However, opening the issue or pull request publishes the report under your GitHub account, and that
account is exactly what counts towards the quorum. Anyone can see which account shared which attack
fingerprint, and when. If that link is sensitive for you, do not submit, or submit from an account
created for this purpose. The share bundle repeats this notice in `submission_identity_notice`.
