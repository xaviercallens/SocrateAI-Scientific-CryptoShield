# Verification of findings W1–W7 (wire policy), 21 December 2026

Verifier: Claude (Opus 5), a session that wrote none of the W1–W7 fixes. Target: `11138e6`.
Producer ≠ verifier. **No tier is promoted here**; the verdicts below are proposals for the owner.
Everything was run on one Linux host with OpenSSL 3.0.2, Rust 1.96.1 and Python 3.10. No third-party
system was contacted.

Findings W1–W7 are section 4.1 of `reports/independent_validation_2026-12.md`; the fixes are change
set A, released in the `v2.25.0` series.

## Verdict

| ID | Severity | Verdict | What carries it |
|---|---|---|---|
| W1 | CRITICAL | **fixed** | server-selection decision; `ffdhe2048` observed, never a drop reason; real client exercises the HelloRetryRequest branch |
| W2 | CRITICAL | **fixed** | ECH allowed by default, `--block-ech` available; Chrome-shaped GREASE ECH allowed |
| W3 | CRITICAL | **fixed** | repo-wide sweep: no shipped artefact passes the strict flags |
| W4 | MAJOR | **fixed, now shown end to end** | a real client the policy rejects still completes its handshake under the shipped default |
| W5 | MAJOR | **fixed at wire level** | all five encrypted exchanges, SKF, notify-only replies, non-ESP marker, ADDKE policed; not exercised against a real IKE daemon |
| W6 | MINOR | **fixed** | split group sets, per-group length table, session-id bound; Python/Rust tables equal |
| W7 | MAJOR | **partly verified** | limits are configurable and the new defaults are live; the per-IP cap and the idle timeout have no behavioural test, and I did not write one |

No regression of W1–W7 was found. Four gaps in the *evidence* are listed in section 4; one is closed
by this change, three are left open and named.

## 1. Method

1. **Read** `runux_policy.py`, the Rust guard and daemon, `docs/wire-policy.md` and the shipped
   deployment artefacts.
2. **Ran the existing suite**: `tests/test_validation_wire_policy.py` and
   `tests/test_validation_wire_vectors.py` — 20 tests, 73 subtests, pass (27 tests with the file
   added here). The **whole** `tests/` tree was also run: 453 passed, 7 failed, 28 skipped, 540
   subtests. The seven failures are **pre-existing**: they fail identically on a pristine checkout
   of `11138e6` with nothing of mine present, all with `CalledProcessError` from shelling out to
   tooling this host does not have. None is in the wire-policy area.

   A note on the interpreter, because it decides what can be claimed: `pyproject.toml` requires
   Python >= 3.11. This host's default is 3.10, where 12 test modules cannot even be collected
   (`tomllib` is 3.11+), and its 3.11 has no pytest. The figures above come from a 3.11 virtual
   environment built for this verification. On 3.10 the full suite cannot be collected at all.
3. **Ran `cargo test`** on `patches/wave3/runux_kernel` — 9 tests pass, including
   `wire_vectors_match_python_verdicts`, which replays the committed byte vectors through the Rust
   guard. That is the Python/Rust parity claim, and it holds. The repository's CI runs the same
   command (`.github/workflows/cryptoshield-ci.yml`), so the Rust side is compiled, not only grepped.
4. **Mutation testing** (`scripts/verify_w1_w7_mutants.py`): each fix removed in turn, the suite
   re-run, the tree restored. A passing suite only shows that code and tests agree; this shows the
   tests bite.
5. **A real client**: a ClientHello captured from the host's own `openssl s_client`, independent of
   the producer's builders.
6. **End to end** (`scripts/verify_w1_w7_e2e.py`): the daemon itself, driven by that same
   `openssl s_client`, against a Python TLS 1.3 upstream.
7. **Repo-wide sweep** for the strict flags and for every file that launches the daemon.

## 2. Mutation testing: 8 of 8 caught

`PYTHONPATH=src python3 scripts/verify_w1_w7_mutants.py --json reports/w1_w7_mutants.json`

| Finding | Fix removed | Result |
|---|---|---|
| W1 | `strict_client_groups` back to `True` by default | caught |
| W1 | `strict_client_ciphers` back to `True` by default | caught |
| W2 | ECH blocked by default again | caught |
| W3 | the lab-only strict flag back in a shipped config | caught |
| W4 | monitor mode drops instead of forwarding | caught |
| W5 | classical ADDKE transform (id 14) accepted again | caught |
| W6 | a per-group key-share length made wrong | caught |
| W7 | the 30 s idle timeout restored | caught |

The harness fails closed: if an anchor is no longer found, the mutant is reported as a survivor
rather than skipped (rule E5), and the tree is restored whatever happens.

## 3. The real client, and what it shows

The committed vectors `OPENSSL_DEFAULT_CH` and `OPENSSL_TLS13_CH` come from **OpenSSL 3.6**, which
already offers `X25519MLKEM768`. The most widely deployed OpenSSL does not: **3.0.x**, shipped in
Ubuntu 22.04 LTS, has no hybrid and no ML-KEM group. That is precisely the population W4 is about,
and it had no vector. One is added: `tests/test_validation_wire_real_clients.py`, captured here from
`openssl s_client -tls1_3`, OpenSSL 3.0.2, 225 bytes.

What it offers: `x25519, secp256r1, x448, secp521r1, secp384r1, ffdhe2048, ffdhe3072, ffdhe4096`.

| Policy | Verdict | Why |
|---|---|---|
| default (hybrid required) | `DROP` / `PP26_4956_NO_ALLOWLISTED_GROUP` | no allowlisted group is offered **at all** |
| `--allow-classical-p384-interim` | `ALLOW` | `secp384r1`, `secp521r1` are offered |

The drop under the default policy is **not a W1 regression**. W1 is about dropping a hello that
*also* offers an allowlisted group; this one offers none, and `docs/wire-policy.md` gives that as an
intended drop reason. Two things are worth recording:

- Its key share is x25519 only, so under the interim policy it lands on the **HelloRetryRequest
  branch** of the W1 fix (`key_share_requires_hrr: true`). A real client exercises that branch here;
  the committed vectors only build it synthetically.
- `ffdhe2048` is reported under `observations.legacy_groups_offered` and is never a drop reason,
  which is the core of W1. With `--strict-client-groups` it becomes one, as documented.

I expected the interim option **not** to admit this client and was wrong; the test records the
measured behaviour, not the expectation.

## 4. End to end: the availability property of W4

`python3 scripts/verify_w1_w7_e2e.py --json reports/w1_w7_e2e.json` (exit 0)

Chain: `openssl s_client` (OpenSSL 3.0.2) → `runux-crypto-fw` → Python `ssl` TLS 1.3 upstream. The
upstream is checked to complete a handshake on its own first, so a failure cannot be mistaken for a
drop. Both runs use `--require-hybrid-pqc`, the shipped policy.

| Mode | Handshake | `tls_dropped` | `tls_would_drop` | `ch_inspected` |
|---|---|---|---|---|
| `monitor` (shipped default) | **completes** | 0 | 2 | 1 |
| `enforce` | **fails** | 1 | 0 | 1 |

This is the W4 fix shown as behaviour rather than as a string in a source file: under the shipped
default a client that the policy rejects stays online, and the rejection is visible in the counters.
It also exercises `ch_legacy_group_offered = 1` on a real `ffdhe2048` offer. The live `/metrics` of
that run confirms the W7 defaults are the new ones: `idle_timeout_secs 300`, `max_conns 256`,
`max_conns_per_ip 32`, `handshake_timeout_secs 5`.

To my reading, no existing test in the repository starts the daemon. The `v2.0.x` GCP live report is
the nearest thing, and finding C3 records that it ran with `require_hybrid_pqc=false,
strict_client_groups=false`, not the shipped defaults. This run uses them.

## 5. Gaps in the evidence (not regressions)

1. **No pre-3.5 OpenSSL vector.** Closed by `tests/test_validation_wire_real_clients.py`.
2. **The W3 test hard-codes a five-entry config list** (`SHIPPED_CONFIGS`). A new shipped artefact
   with `--strict-client-groups` would not be seen. My sweep covers the whole tree and is clean
   today; making the test enumerate rather than list would keep it so. Left to the owner.
3. **A `DROP` result omits `handshake_type`**, which the `ALLOW` path carries. A monitor-mode
   `WOULD_DROP` line therefore cannot name the message by that field. Observability only; recorded
   as a test so the asymmetry is deliberate rather than accidental.
4. **W7 has no behavioural test.** That the per-IP cap rejects a 33rd connection, and that the idle
   timeout cuts at 300 s rather than 30 s, is asserted by grepping the Rust source. The values are
   live in `/metrics`, but the behaviour is untested. This is the weakest of the seven.

## 6. Limits of this verification

- One host, one OpenSSL (3.0.2), one Rust toolchain. No browser, no Go, no Java client was used, so
  the blocked-population statements in `docs/wire-policy.md` are checked for OpenSSL only.
- The seven pre-existing failures were characterised as environment-dependent, not diagnosed. I did
  not check whether they pass in CI.
- **W5 was not exercised against a real IKE daemon.** It rests on the wire vectors and the Python/Rust
  parity test, both of which are the producer's own construction, replayed here.
- The end-to-end run is loopback, single connection, no load. It says nothing about the resource
  limits under pressure, which is gap 4 above.
- I did not review the cryptography, the risk models or findings M, D, F, P, C. This is section 4.1
  only.
- Everything here is floating evidence from one run; the JSON receipts
  (`reports/w1_w7_mutants.json`, `reports/w1_w7_e2e.json`) are committed so the numbers can be
  re-derived.

## 7. Reproducing

```bash
cargo test --manifest-path patches/wave3/runux_kernel/Cargo.toml
cargo build --manifest-path patches/wave3/runux_kernel/Cargo.toml --bin runux-crypto-fw
python3 -m pytest tests/test_validation_wire_policy.py tests/test_validation_wire_vectors.py \
                  tests/test_validation_wire_real_clients.py -q
PYTHONPATH=src python3 scripts/verify_w1_w7_mutants.py --json reports/w1_w7_mutants.json
python3 scripts/verify_w1_w7_e2e.py --json reports/w1_w7_e2e.json
```

The end-to-end script needs the built binary and `openssl` on `PATH`; it returns 2 (`not_run`), never
0, when either is missing.
