# Issues locales — Constats partiels détectés lors de la vérification W1–W7

*Commit examiné : `11138e6` (`main`, `pyproject.toml` `2.25.1`). Date : 21 déc. 2026.*
*Conformément à la consigne PR-A (tests seulement), aucun fichier de `src/` ni de `patches/` n'a été modifié pour corriger ces écarts dans cette PR.*

Les trois constats **CRITIQUES** **W1**, **W2** et **W3** (ainsi que **W4** et **W6**) sont **corrigés** sur `11138e6`. Deux constats **MAJEURS** (**W5** et **W7**) restent **partiels** et sont consignés ci-dessous avec leur reproduction minimale.

---

## Issue #1 — W5 (partiel) : réponse notify-only `N(NO_PROPOSAL_CHOSEN)` (type 14) rejetée sur `IKE_SA_INIT`

- **Constat d'origine (`reports/independent_validation_2026-12.md`, §4.1 W5) :** « notify-only responder replies … are mishandled ».
- **Ce qui est corrigé (`78face8`) :** `N(INVALID_KE_PAYLOAD)` (17) et `N(COOKIE)` (16390) sont acceptés en réponse notify-only (`src/socrate_crypto/runux_policy.py:860-885`, `patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs:867-887,970-976`).
- **Ce qui manque :** une réponse `IKE_SA_INIT` notify-only portant `N(NO_PROPOSAL_CHOSEN)` (RFC 7296 §3.10.1, type `14`) est toujours rejetée (`DROP`), ce qui oblige l'initiateur à attendre un timeout au lieu d'échouer rapidement. Cette lacune est d'ailleurs explicitement notée dans `docs/wire-policy.md:139-140` (*« Not relayed yet: N(NO_PROPOSAL_CHOSEN) notify-only replies (the initiator times out instead of failing fast). »*).
- **Reproduction minimale :**
  ```bash
  PYTHONPATH=src python3 -c '
  import struct
  from socrate_crypto.runux_policy import inspect_ikev2_pp26_4956
  notify_payload = struct.pack("!BBHBBH", 0, 0, 8, 0, 0, 14)  # N(NO_PROPOSAL_CHOSEN=14)
  pkt = struct.pack("!8s8sBBBBII", b"\x01"*8, b"\x02"*8, 41, 0x20, 34, 0x20, 0, 28 + len(notify_payload)) + notify_payload
  print(inspect_ikev2_pp26_4956(pkt))
  '
  ```
- **Résultat observé sur `11138e6` :**
  ```python
  {'action': 'DROP', 'reason': 'MISSING_SA_OR_KE_PAYLOAD', 'protocol': 'ikev2'}
  ```
  (Côté Rust `patches/wave3/runux_kernel/src/pp26_4956_ebpf_guard.rs:977-979` : `FilterDecision::drop(DropReason::MalformedPacket)`.)

---

## Issue #2 — W7 (partiel) : PROXY protocol (v1/v2) non implémenté + divergence dans `RELEASE_NOTES_v2.25.0.md`

- **Constat d'origine (`reports/independent_validation_2026-12.md`, §4.1 W7) :** « A global connection cap and a 30 s idle timeout let one client lock others out and cut long-lived connections; no PROXY protocol or fail-open guidance. »
- **Ce qui est corrigé (`78face8`, `ffa398d`, `d3c1900`) :**
  - Plafond par IP source (`DEFAULT_MAX_CONNS_PER_IP = 32`, `--max-conns-per-ip N`, borne dure `max_tracked_ips`) dans `patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs:44,260-288,715-722,1035-1038`.
  - Limites et timeouts configurables (`--idle-timeout-secs` passé de 30 s fixe à 300 s configurable / `0` pour désactiver) dans `runux_crypto_fw.rs:43-51,688-691,1028-1066`.
  - Guide HA et fail-open rédigé dans `docs/wire-policy.md:161-172`.
- **Ce qui manque :**
  1. **PROXY protocol v1/v2 absent** dans `patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs` (confirmé par `docs/wire-policy.md:157-159` : *« PROXY protocol (v1/v2) is not implemented. It is future work »*). Derrière un répartiteur L4 qui ne conserve pas l'IP cliente, l'opérateur doit désactiver `--max-conns-per-ip 0`.
  2. **Divergence documentaire :** `RELEASE_NOTES_v2.25.0.md:29` affirme encore *« Per-IP connection caps, configurable limits, PROXY v2, and HA/bypass guidance (W7). »*, alors que le commit `78face8` et `docs/wire-policy.md:157-159` indiquent explicitement que PROXY protocol est remis à plus tard.
- **Reproduction minimale :**
  ```bash
  rg -n -i "proxy_protocol|proxy-protocol|PROXY v2" patches/wave3/runux_kernel/src/bin/runux_crypto_fw.rs RELEASE_NOTES_v2.25.0.md docs/wire-policy.md
  ```
- **Résultat observé sur `11138e6` :** aucune implémentation de parseur PROXY v1/v2 dans `runux_crypto_fw.rs` ; mention dans `RELEASE_NOTES_v2.25.0.md:29` contredite par `docs/wire-policy.md:157-159`.
