# Plan B planner, standard matcher and CBOM: recommendations and rewrite rules

This note covers the dry-run patch planner (`socrate-crypto industry-plan`), the standard matcher
(`socrate-crypto match-standard`), the CycloneDX CBOM exporter (`socrate-crypto cbom`) and the Plan B
templates under `patches/industry_plan_b/`. It records what changed after the first independent
validation and why.

## Principles

1. **Key exchange first.** Recorded ECDHE traffic can be decrypted later (harvest now, decrypt later),
   and that cannot be undone, so hybrid ML-KEM key exchange comes before any certificate change.
2. **Add first, keep fallbacks, version-gate.** A rewrite adds the post-quantum hybrid at the front of a
   list. It does not remove the classical entries that clients without ML-KEM still need, and it says
   which software version the new name requires and how to check it before reload.
3. **P-384 is a compliance choice, not a hedge.** P-384 (and P-521) satisfies Chrome 164 and CNSA 1.0.
   A structural advance against ECDLP would break P-384 along with P-256, so the tool no longer
   presents P-384 as the replacement for P-256 in a tool about ECC weakening. In its place:
   - key exchange: hybrid ML-KEM (`X25519MLKEM768` for TLS, `mlkem768x25519-sha256` for SSH, RFC 9370
     for IKEv2) plus a symmetric layer (RFC 8784 PPK, WireGuard PSK);
   - WebPKI / CA authentication: RSA-3072/4096 as the only drop-in hedge against a classical-only
     ECDLP advance;
   - internal PKI and firmware: ML-DSA, SLH-DSA, LMS/XMSS;
   - P-384: keep it where CNSA 1.0 compliance requires it.
   `secp384r1:X448` gains nothing against an ECDLP-wide break and is not recommended as "hardened".
4. **Shared-secret JWTs stay with one service.** HS384/HS512 is acceptable only when a single issuer
   is also the single verifier. Any other service holding the secret can mint tokens. For every token
   that crosses a service boundary, the order is ES384, then PS384 (RSA >= 3072), then ML-DSA.

## Planner rewrite rules (`industry-plan`, dry run only)

| Input | Rewrite | Notes |
| :--- | :--- | :--- |
| `HostKeyAlgorithms` / `PubkeyAcceptedAlgorithms` / `PubkeyAcceptedKeyTypes` / `CASignatureAlgorithms` containing `ssh-rsa` | `ssh-rsa` becomes `rsa-sha2-512,rsa-sha2-256` (deduplicated, order kept) | Same RSA keys with SHA-2 signatures (RFC 8332), so RSA users are not locked out. `ssh-rsa-cert-v01@openssh.com` becomes the two `rsa-sha2-*-cert-v01@openssh.com` names. `ssh-dss` is dropped; an emptied list falls back to `rsa-sha2-512,rsa-sha2-256`. `-list` forms are not touched. |
| `KexAlgorithms a,b` | `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,a,b` | Only the missing hybrids are added (`sntrup761x25519-sha512` counts as present). `^list` is handled the same way. `+list` and `-list` are left unchanged. **Gate:** `mlkem768x25519-sha256` needs OpenSSH >= 9.9 and `sntrup761x25519-sha512@openssh.com` needs >= 8.5. Check with `ssh -Q kex`, then `sshd -t`, because sshd refuses to start on an unknown name. |
| nginx `ssl_ecdh_curve` containing P-256, X25519 or ffdhe2048 and no hybrid | `X25519MLKEM768:X25519:secp384r1:prime256v1`, then any other groups already present (for example `secp521r1`) | `ffdhe2048` is dropped. Lists that already contain the hybrid, or that are `secp384r1` only, are left unchanged. **Gate:** nginx must be linked against OpenSSL >= 3.5 (`nginx -V`); check with `nginx -t`. |
| IKE/ESP proposals: Libreswan `ike=` / `esp=`, strongSwan `proposals` / `esp_proposals` / `ah_proposals`, including nested `children { net { esp_proposals = ... } }` | `modp768/1024/1536/2048` and the RFC 5114 names `modp1024s160` / `modp2048s224` / `modp2048s256` become `modp3072`; Libreswan `dh1/2/5/14/22/23/24` becomes `dh15` | MODP-3072 is the non-ECC fallback. The planner **never** rewrites MODP-2048 onto ECP-384, because that would move IKE into the ECDLP family. Add RFC 9370 ML-KEM and RFC 8784 PPK separately (see the B3 template). Prose such as `description: esp = modp2048` is not touched. |
| `ssl_dhparam` / `ssl_ecdh_curve` / `Groups` / `Curves` containing `ffdhe2048` | `ffdhe3072` | RFC 7919 non-ECC fallback. |

The protocol-floor rewrites (`ssl_protocols`, Apache `SSLProtocol`, HAProxy `ssl-min-ver`, Traefik
`minVersion`, AWS ALB / CloudFront policies) are unchanged. They implement the strict TLS 1.3-only
profile, so apply them only once client telemetry shows no TLS 1.2 handshakes. The templates below
default to the compatible profile.

## Templates (`patches/industry_plan_b/`)

Every B1 proxy template offers `X25519MLKEM768` first and keeps X25519, secp384r1 and P-256 as
fallbacks. Each documents its version gate and validation command, and keeps TLS 1.2 limited to
forward-secret AEAD suites (ECDHE with AES-GCM or ChaCha20-Poly1305). Each also gives a one-line
TLS 1.3-only variant.

| Template | Profile | Version gate |
| :--- | :--- | :--- |
| `Caddyfile.p384_tls13` | compatible (TLS 1.2 + 1.3) | Caddy built with Go >= 1.24; `caddy validate` |
| `haproxy_p384_tls13.cfg` | compatible | HAProxy linked against OpenSSL >= 3.5 (`haproxy -vv`); `haproxy -c -f` |
| `envoy_p384_tls13.yaml` | compatible | Envoy release whose BoringSSL knows `X25519MLKEM768`; `envoy --mode validate` |
| `apache_p384_tls13.conf` | compatible | mod_ssl linked against OpenSSL >= 3.5; `apachectl configtest` |
| `k8s_ingress_p384_tls13.yaml` | compatible | controller image built against OpenSSL >= 3.5 |
| `traefik_p384_tls13.yaml` | compatible | Traefik v3.4+ (Go 1.24+) |
| `openssl35_rfc10024_hybrid.cnf` | **strict** (TLS 1.3 only, `@SECLEVEL=3`, SHA-384+ signature schemes) | OpenSSL >= 3.5. The file is system-wide, so stage it per service with `OPENSSL_CONF`. Compatible variant: `MinProtocol = TLSv1.2`. |
| `aws_alb_tls13_pq_policy.tf` | **strict** (TLS13-1-3 policy) | see the "verify" list |
| `aws_cloudfront_tls13_policy.tf` | **strict** (`TLSv1.3_2025`) | see the "verify" list |

Certificate keys in the templates stay P-384 for Chrome 164 and CNSA 1.0. Each template says how to
switch to RSA-4096: Caddy `key_type rsa4096`, cert-manager `algorithm: RSA` with `size: 4096`,
Traefik ACME `RSA4096`, and step `--kty RSA --size 4096`.

**B3 Libreswan (`libreswan_rfc8784_ppk.conf`).** The file ships `ppk=permit`. Promote a tunnel to
`ppk=insist` on both sides only after both gateways' logs show the PPK in use on that connection:
`insist` refuses any SA without the PPK, so promoting too early drops the tunnel. The proposals are
`dh20` with a `modp3072` fallback. RFC 9370 ML-KEM is documented as the target, to be enabled only on
a Libreswan release that documents it. RFC 8784 mixes the PPK into SK_d/SK_pi/SK_pr, so the PPK, not
the ECP-384 group, protects the Child SAs and the authentication against an ECDLP break.

**B4 JWT guards (`jwt_es384_hs384_guard.py` / `.mjs`).** The asymmetric allowlist is configurable and
staged:

| Stage | Accepted |
| :--- | :--- |
| `migrate` (default) | ES384, PS384, ES512, PS512, ML-DSA-44/65/87, plus the legacy ES256, RS256, PS256 and EdDSA. Legacy algorithms are still accepted but flagged (`legacy_alg` / `legacyAlg`). |
| `target` | ES384, PS384, ES512, PS512, ML-DSA-44/65/87 |
| `pqc-only` | ML-DSA-44/65/87 |

Select a stage with `stage=` / `{ stage }`, with an explicit `allowed_algs` / `allowedAlgs` (which
must be a subset of the known asymmetric algorithms), or with the `PLANB_JWT_STAGE` environment
variable. `none` and HS* are never accepted on the asymmetric path. The HMAC verifier is unchanged
but documented as single issuer = single verifier only.

## Standard matcher

- New aliases: `curve25519-sha256`, `curve25519-sha256@libssh.org`, `ecdh-sha2-nistp256/384/521`,
  `diffie-hellman-group14-sha1/-sha256`, `modp3072` / `group15` / `dh15` / `ffdhe3072` / `ffdhe4096`
  (mapped to the RSA-3072/4096 / MODP >= 3072 interim profile), ML-KEM-512 `2.16.840.1.101.3.4.4.1`,
  ML-KEM-768 `2.16.840.1.101.3.4.4.2`, ML-DSA-44 `2.16.840.1.101.3.4.3.17`, ML-DSA-65 `.18`, and the
  twelve FIPS 205 SLH-DSA parameter sets with their CSOR OIDs `2.16.840.1.101.3.4.3.20` to `.31`
  (`id-slh-dsa-sha2-128s` ... `id-slh-dsa-shake-256f`). HashSLH-DSA OIDs are not claimed.
  `mlkem768x25519-sha256` and `sntrup761x25519-sha512(@openssh.com)` were already present and are
  now tested. The catalog still has 43 profiles.
- **Family-only identifiers.** `rsaEncryption`, `sha256/384/512WithRSAEncryption`, `RSASSA-PSS`,
  `rsa-sha2-256/512` (plus their cert forms), `id-ecPublicKey` and `ecdsa-with-SHA224/256/384/512`
  name a family and a hash, never the modulus size or the curve. `ecdsa-with-SHA384` used to resolve
  to P-384, which confused a signature algorithm with a curve. These identifiers now:
  - give way to any size-specific identifier of the same family in the same probe set (for example a
    CBOM component with `oid` `ecdsa-with-SHA384` and `curve` `P-384` resolves to P-384);
  - when they appear alone, fall back fail-closed to RSA-2048 or P-256, with `generic_identifier: true`
    and a `generic_note` saying the size or curve must be verified.
- **NIST IR 8547** is cited as the initial public draft (Nov 2024): 112-bit RSA/ECC is deprecated after
  2030, and all RSA/ECC, including >= 128-bit P-256/P-384/RSA-3072, is disallowed after 2035.
  Re-check the dates against the final publication.
- **CNSA 2.0** firmware and software signing uses LMS/XMSS (SP 800-208), with ML-DSA-87 for general
  signatures. SLH-DSA is a sound stateless choice but is not on the CNSA 2.0 list.
- `match_cbom_to_plan_b` reports `hndl_exposed_count` / `hndl_exposed_components`. INTERIM_OK
  (P-384, RSA-3072) is a compliance status, not HNDL safety.

## CBOM

- `cryptoProperties.oid` is set on algorithm components. For a public key it is the named-curve OID for
  EC keys and otherwise the SPKI algorithm OID; for a signature algorithm it is the signature OID.
  These values are decoded from the certificate DER with a small stdlib reader.
- `algorithmProperties.parameterSetIdentifier` holds the RSA modulus bits, the EC curve size, the
  ML-DSA/ML-KEM parameter set, or the SLH-DSA parameter set.
- Certificates get `notValidBefore`, `notValidAfter` and `certificateFormat: X.509`.
- A signature-algorithm component carries the signer's key (`socrate:algorithm`) when the issuer is in
  the same chain or bundle, so the matcher resolves it by the real curve or size.
- Every key and certificate carries `socrate:quantum_safe`, and ECDLP-based keys also carry
  `socrate:ecdlp_note`. The Chrome 164 / PP-26-4956 compliance properties are unchanged and are not
  HNDL claims.
- `--dir` decodes every PEM certificate found, including multi-certificate bundles such as certifi's
  `cacert.pem`, and DER certificates (`.der`, `.cer`, `.crt`, `.cert`). `.git`, `node_modules`,
  `.venv` and `__pycache__` are skipped, as are files over 8 MiB and symlinks that leave the tree.
  bom-refs are unique per file.
- The tool version comes from the package metadata. When the installed distribution is not the code
  being run, for example a source checkout with `PYTHONPATH=src`, it is read from the adjacent
  `pyproject.toml`.

## Verify with vendor documentation before use

These items are deliberately documented in comments rather than shipped as configuration, or are
shipped but depend on a product version that we could not check here:

- Caddy: the minimum release that accepts `curves x25519mlkem768`, and whether its default TLS 1.2
  suites are ECDHE + AEAD only.
- HAProxy: the minimum versions for `ssl-default-bind-curves` and `ssl-default-server-curves`.
- Envoy: the first release whose `ecdh_curves` accepts `X25519MLKEM768`.
- ingress-nginx: which controller images are built against OpenSSL >= 3.5.
- Traefik: that `curvePreferences: X25519MLKEM768` is accepted from v3.4, and the exact cipher-suite
  names it accepts.
- OpenSSL: the first release that supports the `?` "ignore unknown group" prefix in `Groups`.
- Libreswan: whether `ppk=propose` is accepted as a synonym of `ppk=permit` in your release; the log
  wording that confirms the PPK was used; and whether and with which keyword your release supports
  RFC 9370 ML-KEM (`ike=` syntax not shipped).
- strongSwan: the RFC 9370 additional key-exchange keywords (for example `ke1_mlkem768`), not shipped
  by the planner.
- AWS: the exact name of the TLS 1.2 + PQ ALB policy (`ELBSecurityPolicy-TLS13-1-2-PQ-*`), and which
  key algorithms ACM can issue (vs. import) for an RSA-3072/4096 certificate.
- JOSE: the ML-DSA `alg` names (`ML-DSA-44/65/87`) follow an IETF draft. Accept them only when your
  signature library implements them.
