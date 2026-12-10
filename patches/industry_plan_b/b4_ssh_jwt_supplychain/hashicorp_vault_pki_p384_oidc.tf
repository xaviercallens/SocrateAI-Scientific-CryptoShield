# Plan B [P1.2 / Wave B4.3] — Terraform HashiCorp Vault PKI (ECDSA P-384) & Pinned OIDC/JWT Auth
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 3, Chrome 164 Mar 15 2027 P-256 CA cutoff, RFC 8725).
# Enforces P-384 (`key_type = "ec"`, `key_bits = 384`, `signature_bits = 384`), 24h short-lived leaf roles,
# `allow_any_name = false`, `allow_wildcard_certificates = false`, and pinned OIDC/JWT `ES384`/`PS384` roles.

resource "vault_mount" "pki_root_p384" {
  path                      = "pki_root_p384"
  type                      = "pki"
  description               = "Plan B Wave B4.3 Offline-Equivalent P-384 Root PKI"
  default_lease_ttl_seconds = 3600
  max_lease_ttl_seconds     = 315360000
}

resource "vault_pki_secret_backend_root_cert" "root_p384" {
  backend        = vault_mount.pki_root_p384.path
  type           = "internal"
  common_name    = "Example Enterprise Root CA P-384"
  ttl            = "315360000"
  key_type       = "ec"
  key_bits       = 384
  signature_bits = 384
}

resource "vault_mount" "pki_int_p384" {
  path                      = "pki_int_p384"
  type                      = "pki"
  description               = "Plan B Wave B4.3 Issuing Intermediate P-384 PKI"
  default_lease_ttl_seconds = 3600
  max_lease_ttl_seconds     = 86400
}

resource "vault_pki_secret_backend_intermediate_cert_request" "int_p384_csr" {
  backend     = vault_mount.pki_int_p384.path
  type        = "internal"
  common_name = "Example Enterprise Issuing CA P-384"
  key_type    = "ec"
  key_bits    = 384
}

resource "vault_pki_secret_backend_root_sign_intermediate" "int_p384_signed" {
  backend        = vault_mount.pki_root_p384.path
  csr            = vault_pki_secret_backend_intermediate_cert_request.int_p384_csr.csr
  common_name    = "Example Enterprise Issuing CA P-384"
  ttl            = "31536000"
  signature_bits = 384
  format         = "pem_bundle"
}

resource "vault_pki_secret_backend_intermediate_set_signed" "int_p384_bundle" {
  backend     = vault_mount.pki_int_p384.path
  certificate = vault_pki_secret_backend_root_sign_intermediate.int_p384_signed.certificate
}

resource "vault_pki_secret_backend_role" "workload_leaf_p384" {
  backend                     = vault_mount.pki_int_p384.path
  name                        = "workload-leaf-p384"
  allowed_domains             = ["svc.example.internal"]
  allow_subdomains            = true
  allow_any_name              = false
  allow_glob_domains          = false
  allow_wildcard_certificates = false
  enforce_hostnames           = true
  require_cn                  = false
  key_type                    = "ec"
  key_bits                    = 384
  signature_bits              = 384
  ttl                         = 3600
  max_ttl                     = 86400
}

resource "vault_jwt_auth_backend" "spire_or_enterprise_oidc" {
  path               = "jwt_workload_oidc"
  type               = "jwt"
  # Point directly at an ES384/PS384-capable OIDC issuer (e.g., SPIRE OIDC Discovery matching
  # `spiffe_spire_server_p384.conf` or enterprise IdP). Note: GitHub's native public OIDC
  # (`token.actions.githubusercontent.com`) currently signs with RS256 and requires an ES384
  # federation/token-exchange broker before enforcing `jwt_supported_algs = ["ES384", "PS384"]`.
  oidc_discovery_url = "https://oidc.prod.example.internal"
  bound_issuer       = "https://oidc.prod.example.internal"
  # Strictly allow CNSA/PP-26-4956 interim-safe JWS algorithms (ban RS256/ES256/HS256/none)
  jwt_supported_algs = ["ES384", "PS384"]
}

resource "vault_jwt_auth_backend_role" "ci_release_signer" {
  backend         = vault_jwt_auth_backend.spire_or_enterprise_oidc.path
  role_name       = "ci-release-signer"
  role_type       = "jwt"
  token_policies  = ["pki-int-p384-issue"]
  user_claim      = "sub"
  bound_audiences = ["https://vault.example.internal"]
  bound_claims = {
    sub = "spiffe://prod.example.internal/ns/release/sa/signer"
  }
  token_ttl     = 300
  token_max_ttl = 900
}
