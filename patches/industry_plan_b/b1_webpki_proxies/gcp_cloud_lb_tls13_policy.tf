# Plan B [P0.9 / Wave B1.3] — Google Cloud Load Balancer TLS 1.3 + RESTRICTED SSL Policy (Terraform)
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2, CNSA 2.0, Chrome 164 Mar 15 2027 P-256 CA distrust).
# Enforces TLS 1.3 (`min_tls_version = "TLS_1_3"`, requires hashicorp/google >= 6.x on Global/Regional External Application LB;
# incompatible with `profile = "CUSTOM"`) paired with `profile = "RESTRICTED"`.
# NOTE on GCP Certificate Manager API: `google_certificate_manager_certificate_issuance_config.key_algorithm` currently
# accepts only `"RSA_2048"` or `"ECDSA_P256"`. To deploy Chrome 164-compliant P-384 certificates on GCP LB today, upload
# CAS/ACME-issued P-384 fullchain certs via `google_certificate_manager_certificate.self_managed`.

resource "google_compute_ssl_policy" "pp26_4956_tls13_restricted" {
  name            = "socrateai-pp26-4956-tls13-restricted"
  description     = "NSA PP-26-4956 Action 2 & Chrome 164 interim hardened TLS 1.3 RESTRICTED SSL policy"
  profile         = "RESTRICTED"
  min_tls_version = "TLS_1_3"
}

resource "google_certificate_manager_certificate" "p384_self_managed" {
  name        = "socrateai-p384-edge-cert"
  description = "External/CAS-issued ECDSA P-384 certificate chain (Chrome 164 & NSA PP-26-4956 compliant)"

  self_managed {
    # PLACEHOLDER: Supply paths to your externally issued ECDSA P-384 fullchain & private key via CI secrets/KMS
    pem_certificate = file("${path.module}/certs/p384-fullchain.pem")
    pem_private_key = file("${path.module}/certs/p384-leaf.key")
  }
}

# Attach SSL policy to your HTTPS target proxy:
# resource "google_compute_target_https_proxy" "hardened_https" {
#   name            = "socrateai-hardened-https-proxy"
#   url_map         = google_compute_url_map.default.id
#   ssl_policy      = google_compute_ssl_policy.pp26_4956_tls13_restricted.id
#   certificate_map = "//certificatemanager.googleapis.com/${google_certificate_manager_certificate_map.default.id}"
# }
