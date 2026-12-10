# Plan B [P0.4 / Wave B1.4] — Cloudflare Edge TLS 1.3 Strict + Authenticated Origin Pulls (Terraform)
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2 TLS 1.3 floor, Chrome 164 CA freeze, RFC 10024 PQ/T edge).
# Enforces end-to-end strict origin certificate verification, TLS 1.3 minimum, HSTS preload, and mTLS origin pulls.

variable "cloudflare_zone_id" {
  type        = string
  description = "Cloudflare Zone ID injected via environment/workspace (never hardcode tokens or zone IDs)."
}

resource "cloudflare_zone_settings_override" "cryptoshield_tls13_strict" {
  zone_id = var.cloudflare_zone_id

  settings {
    ssl                      = "strict"
    min_tls_version          = "1.3"
    tls_1_3                  = "on"
    always_use_https         = "on"
    automatic_https_rewrites = "on"
    tls_client_auth          = "on"

    security_header {
      enabled            = true
      preload            = true
      max_age            = 31536000
      include_subdomains = true
      nosniff            = true
    }
  }
}
