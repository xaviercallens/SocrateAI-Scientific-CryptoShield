# Plan B [P0.10 / Wave B1.3] — Azure Application Gateway v2 & Front Door Hardened TLS Policy (Terraform)
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2, CNSA 2.0, Chrome 164 Mar 15 2027).
# PROVIDER API CAP DISCLOSURE (hashicorp/azurerm v3/v4):
# - `azurerm_application_gateway` `ssl_policy`: `CustomV2` caps `min_protocol_version` at `"TLSv1_2"` (requires `cipher_suites`);
#   Azure's strict AEAD predefined policy is `policy_type = "Predefined"` + `policy_name = "AppGwSslPolicy20220101S"`, which
#   negotiates TLS 1.3 automatically and restricts TLS 1.2 fallback strictly to ECDHE + AES-GCM suites.
# - `azurerm_cdn_frontdoor_custom_domain` `tls.minimum_tls_version`: ARM enum caps at `"TLS12"` (auto-negotiates TLS 1.3).
# - Where strict TLS 1.3-only termination is mandated (NSA PP-26-4956 Action 2), place `runux-crypto-fw` / Envoy / NGINX in front.

variable "azure_resource_group_name" {
  type    = string
  default = "rg-socrateai-prod"
}

# Drop-in `ssl_policy` block for `azurerm_application_gateway` (Standard_v2 / WAF_v2):
#   ssl_policy {
#     policy_type = "Predefined"
#     policy_name = "AppGwSslPolicy20220101S"
#   }

resource "azurerm_cdn_frontdoor_profile" "hardened_edge" {
  name                = "afd-socrateai-hardened"
  resource_group_name = var.azure_resource_group_name
  sku_name            = "Premium_AzureFrontDoor"
}

resource "azurerm_cdn_frontdoor_custom_domain" "hardened_domain" {
  name                     = "afd-domain-hardened"
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.hardened_edge.id
  # PLACEHOLDER: Replace with your production FQDN
  host_name = "api.example.com"

  tls {
    certificate_type    = "ManagedCertificate"
    minimum_tls_version = "TLS12"
  }
}
