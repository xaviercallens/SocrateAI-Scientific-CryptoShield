# Plan B [P1.1 / Wave B3.3] — Azure VPN Gateway Hardened IKEv2 Custom IPsec Policy (Terraform AzureRM)
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2, CNSA 2.0 interim ECP384 + GCMAES256, Microsoft Learn IPsec rules).
# Enforces `connection_protocol = "IKEv2"` and explicit `ipsec_policy` (avoiding Azure weak default proposals):
#   - Phase 1 IKEv2: `dh_group = "ECP384"`, `ike_encryption = "GCMAES256"`, `ike_integrity = "SHA384"`
#   - Phase 2 IPsec: `ipsec_encryption = "GCMAES256"`, `ipsec_integrity = "GCMAES256"` (Azure GCM symmetry rule), `pfs_group = "ECP384"`
#   - Sensitive >=32-char `shared_key` injected via variable/Key Vault (never hardcoded in HCL).

variable "resource_group_name" {
  type = string
}

variable "location" {
  type    = string
  default = "eastus2"
}

variable "virtual_network_gateway_id" {
  type = string
}

variable "local_network_gateway_id" {
  type = string
}

variable "vpn_shared_key" {
  type      = string
  sensitive = true
  validation {
    condition     = length(var.vpn_shared_key) >= 32
    error_message = "vpn_shared_key must be at least 32 high-entropy characters."
  }
}

resource "azurerm_virtual_network_gateway_connection" "ikev2_p384_conn" {
  name                               = "socrate-planb-ikev2-p384-conn"
  location                           = var.location
  resource_group_name                = var.resource_group_name
  type                               = "IPsec"
  connection_protocol                = "IKEv2"
  virtual_network_gateway_id         = var.virtual_network_gateway_id
  local_network_gateway_id           = var.local_network_gateway_id
  shared_key                         = var.vpn_shared_key
  dpd_timeout_seconds                = 45
  use_policy_based_traffic_selectors = false

  ipsec_policy {
    dh_group         = "ECP384"
    ike_encryption   = "GCMAES256"
    ike_integrity    = "SHA384"
    ipsec_encryption = "GCMAES256"
    ipsec_integrity  = "GCMAES256"
    pfs_group        = "ECP384"
    sa_lifetime      = 14400
    sa_datasize      = 102400000
  }
}
