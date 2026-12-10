# Plan B [P1.1 / Wave B3.2] — AWS Site-to-Site VPN Hardened IKEv2 + ECP-384/521 + AES-256-GCM-16 (Terraform)
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2, CNSA 2.0 IKEv2 AEAD & DH Group 20/21).
# Eliminates AWS defaults that silently negotiate IKEv1, DH Group 2 (1024-bit MODP), AES128-CBC, and SHA1.
# NOTE: AWS managed Site-to-Site VPN does not yet expose native RFC 8784 PPK; for full CNSA 2.0 HNDL defense,
# layer StrongSwan RFC 8784 PPK (`strongswan_rfc8784_ppk_swanctl.conf`) or WireGuard+Rosenpass inside the VPC.

variable "vpn_gateway_id" {
  type        = string
  description = "Target AWS Virtual Private Gateway ID (vgw-...; for Transit Gateway replace vpn_gateway_id with transit_gateway_id)"
}

variable "customer_gateway_id" {
  type        = string
  description = "Target AWS Customer Gateway ID"
}

variable "tunnel1_preshared_key" {
  type        = string
  sensitive   = true
  description = "High-entropy Tunnel 1 IKEv2 PSK injected from AWS Secrets Manager / KMS (never hardcode)"
  validation {
    condition     = length(var.tunnel1_preshared_key) >= 32 && length(var.tunnel1_preshared_key) <= 64 && !startswith(var.tunnel1_preshared_key, "0") && can(regex("^[A-Za-z0-9_.]+$", var.tunnel1_preshared_key))
    error_message = "Tunnel 1 PSK must be 32-64 chars matching AWS VPN charset [A-Za-z0-9_.] and must not start with 0."
  }
}

variable "tunnel2_preshared_key" {
  type        = string
  sensitive   = true
  description = "Distinct high-entropy Tunnel 2 IKEv2 PSK injected from AWS Secrets Manager / KMS"
  validation {
    condition     = length(var.tunnel2_preshared_key) >= 32 && length(var.tunnel2_preshared_key) <= 64 && !startswith(var.tunnel2_preshared_key, "0") && can(regex("^[A-Za-z0-9_.]+$", var.tunnel2_preshared_key))
    error_message = "Tunnel 2 PSK must be 32-64 chars matching AWS VPN charset [A-Za-z0-9_.] and must not start with 0."
  }
}

resource "aws_vpn_connection" "socrate_planb_ikev2_p384" {
  vpn_gateway_id      = var.vpn_gateway_id
  customer_gateway_id = var.customer_gateway_id
  type                = "ipsec.1"
  static_routes_only  = false

  # Tunnel 1: Strict IKEv2 + ECP-384/521 (DH 20/21) + AES-256-GCM-16 + SHA2-384/512
  tunnel1_preshared_key                = var.tunnel1_preshared_key
  tunnel1_ike_versions                 = ["ikev2"]
  tunnel1_phase1_dh_group_numbers      = [20, 21]
  tunnel1_phase2_dh_group_numbers      = [20, 21]
  tunnel1_phase1_encryption_algorithms = ["AES256-GCM-16"]
  tunnel1_phase2_encryption_algorithms = ["AES256-GCM-16"]
  tunnel1_phase1_integrity_algorithms  = ["SHA2-384", "SHA2-512"]
  tunnel1_phase2_integrity_algorithms  = ["SHA2-384", "SHA2-512"]
  tunnel1_phase1_lifetime_seconds      = 14400
  tunnel1_phase2_lifetime_seconds      = 3600
  tunnel1_rekey_margin_time_seconds    = 540
  tunnel1_dpd_timeout_action           = "restart"
  tunnel1_startup_action               = "start"

  # Tunnel 2: Symmetric HA hardening (zero IKEv1/Group 2/CBC fallback on secondary tunnel)
  tunnel2_preshared_key                = var.tunnel2_preshared_key
  tunnel2_ike_versions                 = ["ikev2"]
  tunnel2_phase1_dh_group_numbers      = [20, 21]
  tunnel2_phase2_dh_group_numbers      = [20, 21]
  tunnel2_phase1_encryption_algorithms = ["AES256-GCM-16"]
  tunnel2_phase2_encryption_algorithms = ["AES256-GCM-16"]
  tunnel2_phase1_integrity_algorithms  = ["SHA2-384", "SHA2-512"]
  tunnel2_phase2_integrity_algorithms  = ["SHA2-384", "SHA2-512"]
  tunnel2_phase1_lifetime_seconds      = 14400
  tunnel2_phase2_lifetime_seconds      = 3600
  tunnel2_rekey_margin_time_seconds    = 540
  tunnel2_dpd_timeout_action           = "restart"
  tunnel2_startup_action               = "start"

  lifecycle {
    precondition {
      condition     = var.tunnel1_preshared_key != var.tunnel2_preshared_key
      error_message = "Tunnel 1 and Tunnel 2 PSKs must be cryptographically distinct."
    }
  }
}
