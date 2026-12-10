# Plan B [P1.1 / Wave B3.3] — Google Cloud HA VPN Hardened Dual-Tunnel IKEv2 Policy (Terraform)
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2, CNSA 2.0 interim ECP-384 + AES-256-GCM-16).
# Enforces `ike_version = 2` on both HA VPN interfaces (0 and 1), distinct >=32-char sensitive shared secrets
# (never hardcoded in HCL), and BGP dynamic routing.
# NOTE: GCP Cloud VPN negotiates the strongest mutually offered IKEv2 proposal; configure the peer VPN gateway
# (StrongSwan / Libreswan / AWS / Azure) strictly to `aes256gcm16-prfsha384-ecp384` (+ RFC 8784 PPK where supported).

variable "project_id" {
  type = string
}

variable "region" {
  type    = string
  default = "us-central1"
}

variable "network_self_link" {
  type = string
}

variable "peer_interface_0_ip" {
  type = string
}

variable "peer_interface_1_ip" {
  type = string
}

variable "peer_bgp_asn" {
  type    = number
  default = 65002
}

variable "tunnel0_shared_secret" {
  type      = string
  sensitive = true
  validation {
    condition     = length(var.tunnel0_shared_secret) >= 32
    error_message = "tunnel0_shared_secret must be at least 32 high-entropy characters."
  }
}

variable "tunnel1_shared_secret" {
  type      = string
  sensitive = true
  validation {
    condition     = length(var.tunnel1_shared_secret) >= 32
    error_message = "tunnel1_shared_secret must be at least 32 high-entropy characters."
  }
}

resource "google_compute_ha_vpn_gateway" "p384_ha_gw" {
  name    = "socrate-planb-ha-vpn-gw"
  project = var.project_id
  region  = var.region
  network = var.network_self_link
}

resource "google_compute_external_vpn_gateway" "peer_gw" {
  name            = "socrate-planb-peer-gw"
  project         = var.project_id
  redundancy_type = "TWO_IPS_REDUNDANCY"

  interface {
    id         = 0
    ip_address = var.peer_interface_0_ip
  }

  interface {
    id         = 1
    ip_address = var.peer_interface_1_ip
  }
}

resource "google_compute_router" "ha_vpn_router" {
  name    = "socrate-planb-vpn-router"
  project = var.project_id
  region  = var.region
  network = var.network_self_link

  bgp {
    asn = 65001
  }
}

resource "google_compute_vpn_tunnel" "tunnel_0" {
  name                            = "socrate-planb-ha-tunnel-0"
  project                         = var.project_id
  region                          = var.region
  vpn_gateway                     = google_compute_ha_vpn_gateway.p384_ha_gw.id
  peer_external_gateway           = google_compute_external_vpn_gateway.peer_gw.id
  peer_external_gateway_interface = 0
  vpn_gateway_interface           = 0
  router                          = google_compute_router.ha_vpn_router.id
  ike_version                     = 2
  shared_secret                   = var.tunnel0_shared_secret

  lifecycle {
    precondition {
      condition     = var.tunnel0_shared_secret != var.tunnel1_shared_secret
      error_message = "Tunnel 0 and Tunnel 1 shared secrets must be cryptographically distinct."
    }
  }
}

resource "google_compute_vpn_tunnel" "tunnel_1" {
  name                            = "socrate-planb-ha-tunnel-1"
  project                         = var.project_id
  region                          = var.region
  vpn_gateway                     = google_compute_ha_vpn_gateway.p384_ha_gw.id
  peer_external_gateway           = google_compute_external_vpn_gateway.peer_gw.id
  peer_external_gateway_interface = 1
  vpn_gateway_interface           = 1
  router                          = google_compute_router.ha_vpn_router.id
  ike_version                     = 2
  shared_secret                   = var.tunnel1_shared_secret
}

resource "google_compute_router_interface" "if_tunnel_0" {
  name       = "if-socrate-ha-tunnel-0"
  project    = var.project_id
  region     = var.region
  router     = google_compute_router.ha_vpn_router.name
  ip_range   = "169.254.1.1/30"
  vpn_tunnel = google_compute_vpn_tunnel.tunnel_0.name
}

resource "google_compute_router_peer" "peer_tunnel_0" {
  name                      = "peer-socrate-ha-tunnel-0"
  project                   = var.project_id
  region                    = var.region
  router                    = google_compute_router.ha_vpn_router.name
  peer_ip_address           = "169.254.1.2"
  peer_asn                  = var.peer_bgp_asn
  advertised_route_priority = 100
  interface                 = google_compute_router_interface.if_tunnel_0.name
}

resource "google_compute_router_interface" "if_tunnel_1" {
  name       = "if-socrate-ha-tunnel-1"
  project    = var.project_id
  region     = var.region
  router     = google_compute_router.ha_vpn_router.name
  ip_range   = "169.254.2.1/30"
  vpn_tunnel = google_compute_vpn_tunnel.tunnel_1.name
}

resource "google_compute_router_peer" "peer_tunnel_1" {
  name                      = "peer-socrate-ha-tunnel-1"
  project                   = var.project_id
  region                    = var.region
  router                    = google_compute_router.ha_vpn_router.name
  peer_ip_address           = "169.254.2.2"
  peer_asn                  = var.peer_bgp_asn
  advertised_route_priority = 100
  interface                 = google_compute_router_interface.if_tunnel_1.name
}
