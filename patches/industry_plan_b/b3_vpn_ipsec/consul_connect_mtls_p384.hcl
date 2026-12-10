# Plan B [P1.4 / Wave B3.4] — HashiCorp Consul Connect Service Mesh TLS 1.3 + P-384 mTLS
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956 Action 2 TLS 1.3, Action 3 P-384 CA, Zero-Trust mTLS).
# Enforces TLSv1_3 minimum, strict incoming/outgoing/hostname verification, gossip encryption, and EC P-384 CA.

datacenter = "prod-dc1"
data_dir   = "/opt/consul/data"

encrypt_verify_incoming = true
encrypt_verify_outgoing = true

tls {
  defaults {
    ca_file         = "/etc/consul.d/pki/consul-ca-p384.pem"
    cert_file       = "/etc/consul.d/pki/server-p384.pem"
    key_file        = "/etc/consul.d/pki/server-p384.key"
    tls_min_version = "TLSv1_3"
    verify_incoming = true
    verify_outgoing = true
  }
  internal_rpc {
    verify_server_hostname = true
  }
}

connect {
  enabled     = true
  ca_provider = "consul"
  ca_config {
    private_key_type      = "ec"
    private_key_bits      = 384
    leaf_cert_ttl         = "72h"
    intermediate_cert_ttl = "8760h"
  }
}
