// Plan B [P0.1 / Wave B1.2] — Rust `rustls` 0.23+ (`aws-lc-rs`) TLS 1.3 + X25519MLKEM768 + P-384 Server Builder
// Cargo.toml prerequisite:
//   rustls = { version = "0.23", default-features = false, features = ["aws_lc_rs", "std"] }
//   rustls-pemfile = "2"
// Enforces TLS 1.3 ONLY, restricts cipher suites strictly to TLS13_AES_256_GCM_SHA384, restricts key-exchange
// groups strictly to [X25519MLKEM768, SECP384R1], disables TLS session storage & TLS 1.3 tickets, and enforces WebPKI mTLS.

use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::{RootCertStore, ServerConfig};

/// Build a fail-closed `aws-lc-rs` CryptoProvider restricted to AES-256-GCM-SHA384 + X25519MLKEM768 / SECP384R1.
pub fn hardened_pq_p384_provider() -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.cipher_suites = vec![cipher_suite::TLS13_AES_256_GCM_SHA384];
    provider.kx_groups = vec![kx_group::X25519MLKEM768, kx_group::SECP384R1];
    provider
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, Box<dyn std::error::Error>> {
    let mut reader = BufReader::new(File::open(path)?);
    let certs = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(format!("no PEM certificates found in {}", path.display()).into());
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, Box<dyn std::error::Error>> {
    let mut reader = BufReader::new(File::open(path)?);
    let key = rustls_pemfile::private_key(&mut reader)?
        .ok_or_else(|| format!("no PEM private key found in {}", path.display()))?;
    Ok(key)
}

/// Build a TLS 1.3-only `rustls::ServerConfig` with mandatory P-384 client-certificate verification (mTLS).
pub fn build_hardened_server_config(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: &Path,
) -> Result<Arc<ServerConfig>, Box<dyn std::error::Error>> {
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;

    let mut roots = RootCertStore::empty();
    for ca in load_certs(client_ca_path)? {
        roots.add(ca)?;
    }
    let client_verifier = WebPkiClientVerifier::builder(Arc::new(roots)).build()?;

    let mut cfg = ServerConfig::builder_with_provider(Arc::new(hardened_pq_p384_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(certs, key)?;
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}
