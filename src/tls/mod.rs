//! TLS support: build a `rustls` server configuration for wrapping the SOCKS5
//! listener, optionally requiring and verifying client certificates (mTLS).

#![cfg(feature = "tls")]

use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig as RustlsServerConfig};
use tokio_rustls::TlsAcceptor;

use crate::config::TlsConfig;
use crate::error::{Error, Result};

fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path).map_err(|e| Error::Tls(format!("open cert {path}: {e}")))?;
    let mut reader = BufReader::new(file);
    let certs: std::result::Result<Vec<_>, _> = rustls_pemfile::certs(&mut reader).collect();
    let certs = certs.map_err(|e| Error::Tls(format!("parse certs {path}: {e}")))?;
    if certs.is_empty() {
        return Err(Error::Tls(format!("no certificates found in {path}")));
    }
    Ok(certs)
}

fn load_key(path: &str) -> Result<PrivateKeyDer<'static>> {
    let file = File::open(path).map_err(|e| Error::Tls(format!("open key {path}: {e}")))?;
    let mut reader = BufReader::new(file);
    let key = rustls_pemfile::private_key(&mut reader)
        .map_err(|e| Error::Tls(format!("parse key {path}: {e}")))?
        .ok_or_else(|| Error::Tls(format!("no private key found in {path}")))?;
    Ok(key)
}

/// Build a [`TlsAcceptor`] from the TLS configuration.
pub fn build_acceptor(cfg: &TlsConfig) -> Result<TlsAcceptor> {
    let cert_path = cfg
        .cert
        .as_ref()
        .ok_or_else(|| Error::Tls("tls.cert is required".into()))?;
    let key_path = cfg
        .key
        .as_ref()
        .ok_or_else(|| Error::Tls("tls.key is required".into()))?;

    let certs = load_certs(cert_path)?;
    let key = load_key(key_path)?;

    // `ring` is the only provider compiled in (see Cargo.toml); pass it
    // explicitly rather than relying on the deprecated process-default lookup.
    // rustls deprecates the ring provider only because it lacks post-quantum
    // key exchange; switching to aws-lc-rs would add a C/CMake build dependency.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = RustlsServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Tls(format!("protocol versions: {e}")))?;

    let server_config = if cfg.require_client_cert {
        let ca_path = cfg
            .client_ca
            .as_ref()
            .ok_or_else(|| Error::Tls("tls.client_ca is required for mTLS".into()))?;
        let mut roots = RootCertStore::empty();
        for cert in load_certs(ca_path)? {
            roots
                .add(cert)
                .map_err(|e| Error::Tls(format!("add client CA: {e}")))?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|e| Error::Tls(format!("client verifier: {e}")))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| Error::Tls(format!("server config: {e}")))?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| Error::Tls(format!("server config: {e}")))?
    };

    Ok(TlsAcceptor::from(Arc::new(server_config)))
}
