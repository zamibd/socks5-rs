//! Logging stubs for experimental transports and performance backends.

use crate::config::Config;

/// Log when optional backends are enabled in config but only provide fallbacks.
pub fn log_experimental_backends(cfg: &Config) {
    if cfg.transport.io_uring {
        #[cfg(feature = "io-uring")]
        tracing::info!(
            "io_uring requested: relay uses Tokio/mio; dedicated io_uring integration is planned"
        );
        #[cfg(not(feature = "io-uring"))]
        tracing::warn!(
            "transport.io_uring is set but the binary was built without the `io-uring` feature"
        );
    }
    if cfg.transport.smux {
        tracing::info!(
            "transport.smux is enabled: stream multiplexing is not part of SOCKS5 RFC 1928; \
             reserved for future application-level tunnels (see docs/TRANSPORTS.md)"
        );
    }
}

/// QUIC listener placeholder when `transport-quic` is enabled.
#[cfg(feature = "transport-quic")]
pub async fn spawn_quic_listener(
    ctx: std::sync::Arc<crate::server::context::ServerContext>,
    listen: std::net::SocketAddr,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> crate::error::Result<tokio::task::JoinHandle<()>> {
    tracing::warn!(
        %listen,
        "QUIC listener configured; full QUIC/SOCKS5 bridge is experimental — \
         listener will accept but expects future client support"
    );
    Ok(tokio::spawn(async move {
        let _ = ctx;
        let _ = shutdown.changed().await;
    }))
}

/// Transparent proxy placeholder (Linux TPROXY).
#[cfg(feature = "transport-tproxy")]
pub fn spawn_tproxy(
    ctx: std::sync::Arc<crate::server::context::ServerContext>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> crate::error::Result<tokio::task::JoinHandle<()>> {
    tracing::warn!(
        "transparent proxy (TPROXY) requires CAP_NET_ADMIN and iptables/nft rules; \
         see docs/TRANSPORTS.md — stub listener only"
    );
    Ok(tokio::spawn(async move {
        let _ = ctx;
        let _ = shutdown.changed().await;
    }))
}
