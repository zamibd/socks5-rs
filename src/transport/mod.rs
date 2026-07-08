//! Optional alternate proxy transports layered on the same relay and ACL stack.
//!
//! * HTTP `CONNECT` — RFC 7231 tunnel semantics (no SOCKS5 framing).
//! * WebSocket — binary frames carry a SOCKS5 byte stream after upgrade.
//! * QUIC — experimental listener when built with `transport-quic`.
//! * Transparent proxy (TPROXY) — Linux stub; see `docs/TRANSPORTS.md`.

mod http_connect;
mod stubs;

#[cfg(feature = "transport-ws")]
mod websocket;

use std::sync::Arc;

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::error::Result;
use crate::server::context::ServerContext;

/// Spawn optional transport listeners. Returns worker handles to await on shutdown.
pub async fn spawn_all(
    ctx: Arc<ServerContext>,
    shutdown: watch::Receiver<bool>,
) -> Result<Vec<JoinHandle<()>>> {
    let cfg = ctx.config.load();
    stubs::log_experimental_backends(&cfg);

    let mut handles = Vec::new();

    if let Some(addr) = cfg.transport.http_connect_listen {
        let h = http_connect::spawn(ctx.clone(), addr, shutdown.clone());
        handles.push(h);
    }

    #[cfg(feature = "transport-ws")]
    if let Some(addr) = cfg.transport.websocket_listen {
        let h = websocket::spawn(ctx.clone(), addr, shutdown.clone());
        handles.push(h);
    }
    #[cfg(not(feature = "transport-ws"))]
    if cfg.transport.websocket_listen.is_some() {
        tracing::warn!(
            "transport.websocket_listen is set but the binary was built without \
             the `transport-ws` feature; WebSocket listener disabled"
        );
    }

    #[cfg(feature = "transport-quic")]
    if let Some(addr) = cfg.transport.quic_listen {
        let h = stubs::spawn_quic_listener(ctx.clone(), addr, shutdown.clone()).await?;
        handles.push(h);
    }
    #[cfg(not(feature = "transport-quic"))]
    if cfg.transport.quic_listen.is_some() {
        tracing::warn!(
            "transport.quic_listen is set but the binary was built without \
             the `transport-quic` feature; QUIC listener disabled"
        );
    }

    #[cfg(feature = "transport-tproxy")]
    if cfg.transport.transparent_proxy {
        stubs::spawn_tproxy(ctx.clone(), shutdown.clone())?;
    }
    #[cfg(not(feature = "transport-tproxy"))]
    if cfg.transport.transparent_proxy {
        tracing::warn!(
            "transport.transparent_proxy is enabled but the binary was built without \
             the `transport-tproxy` feature; see docs/TRANSPORTS.md"
        );
    }

    Ok(handles)
}
