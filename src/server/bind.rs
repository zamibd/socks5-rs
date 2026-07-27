//! BIND command handling (RFC 1928 §4).
//!
//! BIND is used by protocols such as active-mode FTP where the server must
//! accept an inbound connection from the remote peer. The proxy binds a
//! listening socket, sends a first reply advertising the bound address, waits
//! for exactly one inbound connection, sends a second reply with the peer's
//! address, then relays.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;

use crate::config::Config;
use crate::error::{Error, Result};
use crate::net::relay_bidirectional;
use crate::protocol::{Address, Reply, ReplyCode};
use crate::server::context::ServerContext;
use crate::server::session::SessionKind;
use crate::users::Principal;

/// Handle a BIND request. `bind_ip` is the local IP to bind the listener on.
pub async fn handle_bind<S>(
    ctx: &Arc<ServerContext>,
    cfg: &Config,
    client: &mut S,
    client_addr: SocketAddr,
    bind_ip: IpAddr,
    principal: &Principal,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    ctx.metrics.requests.with_label_values(&["bind"]).inc();

    let listener = match TcpListener::bind(SocketAddr::new(bind_ip, 0)).await {
        Ok(l) => l,
        Err(e) => {
            Reply::error(ReplyCode::GeneralFailure)
                .write_to(client)
                .await?;
            return Err(Error::other(format!("bind listener: {e}")));
        }
    };
    let bound = listener
        .local_addr()
        .map_err(|e| Error::other(format!("bind local_addr: {e}")))?;

    // First reply: advertise the bound address to the client.
    Reply::success(Address::Socket(bound))
        .write_to(client)
        .await?;

    // Await exactly one inbound connection, bounded by the connect timeout.
    let accept = tokio::time::timeout(cfg.server.connect_timeout, listener.accept()).await;
    let (upstream, peer) = match accept {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            Reply::error(ReplyCode::GeneralFailure)
                .write_to(client)
                .await?;
            return Err(Error::other(format!("bind accept: {e}")));
        }
        Err(_) => {
            Reply::error(ReplyCode::TtlExpired).write_to(client).await?;
            return Err(Error::Timeout("bind accept timed out".into()));
        }
    };

    crate::net::tune_stream(&upstream, &cfg.server)?;

    // Second reply: advertise the connecting peer's address.
    Reply::success(Address::Socket(peer))
        .write_to(client)
        .await?;

    let handle = ctx.sessions.register(
        SessionKind::Bind,
        principal.username.clone(),
        principal.uuid,
        client_addr,
        format!("bind:{peer}"),
    );
    ctx.metrics.tcp_sessions.inc();

    let stats = relay_bidirectional(
        &mut *client,
        upstream,
        ctx.buffers.clone(),
        cfg.server.idle_timeout,
        !cfg.server.connection_reuse,
    )
    .await?;

    handle.update_bytes(stats.uploaded, stats.downloaded);
    ctx.metrics.bytes_uploaded.inc_by(stats.uploaded);
    ctx.metrics.bytes_downloaded.inc_by(stats.downloaded);
    ctx.users
        .record_usage(principal.uuid, stats.uploaded, stats.downloaded)
        .await;
    ctx.metrics.tcp_sessions.dec();
    Ok(())
}
