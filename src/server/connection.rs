//! Per-connection handling: apply the handshake timeout, authenticate, parse the
//! request, and dispatch to the appropriate command handler.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::config::Config;
use crate::error::{Error, Result};
use crate::protocol::{Command, Request};
use crate::server::context::ServerContext;
use crate::server::{bind, tcp, udp};

/// Drive a single authenticated SOCKS5 conversation to completion.
///
/// When `server.connection_reuse` is enabled, multiple SOCKS5 requests may be
/// processed on the same TCP connection after authentication (RFC 1928).
///
/// `local_addr` is the address the connection was accepted on; its IP is used
/// for binding UDP relay / BIND sockets so replies are reachable by the client.
pub async fn handle<S>(
    ctx: Arc<ServerContext>,
    cfg: Arc<Config>,
    mut stream: S,
    client_addr: SocketAddr,
    local_addr: SocketAddr,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    // Negotiate auth once per TCP connection.
    let auth = tokio::time::timeout(
        cfg.server.handshake_timeout,
        ctx.authenticator.negotiate(&mut stream, client_addr.ip()),
    )
    .await
    .map_err(|_| Error::Timeout("handshake timed out".into()))??;

    ctx.metrics.auth_successes.inc();
    tracing::info!(
        user = %auth.principal.username,
        client = %client_addr,
        "authenticated"
    );

    let _guard = auth.guard;
    let principal = auth.principal;

    loop {
        let cfg = ctx.config.load();

        let request = match tokio::time::timeout(
            cfg.server.handshake_timeout,
            Request::read_from(&mut stream),
        )
        .await
        {
            Ok(Ok(req)) => req,
            // A client that is done simply closes the connection; that is not an
            // error and must not draw a SOCKS5 error frame in reply.
            Ok(Err(Error::Io(e))) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Ok(());
            }
            Ok(Err(e)) => {
                let _ = send_error_reply(&mut stream, &e).await;
                return Err(e);
            }
            Err(_) => return Err(Error::Timeout("request read timed out".into())),
        };

        tracing::info!(
            user = %principal.username,
            command = ?request.command,
            target = %request.address,
            "request"
        );

        let result = match request.command {
            Command::Connect => {
                tcp::handle_connect(
                    &ctx,
                    &cfg,
                    &mut stream,
                    client_addr,
                    request.address,
                    &principal,
                )
                .await
            }
            Command::UdpAssociate => {
                udp::handle_udp_associate(
                    &ctx,
                    &cfg,
                    &mut stream,
                    client_addr,
                    local_addr.ip(),
                    &principal,
                )
                .await
            }
            Command::Bind => {
                bind::handle_bind(
                    &ctx,
                    &cfg,
                    &mut stream,
                    client_addr,
                    local_addr.ip(),
                    &principal,
                )
                .await
            }
        };

        if let Err(e) = &result {
            tracing::warn!(user = %principal.username, error = %e, "session ended with error");
        }

        if !cfg.server.connection_reuse {
            return result;
        }

        // RFC 1928 allows further requests on the same connection after a relay
        // completes. Stop looping on hard errors or when the client closes.
        #[allow(clippy::question_mark)]
        if result.is_err() {
            return result;
        }
    }
}

/// Send a best-effort error reply to a client when negotiation/dispatch fails
/// before a command handler could reply. Errors here are ignored.
pub async fn send_error_reply<S>(stream: &mut S, err: &Error)
where
    S: AsyncWrite + Unpin,
{
    use crate::protocol::Reply;
    let code = err.to_reply_code();
    let _ = Reply::error(code).write_to(stream).await;
}
