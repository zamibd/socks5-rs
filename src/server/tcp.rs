//! CONNECT command handling: resolve the target, enforce destination ACLs,
//! establish the upstream connection (with Happy Eyeballs racing), then relay.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::config::Config;
use crate::dns::happy_eyeballs;
use crate::error::{Error, Result};
use crate::net::{relay_bidirectional, socket::connect_timeout};
use crate::protocol::{Address, Reply};
use crate::security::AclDecision;
use crate::server::context::ServerContext;
use crate::server::session::{SessionHandle, SessionKind};
use crate::users::Principal;

/// Handle a CONNECT request on an already-authenticated client stream.
pub async fn handle_connect<S>(
    ctx: &Arc<ServerContext>,
    cfg: &Config,
    client: &mut S,
    client_addr: SocketAddr,
    target: Address,
    principal: &Principal,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    ctx.metrics.requests.with_label_values(&["connect"]).inc();

    // Establish the upstream connection.
    let (upstream, bound) = match connect_target(ctx, cfg, &target).await {
        Ok(pair) => pair,
        Err(e) => {
            let code = e.to_reply_code();
            Reply::error(code).write_to(client).await?;
            ctx.metrics.record_error("connect");
            return Err(e);
        }
    };

    // Report success with the locally-bound address.
    Reply::success(Address::Socket(bound))
        .write_to(client)
        .await?;

    // Register the live session.
    let handle = ctx.sessions.register(
        SessionKind::Tcp,
        principal.username.clone(),
        principal.uuid,
        client_addr,
        target.to_string(),
    );
    ctx.metrics.tcp_sessions.inc();

    let idle = cfg.server.idle_timeout;
    let pool = ctx.buffers.clone();

    let result = relay_with_accounting(
        ctx,
        client,
        upstream,
        pool,
        idle,
        !cfg.server.connection_reuse,
        principal,
        &handle,
    )
    .await;

    ctx.metrics.tcp_sessions.dec();
    result
}

/// Relay and account bytes to metrics, session, and user usage.
#[allow(clippy::too_many_arguments)]
async fn relay_with_accounting<S>(
    ctx: &Arc<ServerContext>,
    client: &mut S,
    upstream: TcpStream,
    pool: crate::net::BufferPool,
    idle: std::time::Duration,
    propagate_close: bool,
    principal: &Principal,
    handle: &SessionHandle,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let stats = relay_bidirectional(&mut *client, upstream, pool, idle, propagate_close).await?;

    handle.update_bytes(stats.uploaded, stats.downloaded);
    ctx.metrics.bytes_uploaded.inc_by(stats.uploaded);
    ctx.metrics.bytes_downloaded.inc_by(stats.downloaded);
    ctx.users
        .record_usage(principal.uuid, stats.uploaded, stats.downloaded)
        .await;

    tracing::info!(
        user = %principal.username,
        uploaded = stats.uploaded,
        downloaded = stats.downloaded,
        "tcp session closed"
    );
    Ok(())
}

/// Resolve + connect to a target, honoring destination ACLs and Happy Eyeballs.
async fn connect_target(
    ctx: &Arc<ServerContext>,
    cfg: &Config,
    target: &Address,
) -> Result<(TcpStream, SocketAddr)> {
    let start = Instant::now();
    let candidates: Vec<SocketAddr> = match target {
        Address::Socket(sa) => vec![*sa],
        Address::Domain(host, port) => {
            let ips = ctx.resolver.resolve(host).await?;
            ctx.metrics
                .dns_latency_seconds
                .set(start.elapsed().as_secs_f64());
            ips.into_iter()
                .map(|ip| SocketAddr::new(ip, *port))
                .collect()
        }
    };

    if candidates.is_empty() {
        return Err(Error::Dns("no addresses resolved".into()));
    }

    // Enforce destination ACL on every candidate; drop denied ones.
    let allowed: Vec<SocketAddr> = candidates
        .into_iter()
        .filter(
            |sa| match ctx.security.acl().check_destination(sa.ip(), sa.port()) {
                AclDecision::Allow => true,
                AclDecision::Deny(reason) => {
                    tracing::warn!(dest = %sa, reason, "destination denied by ACL");
                    false
                }
            },
        )
        .collect();

    if allowed.is_empty() {
        ctx.metrics.acl_denied.inc();
        return Err(Error::AccessDenied(
            "all destination candidates denied".into(),
        ));
    }

    let connect_timeout_dur = cfg.server.connect_timeout;

    if cfg.dns.happy_eyeballs && allowed.len() > 1 {
        let (stream, addr) = happy_eyeballs::connect_race(
            &allowed,
            cfg.dns.happy_eyeballs_delay,
            connect_timeout_dur,
            &cfg.server,
        )
        .await?;
        let bound = stream.local_addr().unwrap_or(addr);
        Ok((stream, bound))
    } else {
        // Sequential fallback: try each candidate in order.
        let mut last_err = None;
        for addr in allowed {
            match connect_timeout(addr, connect_timeout_dur, &cfg.server).await {
                Ok(stream) => {
                    let bound = stream.local_addr().unwrap_or(addr);
                    return Ok((stream, bound));
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| Error::other("connect failed")))
    }
}
