//! HTTP `CONNECT` tunnel (RFC 7231). After a `200 Connection Established` response
//! the connection is a raw TCP relay to the requested authority.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use httparse::Request;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::auth::Authenticated;
use crate::dns::happy_eyeballs;
use crate::error::{Error, Result};
use crate::net::{connect_timeout, relay_bidirectional, tune_stream};
use crate::protocol::Address;
use crate::security::AclDecision;
use crate::server::context::ServerContext;
use crate::server::session::SessionKind;

const MAX_HEADER: usize = 16 * 1024;
const MAX_REQUEST_HEADERS: usize = 32;

const PROXY_AUTH_REQUIRED: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\n\
Proxy-Authenticate: Basic realm=\"socks5-rs\"\r\n\
Content-Length: 0\r\n\
Connection: close\r\n\r\n";

/// Accept HTTP CONNECT requests on `listen` until shutdown.
pub fn spawn(
    ctx: Arc<ServerContext>,
    listen: SocketAddr,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let listener = match TcpListener::bind(listen).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(%listen, error = %e, "http connect listener bind failed");
                return;
            }
        };
        tracing::info!(%listen, "http connect listener started");

        loop {
            tokio::select! {
                accept = listener.accept() => {
                    match accept {
                        Ok((socket, client_addr)) => {
                            let ctx = ctx.clone();
                            tokio::spawn(async move {
                                if let Err(e) = handle_connection(&ctx, socket, client_addr).await {
                                    tracing::debug!(client = %client_addr, error = %e, "http connect session ended");
                                }
                            });
                        }
                        Err(e) => tracing::error!(error = %e, "http connect accept failed"),
                    }
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
        tracing::debug!(%listen, "http connect listener stopped");
    })
}

async fn handle_connection(
    ctx: &Arc<ServerContext>,
    mut client: TcpStream,
    client_addr: SocketAddr,
) -> Result<()> {
    let cfg = ctx.config.load();

    let decision = ctx.security.admit(client_addr.ip());
    if let AclDecision::Deny(reason) = decision {
        tracing::warn!(client = %client_addr, reason, "http connect denied");
        return Err(Error::AccessDenied(reason));
    }

    tune_stream(&client, &cfg.server)?;

    let header = read_headers(&mut client).await?;
    let mut headers = [httparse::EMPTY_HEADER; MAX_REQUEST_HEADERS];
    let mut req = Request::new(&mut headers);
    if req
        .parse(&header)
        .map_err(|e| Error::other(e.to_string()))?
        != httparse::Status::Complete(header.len())
    {
        return Err(Error::other("incomplete http request"));
    }
    if req.method != Some("CONNECT") {
        client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
            .await?;
        return Err(Error::other("only CONNECT is supported"));
    }
    let authority = req
        .path
        .ok_or_else(|| Error::other("CONNECT missing authority"))?;
    let target = parse_authority(authority)?;
    let credentials = basic_credentials(&req);

    // Credentials are checked before the upstream connect so an unauthenticated
    // client can never make the proxy open a socket on its behalf.
    let auth = match authenticate(ctx, credentials, client_addr.ip()).await {
        Ok(auth) => auth,
        Err(e) => {
            client.write_all(PROXY_AUTH_REQUIRED).await?;
            tracing::warn!(client = %client_addr, error = %e, "http connect authentication failed");
            ctx.metrics.record_error("http_connect");
            return Err(e);
        }
    };
    let _guard = auth.guard;
    let principal = auth.principal;

    let (upstream, _) = connect_target(ctx, &cfg, &target).await?;
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;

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
    // An HTTP CONNECT tunnel is never reused for a second CONNECT, so end-of-stream
    // always propagates.
    let result = relay_bidirectional(client, upstream, pool, idle, true).await;
    ctx.metrics.tcp_sessions.dec();

    let stats = result?;
    handle.update_bytes(stats.uploaded, stats.downloaded);
    ctx.metrics.bytes_uploaded.inc_by(stats.uploaded);
    ctx.metrics.bytes_downloaded.inc_by(stats.downloaded);
    // Without this the bandwidth quota, which is checked at authentication time
    // against recorded usage, could be bypassed by tunnelling over this listener.
    ctx.users
        .record_usage(principal.uuid, stats.uploaded, stats.downloaded)
        .await;

    tracing::info!(
        user = %principal.username,
        uploaded = stats.uploaded,
        downloaded = stats.downloaded,
        "http connect session closed"
    );
    Ok(())
}

/// Apply the same credential policy as the SOCKS5 listener, so enabling this
/// transport cannot turn the proxy into an open relay.
async fn authenticate(
    ctx: &Arc<ServerContext>,
    credentials: Option<(String, String)>,
    source: IpAddr,
) -> Result<Authenticated> {
    let auth = &ctx.authenticator;
    match credentials {
        Some((user, pass)) if auth.userpass_enabled() => {
            auth.authenticate_userpass(&user, &pass, source).await
        }
        // Credentials offered but userpass is switched off entirely.
        Some(_) if auth.allows_anonymous() => Ok(auth.anonymous()),
        Some(_) => Err(Error::Auth("username/password auth is disabled".into())),
        None if auth.allows_anonymous() => Ok(auth.anonymous()),
        None => Err(Error::Auth("proxy authentication required".into())),
    }
}

/// Decode `Proxy-Authorization: Basic base64(user:pass)`, if present and well-formed.
fn basic_credentials(req: &Request) -> Option<(String, String)> {
    let raw = req
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("proxy-authorization"))?
        .value;
    let (scheme, payload) = std::str::from_utf8(raw).ok()?.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = BASE64.decode(payload.trim()).ok()?;
    // A password may contain ':', a username may not.
    let (user, pass) = std::str::from_utf8(&decoded).ok()?.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

async fn read_headers(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(Error::other("client closed before headers"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_HEADER {
            return Err(Error::other("http headers too large"));
        }
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(buf);
        }
    }
}

fn parse_authority(authority: &str) -> Result<Address> {
    if let Ok(sa) = authority.parse::<SocketAddr>() {
        return Ok(Address::Socket(sa));
    }
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| Error::other("CONNECT authority must be host:port"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| Error::other("invalid CONNECT port"))?;
    Ok(Address::Domain(host.to_string(), port))
}

async fn connect_target(
    ctx: &Arc<ServerContext>,
    cfg: &crate::config::Config,
    target: &Address,
) -> Result<(TcpStream, SocketAddr)> {
    let candidates: Vec<SocketAddr> = match target {
        Address::Socket(sa) => vec![*sa],
        Address::Domain(host, port) => {
            let ips = ctx.resolver.resolve(host).await?;
            ips.into_iter()
                .map(|ip| SocketAddr::new(ip, *port))
                .collect()
        }
    };
    if candidates.is_empty() {
        return Err(Error::Dns("no addresses resolved".into()));
    }
    let acl = ctx.security.acl();
    let allowed: Vec<SocketAddr> = candidates
        .into_iter()
        .filter(|sa| {
            matches!(
                acl.check_destination(sa.ip(), sa.port()),
                AclDecision::Allow
            )
        })
        .collect();
    if allowed.is_empty() {
        return Err(Error::AccessDenied("destination denied".into()));
    }

    let timeout = cfg.server.connect_timeout;
    if cfg.dns.happy_eyeballs && allowed.len() > 1 {
        let (stream, addr) = happy_eyeballs::connect_race(
            &allowed,
            cfg.dns.happy_eyeballs_delay,
            timeout,
            &cfg.server,
        )
        .await?;
        let bound = stream.local_addr().unwrap_or(addr);
        Ok((stream, bound))
    } else {
        for addr in allowed {
            if let Ok(stream) = connect_timeout(addr, timeout, &cfg.server).await {
                let bound = stream.local_addr().unwrap_or(addr);
                return Ok((stream, bound));
            }
        }
        Err(Error::other("connect failed"))
    }
}
