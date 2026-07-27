//! UDP ASSOCIATE handling (RFC 1928 §7).
//!
//! On associate we bind a relay UDP socket and report it to the client over the
//! TCP control channel. Datagrams from the client carry a SOCKS UDP header
//! (destination address + payload); we strip it, resolve the target, and forward
//! via a single outbound socket. Responses are wrapped with the source address
//! and returned to the client. A single outbound socket per association yields
//! full-cone NAT behavior. The association lives as long as the TCP control
//! connection stays open (or until the idle timeout).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::UdpSocket;

use crate::config::Config;
use crate::error::{Error, Result};
use crate::protocol::{Address, Reply, ReplyCode, UdpPacket};
use crate::security::AclDecision;
use crate::server::context::ServerContext;
use crate::server::session::SessionKind;
use crate::users::Principal;

/// Handle a UDP ASSOCIATE request. `relay_bind_ip` is the local IP the relay
/// socket should bind to (derived from the control connection's local address).
pub async fn handle_udp_associate<S>(
    ctx: &Arc<ServerContext>,
    cfg: &Config,
    control: &mut S,
    client_addr: SocketAddr,
    relay_bind_ip: IpAddr,
    principal: &Principal,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    if !cfg.udp.enabled {
        Reply::error(ReplyCode::CommandNotSupported)
            .write_to(control)
            .await?;
        return Err(Error::other("udp associate disabled"));
    }
    ctx.metrics
        .requests
        .with_label_values(&["udp_associate"])
        .inc();

    // Bind the relay socket. When a fixed port range is configured (for Docker
    // port publishing) pick the first free port in it; otherwise use ephemeral.
    let relay = bind_relay_socket(cfg, relay_bind_ip).await?;
    let relay_local = relay
        .local_addr()
        .map_err(|e| Error::other(format!("udp relay local_addr: {e}")))?;

    // Outbound sockets used to reach targets (full-cone: one per association per
    // address family). Both families are bound because a target's DNS records may
    // resolve to either, and a datagram cannot be sent to an IPv6 peer from an
    // IPv4 socket. They bind the wildcard address rather than the control
    // connection's local IP so the kernel picks the source interface from the
    // route to each destination; pinning it breaks multi-homed/policy-routed
    // hosts and makes egress impossible when the control connection is loopback.
    let outbound = Outbound::bind().await?;

    // Address advertised to the client. Behind NAT/Docker the relay's bind IP is
    // an unreachable container-internal address, so prefer the configured public
    // IP (`udp.advertised_ip`) when set. The port is always the real bound port.
    let advertised = SocketAddr::new(
        cfg.udp.advertised_ip.unwrap_or(relay_bind_ip),
        relay_local.port(),
    );

    // Tell the client where to send its datagrams.
    Reply::success(Address::Socket(advertised))
        .write_to(control)
        .await?;

    let handle = ctx.sessions.register(
        SessionKind::Udp,
        principal.username.clone(),
        principal.uuid,
        client_addr,
        format!("udp:{relay_local}"),
    );
    ctx.metrics.udp_sessions.inc();

    let result = run_relay(
        ctx,
        cfg,
        control,
        client_addr,
        relay,
        outbound,
        principal,
        &handle,
    )
    .await;

    ctx.metrics.udp_sessions.dec();
    result
}

#[allow(clippy::too_many_arguments)]
async fn run_relay<S>(
    ctx: &Arc<ServerContext>,
    cfg: &Config,
    control: &mut S,
    client_tcp_addr: SocketAddr,
    relay: UdpSocket,
    outbound: Outbound,
    principal: &Principal,
    handle: &crate::server::session::SessionHandle,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let max = cfg.udp.max_packet_size;
    let mut cbuf = vec![0u8; max];
    let mut obuf4 = vec![0u8; max];
    let mut obuf6 = vec![0u8; max];
    // Small buffer to detect control-channel closure.
    let mut ctrl_buf = [0u8; 1];

    // The client's UDP source address, learned from its first datagram. We only
    // accept datagrams from the same IP the control connection came from.
    let mut client_udp_addr: Option<SocketAddr> = None;
    let session_timeout = cfg.udp.session_timeout;

    let mut uploaded: u64 = 0;
    let mut downloaded: u64 = 0;

    loop {
        tokio::select! {
            // Datagram from the client -> forward to target.
            r = relay.recv_from(&mut cbuf) => {
                let (n, src) = r.map_err(|e| Error::other(format!("relay recv: {e}")))?;
                if src.ip() != client_tcp_addr.ip() {
                    // Ignore spoofed datagrams from other hosts.
                    continue;
                }
                client_udp_addr = Some(src);

                let packet = match UdpPacket::parse(&cbuf[..n]) {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                if packet.is_fragment() {
                    // We do not reassemble fragments; drop per common practice.
                    continue;
                }

                // Resolve + ACL-check the target.
                let target_addr = match resolve_udp_target(ctx, &packet.address, &outbound).await {
                    Ok(a) => a,
                    Err(e) => {
                        tracing::debug!(target = %packet.address, error = %e, "udp target unresolved");
                        continue;
                    }
                };
                if let AclDecision::Deny(reason) =
                    ctx.security.acl().check_destination(target_addr.ip(), target_addr.port())
                {
                    tracing::warn!(dest = %target_addr, reason, "udp destination denied");
                    continue;
                }

                match outbound.send_to(&packet.data, target_addr).await {
                    Ok(sent) => uploaded += sent as u64,
                    Err(e) => tracing::warn!(dest = %target_addr, error = %e, "udp forward failed"),
                }
            }

            // Response from an IPv4 target -> wrap and return to the client.
            r = Outbound::recv(outbound.v4.as_ref(), &mut obuf4) => {
                let (n, from) = r.map_err(|e| Error::other(format!("outbound recv: {e}")))?;
                if let Some(dst) = client_udp_addr {
                    let wrapped = UdpPacket::encode(&Address::Socket(from), &obuf4[..n]);
                    if let Ok(sent) = relay.send_to(&wrapped, dst).await {
                        downloaded += sent as u64;
                    }
                }
            }

            // Response from an IPv6 target -> wrap and return to the client.
            r = Outbound::recv(outbound.v6.as_ref(), &mut obuf6) => {
                let (n, from) = r.map_err(|e| Error::other(format!("outbound recv: {e}")))?;
                if let Some(dst) = client_udp_addr {
                    let wrapped = UdpPacket::encode(&Address::Socket(from), &obuf6[..n]);
                    if let Ok(sent) = relay.send_to(&wrapped, dst).await {
                        downloaded += sent as u64;
                    }
                }
            }

            // The TCP control connection closing terminates the association.
            r = control.read(&mut ctrl_buf) => {
                match r {
                    Ok(0) | Err(_) => break,
                    Ok(_) => { /* unexpected control data; ignore */ }
                }
            }

            // Idle timeout.
            _ = tokio::time::sleep(session_timeout) => {
                tracing::debug!("udp association idle timeout");
                break;
            }
        }

        handle.update_bytes(uploaded, downloaded);
    }

    ctx.metrics.bytes_uploaded.inc_by(uploaded);
    ctx.metrics.bytes_downloaded.inc_by(downloaded);
    ctx.users
        .record_usage(principal.uuid, uploaded, downloaded)
        .await;
    tracing::info!(user = %principal.username, uploaded, downloaded, "udp session closed");

    // Silence unused warning when session_timeout is zero-length in tests.
    let _ = Duration::from_secs(0);
    Ok(())
}

/// Bind the relay UDP socket, honoring an optional fixed port range.
///
/// A fixed range lets the relay ports be published in a Docker bridge network
/// (`-p MIN-MAX:MIN-MAX/udp`). With `relay_port_min == 0` an ephemeral port is
/// used (the OS assigns one), which only works with host networking.
async fn bind_relay_socket(cfg: &Config, ip: IpAddr) -> Result<UdpSocket> {
    let min = cfg.udp.relay_port_min;
    if min == 0 {
        return UdpSocket::bind(SocketAddr::new(ip, 0))
            .await
            .map_err(|e| Error::other(format!("udp relay bind: {e}")));
    }
    let max = cfg.udp.relay_port_max.max(min);
    for port in min..=max {
        if let Ok(sock) = UdpSocket::bind(SocketAddr::new(ip, port)).await {
            return Ok(sock);
        }
    }
    Err(Error::other(format!(
        "udp relay bind: no free port in range {min}-{max}"
    )))
}

/// The egress sockets for one association, one per address family.
///
/// A UDP socket can only send to peers of its own family, so an association that
/// forwards to a dual-stack target needs both. Either may be absent on hosts that
/// lack the family entirely; at least one is required.
struct Outbound {
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
}

impl Outbound {
    async fn bind() -> Result<Outbound> {
        let v4 = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
            .await
            .ok();
        let v6 = UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
            .await
            .ok();
        if v4.is_none() && v6.is_none() {
            return Err(Error::other(
                "udp outbound bind: no address family available",
            ));
        }
        Ok(Outbound { v4, v6 })
    }

    fn socket_for(&self, target: &SocketAddr) -> Option<&UdpSocket> {
        if target.is_ipv4() {
            self.v4.as_ref()
        } else {
            self.v6.as_ref()
        }
    }

    async fn send_to(&self, data: &[u8], target: SocketAddr) -> std::io::Result<usize> {
        match self.socket_for(&target) {
            Some(sock) => sock.send_to(data, target).await,
            None => Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "no outbound socket for this address family",
            )),
        }
    }

    /// Receive on an optional socket; never resolves when the family is absent,
    /// so it can sit in a `select!` arm unconditionally.
    async fn recv(
        sock: Option<&UdpSocket>,
        buf: &mut [u8],
    ) -> std::io::Result<(usize, SocketAddr)> {
        match sock {
            Some(s) => s.recv_from(buf).await,
            None => std::future::pending().await,
        }
    }
}

async fn resolve_udp_target(
    ctx: &Arc<ServerContext>,
    addr: &Address,
    outbound: &Outbound,
) -> Result<SocketAddr> {
    match addr {
        Address::Socket(sa) => Ok(*sa),
        Address::Domain(host, port) => {
            let ips = ctx.resolver.resolve(host).await?;
            // Skip families we cannot send from, and prefer IPv4: unlike TCP there
            // is no Happy Eyeballs fallback here, so a AAAA record on a host whose
            // IPv6 path is broken would silently blackhole the media stream.
            let pick = ips
                .iter()
                .find(|ip| ip.is_ipv4() && outbound.v4.is_some())
                .or_else(|| ips.iter().find(|ip| ip.is_ipv6() && outbound.v6.is_some()));
            pick.map(|ip| SocketAddr::new(*ip, *port))
                .ok_or_else(|| Error::Dns(format!("no reachable address for {host}")))
        }
    }
}
