//! Happy Eyeballs (RFC 8305) helpers: address interleaving and connection racing.
//!
//! The core idea is to attempt connections to multiple candidate addresses with
//! a small stagger, preferring the address family that responds first, so that a
//! broken or slow IPv6 path does not delay the connection.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::net::TcpStream;

use crate::config::ServerConfig;
use crate::error::{Error, Result};
use crate::net::socket::connect_timeout;

/// Interleave IPv6 and IPv4 addresses (v6 first) per RFC 8305 §4 so the racing
/// dialer alternates families.
pub fn interleave(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    let (v6, v4): (Vec<_>, Vec<_>) = ips.into_iter().partition(|ip| ip.is_ipv6());
    let mut out = Vec::with_capacity(v6.len() + v4.len());
    let mut v6 = v6.into_iter();
    let mut v4 = v4.into_iter();
    loop {
        match (v6.next(), v4.next()) {
            (Some(a), Some(b)) => {
                out.push(a);
                out.push(b);
            }
            (Some(a), None) => out.push(a),
            (None, Some(b)) => out.push(b),
            (None, None) => break,
        }
    }
    out
}

/// Race connections to the candidate addresses, staggering each attempt by
/// `delay`. Returns the first stream that connects, along with the address used.
pub async fn connect_race(
    addrs: &[SocketAddr],
    delay: Duration,
    per_attempt_timeout: Duration,
    cfg: &ServerConfig,
) -> Result<(TcpStream, SocketAddr)> {
    if addrs.is_empty() {
        return Err(Error::Dns("no candidate addresses to connect".into()));
    }

    let mut futures = futures::stream::FuturesUnordered::new();
    let mut iter = addrs.iter().copied();
    let mut last_err: Option<Error> = None;

    // Seed the first attempt immediately.
    if let Some(first) = iter.next() {
        futures.push(attempt(first, per_attempt_timeout, cfg));
    }

    let mut stagger = tokio::time::interval(delay.max(Duration::from_millis(1)));
    stagger.tick().await; // consume the immediate first tick

    use futures::StreamExt;
    loop {
        tokio::select! {
            // Time to launch the next staggered attempt.
            _ = stagger.tick(), if !addrs.is_empty() => {
                if let Some(next) = iter.next() {
                    futures.push(attempt(next, per_attempt_timeout, cfg));
                }
            }
            // An in-flight attempt completed.
            Some(result) = futures.next() => {
                match result {
                    Ok((stream, addr)) => return Ok((stream, addr)),
                    Err(e) => {
                        last_err = Some(e);
                        // If all candidates have been launched and all have now
                        // failed, give up.
                        if futures.is_empty() && iter.len() == 0 {
                            break;
                        }
                    }
                }
            }
            else => break,
        }
    }

    Err(last_err.unwrap_or_else(|| Error::Dns("all connection attempts failed".into())))
}

async fn attempt(
    addr: SocketAddr,
    timeout: Duration,
    cfg: &ServerConfig,
) -> Result<(TcpStream, SocketAddr)> {
    let stream = connect_timeout(addr, timeout, cfg).await?;
    Ok((stream, addr))
}
