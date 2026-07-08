//! Socket option helpers: `SO_REUSEPORT`, `SO_REUSEADDR`, TCP keepalive, and
//! `TCP_NODELAY`, plus a helper to build listeners suitable for multi-worker,
//! kernel-load-balanced accept loops on Linux.

use std::net::SocketAddr;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

use crate::config::ServerConfig;
use crate::error::{Error, Result};

/// Apply the server's configured TCP options to an accepted or upstream stream.
pub fn tune_stream(stream: &TcpStream, cfg: &ServerConfig) -> Result<()> {
    if cfg.tcp_nodelay {
        stream.set_nodelay(true)?;
    }
    if cfg.tcp_keepalive {
        let sock = socket2::SockRef::from(stream);
        let ka = TcpKeepalive::new().with_time(cfg.tcp_keepalive_time);
        sock.set_tcp_keepalive(&ka)?;
    }
    Ok(())
}

/// Build a listener bound to `addr`, optionally enabling `SO_REUSEPORT` so many
/// workers can share the same port and let the kernel balance accepts.
pub fn build_listener(addr: SocketAddr, cfg: &ServerConfig) -> Result<TcpListener> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;

    // SO_REUSEPORT is Linux/BSD; guard so builds elsewhere still work.
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    if cfg.reuse_port {
        socket.set_reuse_port(true)?;
    }

    socket.set_nonblocking(true)?;
    socket
        .bind(&addr.into())
        .map_err(|e| Error::Other(format!("bind {addr} failed: {e}")))?;
    socket.listen(1024)?;

    let std_listener: std::net::TcpListener = socket.into();
    let listener = TcpListener::from_std(std_listener)?;
    Ok(listener)
}

/// Create an outbound TCP connection to `addr` honoring keepalive/nodelay, with
/// the given connect timeout.
pub async fn connect_timeout(
    addr: SocketAddr,
    timeout: Duration,
    cfg: &ServerConfig,
) -> Result<TcpStream> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if cfg.tcp_nodelay {
        socket.set_nodelay(true)?;
    }

    #[cfg(target_os = "linux")]
    if cfg.tcp_fastopen {
        super::linux_tcp::enable_fastopen_connect(&socket);
    }

    let fut = socket.connect(addr);
    let stream = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| Error::Timeout(format!("connect to {addr} timed out")))??;
    tune_stream(&stream, cfg)?;
    Ok(stream)
}
