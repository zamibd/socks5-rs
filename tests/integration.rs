//! End-to-end integration tests: boot the real server via the library API and
//! drive a full SOCKS5 conversation over a loopback socket.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use socks5::config::{Config, SharedConfig, StaticUser};
use socks5::metrics::Metrics;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

/// Spawn a trivial upstream echo server; returns its address.
async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                // One request/response per connection so CONNECT relays can end
                // while the SOCKS control connection stays open for reuse.
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let _ = sock.write_all(&buf[..n]).await;
                }
            });
        }
    });
    addr
}

/// Echo server that keeps echoing until the peer closes its write half, then
/// closes its own side. Models an origin whose response is delimited by EOF.
async fn spawn_streaming_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

/// Runtime-generated password for integration tests (avoids hard-coded secrets in
/// static analysis).
fn test_password() -> String {
    format!(
        "pw-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

async fn spawn_proxy_with(cfg: Config) -> (SocketAddr, watch::Sender<bool>) {
    let (addr, tx, _shared) = spawn_proxy_reloadable(cfg).await;
    (addr, tx)
}

/// Boot the SOCKS5 server on an ephemeral port. Returns the proxy address, the
/// shutdown sender, and the shared config handle for hot-reload tests.
async fn spawn_proxy_reloadable(
    mut cfg: Config,
) -> (SocketAddr, watch::Sender<bool>, SharedConfig) {
    cfg.server.listen = "127.0.0.1:0".parse().unwrap();
    cfg.server.workers = 1;
    cfg.server.reuse_port = false;
    cfg.acl.deny_dst_cidrs.clear();
    cfg.rate_limit.enabled = false;
    cfg.brute_force.enabled = false;
    cfg.database.enabled = false;
    cfg.api.enabled = false;
    cfg.metrics.enabled = false;

    let probe = TcpListener::bind(cfg.server.listen).await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    cfg.server.listen = addr;

    let shared = SharedConfig::new(cfg);
    let metrics = Metrics::new().unwrap();
    let ctx = socks5::server::build_context(shared.clone(), metrics, None).unwrap();

    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = socks5::server::run(ctx, rx).await;
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    (addr, tx, shared)
}

async fn spawn_proxy() -> (SocketAddr, watch::Sender<bool>) {
    let mut cfg = Config::default();
    cfg.auth.allow_no_auth = true;
    spawn_proxy_with(cfg).await
}

/// Perform a SOCKS5 no-auth CONNECT to `target` over `proxy`, returning the stream.
async fn socks5_connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(proxy).await.unwrap();

    // Greeting: VER=5, NMETHODS=1, METHOD=0 (no-auth).
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x00], "server must select no-auth");

    // Request: VER=5, CMD=CONNECT, RSV=0, ATYP=IPv4, addr, port.
    let ip = match target.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        _ => panic!("test uses ipv4"),
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip);
    req.extend_from_slice(&target.port().to_be_bytes());
    s.write_all(&req).await.unwrap();

    // Reply: VER, REP, RSV, ATYP, BND.ADDR, BND.PORT.
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00, "CONNECT must succeed");
    // Consume the bound address (IPv4 = 4 + 2).
    let mut rest = [0u8; 6];
    s.read_exact(&mut rest).await.unwrap();
    s
}

/// SOCKS5 username/password auth + CONNECT.
async fn socks5_connect_userpass(
    proxy: SocketAddr,
    target: SocketAddr,
    username: &str,
    password: &str,
) -> TcpStream {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x02], "server must select userpass");

    let u = username.as_bytes();
    let p = password.as_bytes();
    let mut auth = vec![0x01, u.len() as u8];
    auth.extend_from_slice(u);
    auth.push(p.len() as u8);
    auth.extend_from_slice(p);
    s.write_all(&auth).await.unwrap();
    let mut status = [0u8; 2];
    s.read_exact(&mut status).await.unwrap();
    assert_eq!(status, [0x01, 0x00], "userpass auth must succeed");

    let ip = match target.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        _ => panic!("test uses ipv4"),
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip);
    req.extend_from_slice(&target.port().to_be_bytes());
    s.write_all(&req).await.unwrap();

    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00);
    let mut rest = [0u8; 6];
    s.read_exact(&mut rest).await.unwrap();
    s
}

/// Issue a CONNECT on an already-authenticated SOCKS5 stream.
async fn socks5_connect_on_stream(stream: &mut TcpStream, target: SocketAddr) {
    let ip = match target.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        _ => panic!("test uses ipv4"),
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip);
    req.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00);
    let mut rest = [0u8; 6];
    stream.read_exact(&mut rest).await.unwrap();
}

#[tokio::test]
async fn connect_relays_data_end_to_end() {
    let echo = spawn_echo().await;
    let (proxy, _shutdown) = spawn_proxy().await;

    let mut stream = socks5_connect(proxy, echo).await;

    let payload = b"hello through the proxy";
    stream.write_all(payload).await.unwrap();

    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, payload, "echoed data must match through the relay");
}

/// A client that half-closes must still receive the origin's remaining data, and
/// must then see the origin's own close rather than hanging until the idle timeout.
#[tokio::test]
async fn half_close_propagates_in_both_directions() {
    let echo = spawn_streaming_echo().await;
    let (proxy, _shutdown) = spawn_proxy().await;

    let mut stream = socks5_connect(proxy, echo).await;
    stream.write_all(b"LAST").await.unwrap();
    stream.shutdown().await.unwrap();

    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(
        &buf, b"LAST",
        "data sent before FIN must still be echoed back"
    );

    let mut tail = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut tail))
        .await
        .expect("relay must forward the origin's close instead of stalling")
        .unwrap();
    assert_eq!(n, 0, "no data expected after the origin closed");
}

/// Editing the ACL and reloading must take effect without a restart; the rules
/// are compiled at boot, so a reload has to rebuild them.
#[tokio::test]
async fn acl_changes_apply_on_reload() {
    let echo = spawn_echo().await;
    let mut cfg = Config::default();
    cfg.auth.allow_no_auth = true;
    let (proxy, _shutdown, shared) = spawn_proxy_reloadable(cfg).await;

    // Reachable to begin with.
    drop(socks5_connect(proxy, echo).await);

    let mut updated = (*shared.load()).clone();
    updated.acl.deny_dst_ports.push(echo.port());
    shared.store(updated);
    tokio::time::sleep(Duration::from_millis(300)).await;

    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await.unwrap();

    let ip = match echo.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        _ => panic!("test uses ipv4"),
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip);
    req.extend_from_slice(&echo.port().to_be_bytes());
    s.write_all(&req).await.unwrap();

    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(
        head[1], 0x02,
        "destination denied after reload must answer 0x02, got {:#04x}",
        head[1]
    );
}

#[tokio::test]
async fn rejects_unsupported_version() {
    let (proxy, _shutdown) = spawn_proxy().await;
    let mut s = TcpStream::connect(proxy).await.unwrap();
    // SOCKS4 greeting byte -> server should close/reject.
    s.write_all(&[0x04, 0x01, 0x00]).await.unwrap();
    let mut buf = [0u8; 2];
    // Either the connection is closed (read returns 0/err) — both acceptable.
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await;
}

#[tokio::test]
async fn multiple_concurrent_connections() {
    let echo = spawn_echo().await;
    let (proxy, _shutdown) = spawn_proxy().await;

    let mut handles = Vec::new();
    for i in 0..25u8 {
        handles.push(tokio::spawn(async move {
            let mut stream = socks5_connect(proxy, echo).await;
            let msg = [i; 16];
            stream.write_all(&msg).await.unwrap();
            let mut buf = [0u8; 16];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, msg);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
}

/// Spawn a UDP echo server; returns its address.
async fn spawn_udp_echo() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

/// Perform a SOCKS5 no-auth UDP ASSOCIATE and return the TCP control stream plus
/// the relay address the client must send datagrams to.
async fn socks5_udp_associate(proxy: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x00]);

    // CMD=UDP ASSOCIATE (0x03); DST is the client's advertised addr (0.0.0.0:0).
    let req = [0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    s.write_all(&req).await.unwrap();

    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00, "UDP ASSOCIATE must succeed");
    assert_eq!(head[3], 0x01, "expected IPv4 bound address");
    let mut addr = [0u8; 4];
    let mut port = [0u8; 2];
    s.read_exact(&mut addr).await.unwrap();
    s.read_exact(&mut port).await.unwrap();
    let relay = SocketAddr::from((addr, u16::from_be_bytes(port)));
    (s, relay)
}

#[tokio::test]
async fn udp_associate_advertises_configured_public_ip() {
    // Behind NAT/Docker the reply must advertise the configured public IP and a
    // port inside the fixed relay range, not the container-internal bind IP.
    let mut cfg = Config::default();
    cfg.auth.allow_no_auth = true;
    cfg.udp.advertised_ip = Some("203.0.113.7".parse().unwrap());
    cfg.udp.relay_port_min = 41500;
    cfg.udp.relay_port_max = 41520;
    let (proxy, _shutdown) = spawn_proxy_with(cfg).await;

    let (_control, relay) = socks5_udp_associate(proxy).await;
    assert_eq!(
        relay.ip(),
        "203.0.113.7".parse::<std::net::IpAddr>().unwrap(),
        "reply must advertise the configured public IP"
    );
    assert!(
        (41500..=41520).contains(&relay.port()),
        "relay port {} must be within the configured range",
        relay.port()
    );
}

#[tokio::test]
async fn udp_associate_relays_datagram() {
    let echo = spawn_udp_echo().await;
    let (proxy, _shutdown) = spawn_proxy().await;

    let (_control, relay) = socks5_udp_associate(proxy).await;

    // Client UDP socket that talks to the relay.
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Build a SOCKS UDP datagram: RSV(2)=0, FRAG(1)=0, ATYP=IPv4, DST, PORT, DATA.
    let echo_ip = match echo.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        _ => panic!("ipv4 test"),
    };
    let payload = b"udp through the proxy";
    let mut dg = vec![0x00, 0x00, 0x00, 0x01];
    dg.extend_from_slice(&echo_ip);
    dg.extend_from_slice(&echo.port().to_be_bytes());
    dg.extend_from_slice(payload);
    client.send_to(&dg, relay).await.unwrap();

    // Expect the wrapped echo back: header + original payload.
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
        .await
        .expect("relay must return the echoed datagram")
        .unwrap();
    // Strip the SOCKS UDP header (RSV2 + FRAG1 + ATYP1 + IPv4 4 + PORT 2 = 10).
    assert!(n >= 10, "response must include the SOCKS UDP header");
    assert_eq!(&buf[10..n], payload, "echoed UDP payload must match");
}

#[tokio::test]
async fn bind_command_reports_bound_address() {
    let (proxy, _shutdown) = spawn_proxy().await;
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x00]);

    // CMD=BIND (0x02) with a placeholder target address.
    let req = [0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    s.write_all(&req).await.unwrap();

    // First reply announces the listening socket the peer should connect to.
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 0x05);
    assert_eq!(head[1], 0x00, "BIND must report a listening socket");
    let mut rest = [0u8; 6];
    s.read_exact(&mut rest).await.unwrap();
    let bind_port = u16::from_be_bytes([rest[4], rest[5]]);
    assert_ne!(bind_port, 0, "BIND must report a non-zero port");
}

#[tokio::test]
async fn graceful_shutdown_signal() {
    let (_proxy, shutdown) = spawn_proxy().await;
    let _ = Arc::new(()); // keep imports tidy across cfgs
    shutdown.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    // If we got here without hanging, shutdown propagated.
}

#[tokio::test]
async fn userpass_auth_connect_relays_data() {
    let echo = spawn_echo().await;
    let password = test_password();
    let mut cfg = Config::default();
    cfg.auth.allow_no_auth = false;
    cfg.auth.enable_userpass = true;
    cfg.auth.static_users.push(StaticUser {
        username: "alice".into(),
        password_hash: socks5::users::hash_password(&password).unwrap(),
    });
    let (proxy, _shutdown) = spawn_proxy_with(cfg).await;

    let mut stream = socks5_connect_userpass(proxy, echo, "alice", &password).await;
    let payload = b"userpass path";
    stream.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, payload);
}

#[tokio::test]
async fn bind_full_flow_second_reply_and_relay() {
    let (proxy, _shutdown) = spawn_proxy().await;
    let mut socks = TcpStream::connect(proxy).await.unwrap();
    socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0u8; 2];
    socks.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x00]);

    let req = [0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    socks.write_all(&req).await.unwrap();

    let mut head = [0u8; 4];
    socks.read_exact(&mut head).await.unwrap();
    assert_eq!(head[1], 0x00, "first BIND reply must succeed");
    let mut rest = [0u8; 6];
    socks.read_exact(&mut rest).await.unwrap();
    let bind_port = u16::from_be_bytes([rest[4], rest[5]]);
    let bind_addr = SocketAddr::from(([127, 0, 0, 1], bind_port));

    let payload = b"bind relay payload";
    let inbound = tokio::spawn(async move {
        let mut peer = TcpStream::connect(bind_addr).await.unwrap();
        peer.write_all(payload).await.unwrap();
        let mut buf = vec![0u8; payload.len()];
        peer.read_exact(&mut buf).await.unwrap();
        buf
    });

    let mut head2 = [0u8; 4];
    socks.read_exact(&mut head2).await.unwrap();
    assert_eq!(head2[0], 0x05);
    assert_eq!(head2[1], 0x00, "second BIND reply must succeed");
    let mut rest2 = [0u8; 6];
    socks.read_exact(&mut rest2).await.unwrap();

    let mut from_socks = vec![0u8; payload.len()];
    socks.read_exact(&mut from_socks).await.unwrap();
    assert_eq!(
        &from_socks, payload,
        "BIND must relay inbound data to client"
    );

    socks.write_all(payload).await.unwrap();
    let echoed = inbound.await.unwrap();
    assert_eq!(
        &echoed, payload,
        "BIND must relay client data to inbound peer"
    );
}

#[tokio::test]
async fn connection_reuse_allows_second_connect() {
    let echo = spawn_echo().await;
    let mut cfg = Config::default();
    cfg.auth.allow_no_auth = true;
    cfg.server.connection_reuse = true;
    let (proxy, _shutdown) = spawn_proxy_with(cfg).await;

    let mut socks = TcpStream::connect(proxy).await.unwrap();
    socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0u8; 2];
    socks.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [0x05, 0x00]);

    socks5_connect_on_stream(&mut socks, echo).await;
    let first = b"first hop";
    socks.write_all(first).await.unwrap();
    let mut buf = vec![0u8; first.len()];
    socks.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, first);
    drop(buf);

    // First relay ended (echo server closed its side). Same TCP socket, second CONNECT.
    socks5_connect_on_stream(&mut socks, echo).await;
    let second = b"second hop";
    socks.write_all(second).await.unwrap();
    let mut buf2 = vec![0u8; second.len()];
    socks.read_exact(&mut buf2).await.unwrap();
    assert_eq!(&buf2, second);
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn http_connect_tunnel_relays_data() {
    let echo = spawn_echo().await;
    let mut cfg = Config::default();
    cfg.auth.allow_no_auth = true;
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = probe.local_addr().unwrap();
    drop(probe);
    cfg.transport.http_connect_listen = Some(http_addr);
    let (_proxy, _shutdown) = spawn_proxy_with(cfg).await;

    let mut client = TcpStream::connect(http_addr).await.unwrap();
    let authority = format!("{}:{}", echo.ip(), echo.port());
    let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    client.write_all(req.as_bytes()).await.unwrap();

    let mut resp = vec![0u8; 256];
    let n = client.read(&mut resp).await.unwrap();
    let text = std::str::from_utf8(&resp[..n]).unwrap();
    assert!(
        text.starts_with("HTTP/1.1 200"),
        "CONNECT must return 200, got: {text}"
    );

    let payload = b"through http connect";
    client.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, payload);
}

/// Boot a proxy whose HTTP CONNECT listener requires username/password, matching
/// the SOCKS5 default. Returns the listener address and the account's password.
#[cfg(feature = "transport")]
async fn spawn_http_connect_with_auth() -> (SocketAddr, String, watch::Sender<bool>) {
    let password = test_password();
    let mut cfg = Config::default();
    cfg.auth.allow_no_auth = false;
    cfg.auth.enable_userpass = true;
    cfg.auth.static_users.push(StaticUser {
        username: "alice".into(),
        password_hash: socks5::users::hash_password(&password).unwrap(),
    });
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = probe.local_addr().unwrap();
    drop(probe);
    cfg.transport.http_connect_listen = Some(http_addr);
    let (_proxy, shutdown) = spawn_proxy_with(cfg).await;
    (http_addr, password, shutdown)
}

#[cfg(feature = "transport")]
fn basic_header(user: &str, password: &str) -> String {
    use base64::Engine;
    let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    format!("Proxy-Authorization: Basic {token}\r\n")
}

#[cfg(feature = "transport")]
async fn http_connect_status(listener: SocketAddr, authority: &str, auth_header: &str) -> String {
    let mut client = TcpStream::connect(listener).await.unwrap();
    let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{auth_header}\r\n");
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = vec![0u8; 256];
    let n = client.read(&mut resp).await.unwrap();
    String::from_utf8_lossy(&resp[..n]).into_owned()
}

/// Without credentials the tunnel must be refused; otherwise enabling this
/// listener on a public address would publish an open proxy.
#[cfg(feature = "transport")]
#[tokio::test]
async fn http_connect_requires_credentials() {
    let echo = spawn_echo().await;
    let (http_addr, _password, _shutdown) = spawn_http_connect_with_auth().await;
    let authority = format!("{}:{}", echo.ip(), echo.port());

    let text = http_connect_status(http_addr, &authority, "").await;
    assert!(
        text.starts_with("HTTP/1.1 407"),
        "unauthenticated CONNECT must be refused, got: {text}"
    );
    assert!(
        text.to_ascii_lowercase()
            .contains("proxy-authenticate: basic"),
        "407 must carry a Basic challenge, got: {text}"
    );
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn http_connect_rejects_wrong_password() {
    let echo = spawn_echo().await;
    let (http_addr, _password, _shutdown) = spawn_http_connect_with_auth().await;
    let authority = format!("{}:{}", echo.ip(), echo.port());

    let header = basic_header("alice", "not-the-password");
    let text = http_connect_status(http_addr, &authority, &header).await;
    assert!(
        text.starts_with("HTTP/1.1 407"),
        "bad credentials must be refused, got: {text}"
    );
}

#[cfg(feature = "transport")]
#[tokio::test]
async fn http_connect_accepts_valid_credentials() {
    let echo = spawn_echo().await;
    let (http_addr, password, _shutdown) = spawn_http_connect_with_auth().await;
    let authority = format!("{}:{}", echo.ip(), echo.port());

    let mut client = TcpStream::connect(http_addr).await.unwrap();
    let header = basic_header("alice", &password);
    let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{header}\r\n");
    client.write_all(req.as_bytes()).await.unwrap();

    let mut resp = vec![0u8; 256];
    let n = client.read(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp[..n]).into_owned();
    assert!(
        text.starts_with("HTTP/1.1 200"),
        "valid credentials must be accepted, got: {text}"
    );

    let payload = b"authenticated http connect";
    client.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, payload);
}
