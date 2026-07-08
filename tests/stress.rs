//! Load/stress harness toward the configured 1M connection ceiling.
//!
//! Run manually (not in CI by default):
//!   SOCKS5_STRESS_N=500 cargo test --test stress stress_many_connects -- --ignored --nocapture

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use socks5::config::{Config, SharedConfig};
use socks5::metrics::Metrics;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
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
            });
        }
    });
    addr
}

async fn spawn_proxy(max_connections: usize) -> (SocketAddr, watch::Sender<bool>) {
    let mut cfg = Config::default();
    cfg.server.listen = "127.0.0.1:0".parse().unwrap();
    cfg.server.workers = 2;
    cfg.server.reuse_port = false;
    cfg.server.max_connections = max_connections;
    cfg.auth.allow_no_auth = true;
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
    let ctx = socks5::server::build_context(shared, metrics, None).unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = socks5::server::run(ctx, rx).await;
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    (addr, tx)
}

async fn socks5_ping(proxy: SocketAddr, echo: SocketAddr) -> std::io::Result<()> {
    let mut s = TcpStream::connect(proxy).await?;
    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await?;
    if method != [0x05, 0x00] {
        return Err(std::io::Error::other("no-auth not selected"));
    }
    let ip = match echo.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        _ => return Err(std::io::Error::other("ipv4 only")),
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip);
    req.extend_from_slice(&echo.port().to_be_bytes());
    s.write_all(&req).await?;
    let mut head = [0u8; 10];
    s.read_exact(&mut head).await?;
    if head[1] != 0x00 {
        return Err(std::io::Error::other("connect failed"));
    }
    s.write_all(b"ping").await?;
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).await?;
    Ok(())
}

fn stress_target_n() -> usize {
    std::env::var("SOCKS5_STRESS_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100)
}

#[tokio::test]
#[ignore = "manual load test; set SOCKS5_STRESS_N (default 100)"]
async fn stress_many_connects() {
    let n = stress_target_n();
    let echo = spawn_echo().await;
    let (proxy, _shutdown) = spawn_proxy(n.saturating_mul(2)).await;

    let sem = Arc::new(Semaphore::new(64));
    let ok = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(n);

    for _ in 0..n {
        let permit = sem.clone().acquire_owned().await.unwrap();
        let ok = ok.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            if socks5_ping(proxy, echo).await.is_ok() {
                ok.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }
    for h in handles {
        let _ = h.await;
    }

    let succeeded = ok.load(Ordering::Relaxed);
    assert!(
        succeeded >= n * 95 / 100,
        "expected at least 95% success under load, got {succeeded}/{n}"
    );
    eprintln!("stress: {succeeded}/{n} connects succeeded");
}
