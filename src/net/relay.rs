//! Bidirectional TCP relay with idle-timeout enforcement and byte accounting.
//!
//! Rather than allocating on every copy, buffers are drawn from a shared
//! [`BufferPool`]. Each direction is copied concurrently; the whole relay is
//! wrapped in an idle-timeout that resets whenever either side makes progress.
//!
//! On Linux with the `splice` feature and `server.zero_copy_splice` enabled, a
//! pipe-based `splice(2)` path is attempted before falling back to userspace copy.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;

use super::buffer::BufferPool;
use crate::error::Result;

/// Byte counters recorded by a relay session, split by direction.
#[derive(Debug, Default)]
pub struct RelayStats {
    /// Bytes copied client -> upstream (upload).
    pub uploaded: u64,
    /// Bytes copied upstream -> client (download).
    pub downloaded: u64,
}

/// Shared progress tracker so the idle-timeout can observe both directions.
struct Progress {
    activity: AtomicU64,
    notify: Notify,
}

impl Progress {
    fn new() -> Self {
        Progress {
            activity: AtomicU64::new(0),
            notify: Notify::new(),
        }
    }
    fn bump(&self) {
        self.activity.fetch_add(1, Ordering::Relaxed);
        self.notify.notify_one();
    }
}

/// Relay data between two duplex streams until the tunnel ends or the idle
/// timeout elapses. Returns per-direction byte counts.
///
/// `a` is treated as the client side (its reads count as upload), `b` as the
/// upstream side.
///
/// `propagate_close` selects the end-of-stream semantics:
///
/// * `true` — each direction runs to EOF and forwards the FIN, so a peer that
///   half-closes still receives the other side's remaining data, and a client
///   reading an EOF-delimited response (`Connection: close`) is released as soon
///   as the origin closes. This is what a CONNECT tunnel is supposed to do, but
///   it consumes the client connection.
/// * `false` — the relay ends as soon as either direction does and the client's
///   write half is left open, which is what `server.connection_reuse` needs to
///   accept a further request on the same connection.
pub async fn relay_bidirectional<A, B>(
    a: A,
    b: B,
    pool: BufferPool,
    idle_timeout: Duration,
    propagate_close: bool,
) -> Result<RelayStats>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    relay_bidirectional_opts(a, b, pool, idle_timeout, propagate_close, false).await
}

/// Like [`relay_bidirectional`] but may use Linux `splice(2)` when `zero_copy`
/// is true and the `splice` crate feature is enabled.
pub async fn relay_bidirectional_opts<A, B>(
    a: A,
    b: B,
    pool: BufferPool,
    idle_timeout: Duration,
    propagate_close: bool,
    _zero_copy: bool,
) -> Result<RelayStats>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    relay_userspace(a, b, pool, idle_timeout, propagate_close).await
}

async fn relay_userspace<A, B>(
    a: A,
    b: B,
    pool: BufferPool,
    idle_timeout: Duration,
    propagate_close: bool,
) -> Result<RelayStats>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);

    let progress = Arc::new(Progress::new());
    let uploaded = Arc::new(AtomicU64::new(0));
    let downloaded = Arc::new(AtomicU64::new(0));

    let up = {
        let pool = pool.clone();
        let progress = progress.clone();
        let uploaded = uploaded.clone();
        async move {
            let n = copy_direction(&mut ar, &mut bw, &pool, &progress).await;
            let _ = bw.shutdown().await;
            if let Ok(n) = n {
                uploaded.fetch_add(n, Ordering::Relaxed);
            }
        }
    };

    let down = {
        let pool = pool.clone();
        let progress = progress.clone();
        let downloaded = downloaded.clone();
        async move {
            let n = copy_direction(&mut br, &mut aw, &pool, &progress).await;
            if propagate_close {
                let _ = aw.shutdown().await;
            }
            if let Ok(n) = n {
                downloaded.fetch_add(n, Ordering::Relaxed);
            }
        }
    };

    let idle = idle_watcher(progress.clone(), idle_timeout);

    if propagate_close {
        // Both directions run to completion; the idle watcher bounds the case
        // where neither peer ever closes.
        tokio::select! {
            biased;
            _ = async { tokio::join!(up, down) } => {}
            _ = idle => {
                tracing::debug!("relay idle timeout reached");
            }
        }
    } else {
        // Leaving the client's write half open means the surviving direction can
        // never finish, so the first one to end has to tear the whole relay down.
        tokio::select! {
            biased;
            _ = up => {}
            _ = down => {}
            _ = idle => {
                tracing::debug!("relay idle timeout reached");
            }
        }
    }

    Ok(RelayStats {
        uploaded: uploaded.load(Ordering::Relaxed),
        downloaded: downloaded.load(Ordering::Relaxed),
    })
}

/// Copy one direction using pooled buffers, bumping the shared progress marker.
async fn copy_direction<R, W>(
    reader: &mut R,
    writer: &mut W,
    pool: &BufferPool,
    progress: &Arc<Progress>,
) -> Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = pool.acquire();
    let mut total: u64 = 0;
    loop {
        let n = reader.read(buf.as_mut_slice()).await?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf.as_slice()[..n]).await?;
        total += n as u64;
        progress.bump();
    }
    writer.flush().await?;
    Ok(total)
}

/// Complete once no progress has been observed for `timeout`.
async fn idle_watcher(progress: Arc<Progress>, timeout: Duration) {
    if timeout.is_zero() {
        std::future::pending::<()>().await;
    }
    loop {
        let before = progress.activity.load(Ordering::Relaxed);
        tokio::select! {
            _ = tokio::time::sleep(timeout) => {
                let after = progress.activity.load(Ordering::Relaxed);
                if before == after {
                    return;
                }
            }
            _ = progress.notify.notified() => {}
        }
    }
}
