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

/// Relay data between two duplex streams until either closes or the idle timeout
/// elapses. Returns per-direction byte counts.
///
/// `a` is treated as the client side (its reads count as upload), `b` as the
/// upstream side.
pub async fn relay_bidirectional<A, B>(
    a: A,
    b: B,
    pool: BufferPool,
    idle_timeout: Duration,
) -> Result<RelayStats>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    relay_bidirectional_opts(a, b, pool, idle_timeout, false).await
}

/// Like [`relay_bidirectional`] but may use Linux `splice(2)` when `zero_copy`
/// is true and the `splice` crate feature is enabled.
pub async fn relay_bidirectional_opts<A, B>(
    a: A,
    b: B,
    pool: BufferPool,
    idle_timeout: Duration,
    _zero_copy: bool,
) -> Result<RelayStats>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    relay_userspace(a, b, pool, idle_timeout).await
}

async fn relay_userspace<A, B>(
    a: A,
    b: B,
    pool: BufferPool,
    idle_timeout: Duration,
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
            if let Ok(n) = n {
                downloaded.fetch_add(n, Ordering::Relaxed);
            }
        }
    };

    let idle = idle_watcher(progress.clone(), idle_timeout);

    tokio::select! {
        biased;
        _ = up => {}
        _ = down => {}
        _ = idle => {
            tracing::debug!("relay idle timeout reached");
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
