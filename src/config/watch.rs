//! Hot-reload support: an [`ArcSwap`]-backed shared config plus a filesystem
//! watcher that atomically swaps in a validated new snapshot on change.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use notify::{Event, RecursiveMode, Watcher};
use tokio::sync::{mpsc, watch};

use super::Config;
use crate::error::Result;

/// A shared, lock-free-readable configuration snapshot.
///
/// Readers call [`SharedConfig::load`] to get an `Arc<Config>` that is valid for
/// as long as they hold it; a concurrent reload replaces the pointer without
/// affecting in-flight readers. Components that cache config-derived state (the
/// ACL, the auth policy) instead watch [`SharedConfig::subscribe`] and rebuild
/// themselves when the generation advances.
#[derive(Clone)]
pub struct SharedConfig {
    inner: Arc<ArcSwap<Config>>,
    path: Option<Arc<PathBuf>>,
    generation: Arc<watch::Sender<u64>>,
}

impl SharedConfig {
    /// Wrap an initial config.
    pub fn new(config: Config) -> Self {
        SharedConfig {
            inner: Arc::new(ArcSwap::from_pointee(config)),
            path: None,
            generation: Arc::new(watch::Sender::new(0)),
        }
    }

    /// Wrap an initial config together with the file it was loaded from so it
    /// can be reloaded on demand.
    pub fn with_path(config: Config, path: impl Into<PathBuf>) -> Self {
        SharedConfig {
            inner: Arc::new(ArcSwap::from_pointee(config)),
            path: Some(Arc::new(path.into())),
            generation: Arc::new(watch::Sender::new(0)),
        }
    }

    /// Load the current snapshot.
    pub fn load(&self) -> Arc<Config> {
        self.inner.load_full()
    }

    /// Atomically replace the current snapshot and notify subscribers.
    pub fn store(&self, config: Config) {
        self.inner.store(Arc::new(config));
        self.generation.send_modify(|g| *g += 1);
    }

    /// Observe configuration swaps. The value is a monotonic generation counter.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.generation.subscribe()
    }

    /// Reload from the backing file (if any), validating before swapping.
    pub fn reload(&self) -> Result<()> {
        if let Some(path) = &self.path {
            let cfg = Config::load(path.as_ref())?;
            self.store(cfg);
            tracing::info!(path = %path.display(), "configuration reloaded");
        }
        Ok(())
    }
}

/// Spawn a background task that watches the config file and reloads it on
/// modification. Returns immediately; the watcher lives until the process ends.
///
/// Reload failures are logged and the previous good config is retained.
pub fn spawn_watcher(shared: SharedConfig, path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref().to_path_buf();
    let (tx, mut rx) = mpsc::unbounded_channel::<()>();

    let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
        if let Ok(event) = res
            && matches!(
                event.kind,
                notify::EventKind::Modify(_) | notify::EventKind::Create(_)
            )
        {
            let _ = tx.send(());
        }
    })
    .map_err(|e| crate::error::Error::Config(format!("watcher init failed: {e}")))?;

    watcher
        .watch(&path, RecursiveMode::NonRecursive)
        .map_err(|e| crate::error::Error::Config(format!("watch failed: {e}")))?;

    tokio::spawn(async move {
        // Keep the watcher alive for the lifetime of this task.
        let _watcher = watcher;
        // Debounce bursts of filesystem events.
        while rx.recv().await.is_some() {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            while rx.try_recv().is_ok() {}
            if let Err(e) = shared.reload() {
                tracing::error!(error = %e, "config hot-reload failed; keeping previous config");
            }
        }
    });

    Ok(())
}
