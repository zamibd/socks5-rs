//! `start` subcommand: bootstrap all subsystems and run until signalled.

use std::path::Path;
use std::sync::Arc;

use tokio::sync::watch;

use crate::config::{Config, SharedConfig};
use crate::db::Database;
use crate::error::{Error, Result};
use crate::metrics::Metrics;
use crate::telemetry::{self, LogSettings};

/// Start the server in the foreground.
pub async fn start(config_path: &Path, pid_file: &Path) -> Result<()> {
    // 1. Load + validate configuration. Production validation rejects insecure
    //    placeholder secrets so the server never boots with a shipped default.
    let config = Config::load(config_path)?;
    config.validate_production()?;

    // 2. Initialize structured logging. Keep the guard alive for the run.
    let _log_guard = telemetry::init(&LogSettings {
        level: config.logging.level.clone(),
        format: config.logging.format,
        directory: config.logging.directory.clone(),
        file_prefix: config.logging.file_prefix.clone(),
    });

    tracing::info!(version = crate::VERSION, "socks5-rs starting");

    // 3. Write PID file for stop/reload.
    write_pid_file(pid_file)?;
    let pid_file_owned = pid_file.to_path_buf();

    // 4. Database: connect + migrate.
    let database = if config.database.enabled {
        let db = Database::connect(&config.database).await?;
        if config.database.auto_migrate {
            db.migrate().await?;
            tracing::info!("database schema migrated");
        }
        Some(db)
    } else {
        None
    };

    // 5. Shared, hot-reloadable config + filesystem watcher.
    let shared = SharedConfig::with_path(config.clone(), config_path);
    crate::config::spawn_watcher(shared.clone(), config_path)?;

    // 6. Metrics registry + system sampler.
    let metrics = Metrics::new()?;
    spawn_system_sampler(metrics.clone());

    // 7. Compose the server context (dependency injection root).
    let ctx = crate::server::build_context(shared.clone(), metrics.clone(), database)?;

    // 8. Shutdown broadcast channel.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // 9. Spawn the SOCKS5 server.
    let socks = {
        let ctx = ctx.clone();
        let rx = shutdown_rx.clone();
        tokio::spawn(async move { crate::server::run(ctx, rx).await })
    };

    // 10. Spawn HTTP servers (API + observability).
    #[cfg(feature = "api")]
    let http_handles = spawn_http_servers(&config, ctx.clone(), &shutdown_rx);
    #[cfg(not(feature = "api"))]
    let http_handles: Vec<tokio::task::JoinHandle<Result<()>>> = Vec::new();

    // 11. Wait for shutdown / reload signals.
    wait_for_signals(shared.clone(), shutdown_tx).await;

    // 12. Await graceful completion.
    let _ = socks.await;
    for h in http_handles {
        let _ = h.await;
    }

    let _ = std::fs::remove_file(&pid_file_owned);
    tracing::info!("shutdown complete");
    Ok(())
}

#[cfg(feature = "api")]
fn spawn_http_servers(
    config: &Config,
    ctx: Arc<crate::server::context::ServerContext>,
    shutdown_rx: &watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<Result<()>>> {
    let mut handles = Vec::new();

    if config.api.enabled {
        let state = crate::api::api_state(&config.api, ctx.clone());
        let router = crate::api::build_router(state);
        let addr = config.api.listen;
        let rx = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            crate::api::serve(addr, router, rx).await
        }));
    }

    if config.metrics.enabled && config.metrics.listen != config.api.listen {
        let router = crate::api::build_metrics_router(ctx.clone());
        let addr = config.metrics.listen;
        let rx = shutdown_rx.clone();
        handles.push(tokio::spawn(async move {
            crate::api::serve(addr, router, rx).await
        }));
    }

    handles
}

/// Wait for termination (Ctrl-C / SIGTERM) or reload (SIGHUP) signals.
async fn wait_for_signals(shared: SharedConfig, shutdown_tx: watch::Sender<bool>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        let mut sighup = signal(SignalKind::hangup()).expect("SIGHUP handler");

        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    tracing::info!("received Ctrl-C");
                    break;
                }
                _ = sigterm.recv() => {
                    tracing::info!("received SIGTERM");
                    break;
                }
                _ = sighup.recv() => {
                    tracing::info!("received SIGHUP; reloading config");
                    if let Err(e) = shared.reload() {
                        tracing::error!(error = %e, "reload failed");
                    }
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = shared;
        let _ = tokio::signal::ctrl_c().await;
    }

    let _ = shutdown_tx.send(true);
}

/// Sample process CPU and memory periodically into the metrics gauges.
fn spawn_system_sampler(metrics: Arc<Metrics>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));
        loop {
            interval.tick().await;
            if let Some(rss) = read_rss_bytes() {
                metrics.memory_bytes.set(rss);
            }
        }
    });
}

/// Read resident set size (Linux `/proc/self/statm`); returns bytes.
#[allow(unsafe_code)]
fn read_rss_bytes() -> Option<i64> {
    #[cfg(target_os = "linux")]
    {
        let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
        let resident_pages: i64 = statm.split_whitespace().nth(1)?.parse().ok()?;
        // SAFETY: `sysconf` takes an integer name and returns a long; no memory
        // safety obligations.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        Some(resident_pages * page_size)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Write the current PID to a file.
fn write_pid_file(path: &Path) -> Result<()> {
    let pid = std::process::id();
    std::fs::write(path, pid.to_string())
        .map_err(|e| Error::other(format!("cannot write pid file {}: {e}", path.display())))?;
    Ok(())
}
