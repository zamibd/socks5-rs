//! The SOCKS5 server: composition of services into a [`ServerContext`], the
//! multi-worker accept loop with `SO_REUSEPORT`, admission control, optional TLS
//! wrapping, and graceful shutdown.

pub mod bind;
pub mod connection;
pub mod context;
pub mod session;
pub mod stream;
pub mod tcp;
pub mod udp;

use std::sync::Arc;

use tokio::sync::{Semaphore, watch};

use crate::auth::Authenticator;
use crate::config::SharedConfig;
use crate::db::Database;
use crate::dns::Resolver;
use crate::error::{Error, Result};
use crate::metrics::Metrics;
use crate::net::{BufferPool, build_listener, tune_stream};
use crate::security::{AclDecision, SecurityContext};
use crate::server::context::ServerContext;
use crate::server::session::SessionRegistry;
use crate::users::UserManager;

pub use stream::ProxyStream;

/// Build the shared [`ServerContext`] from configuration and optional database.
pub fn build_context(
    shared: SharedConfig,
    metrics: Arc<Metrics>,
    database: Option<Database>,
) -> Result<Arc<ServerContext>> {
    let cfg = shared.load();

    let repo: Option<Arc<dyn crate::db::UserRepository>> = database
        .clone()
        .map(|db| Arc::new(db) as Arc<dyn crate::db::UserRepository>);

    let users = UserManager::new(&cfg.auth, repo);
    let security = SecurityContext::new(&cfg)?;
    let authenticator = Arc::new(Authenticator::new(
        &cfg.auth,
        users.clone(),
        security.clone(),
    ));
    let resolver = Arc::new(Resolver::new(&cfg.dns)?);
    let buffers = BufferPool::new(cfg.server.buffer_size, cfg.server.buffer_pool_size);
    let sessions = SessionRegistry::new();

    Ok(Arc::new(ServerContext {
        config: shared,
        authenticator,
        users,
        resolver,
        security,
        buffers,
        metrics,
        sessions,
        database,
    }))
}

/// Rebuild the state that is derived from configuration whenever a reload swaps
/// in a new snapshot (SIGHUP, the file watcher, or `POST /api/reload`).
///
/// Values read straight off `ctx.config` are picked up automatically; the ACL,
/// auth policy, and inline user list are compiled once and so must be rebuilt
/// here. Listener addresses, worker counts, and TLS material still require a
/// restart.
fn spawn_reload_applier(ctx: Arc<ServerContext>, mut shutdown: watch::Receiver<bool>) {
    let mut changes = ctx.config.subscribe();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                changed = changes.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
            }
            let cfg = ctx.config.load();
            if let Err(e) = ctx.security.reload(&cfg) {
                tracing::error!(error = %e, "security reload failed; previous rules kept");
                continue;
            }
            ctx.authenticator.reload(&cfg.auth);
            ctx.users.reload_static_users(&cfg.auth);
            tracing::info!("access rules and auth policy reloaded");
        }
    });
}

/// Run the SOCKS5 server until `shutdown` fires, then drain gracefully.
pub async fn run(ctx: Arc<ServerContext>, mut shutdown: watch::Receiver<bool>) -> Result<()> {
    let cfg = ctx.config.load();

    let workers = if cfg.server.workers == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        cfg.server.workers
    };

    // Optional TLS acceptor, shared across workers.
    #[cfg(feature = "tls")]
    let tls_acceptor = if cfg.tls.enabled {
        Some(crate::tls::build_acceptor(&cfg.tls)?)
    } else {
        None
    };

    // Global concurrency limiter (0 == unlimited).
    let limiter = if cfg.server.max_connections > 0 {
        Some(Arc::new(Semaphore::new(cfg.server.max_connections)))
    } else {
        None
    };

    tracing::info!(
        listen = %cfg.server.listen,
        workers,
        reuse_port = cfg.server.reuse_port,
        tls = cfg.tls.enabled,
        "starting SOCKS5 server"
    );

    spawn_reload_applier(ctx.clone(), shutdown.clone());

    let mut handles = Vec::with_capacity(workers);
    for worker_id in 0..workers {
        let listener = build_listener(cfg.server.listen, &cfg.server)?;
        let ctx = ctx.clone();
        let limiter = limiter.clone();
        let shutdown = shutdown.clone();
        #[cfg(feature = "tls")]
        let tls_acceptor = tls_acceptor.clone();

        let handle = tokio::spawn(async move {
            worker_accept_loop(
                worker_id,
                listener,
                ctx,
                limiter,
                shutdown,
                #[cfg(feature = "tls")]
                tls_acceptor,
            )
            .await;
        });
        handles.push(handle);
    }

    #[cfg(feature = "transport")]
    let transport_handles = {
        let tctx = ctx.clone();
        let tshutdown = shutdown.clone();
        crate::transport::spawn_all(tctx, tshutdown).await?
    };

    // Wait for the shutdown signal.
    let _ = shutdown.changed().await;
    tracing::info!("shutdown signal received; draining connections");

    // Wait for workers to exit their accept loops.
    for h in handles {
        let _ = h.await;
    }

    #[cfg(feature = "transport")]
    for h in transport_handles {
        let _ = h.await;
    }

    // Drain in-flight sessions up to a bounded grace period.
    graceful_drain(&ctx, std::time::Duration::from_secs(30)).await;
    tracing::info!("server stopped");
    Ok(())
}

fn record_denied(ctx: &Arc<ServerContext>, reason: &str) {
    if reason.contains("rate limit") {
        ctx.metrics.rate_limited.inc();
    } else {
        ctx.metrics.acl_denied.inc();
    }
}

fn classify_error(ctx: &Arc<ServerContext>, err: &Error) {
    match err {
        Error::Auth(_) => ctx.metrics.auth_failures.inc(),
        Error::AccessDenied(_) => ctx.metrics.acl_denied.inc(),
        Error::Dns(_) => ctx.metrics.record_error("dns"),
        Error::Timeout(_) => ctx.metrics.record_error("timeout"),
        _ => ctx.metrics.record_error("io"),
    }
}

async fn worker_accept_loop(
    worker_id: usize,
    listener: tokio::net::TcpListener,
    ctx: Arc<ServerContext>,
    limiter: Option<Arc<Semaphore>>,
    mut shutdown: watch::Receiver<bool>,
    #[cfg(feature = "tls")] tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
) {
    tracing::debug!(worker_id, "worker accept loop started");
    loop {
        tokio::select! {
            accept = listener.accept() => {
                match accept {
                    Ok((socket, client_addr)) => {
                        let cfg = ctx.config.load();
                        let decision = ctx.security.admit(client_addr.ip());
                        if let AclDecision::Deny(reason) = decision {
                            record_denied(&ctx, &reason);
                            tracing::warn!(client = %client_addr, reason, "connection denied");
                            continue;
                        }

                        let permit = match &limiter {
                            Some(sem) => match sem.clone().try_acquire_owned() {
                                Ok(p) => Some(p),
                                Err(_) => {
                                    ctx.metrics.record_error("max_connections");
                                    tracing::warn!(client = %client_addr, "connection limit reached");
                                    continue;
                                }
                            },
                            None => None,
                        };

                        if let Err(e) = tune_stream(&socket, &cfg.server) {
                            tracing::warn!(error = %e, "failed to tune socket");
                        }
                        let local_addr = socket.local_addr().unwrap_or(cfg.server.listen);

                        ctx.metrics.total_connections.inc();
                        ctx.metrics.active_connections.inc();

                        let ctx2 = ctx.clone();
                        #[cfg(feature = "tls")]
                        let tls_acceptor = tls_acceptor.clone();

                        tokio::spawn(async move {
                            let _permit = permit;
                            let cfg = ctx2.config.load();

                            #[cfg(feature = "tls")]
                            let proxy_stream = match &tls_acceptor {
                                Some(acceptor) => match acceptor.accept(socket).await {
                                    Ok(s) => ProxyStream::Tls(Box::new(s)),
                                    Err(e) => {
                                        ctx2.metrics.record_error("tls_handshake");
                                        tracing::warn!(error = %e, "tls handshake failed");
                                        ctx2.metrics.active_connections.dec();
                                        return;
                                    }
                                },
                                None => ProxyStream::Plain(socket),
                            };
                            #[cfg(not(feature = "tls"))]
                            let proxy_stream = ProxyStream::Plain(socket);

                            if let Err(e) = connection::handle(
                                ctx2.clone(),
                                cfg,
                                proxy_stream,
                                client_addr,
                                local_addr,
                            )
                            .await
                            {
                                classify_error(&ctx2, &e);
                            }
                            ctx2.metrics.active_connections.dec();
                        });
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "accept failed");
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    tracing::debug!(worker_id, "worker shutting down");
                    break;
                }
            }
        }
    }
}

/// Wait for active sessions to drain, up to `grace`.
async fn graceful_drain(ctx: &Arc<ServerContext>, grace: std::time::Duration) {
    let deadline = tokio::time::Instant::now() + grace;
    while !ctx.sessions.is_empty() && tokio::time::Instant::now() < deadline {
        tracing::info!(active = ctx.sessions.len(), "waiting for sessions to drain");
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}
