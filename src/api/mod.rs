//! REST management API and metrics/health endpoints, built on axum.
//!
//! Two logical servers are exposed:
//! * the **management API** (`ApiConfig::listen`) — authenticated CRUD, stats,
//!   sessions, config reload, plus the dashboard host;
//! * the **observability server** (`MetricsConfig::listen`) — Prometheus
//!   `/metrics` and Kubernetes-style `/healthz`, `/readyz`, `/livez` probes.

#![cfg(feature = "api")]

pub mod auth;
pub mod error;
pub mod handlers;
pub mod state;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use tokio::sync::watch;
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;

use crate::config::ApiConfig;
use crate::error::{Error, Result};
use crate::server::context::ServerContext;

pub use state::ApiState;

/// Build the management API router.
pub fn build_router(state: ApiState) -> Router {
    let dashboard_dir = state.ctx.config.load().api.dashboard_dir.clone();

    let mut app = Router::new()
        // Auth
        .route("/api/login", post(handlers::login))
        // Server / stats
        .route("/api/server/info", get(handlers::server_info))
        .route("/api/stats", get(handlers::stats))
        .route("/api/sessions", get(handlers::sessions))
        .route("/api/connections", get(handlers::sessions))
        .route("/api/reload", post(handlers::reload_config))
        // Backup / restore (admin only)
        .route("/api/backup", get(handlers::backup))
        .route("/api/restore", post(handlers::restore))
        // Users
        .route(
            "/api/users",
            get(handlers::list_users).post(handlers::create_user),
        )
        .route(
            "/api/users/{id}",
            get(handlers::get_user)
                .put(handlers::update_user)
                .delete(handlers::delete_user),
        )
        .route("/api/users/{id}/usage", get(handlers::user_usage))
        .route(
            "/api/users/{id}/reset-bandwidth",
            post(handlers::reset_bandwidth),
        )
        // Tenants
        .route(
            "/api/tenants",
            get(handlers::list_tenants).post(handlers::create_tenant),
        )
        .route(
            "/api/tenants/{id}",
            get(handlers::get_tenant).delete(handlers::delete_tenant),
        )
        .route("/api/tenants/{id}/stats", get(handlers::tenant_stats))
        // Metrics + health also available here for convenience
        .route("/metrics", get(handlers::metrics))
        .route("/health", get(healthz))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/livez", get(livez))
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive());

    // Serve the dashboard SPA if a directory is configured. Unknown non-API
    // paths fall back to index.html so client-side routing (history mode) works.
    if let Some(dir) = dashboard_dir {
        let index = format!("{}/index.html", dir.trim_end_matches('/'));
        let serve = ServeDir::new(&dir)
            .append_index_html_on_directories(true)
            .fallback(ServeFile::new(index));
        app = app.fallback_service(serve);
    }

    app.with_state(state)
}

/// Build the standalone observability router (metrics + health probes).
pub fn build_metrics_router(ctx: Arc<ServerContext>) -> Router {
    let cfg = ctx.config.load();
    let state = ApiState::new(&cfg.api, ctx);
    Router::new()
        .route("/metrics", get(handlers::metrics))
        .route("/health", get(healthz))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/livez", get(livez))
        .with_state(state)
}

/// Liveness: the process is up.
async fn livez() -> StatusCode {
    StatusCode::OK
}

/// Health: basic OK.
async fn healthz() -> (StatusCode, &'static str) {
    (StatusCode::OK, "ok")
}

/// Readiness: verify the database (if configured) is reachable.
async fn readyz(State(state): State<ApiState>) -> (StatusCode, &'static str) {
    if let Some(db) = &state.ctx.database {
        match sqlx::query("SELECT 1").execute(db.pool()).await {
            Ok(_) => (StatusCode::OK, "ready"),
            Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "database unavailable"),
        }
    } else {
        (StatusCode::OK, "ready")
    }
}

/// Serve a router on `addr` until `shutdown` fires.
pub async fn serve(
    addr: SocketAddr,
    router: Router,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| Error::other(format!("api bind {addr}: {e}")))?;
    tracing::info!(%addr, "http server listening");

    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            let _ = shutdown.changed().await;
        })
        .await
        .map_err(|e| Error::other(format!("api serve: {e}")))?;
    Ok(())
}

/// Convenience: build the API state from context.
pub fn api_state(cfg: &ApiConfig, ctx: Arc<ServerContext>) -> ApiState {
    ApiState::new(cfg, ctx)
}
