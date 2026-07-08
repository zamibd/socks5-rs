//! Prometheus metrics registry and typed handles.
//!
//! A single [`Metrics`] value is constructed at startup, registered against a
//! [`prometheus::Registry`], and shared (via `Arc`) with every subsystem. The
//! metrics endpoint (see [`crate::api`]) renders the registry on demand.

use std::sync::Arc;

use prometheus::{
    Encoder, Gauge, IntCounter, IntCounterVec, IntGauge, Opts, Registry, TextEncoder,
};

use crate::error::{Error, Result};

/// All server metrics, grouped for clarity.
pub struct Metrics {
    registry: Registry,

    /// Total connections accepted since start.
    pub total_connections: IntCounter,
    /// Currently active (in-flight) connections.
    pub active_connections: IntGauge,
    /// Active TCP relay sessions.
    pub tcp_sessions: IntGauge,
    /// Active UDP associations.
    pub udp_sessions: IntGauge,
    /// Bytes uploaded (client -> upstream).
    pub bytes_uploaded: IntCounter,
    /// Bytes downloaded (upstream -> client).
    pub bytes_downloaded: IntCounter,
    /// Authentication failures.
    pub auth_failures: IntCounter,
    /// Authentication successes.
    pub auth_successes: IntCounter,
    /// Connections rejected by rate limiting.
    pub rate_limited: IntCounter,
    /// Connections rejected by ACL.
    pub acl_denied: IntCounter,
    /// Errors by category (label `kind`).
    pub errors: IntCounterVec,
    /// Requests by command (label `command`).
    pub requests: IntCounterVec,
    /// Observed DNS resolution latency (seconds), last value.
    pub dns_latency_seconds: Gauge,
    /// Process CPU usage percent (updated by a sampler).
    pub cpu_percent: Gauge,
    /// Process resident memory in bytes (updated by a sampler).
    pub memory_bytes: IntGauge,
}

impl Metrics {
    /// Construct and register all metrics.
    pub fn new() -> Result<Arc<Metrics>> {
        let registry = Registry::new();

        macro_rules! counter {
            ($name:expr, $help:expr) => {{
                let c = IntCounter::with_opts(Opts::new($name, $help)).map_err(reg_err)?;
                registry.register(Box::new(c.clone())).map_err(reg_err)?;
                c
            }};
        }
        macro_rules! int_gauge {
            ($name:expr, $help:expr) => {{
                let g = IntGauge::with_opts(Opts::new($name, $help)).map_err(reg_err)?;
                registry.register(Box::new(g.clone())).map_err(reg_err)?;
                g
            }};
        }
        macro_rules! gauge {
            ($name:expr, $help:expr) => {{
                let g = Gauge::with_opts(Opts::new($name, $help)).map_err(reg_err)?;
                registry.register(Box::new(g.clone())).map_err(reg_err)?;
                g
            }};
        }

        let errors = IntCounterVec::new(
            Opts::new("socks5_errors_total", "Errors by category"),
            &["kind"],
        )
        .map_err(reg_err)?;
        registry
            .register(Box::new(errors.clone()))
            .map_err(reg_err)?;

        let requests = IntCounterVec::new(
            Opts::new("socks5_requests_total", "Requests by SOCKS command"),
            &["command"],
        )
        .map_err(reg_err)?;
        registry
            .register(Box::new(requests.clone()))
            .map_err(reg_err)?;

        Ok(Arc::new(Metrics {
            total_connections: counter!("socks5_connections_total", "Total connections accepted"),
            active_connections: int_gauge!(
                "socks5_active_connections",
                "Currently active connections"
            ),
            tcp_sessions: int_gauge!("socks5_tcp_sessions", "Active TCP relay sessions"),
            udp_sessions: int_gauge!("socks5_udp_sessions", "Active UDP associations"),
            bytes_uploaded: counter!("socks5_bytes_uploaded_total", "Bytes uploaded"),
            bytes_downloaded: counter!("socks5_bytes_downloaded_total", "Bytes downloaded"),
            auth_failures: counter!("socks5_auth_failures_total", "Authentication failures"),
            auth_successes: counter!("socks5_auth_successes_total", "Authentication successes"),
            rate_limited: counter!("socks5_rate_limited_total", "Rate-limited connections"),
            acl_denied: counter!("socks5_acl_denied_total", "ACL-denied connections"),
            errors,
            requests,
            dns_latency_seconds: gauge!("socks5_dns_latency_seconds", "Last DNS latency"),
            cpu_percent: gauge!("socks5_cpu_percent", "Process CPU percent"),
            memory_bytes: int_gauge!("socks5_memory_bytes", "Process resident memory"),
            registry,
        }))
    }

    /// Render the registry in the Prometheus text exposition format.
    pub fn render(&self) -> Result<String> {
        let mut buf = Vec::new();
        let encoder = TextEncoder::new();
        let families = self.registry.gather();
        encoder.encode(&families, &mut buf).map_err(reg_err)?;
        String::from_utf8(buf).map_err(|e| Error::Other(e.to_string()))
    }

    /// Increment the error counter for a category.
    pub fn record_error(&self, kind: &str) {
        self.errors.with_label_values(&[kind]).inc();
    }
}

fn reg_err<E: std::fmt::Display>(e: E) -> Error {
    Error::Other(format!("metrics: {e}"))
}
