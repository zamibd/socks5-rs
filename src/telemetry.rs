//! Structured logging / tracing setup.
//!
//! Supports human-readable and JSON output, configurable levels, and optional
//! rolling file output. Initialization is idempotent-safe: calling it more than
//! once is a no-op (useful across tests).

use std::sync::Once;

use tracing_subscriber::filter::EnvFilter;
use tracing_subscriber::fmt;
use tracing_subscriber::prelude::*;

use crate::config::LogFormat;

static INIT: Once = Once::new();

/// Logging configuration derived from the app config.
#[derive(Debug, Clone)]
pub struct LogSettings {
    /// Minimum level (`trace`/`debug`/`info`/`warn`/`error`).
    pub level: String,
    /// Output format.
    pub format: LogFormat,
    /// Optional directory for rolling daily log files.
    pub directory: Option<String>,
    /// File name prefix used when `directory` is set.
    pub file_prefix: String,
}

impl Default for LogSettings {
    fn default() -> Self {
        LogSettings {
            level: "info".to_string(),
            format: LogFormat::Json,
            directory: None,
            file_prefix: "socks5".to_string(),
        }
    }
}

/// Initialize global tracing subscriber. Safe to call once per process.
///
/// Returns an optional worker guard which must be kept alive for the lifetime
/// of the program when file logging is enabled (dropping it flushes/stops the
/// background writer).
pub fn init(settings: &LogSettings) -> Option<tracing_appender::non_blocking::WorkerGuard> {
    let mut guard = None;

    INIT.call_once(|| {
        let env_filter =
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&settings.level));

        let (file_layer, file_guard) = match &settings.directory {
            Some(dir) => {
                let appender = tracing_appender::rolling::daily(dir, &settings.file_prefix);
                let (nb, g) = tracing_appender::non_blocking(appender);
                let layer = fmt::layer()
                    .json()
                    .with_writer(nb)
                    .with_current_span(true)
                    .with_span_list(false)
                    .boxed();
                (Some(layer), Some(g))
            }
            None => (None, None),
        };
        guard = file_guard;

        let stdout_layer = match settings.format {
            LogFormat::Json => fmt::layer()
                .json()
                .with_current_span(true)
                .with_span_list(false)
                .boxed(),
            LogFormat::Pretty => fmt::layer().pretty().boxed(),
            LogFormat::Compact => fmt::layer().compact().boxed(),
        };

        tracing_subscriber::registry()
            .with(env_filter)
            .with(stdout_layer)
            .with(file_layer)
            .init();
    });

    guard
}
