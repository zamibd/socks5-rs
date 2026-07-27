//! Configuration: strongly-typed settings loaded from YAML/TOML/JSON with
//! environment-variable overrides, validation, and hot-reload support.
//!
//! The [`Config`] tree is the single source of truth for runtime behavior. It
//! is loaded once at startup and thereafter shared behind an [`arc_swap::ArcSwap`]
//! (see [`SharedConfig`]) so that hot reloads swap in a new snapshot atomically
//! without locking readers.

mod validate;
mod watch;

pub use watch::{SharedConfig, spawn_watcher};

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[allow(missing_docs)]
pub enum LogFormat {
    /// Machine-readable JSON (one object per line).
    #[default]
    Json,
    /// Verbose human-friendly output.
    Pretty,
    /// Terse single-line output.
    Compact,
}

/// The recognized on-disk configuration formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum ConfigFormat {
    Yaml,
    Toml,
    Json,
}

impl ConfigFormat {
    /// Infer the format from a file extension.
    pub fn from_path(path: &Path) -> Result<ConfigFormat> {
        match path.extension().and_then(|e| e.to_str()) {
            Some("yaml") | Some("yml") => Ok(ConfigFormat::Yaml),
            Some("toml") => Ok(ConfigFormat::Toml),
            Some("json") => Ok(ConfigFormat::Json),
            other => Err(Error::Config(format!(
                "unknown config extension: {other:?} (expected yaml/toml/json)"
            ))),
        }
    }
}

/// Root configuration tree.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Server / listener settings.
    pub server: ServerConfig,
    /// Authentication settings.
    pub auth: AuthConfig,
    /// DNS resolver settings.
    pub dns: DnsConfig,
    /// Access-control settings.
    pub acl: AclConfig,
    /// Rate limiting.
    pub rate_limit: RateLimitConfig,
    /// Brute-force protection.
    pub brute_force: BruteForceConfig,
    /// TLS settings (SOCKS over TLS / mTLS).
    pub tls: TlsConfig,
    /// Logging settings.
    pub logging: LoggingConfig,
    /// REST API settings.
    pub api: ApiConfig,
    /// Metrics endpoint settings.
    pub metrics: MetricsConfig,
    /// Database settings.
    pub database: DatabaseConfig,
    /// UDP relay settings.
    pub udp: UdpConfig,
    /// Optional alternate transports (HTTP CONNECT, WebSocket, etc.).
    pub transport: TransportConfig,
}

/// Listener and connection-management settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// Address(es) the SOCKS5 listener binds to.
    pub listen: SocketAddr,
    /// Number of worker listeners to spawn (each with `SO_REUSEPORT`). `0` = one
    /// per logical CPU.
    pub workers: usize,
    /// Enable `SO_REUSEPORT` so multiple workers can share the port for kernel
    /// load-balancing across cores.
    pub reuse_port: bool,
    /// Enable TCP keepalive on accepted/upstream sockets.
    pub tcp_keepalive: bool,
    /// Keepalive idle time before probes.
    #[serde(with = "humantime_serde")]
    pub tcp_keepalive_time: Duration,
    /// Disable Nagle's algorithm for lower latency.
    pub tcp_nodelay: bool,
    /// Handshake/negotiation timeout.
    #[serde(with = "humantime_serde")]
    pub handshake_timeout: Duration,
    /// Upstream connect timeout.
    #[serde(with = "humantime_serde")]
    pub connect_timeout: Duration,
    /// Idle timeout: relay is torn down after this long with no traffic.
    #[serde(with = "humantime_serde")]
    pub idle_timeout: Duration,
    /// Maximum number of concurrent connections (0 = unlimited).
    pub max_connections: usize,
    /// Relay copy buffer size in bytes.
    pub buffer_size: usize,
    /// Number of buffers to preallocate in the pool.
    pub buffer_pool_size: usize,
    /// Allow multiple SOCKS5 requests on one authenticated TCP connection: after
    /// a CONNECT relay ends the client may issue another.
    ///
    /// Off by default. Keeping the connection open for a second request means the
    /// relay cannot forward end-of-stream to the client, which breaks TCP
    /// half-close and delays EOF-delimited responses until the idle timeout.
    /// Ordinary SOCKS5 clients open a fresh connection per CONNECT, so only turn
    /// this on for a client that is known to reuse.
    pub connection_reuse: bool,
    /// Use Linux `TCP_FASTOPEN` on outbound upstream connects (Linux only).
    pub tcp_fastopen: bool,
    /// Prefer Linux `splice(2)` zero-copy relay when the `splice` feature is
    /// enabled and the platform supports it.
    pub zero_copy_splice: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            listen: "0.0.0.0:1080".parse().unwrap(),
            workers: 0,
            reuse_port: true,
            tcp_keepalive: true,
            tcp_keepalive_time: Duration::from_secs(60),
            tcp_nodelay: true,
            handshake_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(300),
            max_connections: 1_000_000,
            buffer_size: 32 * 1024,
            buffer_pool_size: 1024,
            connection_reuse: false,
            tcp_fastopen: false,
            zero_copy_splice: false,
        }
    }
}

/// Optional alternate proxy transports and experimental performance backends.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TransportConfig {
    /// Optional HTTP `CONNECT` proxy listener (RFC 7231 tunnel semantics).
    pub http_connect_listen: Option<SocketAddr>,
    /// Optional WebSocket listener that carries a SOCKS5 byte stream after upgrade.
    pub websocket_listen: Option<SocketAddr>,
    /// Optional QUIC listener address (requires `transport-quic` feature).
    pub quic_listen: Option<SocketAddr>,
    /// Enable transparent proxy (TPROXY) mode. Requires Linux `CAP_NET_ADMIN`;
    /// logs a warning and is not active unless built with `transport-tproxy`.
    pub transparent_proxy: bool,
    /// Prefer an io_uring-backed relay on Linux when built with `io-uring`.
    pub io_uring: bool,
    /// Application-level stream multiplexing (SMUX). Not part of SOCKS5 RFC;
    /// reserved for future use.
    pub smux: bool,
}

/// Authentication configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    /// Allow the no-authentication method (0x00). Disabled by default for
    /// secure-by-default behavior.
    pub allow_no_auth: bool,
    /// Enable username/password authentication (RFC 1929).
    pub enable_userpass: bool,
    /// Enable GSSAPI method negotiation.
    pub enable_gssapi: bool,
    /// Static users defined inline in config (in addition to database users).
    pub static_users: Vec<StaticUser>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        AuthConfig {
            allow_no_auth: false,
            enable_userpass: true,
            enable_gssapi: false,
            static_users: Vec::new(),
        }
    }
}

/// A user defined directly in configuration (convenient for small deployments).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticUser {
    /// Login name.
    pub username: String,
    /// Argon2 PHC hash of the password (never store plaintext).
    pub password_hash: String,
}

/// DNS resolver configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsConfig {
    /// Resolve domains locally on the server (`true`) rather than deferring to
    /// upstream. When `false`, only IP-literal targets are dialed directly and
    /// domains are still resolved locally (SOCKS5 always resolves at the proxy).
    pub local_resolution: bool,
    /// Upstream resolvers. Empty = use system configuration.
    pub servers: Vec<SocketAddr>,
    /// Enable an in-process positive/negative DNS cache.
    pub cache: bool,
    /// Maximum cache entries.
    pub cache_size: usize,
    /// Query timeout.
    #[serde(with = "humantime_serde")]
    pub timeout: Duration,
    /// Enable Happy Eyeballs (RFC 8305) parallel IPv4/IPv6 racing.
    pub happy_eyeballs: bool,
    /// Delay before the second address family is attempted.
    #[serde(with = "humantime_serde")]
    pub happy_eyeballs_delay: Duration,
}

impl Default for DnsConfig {
    fn default() -> Self {
        DnsConfig {
            local_resolution: true,
            servers: Vec::new(),
            cache: true,
            cache_size: 10_000,
            timeout: Duration::from_secs(5),
            happy_eyeballs: true,
            happy_eyeballs_delay: Duration::from_millis(250),
        }
    }
}

/// Access-control lists and Geo-IP filtering.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AclConfig {
    /// If non-empty, only these source CIDRs may connect (whitelist).
    pub allow_cidrs: Vec<String>,
    /// Source CIDRs that are always rejected (blacklist).
    pub deny_cidrs: Vec<String>,
    /// Destination CIDRs clients are forbidden from reaching.
    pub deny_dst_cidrs: Vec<String>,
    /// Destination ports clients are forbidden from reaching.
    pub deny_dst_ports: Vec<u16>,
    /// Path to a MaxMind GeoLite2 Country mmdb for geo filtering (optional).
    pub geoip_db: Option<String>,
    /// Allowed ISO country codes (empty = allow all).
    pub allow_countries: Vec<String>,
    /// Blocked ISO country codes.
    pub deny_countries: Vec<String>,
}

/// Token-bucket rate limiting settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimitConfig {
    /// Enable per-source-IP connection rate limiting.
    pub enabled: bool,
    /// Sustained new connections per second per source IP.
    pub per_ip_per_second: u32,
    /// Burst allowance.
    pub burst: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        RateLimitConfig {
            enabled: true,
            per_ip_per_second: 50,
            burst: 100,
        }
    }
}

/// Brute-force / fail2ban-style protection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BruteForceConfig {
    /// Enable auth-failure tracking and temporary IP bans.
    pub enabled: bool,
    /// Number of auth failures within `window` before a ban is applied.
    pub max_failures: u32,
    /// Sliding window during which failures are counted.
    #[serde(with = "humantime_serde")]
    pub window: Duration,
    /// Ban duration once the threshold is crossed.
    #[serde(with = "humantime_serde")]
    pub ban_duration: Duration,
    /// Optional path to append banned IPs for external fail2ban integration.
    pub ban_log: Option<String>,
}

impl Default for BruteForceConfig {
    fn default() -> Self {
        BruteForceConfig {
            enabled: true,
            max_failures: 5,
            window: Duration::from_secs(60),
            ban_duration: Duration::from_secs(600),
            ban_log: None,
        }
    }
}

/// TLS / mTLS configuration for wrapping the SOCKS5 stream.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsConfig {
    /// Wrap the SOCKS5 listener in TLS.
    pub enabled: bool,
    /// Server certificate chain (PEM).
    pub cert: Option<String>,
    /// Server private key (PEM).
    pub key: Option<String>,
    /// Require and verify client certificates (mutual TLS).
    pub require_client_cert: bool,
    /// CA bundle used to verify client certificates (PEM).
    pub client_ca: Option<String>,
}

/// Logging configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    /// Minimum level.
    pub level: String,
    /// Output format.
    pub format: LogFormat,
    /// Optional directory for rolling file logs.
    pub directory: Option<String>,
    /// File-name prefix when file logging is enabled.
    pub file_prefix: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        LoggingConfig {
            level: "info".to_string(),
            format: LogFormat::Json,
            directory: None,
            file_prefix: "socks5".to_string(),
        }
    }
}

/// REST management API configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiConfig {
    /// Enable the REST API server.
    pub enabled: bool,
    /// Bind address for the API.
    pub listen: SocketAddr,
    /// JWT signing secret (HS256). Override via env in production.
    pub jwt_secret: String,
    /// JWT token lifetime.
    #[serde(with = "humantime_serde")]
    pub jwt_ttl: Duration,
    /// Static API keys granting full access (in addition to database keys).
    pub api_keys: Vec<String>,
    /// Directory of static dashboard assets to serve (optional).
    pub dashboard_dir: Option<String>,
    /// Bootstrap admin username (created on first run if absent).
    pub admin_username: String,
    /// Bootstrap admin password (Argon2 PHC hash).
    pub admin_password_hash: Option<String>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        ApiConfig {
            enabled: true,
            listen: "127.0.0.1:8080".parse().unwrap(),
            jwt_secret: "change-me-in-production".to_string(),
            jwt_ttl: Duration::from_secs(3600),
            api_keys: Vec::new(),
            dashboard_dir: None,
            admin_username: "admin".to_string(),
            admin_password_hash: None,
        }
    }
}

/// Prometheus metrics endpoint configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsConfig {
    /// Enable the metrics/health endpoints.
    pub enabled: bool,
    /// Bind address for metrics + health probes.
    pub listen: SocketAddr,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        MetricsConfig {
            enabled: true,
            listen: "127.0.0.1:9090".parse().unwrap(),
        }
    }
}

/// Database backend selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[allow(missing_docs)]
pub enum DatabaseDriver {
    #[default]
    Sqlite,
    Postgres,
    Mysql,
}

/// Database configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DatabaseConfig {
    /// Whether persistence is enabled at all. When disabled, only static/config
    /// users are available and no repository is created.
    pub enabled: bool,
    /// Which backend to use.
    pub driver: DatabaseDriver,
    /// Connection URL (e.g. `sqlite://data/socks5.db`,
    /// `postgres://user:pass@host/db`, `mysql://user:pass@host/db`).
    pub url: String,
    /// Maximum pool connections.
    pub max_connections: u32,
    /// Minimum idle pool connections.
    pub min_connections: u32,
    /// Connection acquire timeout.
    #[serde(with = "humantime_serde")]
    pub acquire_timeout: Duration,
    /// Run migrations automatically at startup.
    pub auto_migrate: bool,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        DatabaseConfig {
            enabled: true,
            driver: DatabaseDriver::Sqlite,
            url: "sqlite://socks5.db?mode=rwc".to_string(),
            max_connections: 20,
            min_connections: 2,
            acquire_timeout: Duration::from_secs(10),
            auto_migrate: true,
        }
    }
}

/// UDP relay configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UdpConfig {
    /// Enable UDP ASSOCIATE support.
    pub enabled: bool,
    /// Maximum UDP datagram size accepted on the relay socket.
    pub max_packet_size: usize,
    /// Idle timeout for a UDP association.
    #[serde(with = "humantime_serde")]
    pub session_timeout: Duration,
    /// Behave as a full-cone NAT (accept inbound from any peer to the relay).
    pub full_cone: bool,
    /// Public IP address advertised to clients in the UDP ASSOCIATE reply.
    ///
    /// Set this to the server's publicly reachable IP when running behind NAT or
    /// in a Docker bridge network. Otherwise the relay's container-internal bind
    /// IP is advertised and clients (e.g. VoIP apps) cannot reach the relay, so
    /// media never flows. When `None`, the relay's local bind IP is advertised
    /// (correct only for host networking or a directly routable bind address).
    pub advertised_ip: Option<IpAddr>,
    /// Lowest UDP relay port (inclusive). `0` = an ephemeral OS-assigned port.
    ///
    /// Set a fixed range when running in a Docker bridge network so the ports can
    /// be published (`-p MIN-MAX:MIN-MAX/udp`); the relay picks the first free
    /// port in `[relay_port_min, relay_port_max]`.
    pub relay_port_min: u16,
    /// Highest UDP relay port (inclusive). Ignored when `relay_port_min` is `0`.
    pub relay_port_max: u16,
}

impl Default for UdpConfig {
    fn default() -> Self {
        UdpConfig {
            enabled: true,
            max_packet_size: 65_507,
            session_timeout: Duration::from_secs(60),
            full_cone: true,
            advertised_ip: None,
            relay_port_min: 0,
            relay_port_max: 0,
        }
    }
}

impl Config {
    /// Load configuration from a file, applying environment overrides and
    /// validating the result.
    pub fn load(path: impl AsRef<Path>) -> Result<Config> {
        let path = path.as_ref();
        let format = ConfigFormat::from_path(path)?;
        let raw = std::fs::read_to_string(path)
            .map_err(|e| Error::Config(format!("cannot read {}: {e}", path.display())))?;
        let mut config = Self::from_str(&raw, format)?;
        config.apply_env_overrides();
        config.validate()?;
        Ok(config)
    }

    /// Parse configuration from a string in the given format.
    pub fn from_str(raw: &str, format: ConfigFormat) -> Result<Config> {
        let config = match format {
            ConfigFormat::Yaml => serde_yaml::from_str(raw)
                .map_err(|e| Error::Config(format!("yaml parse error: {e}")))?,
            ConfigFormat::Toml => {
                toml::from_str(raw).map_err(|e| Error::Config(format!("toml parse error: {e}")))?
            }
            ConfigFormat::Json => serde_json::from_str(raw)
                .map_err(|e| Error::Config(format!("json parse error: {e}")))?,
        };
        Ok(config)
    }

    /// Overlay environment variables (prefix `SOCKS5_`) onto the config. This
    /// keeps secrets out of files in production. Only the most security-sensitive
    /// fields are supported to keep the surface predictable.
    pub fn apply_env_overrides(&mut self) {
        if let Ok(v) = std::env::var("SOCKS5_SERVER_LISTEN")
            && let Ok(addr) = v.parse()
        {
            self.server.listen = addr;
        }
        if let Ok(v) = std::env::var("SOCKS5_LOG_LEVEL") {
            self.logging.level = v;
        }
        if let Ok(v) = std::env::var("SOCKS5_JWT_SECRET") {
            self.api.jwt_secret = v;
        }
        if let Ok(v) = std::env::var("SOCKS5_DATABASE_URL") {
            self.database.url = v;
        }
        if let Ok(v) = std::env::var("SOCKS5_API_LISTEN")
            && let Ok(addr) = v.parse()
        {
            self.api.listen = addr;
        }
        if let Ok(v) = std::env::var("SOCKS5_METRICS_LISTEN")
            && let Ok(addr) = v.parse()
        {
            self.metrics.listen = addr;
        }
        if let Ok(v) = std::env::var("SOCKS5_ADMIN_PASSWORD_HASH") {
            self.api.admin_password_hash = Some(v);
        }
        if let Ok(v) = std::env::var("SOCKS5_UDP_ADVERTISED_IP")
            && !v.trim().is_empty()
        {
            match v.parse() {
                Ok(ip) => self.udp.advertised_ip = Some(ip),
                Err(_) => {
                    tracing::warn!(value = %v, "invalid SOCKS5_UDP_ADVERTISED_IP; ignoring")
                }
            }
        }
        if let Ok(v) = std::env::var("SOCKS5_UDP_RELAY_PORT_MIN")
            && let Ok(port) = v.trim().parse()
        {
            self.udp.relay_port_min = port;
        }
        if let Ok(v) = std::env::var("SOCKS5_UDP_RELAY_PORT_MAX")
            && let Ok(port) = v.trim().parse()
        {
            self.udp.relay_port_max = port;
        }
    }

    /// Validate cross-field invariants. Delegates to the `validate` submodule.
    pub fn validate(&self) -> Result<()> {
        validate::validate(self)
    }

    /// Stricter validation for the live server: additionally rejects insecure
    /// placeholder secrets so production can't boot with shipped defaults.
    pub fn validate_production(&self) -> Result<()> {
        validate::validate_production(self)
    }

    /// Serialize to a pretty string in the given format (used by CLI `validate`).
    pub fn to_string_pretty(&self, format: ConfigFormat) -> Result<String> {
        match format {
            ConfigFormat::Yaml => {
                serde_yaml::to_string(self).map_err(|e| Error::Config(e.to_string()))
            }
            ConfigFormat::Toml => {
                toml::to_string_pretty(self).map_err(|e| Error::Config(e.to_string()))
            }
            ConfigFormat::Json => {
                serde_json::to_string_pretty(self).map_err(|e| Error::Config(e.to_string()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let cfg = Config::default();
        cfg.validate().unwrap();
        assert_eq!(cfg.server.listen.port(), 1080);
        assert!(cfg.auth.enable_userpass);
    }

    #[test]
    fn yaml_json_toml_roundtrip() {
        let cfg = Config::default();
        for fmt in [ConfigFormat::Yaml, ConfigFormat::Json, ConfigFormat::Toml] {
            let text = cfg.to_string_pretty(fmt).unwrap();
            let parsed = Config::from_str(&text, fmt).unwrap();
            assert_eq!(parsed.server.listen, cfg.server.listen);
            assert_eq!(parsed.udp.max_packet_size, cfg.udp.max_packet_size);
        }
    }

    #[test]
    fn validation_rejects_no_auth_methods() {
        let mut cfg = Config::default();
        cfg.auth.allow_no_auth = false;
        cfg.auth.enable_userpass = false;
        cfg.auth.enable_gssapi = false;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validation_rejects_short_jwt_secret() {
        let mut cfg = Config::default();
        cfg.api.enabled = true;
        cfg.api.jwt_secret = "short".into();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn production_validation_rejects_placeholder_secret() {
        let mut cfg = Config::default();
        cfg.api.enabled = true;
        // The shipped default must never pass production validation.
        assert!(cfg.validate_production().is_err());

        // A strong, non-placeholder secret passes.
        cfg.api.jwt_secret = "b8f2c1a09d7e4f63a15c2e8b7d4906fa3c1e9b0d".into();
        cfg.validate_production().unwrap();
    }

    #[test]
    fn production_validation_skips_api_checks_when_disabled() {
        let mut cfg = Config::default();
        cfg.api.enabled = false;
        // With the API off, the placeholder secret is irrelevant.
        cfg.validate_production().unwrap();
    }

    #[test]
    fn env_override_applies() {
        // Edition 2024: set_var/remove_var are unsafe (may race with other threads).
        unsafe {
            std::env::set_var("SOCKS5_LOG_LEVEL", "debug");
        }
        let mut cfg = Config::default();
        cfg.apply_env_overrides();
        assert_eq!(cfg.logging.level, "debug");
        unsafe {
            std::env::remove_var("SOCKS5_LOG_LEVEL");
        }
    }
}
