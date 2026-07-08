//! Configuration validation: enforce invariants that cannot be expressed by the
//! type system alone, producing actionable error messages.

use super::Config;
use crate::error::{Error, Result};

/// Validate a fully-parsed configuration.
pub fn validate(cfg: &Config) -> Result<()> {
    // At least one auth method must be usable.
    if !cfg.auth.allow_no_auth && !cfg.auth.enable_userpass && !cfg.auth.enable_gssapi {
        return Err(Error::Config(
            "no authentication method enabled; enable at least one of \
             auth.allow_no_auth, auth.enable_userpass, auth.enable_gssapi"
                .into(),
        ));
    }

    if cfg.server.buffer_size == 0 {
        return Err(Error::Config("server.buffer_size must be > 0".into()));
    }

    if cfg.server.buffer_size < 1024 {
        return Err(Error::Config(
            "server.buffer_size should be at least 1024 bytes for reasonable throughput".into(),
        ));
    }

    // TLS requires a cert + key pair.
    if cfg.tls.enabled {
        if cfg.tls.cert.is_none() || cfg.tls.key.is_none() {
            return Err(Error::Config(
                "tls.enabled requires tls.cert and tls.key".into(),
            ));
        }
        if cfg.tls.require_client_cert && cfg.tls.client_ca.is_none() {
            return Err(Error::Config(
                "tls.require_client_cert requires tls.client_ca".into(),
            ));
        }
    }

    // Validate CIDR syntax up-front so we fail fast rather than at connect time.
    for cidr in cfg
        .acl
        .allow_cidrs
        .iter()
        .chain(cfg.acl.deny_cidrs.iter())
        .chain(cfg.acl.deny_dst_cidrs.iter())
    {
        crate::security::acl::parse_cidr(cidr)
            .map_err(|e| Error::Config(format!("invalid CIDR '{cidr}': {e}")))?;
    }

    // Validate inline user password hashes look like Argon2 PHC strings.
    for user in &cfg.auth.static_users {
        if !user.password_hash.starts_with("$argon2") {
            return Err(Error::Config(format!(
                "static user '{}' password_hash is not a valid argon2 hash",
                user.username
            )));
        }
    }

    if cfg.database.enabled && cfg.database.url.trim().is_empty() {
        return Err(Error::Config(
            "database.enabled is true but database.url is empty".into(),
        ));
    }

    if cfg.api.enabled && cfg.api.jwt_secret.len() < 16 {
        return Err(Error::Config(
            "api.jwt_secret must be at least 16 characters".into(),
        ));
    }

    if cfg.udp.enabled && cfg.udp.max_packet_size == 0 {
        return Err(Error::Config("udp.max_packet_size must be > 0".into()));
    }

    Ok(())
}

/// Known insecure placeholder secrets shipped in examples/defaults. Refusing
/// these prevents the single most common production footgun.
const INSECURE_SECRETS: &[&str] = &[
    "change-me-in-production",
    "change-me-to-a-long-random-secret",
    "please-change-this-to-a-long-random-secret",
    "changeme",
    "secret",
];

/// Stricter validation applied only when actually starting the server (not in
/// unit tests or `validate-config` on a scaffold). Rejects insecure defaults so
/// a server can never boot into production with a shipped placeholder secret.
pub fn validate_production(cfg: &Config) -> Result<()> {
    validate(cfg)?;

    if cfg.api.enabled {
        let secret = cfg.api.jwt_secret.trim();
        if INSECURE_SECRETS.contains(&secret) {
            return Err(Error::Config(
                "api.jwt_secret is a known insecure placeholder; set it to a random \
                 value (e.g. `openssl rand -hex 32`) via SOCKS5_JWT_SECRET or config"
                    .into(),
            ));
        }
        if cfg.api.jwt_secret.len() < 32 {
            return Err(Error::Config(
                "api.jwt_secret must be at least 32 characters for production use".into(),
            ));
        }
        // The API is unusable for interactive login without an admin hash; warn
        // unless static API keys are configured for machine access.
        if cfg.api.admin_password_hash.is_none() && cfg.api.api_keys.is_empty() {
            tracing::warn!(
                "api.enabled but neither admin_password_hash nor api_keys is set; \
                 the REST API cannot authenticate any caller"
            );
        }
    }

    // No-auth on a public listener is almost always a mistake.
    if cfg.auth.allow_no_auth && !cfg.auth.enable_userpass {
        tracing::warn!(
            "auth.allow_no_auth is enabled without user/password auth; the proxy \
             is OPEN to anyone who can reach it"
        );
    }

    Ok(())
}
