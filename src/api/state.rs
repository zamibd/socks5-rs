//! Shared state for the API router.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use super::auth::hash_api_key;
use crate::config::ApiConfig;
use crate::server::context::ServerContext;

/// Cloneable state injected into every API handler.
#[derive(Clone)]
pub struct ApiState {
    /// The shared server context (services + optional database).
    pub ctx: Arc<ServerContext>,
    /// JWT signing secret.
    pub jwt_secret: String,
    /// JWT lifetime.
    pub jwt_ttl: Duration,
    /// Hashes of statically-configured API keys.
    pub static_api_key_hashes: Arc<HashSet<String>>,
    /// Bootstrap admin username.
    pub admin_username: String,
    /// Bootstrap admin password hash (Argon2), if configured.
    pub admin_password_hash: Option<String>,
}

impl ApiState {
    /// Build API state from config + server context.
    pub fn new(cfg: &ApiConfig, ctx: Arc<ServerContext>) -> ApiState {
        let hashes: HashSet<String> = cfg.api_keys.iter().map(|k| hash_api_key(k)).collect();
        ApiState {
            ctx,
            jwt_secret: cfg.jwt_secret.clone(),
            jwt_ttl: cfg.jwt_ttl,
            static_api_key_hashes: Arc::new(hashes),
            admin_username: cfg.admin_username.clone(),
            admin_password_hash: cfg.admin_password_hash.clone(),
        }
    }
}
