//! User manager: authenticates credentials against inline (config) users and the
//! optional database repository, enforces per-user concurrency limits, and
//! accounts bandwidth usage.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use chrono::Utc;
use dashmap::DashMap;
use uuid::Uuid;

use super::model::User;
use super::password::verify_password;
use crate::config::AuthConfig;
use crate::db::UserRepository;
use crate::error::{Error, Result};

/// A minimal principal returned after successful authentication and carried for
/// the lifetime of a session.
#[derive(Debug, Clone)]
pub struct Principal {
    /// User UUID (nil for anonymous / no-auth sessions).
    pub uuid: Uuid,
    /// Tenant the user belongs to.
    pub tenant_id: Uuid,
    /// Login name.
    pub username: String,
    /// Per-connection speed limit in bytes/sec (0 = unlimited).
    pub speed_limit: i64,
    /// Remaining bandwidth this cycle (i64::MAX when unlimited).
    pub bandwidth_limit: i64,
}

impl Principal {
    /// The anonymous principal used for no-auth sessions.
    pub fn anonymous() -> Principal {
        Principal {
            uuid: Uuid::nil(),
            tenant_id: Uuid::nil(),
            username: "anonymous".into(),
            speed_limit: 0,
            bandwidth_limit: 0,
        }
    }
}

/// Authenticates users and tracks concurrency + usage.
pub struct UserManager {
    /// Inline users from config: username -> argon2 hash.
    static_users: DashMap<String, String>,
    /// Optional persistent repository.
    repo: Option<Arc<dyn UserRepository>>,
    /// Live per-user concurrent connection counters (shared with guards).
    concurrency: Arc<DashMap<Uuid, AtomicI64>>,
}

impl UserManager {
    /// Build a manager from auth config and an optional repository.
    pub fn new(cfg: &AuthConfig, repo: Option<Arc<dyn UserRepository>>) -> Arc<UserManager> {
        let static_users = DashMap::new();
        for u in &cfg.static_users {
            static_users.insert(u.username.clone(), u.password_hash.clone());
        }
        Arc::new(UserManager {
            static_users,
            repo,
            concurrency: Arc::new(DashMap::new()),
        })
    }

    /// Replace the inline config users after a configuration reload. Database
    /// users are unaffected; they are read live on every authentication.
    pub fn reload_static_users(&self, cfg: &AuthConfig) {
        self.static_users.clear();
        for u in &cfg.static_users {
            self.static_users
                .insert(u.username.clone(), u.password_hash.clone());
        }
    }

    /// Authenticate a username/password pair. On success returns a [`Principal`]
    /// and an RAII [`ConcurrencyGuard`] that decrements the live counter on drop.
    pub async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<(Principal, ConcurrencyGuard)> {
        // 1. Inline config users take precedence and never expire.
        if let Some(hash) = self.static_users.get(username) {
            verify_password(password, hash.value())?;
            let principal = Principal {
                uuid: Uuid::nil(),
                tenant_id: Uuid::nil(),
                username: username.to_string(),
                speed_limit: 0,
                bandwidth_limit: 0,
            };
            let guard = self.acquire_slot(principal.uuid, 0)?;
            return Ok((principal, guard));
        }

        // 2. Database-backed users.
        let repo = self
            .repo
            .as_ref()
            .ok_or_else(|| Error::Auth("unknown user".into()))?;
        let user: User = repo
            .find_by_username(username)
            .await?
            .ok_or_else(|| Error::Auth("unknown user".into()))?;

        verify_password(password, &user.password_hash)?;
        user.is_usable(Utc::now()).map_err(Error::Auth)?;

        let guard = self.acquire_slot(user.uuid, user.concurrent_limit)?;
        let principal = Principal {
            uuid: user.uuid,
            tenant_id: user.tenant_id,
            username: user.username.clone(),
            speed_limit: user.speed_limit,
            bandwidth_limit: if user.bandwidth_limit == 0 {
                0
            } else {
                (user.bandwidth_limit - user.total_usage()).max(0)
            },
        };
        Ok((principal, guard))
    }

    /// A concurrency guard for anonymous (no-auth) sessions. Never fails.
    pub fn anonymous_guard(&self) -> ConcurrencyGuard {
        self.acquire_slot(Uuid::nil(), 0)
            .expect("nil-user slot with no limit is infallible")
    }

    /// Reserve a concurrency slot for a user, honoring `concurrent_limit`.
    fn acquire_slot(&self, uuid: Uuid, limit: i64) -> Result<ConcurrencyGuard> {
        {
            let counter = self
                .concurrency
                .entry(uuid)
                .or_insert_with(|| AtomicI64::new(0));
            let current = counter.fetch_add(1, Ordering::SeqCst) + 1;
            if limit > 0 && current > limit {
                counter.fetch_sub(1, Ordering::SeqCst);
                return Err(Error::AccessDenied(format!(
                    "concurrent connection limit ({limit}) reached"
                )));
            }
        }
        Ok(ConcurrencyGuard {
            uuid,
            concurrency: self.concurrency.clone(),
        })
    }

    /// Persist bandwidth usage for a user after a session ends (best-effort).
    pub async fn record_usage(&self, uuid: Uuid, uploaded: u64, downloaded: u64) {
        if uuid.is_nil() {
            return;
        }
        if let Some(repo) = &self.repo
            && let Err(e) = repo
                .add_usage(uuid, uploaded as i64, downloaded as i64)
                .await
        {
            tracing::warn!(error = %e, %uuid, "failed to persist usage");
        }
    }

    /// Current number of concurrent connections for a user.
    pub fn concurrent(&self, uuid: Uuid) -> i64 {
        self.concurrency
            .get(&uuid)
            .map(|c| c.load(Ordering::SeqCst))
            .unwrap_or(0)
    }
}

/// RAII guard that releases a user's concurrency slot on drop.
pub struct ConcurrencyGuard {
    uuid: Uuid,
    concurrency: Arc<DashMap<Uuid, AtomicI64>>,
}

impl Drop for ConcurrencyGuard {
    fn drop(&mut self) {
        if let Some(counter) = self.concurrency.get(&self.uuid) {
            counter.fetch_sub(1, Ordering::SeqCst);
        }
    }
}
