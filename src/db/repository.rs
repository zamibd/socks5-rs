//! Repository traits (ports) decoupling business logic from the concrete
//! database backend. Following the repository pattern, higher layers depend only
//! on these traits; the sqlx implementation lives in `sqlx_impl`.

use async_trait::async_trait;
use uuid::Uuid;

use crate::error::Result;
use crate::users::model::{Tenant, TenantStats, User};

/// Filtering / pagination parameters for list queries.
#[derive(Debug, Clone, Default)]
pub struct ListParams {
    /// Restrict to a tenant (None = all tenants).
    pub tenant_id: Option<Uuid>,
    /// Maximum rows to return (0 = default of 100).
    pub limit: i64,
    /// Rows to skip.
    pub offset: i64,
}

/// Persistence operations for [`User`] entities.
#[async_trait]
pub trait UserRepository: Send + Sync {
    /// Create a new user.
    async fn create(&self, user: &User) -> Result<()>;
    /// Look up a user by UUID.
    async fn find(&self, uuid: Uuid) -> Result<Option<User>>;
    /// Look up a user by login name.
    async fn find_by_username(&self, username: &str) -> Result<Option<User>>;
    /// List users with optional tenant filter + pagination.
    async fn list(&self, params: &ListParams) -> Result<Vec<User>>;
    /// Persist a full update to an existing user.
    async fn update(&self, user: &User) -> Result<()>;
    /// Delete a user by UUID.
    async fn delete(&self, uuid: Uuid) -> Result<()>;
    /// Atomically add upload/download usage to a user.
    async fn add_usage(&self, uuid: Uuid, upload: i64, download: i64) -> Result<()>;
    /// Reset a user's usage counters to zero.
    async fn reset_usage(&self, uuid: Uuid) -> Result<()>;
    /// Count users (optionally scoped to a tenant).
    async fn count(&self, tenant_id: Option<Uuid>) -> Result<i64>;
}

/// Persistence operations for [`Tenant`] entities.
#[async_trait]
pub trait TenantRepository: Send + Sync {
    /// Create a new tenant.
    async fn create(&self, tenant: &Tenant) -> Result<()>;
    /// Look up a tenant by UUID.
    async fn find(&self, id: Uuid) -> Result<Option<Tenant>>;
    /// Look up a tenant by API-key hash.
    async fn find_by_api_key_hash(&self, hash: &str) -> Result<Option<Tenant>>;
    /// List all tenants.
    async fn list(&self) -> Result<Vec<Tenant>>;
    /// Update a tenant.
    async fn update(&self, tenant: &Tenant) -> Result<()>;
    /// Delete a tenant.
    async fn delete(&self, id: Uuid) -> Result<()>;
    /// Aggregate statistics for a tenant.
    async fn stats(&self, id: Uuid) -> Result<TenantStats>;
}
