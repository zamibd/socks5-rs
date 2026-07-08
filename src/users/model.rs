//! Domain models for users and tenants.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Account lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserStatus {
    /// Account may authenticate and proxy.
    Active,
    /// Temporarily disabled by an operator.
    Suspended,
    /// Permanently disabled.
    Disabled,
}

impl UserStatus {
    /// Parse from the database string representation. Infallible: unknown values
    /// map to [`UserStatus::Active`], so this is not a `std::str::FromStr` impl.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> UserStatus {
        match s {
            "suspended" => UserStatus::Suspended,
            "disabled" => UserStatus::Disabled,
            _ => UserStatus::Active,
        }
    }
    /// Database string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            UserStatus::Active => "active",
            UserStatus::Suspended => "suspended",
            UserStatus::Disabled => "disabled",
        }
    }
}

/// How usage counters reset over time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResetCycle {
    /// Never automatically reset.
    None,
    /// Reset at the start of each day.
    Daily,
    /// Reset at the start of each week.
    Weekly,
    /// Reset at the start of each month.
    Monthly,
}

impl ResetCycle {
    /// Parse from the database string representation. Infallible: unknown values
    /// map to [`ResetCycle::None`], so this is not a `std::str::FromStr` impl.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> ResetCycle {
        match s {
            "daily" => ResetCycle::Daily,
            "weekly" => ResetCycle::Weekly,
            "monthly" => ResetCycle::Monthly,
            _ => ResetCycle::None,
        }
    }
    /// Database string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            ResetCycle::None => "none",
            ResetCycle::Daily => "daily",
            ResetCycle::Weekly => "weekly",
            ResetCycle::Monthly => "monthly",
        }
    }
}

/// A proxy user account with full enterprise metadata and quota tracking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    /// Stable unique identifier.
    pub uuid: Uuid,
    /// Owning tenant (nil UUID for the default tenant).
    pub tenant_id: Uuid,
    /// Login name (unique per tenant).
    pub username: String,
    /// Argon2 PHC password hash.
    #[serde(skip_serializing)]
    pub password_hash: String,
    /// Account status.
    pub status: UserStatus,
    /// Optional expiry; after this instant the account cannot authenticate.
    pub expires_at: Option<DateTime<Utc>>,
    /// Lifetime maximum number of connections (0 = unlimited).
    pub connection_limit: i64,
    /// Maximum simultaneous connections (0 = unlimited).
    pub concurrent_limit: i64,
    /// Per-connection speed limit in bytes/sec (0 = unlimited).
    pub speed_limit: i64,
    /// Total bandwidth quota in bytes for the current cycle (0 = unlimited).
    pub bandwidth_limit: i64,
    /// Bytes uploaded in the current cycle.
    pub upload_usage: i64,
    /// Bytes downloaded in the current cycle.
    pub download_usage: i64,
    /// How usage resets.
    pub reset_cycle: ResetCycle,
    /// Free-form operator notes.
    pub notes: Option<String>,
    /// Arbitrary tags for grouping / filtering.
    pub tags: Vec<String>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last-modification timestamp.
    pub updated_at: DateTime<Utc>,
}

impl User {
    /// Total bytes used this cycle.
    pub fn total_usage(&self) -> i64 {
        self.upload_usage.saturating_add(self.download_usage)
    }

    /// Whether the account is presently allowed to authenticate.
    pub fn is_usable(&self, now: DateTime<Utc>) -> Result<(), String> {
        if self.status != UserStatus::Active {
            return Err(format!("account is {}", self.status.as_str()));
        }
        if let Some(exp) = self.expires_at
            && now >= exp
        {
            return Err("account has expired".into());
        }
        if self.bandwidth_limit > 0 && self.total_usage() >= self.bandwidth_limit {
            return Err("bandwidth quota exhausted".into());
        }
        Ok(())
    }
}

/// A tenant in the multi-tenant (SaaS) model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tenant {
    /// Unique identifier.
    pub id: Uuid,
    /// Human-readable name.
    pub name: String,
    /// Maximum number of users allowed (0 = unlimited).
    pub user_limit: i64,
    /// Aggregate bandwidth quota in bytes (0 = unlimited).
    pub bandwidth_limit: i64,
    /// API key hash used to authenticate tenant-scoped API calls.
    #[serde(skip_serializing)]
    pub api_key_hash: String,
    /// Tenant status.
    pub status: UserStatus,
    /// Optional expiry.
    pub expires_at: Option<DateTime<Utc>>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last-modification timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Aggregated statistics for a tenant.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TenantStats {
    /// Number of users.
    pub user_count: i64,
    /// Total upload bytes across all users.
    pub total_upload: i64,
    /// Total download bytes across all users.
    pub total_download: i64,
}
