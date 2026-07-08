//! Concrete repository implementation over sqlx's backend-agnostic `Any` driver.
//!
//! To remain portable across SQLite, PostgreSQL, and MySQL we store all columns
//! using the lowest-common-denominator types (`TEXT` and `BIGINT`), encode
//! timestamps as RFC 3339 strings, UUIDs as their canonical hyphenated text, and
//! tag lists as JSON. Placeholder syntax differs between backends (`$1` for
//! Postgres, `?` elsewhere), so queries are built through a small `Ph` helper.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::any::{AnyPoolOptions, AnyRow};
use sqlx::{AnyPool, AssertSqlSafe, Row};
use uuid::Uuid;

use super::repository::{ListParams, TenantRepository, UserRepository};
use crate::config::{DatabaseConfig, DatabaseDriver};
use crate::error::{Error, Result};
use crate::users::model::{ResetCycle, Tenant, TenantStats, User, UserStatus};

fn db_err<E: std::fmt::Display>(e: E) -> Error {
    Error::Database(e.to_string())
}

/// Execute a dynamically-built SQL string.
///
/// Placeholders differ by backend (`?` vs `$n`) but all user data is bound via
/// parameters — never interpolated. Audited per sqlx 0.9 `SqlSafeStr` requirements.
fn dynamic_query(sql: &str) -> sqlx::query::Query<'_, sqlx::Any, sqlx::any::AnyArguments> {
    sqlx::query(AssertSqlSafe(sql))
}

/// Placeholder generator that adapts to the active backend.
#[derive(Clone, Copy)]
struct Ph {
    postgres: bool,
}

impl Ph {
    /// Nth (1-based) positional placeholder.
    fn n(&self, i: usize) -> String {
        if self.postgres {
            format!("${i}")
        } else {
            "?".to_string()
        }
    }
}

/// A database handle wrapping a connection pool and its driver kind.
#[derive(Clone)]
pub struct Database {
    pool: AnyPool,
    #[allow(dead_code)]
    driver: DatabaseDriver,
    /// Whether the active backend is PostgreSQL (determines placeholder syntax).
    postgres: bool,
}

impl Database {
    /// Connect using the configured driver + URL and build a pool.
    ///
    /// The placeholder dialect is derived from the URL scheme so that a Postgres
    /// URL always uses `$n` placeholders even if the config `driver` field is
    /// left at its default.
    pub async fn connect(cfg: &DatabaseConfig) -> Result<Database> {
        // Register the built-in Any drivers exactly once per process.
        sqlx::any::install_default_drivers();

        let pool = AnyPoolOptions::new()
            .max_connections(cfg.max_connections)
            .min_connections(cfg.min_connections)
            .acquire_timeout(cfg.acquire_timeout)
            .connect(&cfg.url)
            .await
            .map_err(db_err)?;

        let postgres =
            cfg.url.starts_with("postgres") || matches!(cfg.driver, DatabaseDriver::Postgres);

        Ok(Database {
            pool,
            driver: cfg.driver,
            postgres,
        })
    }

    fn ph(&self) -> Ph {
        Ph {
            postgres: self.postgres,
        }
    }

    /// Access the underlying pool (used by API health checks).
    pub fn pool(&self) -> &AnyPool {
        &self.pool
    }

    /// Create the schema if it does not exist. Uses portable DDL.
    pub async fn migrate(&self) -> Result<()> {
        let statements = [
            r#"CREATE TABLE IF NOT EXISTS tenants (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                user_limit BIGINT NOT NULL DEFAULT 0,
                bandwidth_limit BIGINT NOT NULL DEFAULT 0,
                api_key_hash TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'active',
                expires_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )"#,
            r#"CREATE TABLE IF NOT EXISTS users (
                uuid TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL DEFAULT '',
                username TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                expires_at TEXT,
                connection_limit BIGINT NOT NULL DEFAULT 0,
                concurrent_limit BIGINT NOT NULL DEFAULT 0,
                speed_limit BIGINT NOT NULL DEFAULT 0,
                bandwidth_limit BIGINT NOT NULL DEFAULT 0,
                upload_usage BIGINT NOT NULL DEFAULT 0,
                download_usage BIGINT NOT NULL DEFAULT 0,
                reset_cycle TEXT NOT NULL DEFAULT 'none',
                notes TEXT,
                tags TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )"#,
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users (username)",
            "CREATE INDEX IF NOT EXISTS idx_users_tenant ON users (tenant_id)",
            "CREATE INDEX IF NOT EXISTS idx_tenants_apikey ON tenants (api_key_hash)",
        ];
        for stmt in statements {
            sqlx::query(stmt)
                .execute(&self.pool)
                .await
                .map_err(db_err)?;
        }
        Ok(())
    }
}

/// Decode a [`User`] from a database row.
fn row_to_user(row: &AnyRow) -> Result<User> {
    let uuid: String = row.try_get("uuid").map_err(db_err)?;
    let tenant_id: String = row.try_get("tenant_id").map_err(db_err)?;
    let expires_at: Option<String> = row.try_get("expires_at").map_err(db_err)?;
    let tags_json: String = row.try_get("tags").map_err(db_err)?;
    let status: String = row.try_get("status").map_err(db_err)?;
    let reset_cycle: String = row.try_get("reset_cycle").map_err(db_err)?;

    Ok(User {
        uuid: parse_uuid(&uuid)?,
        tenant_id: parse_uuid_or_nil(&tenant_id),
        username: row.try_get("username").map_err(db_err)?,
        password_hash: row.try_get("password_hash").map_err(db_err)?,
        status: UserStatus::from_str(&status),
        expires_at: parse_ts_opt(expires_at),
        connection_limit: row.try_get("connection_limit").map_err(db_err)?,
        concurrent_limit: row.try_get("concurrent_limit").map_err(db_err)?,
        speed_limit: row.try_get("speed_limit").map_err(db_err)?,
        bandwidth_limit: row.try_get("bandwidth_limit").map_err(db_err)?,
        upload_usage: row.try_get("upload_usage").map_err(db_err)?,
        download_usage: row.try_get("download_usage").map_err(db_err)?,
        reset_cycle: ResetCycle::from_str(&reset_cycle),
        notes: row.try_get("notes").map_err(db_err)?,
        tags: serde_json::from_str(&tags_json).unwrap_or_default(),
        created_at: parse_ts(&row.try_get::<String, _>("created_at").map_err(db_err)?)?,
        updated_at: parse_ts(&row.try_get::<String, _>("updated_at").map_err(db_err)?)?,
    })
}

fn row_to_tenant(row: &AnyRow) -> Result<Tenant> {
    let id: String = row.try_get("id").map_err(db_err)?;
    let expires_at: Option<String> = row.try_get("expires_at").map_err(db_err)?;
    let status: String = row.try_get("status").map_err(db_err)?;
    Ok(Tenant {
        id: parse_uuid(&id)?,
        name: row.try_get("name").map_err(db_err)?,
        user_limit: row.try_get("user_limit").map_err(db_err)?,
        bandwidth_limit: row.try_get("bandwidth_limit").map_err(db_err)?,
        api_key_hash: row.try_get("api_key_hash").map_err(db_err)?,
        status: UserStatus::from_str(&status),
        expires_at: parse_ts_opt(expires_at),
        created_at: parse_ts(&row.try_get::<String, _>("created_at").map_err(db_err)?)?,
        updated_at: parse_ts(&row.try_get::<String, _>("updated_at").map_err(db_err)?)?,
    })
}

fn parse_uuid(s: &str) -> Result<Uuid> {
    Uuid::parse_str(s).map_err(|e| Error::Database(format!("invalid uuid '{s}': {e}")))
}
fn parse_uuid_or_nil(s: &str) -> Uuid {
    Uuid::parse_str(s).unwrap_or_else(|_| Uuid::nil())
}
fn parse_ts(s: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| Error::Database(format!("invalid timestamp '{s}': {e}")))
}
fn parse_ts_opt(s: Option<String>) -> Option<DateTime<Utc>> {
    s.and_then(|v| DateTime::parse_from_rfc3339(&v).ok())
        .map(|d| d.with_timezone(&Utc))
}
fn ts(d: DateTime<Utc>) -> String {
    d.to_rfc3339()
}

#[async_trait]
impl UserRepository for Database {
    async fn create(&self, user: &User) -> Result<()> {
        let p = self.ph();
        let sql = format!(
            "INSERT INTO users (uuid, tenant_id, username, password_hash, status, expires_at, \
             connection_limit, concurrent_limit, speed_limit, bandwidth_limit, upload_usage, \
             download_usage, reset_cycle, notes, tags, created_at, updated_at) VALUES \
             ({},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{})",
            p.n(1),
            p.n(2),
            p.n(3),
            p.n(4),
            p.n(5),
            p.n(6),
            p.n(7),
            p.n(8),
            p.n(9),
            p.n(10),
            p.n(11),
            p.n(12),
            p.n(13),
            p.n(14),
            p.n(15),
            p.n(16),
            p.n(17),
        );
        dynamic_query(&sql)
            .bind(user.uuid.to_string())
            .bind(user.tenant_id.to_string())
            .bind(&user.username)
            .bind(&user.password_hash)
            .bind(user.status.as_str())
            .bind(user.expires_at.map(ts))
            .bind(user.connection_limit)
            .bind(user.concurrent_limit)
            .bind(user.speed_limit)
            .bind(user.bandwidth_limit)
            .bind(user.upload_usage)
            .bind(user.download_usage)
            .bind(user.reset_cycle.as_str())
            .bind(user.notes.clone())
            .bind(serde_json::to_string(&user.tags).unwrap_or_else(|_| "[]".into()))
            .bind(ts(user.created_at))
            .bind(ts(user.updated_at))
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn find(&self, uuid: Uuid) -> Result<Option<User>> {
        let p = self.ph();
        let sql = format!("SELECT * FROM users WHERE uuid = {}", p.n(1));
        let row = dynamic_query(&sql)
            .bind(uuid.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        row.as_ref().map(row_to_user).transpose()
    }

    async fn find_by_username(&self, username: &str) -> Result<Option<User>> {
        let p = self.ph();
        let sql = format!("SELECT * FROM users WHERE username = {}", p.n(1));
        let row = dynamic_query(&sql)
            .bind(username)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        row.as_ref().map(row_to_user).transpose()
    }

    async fn list(&self, params: &ListParams) -> Result<Vec<User>> {
        let limit = if params.limit <= 0 { 100 } else { params.limit };
        let p = self.ph();
        let rows = if let Some(tid) = params.tenant_id {
            let sql = format!(
                "SELECT * FROM users WHERE tenant_id = {} ORDER BY created_at DESC LIMIT {} OFFSET {}",
                p.n(1),
                p.n(2),
                p.n(3)
            );
            dynamic_query(&sql)
                .bind(tid.to_string())
                .bind(limit)
                .bind(params.offset)
                .fetch_all(&self.pool)
                .await
                .map_err(db_err)?
        } else {
            let sql = format!(
                "SELECT * FROM users ORDER BY created_at DESC LIMIT {} OFFSET {}",
                p.n(1),
                p.n(2)
            );
            dynamic_query(&sql)
                .bind(limit)
                .bind(params.offset)
                .fetch_all(&self.pool)
                .await
                .map_err(db_err)?
        };
        rows.iter().map(row_to_user).collect()
    }

    async fn update(&self, user: &User) -> Result<()> {
        let p = self.ph();
        let sql = format!(
            "UPDATE users SET tenant_id={}, username={}, password_hash={}, status={}, \
             expires_at={}, connection_limit={}, concurrent_limit={}, speed_limit={}, \
             bandwidth_limit={}, upload_usage={}, download_usage={}, reset_cycle={}, \
             notes={}, tags={}, updated_at={} WHERE uuid={}",
            p.n(1),
            p.n(2),
            p.n(3),
            p.n(4),
            p.n(5),
            p.n(6),
            p.n(7),
            p.n(8),
            p.n(9),
            p.n(10),
            p.n(11),
            p.n(12),
            p.n(13),
            p.n(14),
            p.n(15),
            p.n(16),
        );
        dynamic_query(&sql)
            .bind(user.tenant_id.to_string())
            .bind(&user.username)
            .bind(&user.password_hash)
            .bind(user.status.as_str())
            .bind(user.expires_at.map(ts))
            .bind(user.connection_limit)
            .bind(user.concurrent_limit)
            .bind(user.speed_limit)
            .bind(user.bandwidth_limit)
            .bind(user.upload_usage)
            .bind(user.download_usage)
            .bind(user.reset_cycle.as_str())
            .bind(user.notes.clone())
            .bind(serde_json::to_string(&user.tags).unwrap_or_else(|_| "[]".into()))
            .bind(ts(Utc::now()))
            .bind(user.uuid.to_string())
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn delete(&self, uuid: Uuid) -> Result<()> {
        let p = self.ph();
        let sql = format!("DELETE FROM users WHERE uuid = {}", p.n(1));
        dynamic_query(&sql)
            .bind(uuid.to_string())
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn add_usage(&self, uuid: Uuid, upload: i64, download: i64) -> Result<()> {
        let p = self.ph();
        let sql = format!(
            "UPDATE users SET upload_usage = upload_usage + {}, \
             download_usage = download_usage + {}, updated_at = {} WHERE uuid = {}",
            p.n(1),
            p.n(2),
            p.n(3),
            p.n(4)
        );
        dynamic_query(&sql)
            .bind(upload)
            .bind(download)
            .bind(ts(Utc::now()))
            .bind(uuid.to_string())
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn reset_usage(&self, uuid: Uuid) -> Result<()> {
        let p = self.ph();
        let sql = format!(
            "UPDATE users SET upload_usage = 0, download_usage = 0, updated_at = {} WHERE uuid = {}",
            p.n(1),
            p.n(2)
        );
        dynamic_query(&sql)
            .bind(ts(Utc::now()))
            .bind(uuid.to_string())
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn count(&self, tenant_id: Option<Uuid>) -> Result<i64> {
        let p = self.ph();
        let row = if let Some(tid) = tenant_id {
            let sql = format!(
                "SELECT COUNT(*) as c FROM users WHERE tenant_id = {}",
                p.n(1)
            );
            dynamic_query(&sql)
                .bind(tid.to_string())
                .fetch_one(&self.pool)
                .await
                .map_err(db_err)?
        } else {
            sqlx::query("SELECT COUNT(*) as c FROM users")
                .fetch_one(&self.pool)
                .await
                .map_err(db_err)?
        };
        Ok(row.try_get::<i64, _>("c").map_err(db_err)?)
    }
}

#[async_trait]
impl TenantRepository for Database {
    async fn create(&self, tenant: &Tenant) -> Result<()> {
        let p = self.ph();
        let sql = format!(
            "INSERT INTO tenants (id, name, user_limit, bandwidth_limit, api_key_hash, status, \
             expires_at, created_at, updated_at) VALUES ({},{},{},{},{},{},{},{},{})",
            p.n(1),
            p.n(2),
            p.n(3),
            p.n(4),
            p.n(5),
            p.n(6),
            p.n(7),
            p.n(8),
            p.n(9),
        );
        dynamic_query(&sql)
            .bind(tenant.id.to_string())
            .bind(&tenant.name)
            .bind(tenant.user_limit)
            .bind(tenant.bandwidth_limit)
            .bind(&tenant.api_key_hash)
            .bind(tenant.status.as_str())
            .bind(tenant.expires_at.map(ts))
            .bind(ts(tenant.created_at))
            .bind(ts(tenant.updated_at))
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn find(&self, id: Uuid) -> Result<Option<Tenant>> {
        let p = self.ph();
        let sql = format!("SELECT * FROM tenants WHERE id = {}", p.n(1));
        let row = dynamic_query(&sql)
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        row.as_ref().map(row_to_tenant).transpose()
    }

    async fn find_by_api_key_hash(&self, hash: &str) -> Result<Option<Tenant>> {
        let p = self.ph();
        let sql = format!("SELECT * FROM tenants WHERE api_key_hash = {}", p.n(1));
        let row = dynamic_query(&sql)
            .bind(hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        row.as_ref().map(row_to_tenant).transpose()
    }

    async fn list(&self) -> Result<Vec<Tenant>> {
        let rows = sqlx::query("SELECT * FROM tenants ORDER BY created_at DESC")
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
        rows.iter().map(row_to_tenant).collect()
    }

    async fn update(&self, tenant: &Tenant) -> Result<()> {
        let p = self.ph();
        let sql = format!(
            "UPDATE tenants SET name={}, user_limit={}, bandwidth_limit={}, api_key_hash={}, \
             status={}, expires_at={}, updated_at={} WHERE id={}",
            p.n(1),
            p.n(2),
            p.n(3),
            p.n(4),
            p.n(5),
            p.n(6),
            p.n(7),
            p.n(8),
        );
        dynamic_query(&sql)
            .bind(&tenant.name)
            .bind(tenant.user_limit)
            .bind(tenant.bandwidth_limit)
            .bind(&tenant.api_key_hash)
            .bind(tenant.status.as_str())
            .bind(tenant.expires_at.map(ts))
            .bind(ts(Utc::now()))
            .bind(tenant.id.to_string())
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn delete(&self, id: Uuid) -> Result<()> {
        let p = self.ph();
        let sql = format!("DELETE FROM tenants WHERE id = {}", p.n(1));
        dynamic_query(&sql)
            .bind(id.to_string())
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn stats(&self, id: Uuid) -> Result<TenantStats> {
        let p = self.ph();
        let sql = format!(
            "SELECT COUNT(*) as user_count, \
             COALESCE(SUM(upload_usage),0) as total_upload, \
             COALESCE(SUM(download_usage),0) as total_download \
             FROM users WHERE tenant_id = {}",
            p.n(1)
        );
        let row = dynamic_query(&sql)
            .bind(id.to_string())
            .fetch_one(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(TenantStats {
            user_count: row.try_get("user_count").map_err(db_err)?,
            total_upload: row.try_get("total_upload").map_err(db_err)?,
            total_download: row.try_get("total_download").map_err(db_err)?,
        })
    }
}
