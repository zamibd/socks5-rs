//! REST API request handlers.

use std::net::SocketAddr;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::auth::{AuthIdentity, hash_api_key, issue_jwt};
use super::error::{ApiError, ApiResult};
use super::state::ApiState;
use crate::db::{ListParams, TenantRepository, UserRepository};
use crate::users::model::{ResetCycle, Tenant, TenantStats, User, UserStatus};
use crate::users::{hash_password, verify_password};

// ----------------------------- auth / login -----------------------------

/// Login request body.
#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    /// Admin username.
    pub username: String,
    /// Admin password.
    pub password: String,
}

/// Login response body.
#[derive(Debug, Serialize)]
pub struct LoginResponse {
    /// Signed JWT.
    pub token: String,
    /// Token type (always `Bearer`).
    pub token_type: String,
    /// Seconds until expiry.
    pub expires_in: u64,
}

/// `POST /api/login` — authenticate the bootstrap admin and issue a JWT.
pub async fn login(
    State(state): State<ApiState>,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Json<LoginResponse>> {
    if req.username != state.admin_username {
        return Err(ApiError::unauthorized("invalid credentials"));
    }
    let hash = state
        .admin_password_hash
        .as_ref()
        .ok_or_else(|| ApiError::unavailable("admin password not configured"))?;
    verify_password(&req.password, hash)
        .map_err(|_| ApiError::unauthorized("invalid credentials"))?;

    let token = issue_jwt(&state, &req.username, "admin")?;
    Ok(Json(LoginResponse {
        token,
        token_type: "Bearer".into(),
        expires_in: state.jwt_ttl.as_secs(),
    }))
}

// ----------------------------- server info / stats -----------------------------

/// Server information response.
#[derive(Debug, Serialize)]
pub struct ServerInfo {
    name: &'static str,
    version: &'static str,
    listen: SocketAddr,
    workers: usize,
    tls_enabled: bool,
    udp_enabled: bool,
}

/// `GET /api/server/info`.
pub async fn server_info(
    State(state): State<ApiState>,
    _id: AuthIdentity,
) -> ApiResult<Json<ServerInfo>> {
    let cfg = state.ctx.config.load();
    Ok(Json(ServerInfo {
        name: crate::NAME,
        version: crate::VERSION,
        listen: cfg.server.listen,
        workers: cfg.server.workers,
        tls_enabled: cfg.tls.enabled,
        udp_enabled: cfg.udp.enabled,
    }))
}

/// Aggregate runtime statistics.
#[derive(Debug, Serialize)]
pub struct Stats {
    active_connections: i64,
    tcp_sessions: i64,
    udp_sessions: i64,
    total_connections: u64,
    bytes_uploaded: u64,
    bytes_downloaded: u64,
    auth_failures: u64,
    auth_successes: u64,
    rate_limited: u64,
    acl_denied: u64,
    live_sessions: usize,
}

/// `GET /api/stats`.
pub async fn stats(State(state): State<ApiState>, _id: AuthIdentity) -> ApiResult<Json<Stats>> {
    let m = &state.ctx.metrics;
    Ok(Json(Stats {
        active_connections: m.active_connections.get(),
        tcp_sessions: m.tcp_sessions.get(),
        udp_sessions: m.udp_sessions.get(),
        total_connections: m.total_connections.get(),
        bytes_uploaded: m.bytes_uploaded.get(),
        bytes_downloaded: m.bytes_downloaded.get(),
        auth_failures: m.auth_failures.get(),
        auth_successes: m.auth_successes.get(),
        rate_limited: m.rate_limited.get(),
        acl_denied: m.acl_denied.get(),
        live_sessions: state.ctx.sessions.len(),
    }))
}

/// `GET /api/sessions` and `GET /api/connections` — live sessions snapshot.
pub async fn sessions(
    State(state): State<ApiState>,
    _id: AuthIdentity,
) -> ApiResult<Json<Vec<crate::server::session::SessionInfo>>> {
    Ok(Json(state.ctx.sessions.snapshot()))
}

/// `GET /metrics` — Prometheus exposition (no auth; typically network-restricted).
pub async fn metrics(State(state): State<ApiState>) -> Result<String, ApiError> {
    state
        .ctx
        .metrics
        .render()
        .map_err(|e| ApiError::internal(e.to_string()))
}

/// `POST /api/reload` — hot-reload configuration from disk.
pub async fn reload_config(
    State(state): State<ApiState>,
    _id: AuthIdentity,
) -> ApiResult<Json<serde_json::Value>> {
    state.ctx.config.reload()?;
    Ok(Json(serde_json::json!({ "status": "reloaded" })))
}

// ----------------------------- users CRUD -----------------------------

fn repo(state: &ApiState) -> ApiResult<&crate::db::Database> {
    state
        .ctx
        .database
        .as_ref()
        .ok_or_else(|| ApiError::unavailable("database not enabled"))
}

/// Query parameters for listing.
#[derive(Debug, Deserialize, Default)]
pub struct ListQuery {
    /// Filter by tenant UUID.
    pub tenant_id: Option<Uuid>,
    /// Page size.
    pub limit: Option<i64>,
    /// Offset.
    pub offset: Option<i64>,
}

/// Create-user request.
#[derive(Debug, Deserialize)]
#[allow(missing_docs)]
pub struct CreateUserRequest {
    /// Login name.
    pub username: String,
    /// Plaintext password (hashed server-side).
    pub password: String,
    /// Owning tenant (defaults to nil).
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub connection_limit: i64,
    #[serde(default)]
    pub concurrent_limit: i64,
    #[serde(default)]
    pub speed_limit: i64,
    #[serde(default)]
    pub bandwidth_limit: i64,
    #[serde(default)]
    pub reset_cycle: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Update-user request (all fields optional).
#[derive(Debug, Deserialize)]
#[allow(missing_docs)]
pub struct UpdateUserRequest {
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub connection_limit: Option<i64>,
    #[serde(default)]
    pub concurrent_limit: Option<i64>,
    #[serde(default)]
    pub speed_limit: Option<i64>,
    #[serde(default)]
    pub bandwidth_limit: Option<i64>,
    #[serde(default)]
    pub reset_cycle: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
}

/// `GET /api/users`.
pub async fn list_users(
    State(state): State<ApiState>,
    _id: AuthIdentity,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Vec<User>>> {
    let params = ListParams {
        tenant_id: q.tenant_id,
        limit: q.limit.unwrap_or(100),
        offset: q.offset.unwrap_or(0),
    };
    let users = UserRepository::list(repo(&state)?, &params).await?;
    Ok(Json(users))
}

/// `POST /api/users`.
pub async fn create_user(
    State(state): State<ApiState>,
    _id: AuthIdentity,
    Json(req): Json<CreateUserRequest>,
) -> ApiResult<Json<User>> {
    if req.username.trim().is_empty() {
        return Err(ApiError::bad_request("username is required"));
    }
    if req.password.len() < 6 {
        return Err(ApiError::bad_request(
            "password must be at least 6 characters",
        ));
    }
    let now = Utc::now();
    let user = User {
        uuid: Uuid::new_v4(),
        tenant_id: req.tenant_id.unwrap_or_else(Uuid::nil),
        username: req.username,
        password_hash: hash_password(&req.password)?,
        status: UserStatus::Active,
        expires_at: req.expires_at,
        connection_limit: req.connection_limit,
        concurrent_limit: req.concurrent_limit,
        speed_limit: req.speed_limit,
        bandwidth_limit: req.bandwidth_limit,
        upload_usage: 0,
        download_usage: 0,
        reset_cycle: req
            .reset_cycle
            .as_deref()
            .map(ResetCycle::from_str)
            .unwrap_or(ResetCycle::None),
        notes: req.notes,
        tags: req.tags,
        created_at: now,
        updated_at: now,
    };
    UserRepository::create(repo(&state)?, &user).await?;
    Ok(Json(user))
}

/// `GET /api/users/:id`.
pub async fn get_user(
    State(state): State<ApiState>,
    _id: AuthIdentity,
    Path(uuid): Path<Uuid>,
) -> ApiResult<Json<User>> {
    let user = UserRepository::find(repo(&state)?, uuid)
        .await?
        .ok_or_else(|| ApiError::not_found("user not found"))?;
    Ok(Json(user))
}

/// `PUT /api/users/:id`.
pub async fn update_user(
    State(state): State<ApiState>,
    _id: AuthIdentity,
    Path(uuid): Path<Uuid>,
    Json(req): Json<UpdateUserRequest>,
) -> ApiResult<Json<User>> {
    let r = repo(&state)?;
    let mut user = UserRepository::find(r, uuid)
        .await?
        .ok_or_else(|| ApiError::not_found("user not found"))?;

    if let Some(p) = req.password {
        user.password_hash = hash_password(&p)?;
    }
    if let Some(s) = req.status {
        user.status = UserStatus::from_str(&s);
    }
    if req.expires_at.is_some() {
        user.expires_at = req.expires_at;
    }
    if let Some(v) = req.connection_limit {
        user.connection_limit = v;
    }
    if let Some(v) = req.concurrent_limit {
        user.concurrent_limit = v;
    }
    if let Some(v) = req.speed_limit {
        user.speed_limit = v;
    }
    if let Some(v) = req.bandwidth_limit {
        user.bandwidth_limit = v;
    }
    if let Some(c) = req.reset_cycle {
        user.reset_cycle = ResetCycle::from_str(&c);
    }
    if req.notes.is_some() {
        user.notes = req.notes;
    }
    if let Some(t) = req.tags {
        user.tags = t;
    }
    user.updated_at = Utc::now();
    UserRepository::update(r, &user).await?;
    Ok(Json(user))
}

/// `DELETE /api/users/:id`.
pub async fn delete_user(
    State(state): State<ApiState>,
    _id: AuthIdentity,
    Path(uuid): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    UserRepository::delete(repo(&state)?, uuid).await?;
    Ok(Json(serde_json::json!({ "status": "deleted" })))
}

/// Usage response.
#[derive(Debug, Serialize)]
pub struct UsageResponse {
    upload_usage: i64,
    download_usage: i64,
    total_usage: i64,
    bandwidth_limit: i64,
    concurrent: i64,
}

/// `GET /api/users/:id/usage`.
pub async fn user_usage(
    State(state): State<ApiState>,
    _id: AuthIdentity,
    Path(uuid): Path<Uuid>,
) -> ApiResult<Json<UsageResponse>> {
    let user = UserRepository::find(repo(&state)?, uuid)
        .await?
        .ok_or_else(|| ApiError::not_found("user not found"))?;
    Ok(Json(UsageResponse {
        upload_usage: user.upload_usage,
        download_usage: user.download_usage,
        total_usage: user.total_usage(),
        bandwidth_limit: user.bandwidth_limit,
        concurrent: state.ctx.users.concurrent(uuid),
    }))
}

/// `POST /api/users/:id/reset-bandwidth`.
pub async fn reset_bandwidth(
    State(state): State<ApiState>,
    _id: AuthIdentity,
    Path(uuid): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    UserRepository::reset_usage(repo(&state)?, uuid).await?;
    Ok(Json(serde_json::json!({ "status": "reset" })))
}

// ----------------------------- tenants CRUD -----------------------------

/// Create-tenant request.
#[derive(Debug, Deserialize)]
#[allow(missing_docs)]
pub struct CreateTenantRequest {
    /// Tenant display name.
    pub name: String,
    /// Plaintext API key (hashed server-side, returned once).
    pub api_key: String,
    #[serde(default)]
    pub user_limit: i64,
    #[serde(default)]
    pub bandwidth_limit: i64,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// `GET /api/tenants`.
pub async fn list_tenants(
    State(state): State<ApiState>,
    _id: AuthIdentity,
) -> ApiResult<Json<Vec<Tenant>>> {
    Ok(Json(TenantRepository::list(repo(&state)?).await?))
}

/// `POST /api/tenants`.
pub async fn create_tenant(
    State(state): State<ApiState>,
    _id: AuthIdentity,
    Json(req): Json<CreateTenantRequest>,
) -> ApiResult<Json<Tenant>> {
    let now = Utc::now();
    let tenant = Tenant {
        id: Uuid::new_v4(),
        name: req.name,
        user_limit: req.user_limit,
        bandwidth_limit: req.bandwidth_limit,
        api_key_hash: hash_api_key(&req.api_key),
        status: UserStatus::Active,
        expires_at: req.expires_at,
        created_at: now,
        updated_at: now,
    };
    <crate::db::Database as TenantRepository>::create(repo(&state)?, &tenant).await?;
    Ok(Json(tenant))
}

/// `GET /api/tenants/:id`.
pub async fn get_tenant(
    State(state): State<ApiState>,
    _id: AuthIdentity,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Tenant>> {
    let tenant = <crate::db::Database as TenantRepository>::find(repo(&state)?, id)
        .await?
        .ok_or_else(|| ApiError::not_found("tenant not found"))?;
    Ok(Json(tenant))
}

/// `DELETE /api/tenants/:id`.
pub async fn delete_tenant(
    State(state): State<ApiState>,
    _id: AuthIdentity,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<serde_json::Value>> {
    <crate::db::Database as TenantRepository>::delete(repo(&state)?, id).await?;
    Ok(Json(serde_json::json!({ "status": "deleted" })))
}

/// `GET /api/tenants/:id/stats`.
pub async fn tenant_stats(
    State(state): State<ApiState>,
    _id: AuthIdentity,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<TenantStats>> {
    Ok(Json(
        <crate::db::Database as TenantRepository>::stats(repo(&state)?, id).await?,
    ))
}

// ----------------------------- backup / restore -----------------------------

/// Backup document schema version. Bump when the shape changes incompatibly.
const BACKUP_VERSION: u32 = 1;

/// Page size used to stream all users into a backup.
const BACKUP_PAGE: i64 = 1000;

/// Reject non-admin identities (tenant-scoped API keys) from privileged ops.
fn require_admin(id: &AuthIdentity) -> ApiResult<()> {
    if id.role != "admin" {
        return Err(ApiError::forbidden("admin role required"));
    }
    Ok(())
}

/// A tenant entry in a backup. Unlike the API's `Tenant`, this includes the
/// `api_key_hash` so tenant API-key auth survives a restore.
#[derive(Debug, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct BackupTenant {
    pub id: Uuid,
    pub name: String,
    pub user_limit: i64,
    pub bandwidth_limit: i64,
    pub api_key_hash: String,
    pub status: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<Tenant> for BackupTenant {
    fn from(t: Tenant) -> Self {
        BackupTenant {
            id: t.id,
            name: t.name,
            user_limit: t.user_limit,
            bandwidth_limit: t.bandwidth_limit,
            api_key_hash: t.api_key_hash,
            status: t.status.as_str().to_string(),
            expires_at: t.expires_at,
            created_at: t.created_at,
            updated_at: t.updated_at,
        }
    }
}

impl From<BackupTenant> for Tenant {
    fn from(b: BackupTenant) -> Self {
        Tenant {
            id: b.id,
            name: b.name,
            user_limit: b.user_limit,
            bandwidth_limit: b.bandwidth_limit,
            api_key_hash: b.api_key_hash,
            status: UserStatus::from_str(&b.status),
            expires_at: b.expires_at,
            created_at: b.created_at,
            updated_at: b.updated_at,
        }
    }
}

/// A user entry in a backup. Includes the Argon2 `password_hash` (never the
/// plaintext) so restored accounts can authenticate immediately.
#[derive(Debug, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct BackupUser {
    pub uuid: Uuid,
    pub tenant_id: Uuid,
    pub username: String,
    pub password_hash: String,
    pub status: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub connection_limit: i64,
    pub concurrent_limit: i64,
    pub speed_limit: i64,
    pub bandwidth_limit: i64,
    pub upload_usage: i64,
    pub download_usage: i64,
    pub reset_cycle: String,
    pub notes: Option<String>,
    pub tags: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<User> for BackupUser {
    fn from(u: User) -> Self {
        BackupUser {
            uuid: u.uuid,
            tenant_id: u.tenant_id,
            username: u.username,
            password_hash: u.password_hash,
            status: u.status.as_str().to_string(),
            expires_at: u.expires_at,
            connection_limit: u.connection_limit,
            concurrent_limit: u.concurrent_limit,
            speed_limit: u.speed_limit,
            bandwidth_limit: u.bandwidth_limit,
            upload_usage: u.upload_usage,
            download_usage: u.download_usage,
            reset_cycle: u.reset_cycle.as_str().to_string(),
            notes: u.notes,
            tags: u.tags,
            created_at: u.created_at,
            updated_at: u.updated_at,
        }
    }
}

impl From<BackupUser> for User {
    fn from(b: BackupUser) -> Self {
        User {
            uuid: b.uuid,
            tenant_id: b.tenant_id,
            username: b.username,
            password_hash: b.password_hash,
            status: UserStatus::from_str(&b.status),
            expires_at: b.expires_at,
            connection_limit: b.connection_limit,
            concurrent_limit: b.concurrent_limit,
            speed_limit: b.speed_limit,
            bandwidth_limit: b.bandwidth_limit,
            upload_usage: b.upload_usage,
            download_usage: b.download_usage,
            reset_cycle: ResetCycle::from_str(&b.reset_cycle),
            notes: b.notes,
            tags: b.tags,
            created_at: b.created_at,
            updated_at: b.updated_at,
        }
    }
}

/// A full logical backup of the database (tenants + users).
#[derive(Debug, Serialize, Deserialize)]
#[allow(missing_docs)]
pub struct BackupDocument {
    pub version: u32,
    pub created_at: DateTime<Utc>,
    pub app_version: String,
    pub tenants: Vec<BackupTenant>,
    pub users: Vec<BackupUser>,
}

/// Result of a restore operation.
#[derive(Debug, Serialize)]
#[allow(missing_docs)]
pub struct RestoreResult {
    pub tenants_restored: usize,
    pub users_restored: usize,
}

/// `GET /api/backup` — admin-only logical backup of tenants + users as a
/// downloadable JSON document. Includes password/API-key hashes; excludes
/// server secrets (jwt_secret) and config.
pub async fn backup(State(state): State<ApiState>, id: AuthIdentity) -> ApiResult<Response> {
    require_admin(&id)?;
    let r = repo(&state)?;

    let tenants: Vec<BackupTenant> = TenantRepository::list(r)
        .await?
        .into_iter()
        .map(BackupTenant::from)
        .collect();

    // Stream all users in pages so large deployments don't hit the list cap.
    let mut users: Vec<BackupUser> = Vec::new();
    let mut offset = 0;
    loop {
        let page = UserRepository::list(
            r,
            &ListParams {
                tenant_id: None,
                limit: BACKUP_PAGE,
                offset,
            },
        )
        .await?;
        let len = page.len() as i64;
        users.extend(page.into_iter().map(BackupUser::from));
        if len < BACKUP_PAGE {
            break;
        }
        offset += BACKUP_PAGE;
    }

    let doc = BackupDocument {
        version: BACKUP_VERSION,
        created_at: Utc::now(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        tenants,
        users,
    };
    let json = serde_json::to_string_pretty(&doc)
        .map_err(|e| ApiError::internal(format!("serialize backup: {e}")))?;
    let filename = format!("socks5-backup-{}.json", Utc::now().format("%Y%m%d-%H%M%S"));

    Ok((
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        json,
    )
        .into_response())
}

/// `POST /api/restore` — admin-only merge/upsert of a backup document. Existing
/// tenants/users (matched by UUID) are updated; new ones are inserted; nothing
/// is deleted. Restore is best-effort per row (no cross-row transaction).
pub async fn restore(
    State(state): State<ApiState>,
    id: AuthIdentity,
    Json(doc): Json<BackupDocument>,
) -> ApiResult<Json<RestoreResult>> {
    require_admin(&id)?;
    if doc.version != BACKUP_VERSION {
        return Err(ApiError::bad_request(format!(
            "unsupported backup version {} (expected {BACKUP_VERSION})",
            doc.version
        )));
    }
    let r = repo(&state)?;

    // Tenants first so users referencing them satisfy any FK expectations.
    let mut tenants_restored = 0;
    for bt in doc.tenants {
        let tenant: Tenant = bt.into();
        if <crate::db::Database as TenantRepository>::find(r, tenant.id)
            .await?
            .is_some()
        {
            <crate::db::Database as TenantRepository>::update(r, &tenant).await?;
        } else {
            <crate::db::Database as TenantRepository>::create(r, &tenant).await?;
        }
        tenants_restored += 1;
    }

    let mut users_restored = 0;
    for bu in doc.users {
        if bu.password_hash.trim().is_empty() {
            return Err(ApiError::bad_request(format!(
                "user '{}' has an empty password_hash",
                bu.username
            )));
        }
        let user: User = bu.into();
        if UserRepository::find(r, user.uuid).await?.is_some() {
            UserRepository::update(r, &user).await?;
        } else {
            UserRepository::create(r, &user).await?;
        }
        users_restored += 1;
    }

    Ok(Json(RestoreResult {
        tenants_restored,
        users_restored,
    }))
}
