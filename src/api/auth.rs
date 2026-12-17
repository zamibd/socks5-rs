//! API authentication: JWT bearer tokens and API keys.
//!
//! Handlers requiring authentication take the [`AuthIdentity`] extractor, which
//! accepts either a valid `Authorization: Bearer <jwt>` header or an
//! `X-API-Key` header matching a configured/persisted key.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use chrono::Utc;
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::error::ApiError;
use super::state::ApiState;

/// JWT claims.
#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    /// Subject (username).
    pub sub: String,
    /// Role (`admin` or `tenant`).
    pub role: String,
    /// Expiry (unix seconds).
    pub exp: i64,
    /// Issued-at (unix seconds).
    pub iat: i64,
}

/// The authenticated identity attached to a request.
#[derive(Debug, Clone)]
pub struct AuthIdentity {
    /// Subject name.
    pub subject: String,
    /// Role string.
    pub role: String,
}

/// Issue a signed JWT for a subject + role.
pub fn issue_jwt(state: &ApiState, subject: &str, role: &str) -> Result<String, ApiError> {
    let now = Utc::now().timestamp();
    let claims = Claims {
        sub: subject.to_string(),
        role: role.to_string(),
        iat: now,
        exp: now + state.jwt_ttl.as_secs() as i64,
    };
    let key = EncodingKey::from_secret(state.jwt_secret.as_bytes())
        .map_err(|e| ApiError::internal(format!("jwt key: {e}")))?;
    encode(&Header::default(), &claims, &key)
        .map_err(|e| ApiError::internal(format!("jwt encode: {e}")))
}

/// Verify a JWT and return its claims.
fn verify_jwt(state: &ApiState, token: &str) -> Result<Claims, ApiError> {
    let key = DecodingKey::from_secret(state.jwt_secret.as_bytes())
        .map_err(|_| ApiError::unauthorized("invalid or expired token"))?;
    let data = decode::<Claims>(token, &key, &Validation::default())
        .map_err(|_| ApiError::unauthorized("invalid or expired token"))?;
    Ok(data.claims)
}

/// SHA-256 hex digest of an API key (keys are compared by hash).
pub fn hash_api_key(key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    hex::encode(hasher.finalize())
}

impl FromRequestParts<ApiState> for AuthIdentity {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &ApiState,
    ) -> Result<Self, Self::Rejection> {
        // 1. API key header.
        if let Some(key) = parts.headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
            let hash = hash_api_key(key);
            if state.static_api_key_hashes.contains(&hash) {
                return Ok(AuthIdentity {
                    subject: "api-key".into(),
                    role: "admin".into(),
                });
            }
            // Tenant-scoped API keys (from the database).
            if let Some(db) = &state.ctx.database {
                use crate::db::TenantRepository;
                if let Ok(Some(tenant)) = db.find_by_api_key_hash(&hash).await {
                    return Ok(AuthIdentity {
                        subject: tenant.id.to_string(),
                        role: "tenant".into(),
                    });
                }
            }
            return Err(ApiError::unauthorized("invalid API key"));
        }

        // 2. Bearer JWT.
        if let Some(auth) = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            && let Some(token) = auth.strip_prefix("Bearer ")
        {
            let claims = verify_jwt(state, token)?;
            return Ok(AuthIdentity {
                subject: claims.sub,
                role: claims.role,
            });
        }

        Err(ApiError::unauthorized("missing credentials"))
    }
}
