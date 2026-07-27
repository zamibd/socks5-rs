//! Authentication orchestration: method negotiation followed by the appropriate
//! sub-negotiation, producing an authenticated [`Principal`].

pub mod gssapi;
pub mod userpass;

use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::config::AuthConfig;
use crate::error::{Error, Result, SocksError};
use crate::protocol::consts::*;
use crate::protocol::{MethodRequest, write_method_reply};
use crate::security::SecurityContext;
use crate::users::{ConcurrencyGuard, Principal, UserManager};

/// Outcome of a successful authentication.
pub struct Authenticated {
    /// The authenticated principal.
    pub principal: Principal,
    /// Concurrency guard held for the session's lifetime.
    pub guard: ConcurrencyGuard,
}

/// Which SOCKS5 authentication methods the server will accept.
#[derive(Clone, Copy)]
struct AuthPolicy {
    allow_no_auth: bool,
    enable_userpass: bool,
    enable_gssapi: bool,
}

impl AuthPolicy {
    fn from_config(cfg: &AuthConfig) -> AuthPolicy {
        AuthPolicy {
            allow_no_auth: cfg.allow_no_auth,
            enable_userpass: cfg.enable_userpass,
            enable_gssapi: cfg.enable_gssapi,
        }
    }
}

/// The authenticator combines the negotiation policy with the user store and
/// brute-force guard. The policy is swappable so a config reload takes effect on
/// the next handshake.
pub struct Authenticator {
    users: Arc<UserManager>,
    security: SecurityContext,
    policy: ArcSwap<AuthPolicy>,
}

impl Authenticator {
    /// Build an authenticator from config and shared services.
    pub fn new(
        cfg: &AuthConfig,
        users: Arc<UserManager>,
        security: SecurityContext,
    ) -> Authenticator {
        Authenticator {
            users,
            security,
            policy: ArcSwap::from_pointee(AuthPolicy::from_config(cfg)),
        }
    }

    /// Adopt a new authentication policy.
    pub fn reload(&self, cfg: &AuthConfig) {
        self.policy.store(Arc::new(AuthPolicy::from_config(cfg)));
    }

    /// Whether the current policy admits sessions that present no credentials.
    pub fn allows_anonymous(&self) -> bool {
        self.policy.load().allow_no_auth
    }

    /// Whether the current policy accepts username/password credentials.
    pub fn userpass_enabled(&self) -> bool {
        self.policy.load().enable_userpass
    }

    /// An unauthenticated session: the nil principal holding an unlimited slot.
    pub fn anonymous(&self) -> Authenticated {
        Authenticated {
            principal: Principal::anonymous(),
            guard: self.anonymous_guard(),
        }
    }

    /// Verify credentials carried by a transport that does its own framing, such
    /// as the HTTP `CONNECT` listener's `Proxy-Authorization` header.
    ///
    /// Brute-force accounting is applied exactly as for SOCKS5, so failures on
    /// either listener count toward the same per-source ban.
    pub async fn authenticate_userpass(
        &self,
        username: &str,
        password: &str,
        source: IpAddr,
    ) -> Result<Authenticated> {
        match self.users.authenticate(username, password).await {
            Ok((principal, guard)) => {
                self.security.brute_force().record_success(source);
                Ok(Authenticated { principal, guard })
            }
            Err(e) => {
                if self.security.brute_force().record_failure(source) {
                    tracing::warn!(%source, "brute-force threshold reached; IP banned");
                }
                Err(e)
            }
        }
    }

    /// Select the method to use given the client's offered methods, honoring a
    /// security-first preference order: userpass > gssapi > none.
    fn select_method(&self, req: &MethodRequest) -> u8 {
        let policy = self.policy.load();
        if policy.enable_userpass && req.offers(AUTH_METHOD_USERPASS) {
            AUTH_METHOD_USERPASS
        } else if policy.enable_gssapi && req.offers(AUTH_METHOD_GSSAPI) {
            AUTH_METHOD_GSSAPI
        } else if policy.allow_no_auth && req.offers(AUTH_METHOD_NONE) {
            AUTH_METHOD_NONE
        } else {
            AUTH_METHOD_NO_ACCEPTABLE
        }
    }

    /// Perform the full negotiation over the stream. `source` is the client IP,
    /// used for brute-force accounting.
    pub async fn negotiate<S>(&self, stream: &mut S, source: IpAddr) -> Result<Authenticated>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let req = MethodRequest::read_from(stream).await?;
        let method = self.select_method(&req);
        write_method_reply(stream, method).await?;

        match method {
            AUTH_METHOD_NONE => Ok(Authenticated {
                principal: Principal::anonymous(),
                guard: self.anonymous_guard(),
            }),
            AUTH_METHOD_USERPASS => self.do_userpass(stream, source).await,
            AUTH_METHOD_GSSAPI => {
                // Framing is honored; we abort cleanly as no mechanism is wired.
                let _ = gssapi::read_token(stream).await;
                gssapi::write_abort(stream).await?;
                Err(Error::Auth("gssapi mechanism not configured".into()))
            }
            _ => Err(SocksError::NoAcceptableAuth.into()),
        }
    }

    async fn do_userpass<S>(&self, stream: &mut S, source: IpAddr) -> Result<Authenticated>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let creds = userpass::read_credentials(stream).await?;
        let result = self
            .authenticate_userpass(&creds.username, &creds.password, source)
            .await;
        userpass::write_status(stream, result.is_ok()).await?;
        result
    }

    /// A concurrency guard for anonymous sessions (nil UUID, no limit).
    fn anonymous_guard(&self) -> ConcurrencyGuard {
        // Acquire an unlimited slot on the nil user; released on drop.
        self.users.anonymous_guard()
    }
}
