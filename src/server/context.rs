//! The shared server context: all long-lived services injected into every
//! connection handler. This is the composition root for dependency injection —
//! nothing here is global state; a single `Arc<ServerContext>` is threaded
//! explicitly through the server.

use std::sync::Arc;

use crate::auth::Authenticator;
use crate::config::SharedConfig;
use crate::db::Database;
use crate::dns::Resolver;
use crate::metrics::Metrics;
use crate::net::BufferPool;
use crate::security::SecurityContext;
use crate::server::session::SessionRegistry;
use crate::users::UserManager;

/// Immutable, shared services available to all connections.
#[derive(Clone)]
pub struct ServerContext {
    /// Hot-reloadable configuration snapshot source.
    pub config: SharedConfig,
    /// Authentication orchestrator.
    pub authenticator: Arc<Authenticator>,
    /// User manager (usage accounting / concurrency).
    pub users: Arc<UserManager>,
    /// DNS resolver with cache + Happy Eyeballs.
    pub resolver: Arc<Resolver>,
    /// Security services (ACL, rate limit, brute-force).
    pub security: SecurityContext,
    /// Shared relay buffer pool.
    pub buffers: BufferPool,
    /// Prometheus metrics.
    pub metrics: Arc<Metrics>,
    /// Live session registry.
    pub sessions: Arc<SessionRegistry>,
    /// Optional database handle (for API + usage persistence).
    pub database: Option<Database>,
}
