//! Security subsystem: access control, rate limiting, and brute-force protection.
//!
//! Each component is independently constructed from configuration and combined
//! into a [`SecurityContext`] that the server consults on every connection.

pub mod acl;
pub mod bruteforce;
pub mod geoip;
pub mod ratelimit;

use std::net::IpAddr;
use std::sync::Arc;

pub use acl::{Acl, AclDecision};
pub use bruteforce::BruteForceGuard;
pub use ratelimit::ConnectionRateLimiter;

use crate::config::Config;
use crate::error::Result;

/// Aggregated security services shared across all connections.
#[derive(Clone)]
pub struct SecurityContext {
    /// Access-control evaluator.
    pub acl: Arc<Acl>,
    /// Per-IP connection rate limiter.
    pub rate_limiter: Arc<ConnectionRateLimiter>,
    /// Brute-force ban tracker.
    pub brute_force: Arc<BruteForceGuard>,
}

impl SecurityContext {
    /// Build the security context from configuration.
    pub fn new(cfg: &Config) -> Result<SecurityContext> {
        Ok(SecurityContext {
            acl: Arc::new(Acl::from_config(&cfg.acl)?),
            rate_limiter: ConnectionRateLimiter::new(&cfg.rate_limit),
            brute_force: BruteForceGuard::new(&cfg.brute_force),
        })
    }

    /// Fast-path admission check performed immediately after `accept()`.
    ///
    /// Returns an [`AclDecision::Deny`] with a reason if the connection should be
    /// dropped before any protocol bytes are read.
    pub fn admit(&self, source: IpAddr) -> AclDecision {
        if self.brute_force.is_banned(source) {
            return AclDecision::Deny(format!("source {source} is temporarily banned"));
        }
        if !self.rate_limiter.check(source) {
            return AclDecision::Deny(format!("source {source} exceeded connection rate limit"));
        }
        self.acl.check_source(source)
    }
}
