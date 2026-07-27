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

use arc_swap::ArcSwap;

pub use acl::{Acl, AclDecision};
pub use bruteforce::BruteForceGuard;
pub use ratelimit::ConnectionRateLimiter;

use crate::config::{BruteForceConfig, Config, RateLimitConfig};
use crate::error::Result;

/// The rules in force at a point in time. Swapped wholesale on config reload.
struct SecurityState {
    acl: Arc<Acl>,
    rate_limiter: Arc<ConnectionRateLimiter>,
    brute_force: Arc<BruteForceGuard>,
    rate_limit_cfg: RateLimitConfig,
    brute_force_cfg: BruteForceConfig,
}

/// Aggregated security services shared across all connections.
///
/// Handles are cheap to clone and always resolve to the current rule set, so a
/// configuration reload takes effect on the next connection without restarting.
#[derive(Clone)]
pub struct SecurityContext {
    state: Arc<ArcSwap<SecurityState>>,
}

impl SecurityContext {
    /// Build the security context from configuration.
    pub fn new(cfg: &Config) -> Result<SecurityContext> {
        Ok(SecurityContext {
            state: Arc::new(ArcSwap::from_pointee(SecurityState {
                acl: Arc::new(Acl::from_config(&cfg.acl)?),
                rate_limiter: ConnectionRateLimiter::new(&cfg.rate_limit),
                brute_force: BruteForceGuard::new(&cfg.brute_force),
                rate_limit_cfg: cfg.rate_limit.clone(),
                brute_force_cfg: cfg.brute_force.clone(),
            })),
        })
    }

    /// Rebuild the rules from a new configuration snapshot.
    ///
    /// The rate limiter and brute-force guard carry live state (token buckets,
    /// active bans), so they are only replaced when their own settings changed;
    /// editing an unrelated part of the config does not hand a banned client a
    /// clean slate. On failure the previous rules stay in force.
    pub fn reload(&self, cfg: &Config) -> Result<()> {
        let current = self.state.load();
        let acl = Arc::new(Acl::from_config(&cfg.acl)?);

        let (rate_limiter, brute_force) = (
            if current.rate_limit_cfg == cfg.rate_limit {
                current.rate_limiter.clone()
            } else {
                ConnectionRateLimiter::new(&cfg.rate_limit)
            },
            if current.brute_force_cfg == cfg.brute_force {
                current.brute_force.clone()
            } else {
                BruteForceGuard::new(&cfg.brute_force)
            },
        );

        self.state.store(Arc::new(SecurityState {
            acl,
            rate_limiter,
            brute_force,
            rate_limit_cfg: cfg.rate_limit.clone(),
            brute_force_cfg: cfg.brute_force.clone(),
        }));
        Ok(())
    }

    /// The access-control evaluator currently in force.
    pub fn acl(&self) -> Arc<Acl> {
        self.state.load().acl.clone()
    }

    /// The brute-force ban tracker currently in force.
    pub fn brute_force(&self) -> Arc<BruteForceGuard> {
        self.state.load().brute_force.clone()
    }

    /// The per-IP connection rate limiter currently in force.
    pub fn rate_limiter(&self) -> Arc<ConnectionRateLimiter> {
        self.state.load().rate_limiter.clone()
    }

    /// Fast-path admission check performed immediately after `accept()`.
    ///
    /// Returns an [`AclDecision::Deny`] with a reason if the connection should be
    /// dropped before any protocol bytes are read.
    pub fn admit(&self, source: IpAddr) -> AclDecision {
        let state = self.state.load();
        if state.brute_force.is_banned(source) {
            return AclDecision::Deny(format!("source {source} is temporarily banned"));
        }
        if !state.rate_limiter.check(source) {
            return AclDecision::Deny(format!("source {source} exceeded connection rate limit"));
        }
        state.acl.check_source(source)
    }
}
