//! Per-source-IP connection rate limiting using a token-bucket (`governor`).
//!
//! A [`DashMap`] keyed by source IP holds an independent rate limiter per
//! client. Idle entries are periodically pruned to bound memory.

use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use governor::clock::{Clock, DefaultClock};
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};

use crate::config::RateLimitConfig;

type DirectLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

struct Entry {
    limiter: Arc<DirectLimiter>,
    last_seen: parking_lot::Mutex<Instant>,
}

/// Connection rate limiter keyed by source IP.
pub struct ConnectionRateLimiter {
    enabled: bool,
    quota: Quota,
    map: DashMap<IpAddr, Entry>,
    clock: DefaultClock,
}

impl ConnectionRateLimiter {
    /// Build a limiter from config.
    pub fn new(cfg: &RateLimitConfig) -> Arc<ConnectionRateLimiter> {
        let per_sec = NonZeroU32::new(cfg.per_ip_per_second.max(1)).unwrap();
        let burst = NonZeroU32::new(cfg.burst.max(cfg.per_ip_per_second).max(1)).unwrap();
        let quota = Quota::per_second(per_sec).allow_burst(burst);

        let limiter = Arc::new(ConnectionRateLimiter {
            enabled: cfg.enabled,
            quota,
            map: DashMap::new(),
            clock: DefaultClock::default(),
        });

        // Background pruning of stale per-IP limiters.
        let weak = Arc::downgrade(&limiter);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                let Some(l) = weak.upgrade() else { break };
                let now = Instant::now();
                l.map.retain(|_, e| {
                    now.duration_since(*e.last_seen.lock()) < Duration::from_secs(300)
                });
            }
        });

        limiter
    }

    /// Attempt to admit a new connection from `ip`. Returns `true` if allowed.
    pub fn check(&self, ip: IpAddr) -> bool {
        if !self.enabled {
            return true;
        }
        let entry = self.map.entry(ip).or_insert_with(|| Entry {
            limiter: Arc::new(RateLimiter::direct(self.quota)),
            last_seen: parking_lot::Mutex::new(Instant::now()),
        });
        *entry.last_seen.lock() = Instant::now();
        let allowed = entry.limiter.check().is_ok();
        // Explicitly touch the clock so the field is used on all platforms.
        let _ = self.clock.now();
        allowed
    }
}
