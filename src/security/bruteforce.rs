//! Brute-force protection: track authentication failures per source IP within a
//! sliding window and temporarily ban offenders. Optionally appends bans to a
//! log file for external `fail2ban` integration.

use std::io::Write;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use parking_lot::Mutex;

use crate::config::BruteForceConfig;

struct FailureRecord {
    /// Timestamps of recent failures within the tracking window.
    failures: Vec<Instant>,
    /// If banned, the instant at which the ban expires.
    banned_until: Option<Instant>,
}

/// Tracks and enforces brute-force bans.
pub struct BruteForceGuard {
    enabled: bool,
    max_failures: u32,
    window: Duration,
    ban_duration: Duration,
    ban_log: Option<Arc<Mutex<std::fs::File>>>,
    records: DashMap<IpAddr, FailureRecord>,
}

impl BruteForceGuard {
    /// Build a guard from config, opening the ban log if configured.
    pub fn new(cfg: &BruteForceConfig) -> Arc<BruteForceGuard> {
        let ban_log = cfg.ban_log.as_ref().and_then(|path| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map(|f| Arc::new(Mutex::new(f)))
                .map_err(|e| tracing::error!(error = %e, path, "cannot open ban log"))
                .ok()
        });

        let guard = Arc::new(BruteForceGuard {
            enabled: cfg.enabled,
            max_failures: cfg.max_failures,
            window: cfg.window,
            ban_duration: cfg.ban_duration,
            ban_log,
            records: DashMap::new(),
        });

        // Prune expired records periodically.
        let weak = Arc::downgrade(&guard);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            loop {
                interval.tick().await;
                let Some(g) = weak.upgrade() else { break };
                let now = Instant::now();
                g.records.retain(|_, r| {
                    let ban_active = r.banned_until.map(|t| t > now).unwrap_or(false);
                    let has_recent = r.failures.iter().any(|t| now.duration_since(*t) < g.window);
                    ban_active || has_recent
                });
            }
        });

        guard
    }

    /// Whether the given IP is currently banned.
    pub fn is_banned(&self, ip: IpAddr) -> bool {
        if !self.enabled {
            return false;
        }
        if let Some(rec) = self.records.get(&ip)
            && let Some(until) = rec.banned_until
        {
            return until > Instant::now();
        }
        false
    }

    /// Record an authentication failure; returns `true` if this failure caused a
    /// ban to be applied.
    pub fn record_failure(&self, ip: IpAddr) -> bool {
        if !self.enabled {
            return false;
        }
        let now = Instant::now();
        let mut rec = self.records.entry(ip).or_insert_with(|| FailureRecord {
            failures: Vec::new(),
            banned_until: None,
        });

        rec.failures
            .retain(|t| now.duration_since(*t) < self.window);
        rec.failures.push(now);

        if rec.failures.len() as u32 >= self.max_failures && rec.banned_until.is_none() {
            let until = now + self.ban_duration;
            rec.banned_until = Some(until);
            self.write_ban_log(ip);
            tracing::warn!(%ip, failures = rec.failures.len(), "IP banned for brute-force");
            return true;
        }
        false
    }

    /// Clear failures after a successful authentication.
    pub fn record_success(&self, ip: IpAddr) {
        if !self.enabled {
            return;
        }
        self.records.remove(&ip);
    }

    fn write_ban_log(&self, ip: IpAddr) {
        if let Some(file) = &self.ban_log {
            let line = format!("{} BAN {}\n", chrono::Utc::now().to_rfc3339(), ip);
            let mut f = file.lock();
            let _ = f.write_all(line.as_bytes());
            let _ = f.flush();
        }
    }
}
