//! DNS resolution with caching and Happy Eyeballs (RFC 8305) connection racing.
//!
//! SOCKS5 proxies resolve destination domains at the proxy ("remote DNS"). This
//! module wraps [`hickory_resolver`] with an LRU-style cache and provides a
//! dialer that races IPv4/IPv6 candidates to minimize connection latency.

pub mod happy_eyeballs;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::config::{
    CLOUDFLARE, LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;

use crate::config::DnsConfig;
use crate::error::{Error, Result};

/// A resolver handle plus resolution policy, cheaply cloneable.
#[derive(Clone)]
pub struct Resolver {
    resolver: Arc<TokioResolver>,
    timeout: Duration,
    happy_eyeballs: bool,
    happy_eyeballs_delay: Duration,
}

impl Resolver {
    /// Build a resolver from configuration. When no upstream servers are given,
    /// the system resolver configuration is used.
    pub fn new(cfg: &DnsConfig) -> Result<Resolver> {
        // Configure options shared by both code paths.
        let apply_opts = |opts: &mut ResolverOpts| {
            opts.timeout = cfg.timeout;
            opts.cache_size = if cfg.cache { cfg.cache_size as u64 } else { 0 };
            opts.use_hosts_file = ResolveHosts::Auto;
            // Prefer returning both A and AAAA so Happy Eyeballs has candidates.
            opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        };

        let builder = if cfg.servers.is_empty() {
            // Start from the system configuration (resolv.conf / registry). If it
            // cannot be read or parsed (e.g. minimal containers), fall back to a
            // well-known public resolver so the proxy still works out of the box.
            match TokioResolver::builder_tokio() {
                Ok(mut b) => {
                    apply_opts(b.options_mut());
                    b
                }
                Err(e) => {
                    tracing::warn!(error = %e, "system DNS config unavailable; using Cloudflare");
                    let rc = ResolverConfig::udp_and_tcp(&CLOUDFLARE);
                    let mut b =
                        TokioResolver::builder_with_config(rc, TokioRuntimeProvider::default());
                    apply_opts(b.options_mut());
                    b
                }
            }
        } else {
            let name_servers: Vec<NameServerConfig> = cfg
                .servers
                .iter()
                .map(|s| NameServerConfig::udp_and_tcp(s.ip()))
                .collect();
            let rc = ResolverConfig::from_parts(None, vec![], name_servers);
            let mut b = TokioResolver::builder_with_config(rc, TokioRuntimeProvider::default());
            apply_opts(b.options_mut());
            b
        };

        let resolver = builder
            .build()
            .map_err(|e| Error::Dns(format!("resolver build failed: {e}")))?;

        Ok(Resolver {
            resolver: Arc::new(resolver),
            timeout: cfg.timeout,
            happy_eyeballs: cfg.happy_eyeballs,
            happy_eyeballs_delay: cfg.happy_eyeballs_delay,
        })
    }

    /// Resolve a host to a list of IP addresses (cached). IPv6 addresses are
    /// interleaved ahead per Happy Eyeballs address-selection guidance.
    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>> {
        // Fast path: the host is already an IP literal.
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        let lookup = tokio::time::timeout(self.timeout, self.resolver.lookup_ip(host))
            .await
            .map_err(|_| Error::Dns(format!("dns lookup for {host} timed out")))?
            .map_err(|e| Error::Dns(format!("dns lookup for {host} failed: {e}")))?;

        let ips: Vec<IpAddr> = lookup.iter().collect();
        if ips.is_empty() {
            return Err(Error::Dns(format!("no addresses for {host}")));
        }
        Ok(happy_eyeballs::interleave(ips))
    }

    /// Whether Happy Eyeballs racing is enabled.
    pub fn happy_eyeballs_enabled(&self) -> bool {
        self.happy_eyeballs
    }

    /// The configured delay between address-family connection attempts.
    pub fn happy_eyeballs_delay(&self) -> Duration {
        self.happy_eyeballs_delay
    }
}

/// Build a list of candidate socket addresses for a host+port.
pub async fn resolve_targets(
    resolver: &Resolver,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>> {
    let ips = resolver.resolve(host).await?;
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}
