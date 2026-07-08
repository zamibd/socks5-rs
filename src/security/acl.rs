//! Access-control lists: source/destination CIDR matching, port denial, and
//! optional Geo-IP country filtering.

use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;

use super::geoip::GeoIp;
use crate::config::AclConfig;
use crate::error::{Error, Result};

/// Parse a CIDR string, accepting bare IPs as `/32` or `/128`.
pub fn parse_cidr(s: &str) -> std::result::Result<IpNet, String> {
    if let Ok(net) = IpNet::from_str(s) {
        return Ok(net);
    }
    // Accept a bare IP address as a host route.
    if let Ok(ip) = IpAddr::from_str(s) {
        let prefix = if ip.is_ipv4() { 32 } else { 128 };
        return IpNet::new(ip, prefix).map_err(|e| e.to_string());
    }
    Err(format!("not a valid IP or CIDR: {s}"))
}

/// The outcome of an ACL evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AclDecision {
    /// Traffic is permitted.
    Allow,
    /// Traffic is denied, with a human-readable reason for logging.
    Deny(String),
}

impl AclDecision {
    /// Whether the decision permits the traffic.
    pub fn is_allowed(&self) -> bool {
        matches!(self, AclDecision::Allow)
    }
}

/// Compiled access-control evaluator. Cheap to clone (all `Arc`/`Vec` interior).
#[derive(Clone)]
pub struct Acl {
    allow_src: Vec<IpNet>,
    deny_src: Vec<IpNet>,
    deny_dst: Vec<IpNet>,
    deny_dst_ports: Vec<u16>,
    allow_countries: Vec<String>,
    deny_countries: Vec<String>,
    geoip: Option<std::sync::Arc<GeoIp>>,
}

impl Acl {
    /// Compile an ACL from configuration. CIDR syntax is assumed pre-validated
    /// by [`crate::config::Config::validate`], but we parse defensively.
    pub fn from_config(cfg: &AclConfig) -> Result<Acl> {
        let compile = |list: &[String]| -> Result<Vec<IpNet>> {
            list.iter()
                .map(|c| {
                    parse_cidr(c).map_err(|e| Error::Config(format!("invalid CIDR '{c}': {e}")))
                })
                .collect()
        };

        let geoip = match &cfg.geoip_db {
            Some(path) => Some(std::sync::Arc::new(GeoIp::open(path)?)),
            None => None,
        };

        Ok(Acl {
            allow_src: compile(&cfg.allow_cidrs)?,
            deny_src: compile(&cfg.deny_cidrs)?,
            deny_dst: compile(&cfg.deny_dst_cidrs)?,
            deny_dst_ports: cfg.deny_dst_ports.clone(),
            allow_countries: cfg
                .allow_countries
                .iter()
                .map(|c| c.to_uppercase())
                .collect(),
            deny_countries: cfg
                .deny_countries
                .iter()
                .map(|c| c.to_uppercase())
                .collect(),
            geoip,
        })
    }

    /// Evaluate whether a source IP may connect at all.
    pub fn check_source(&self, ip: IpAddr) -> AclDecision {
        // Explicit deny wins.
        if self.deny_src.iter().any(|n| n.contains(&ip)) {
            return AclDecision::Deny(format!("source {ip} is blacklisted"));
        }
        // If a whitelist is configured, the source must be in it.
        if !self.allow_src.is_empty() && !self.allow_src.iter().any(|n| n.contains(&ip)) {
            return AclDecision::Deny(format!("source {ip} not in whitelist"));
        }
        // Geo-IP filtering on the source.
        if let Some(geo) = &self.geoip
            && let Some(country) = geo.lookup_country(ip)
        {
            let country = country.to_uppercase();
            if self.deny_countries.contains(&country) {
                return AclDecision::Deny(format!("source country {country} is blocked"));
            }
            if !self.allow_countries.is_empty() && !self.allow_countries.contains(&country) {
                return AclDecision::Deny(format!("source country {country} not allowed"));
            }
        }
        AclDecision::Allow
    }

    /// Evaluate whether a resolved destination may be reached.
    pub fn check_destination(&self, ip: IpAddr, port: u16) -> AclDecision {
        if self.deny_dst_ports.contains(&port) {
            return AclDecision::Deny(format!("destination port {port} is blocked"));
        }
        if self.deny_dst.iter().any(|n| n.contains(&ip)) {
            return AclDecision::Deny(format!("destination {ip} is blocked"));
        }
        AclDecision::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AclConfig;

    fn cfg() -> AclConfig {
        AclConfig {
            allow_cidrs: vec!["10.0.0.0/8".into()],
            deny_cidrs: vec!["10.6.6.6/32".into()],
            deny_dst_cidrs: vec!["127.0.0.0/8".into()],
            deny_dst_ports: vec![25],
            ..Default::default()
        }
    }

    #[test]
    fn source_whitelist_and_blacklist() {
        let acl = Acl::from_config(&cfg()).unwrap();
        assert!(acl.check_source("10.1.2.3".parse().unwrap()).is_allowed());
        // In whitelist range but explicitly denied:
        assert!(!acl.check_source("10.6.6.6".parse().unwrap()).is_allowed());
        // Not in whitelist:
        assert!(
            !acl.check_source("192.168.1.1".parse().unwrap())
                .is_allowed()
        );
    }

    #[test]
    fn destination_rules() {
        let acl = Acl::from_config(&cfg()).unwrap();
        assert!(
            !acl.check_destination("127.0.0.1".parse().unwrap(), 80)
                .is_allowed()
        );
        assert!(
            !acl.check_destination("8.8.8.8".parse().unwrap(), 25)
                .is_allowed()
        );
        assert!(
            acl.check_destination("8.8.8.8".parse().unwrap(), 443)
                .is_allowed()
        );
    }

    #[test]
    fn cidr_parsing_accepts_bare_ip() {
        assert!(parse_cidr("1.2.3.4").is_ok());
        assert!(parse_cidr("::1").is_ok());
        assert!(parse_cidr("10.0.0.0/8").is_ok());
        assert!(parse_cidr("not-an-ip").is_err());
    }
}
