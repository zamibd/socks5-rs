//! # socks5-rs
//!
//! An enterprise-grade, high-performance SOCKS5 server library.
//!
//! The crate is organized into cleanly separated layers following a
//! hexagonal / clean-architecture style:
//!
//! * [`protocol`] — pure SOCKS5 wire types (no I/O policy).
//! * [`config`] — strongly-typed configuration with hot-reload.
//! * [`auth`] — authentication method negotiation and sub-negotiation.
//! * [`security`] — ACLs, rate limiting, brute-force protection.
//! * [`dns`] — resolution with caching and Happy Eyeballs.
//! * [`net`] — buffer pools, socket tuning, and the relay engine.
//! * [`users`] — user/tenant domain model and the authenticating manager.
//! * [`db`] — repository pattern over SQLite/PostgreSQL/MySQL.
//! * [`metrics`] — Prometheus instrumentation.
//! * [`server`] — the composition root and connection lifecycle.
//! * [`api`] — the REST management API and dashboard host.
//!
//! Nothing relies on global mutable state; services are constructed once and
//! injected explicitly through [`server::context::ServerContext`].

// Unsafe is denied crate-wide; the few unavoidable FFI calls (POSIX signals,
// page-size lookup) are explicitly opted-in at the call site.
#![cfg_attr(not(feature = "splice"), deny(unsafe_code))]
#![warn(missing_docs)]

pub mod auth;
pub mod cli;
pub mod config;
pub mod db;
pub mod dns;
pub mod error;
pub mod metrics;
pub mod net;
pub mod protocol;
pub mod security;
pub mod server;
pub mod telemetry;
pub mod users;

#[cfg(feature = "transport")]
pub mod transport;

#[cfg(feature = "tls")]
pub mod tls;

#[cfg(feature = "api")]
pub mod api;

/// The crate version, sourced from Cargo at build time.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The product name.
pub const NAME: &str = env!("CARGO_PKG_NAME");

pub use error::{Error, Result};
