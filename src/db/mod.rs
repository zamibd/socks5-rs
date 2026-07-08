//! Database access layer following the repository pattern.
//!
//! [`repository`] defines backend-agnostic ports; [`sqlx_impl`] provides a single
//! implementation over sqlx's `Any` driver that works across SQLite, PostgreSQL,
//! and MySQL.

pub mod repository;
pub mod sqlx_impl;

pub use repository::{ListParams, TenantRepository, UserRepository};
pub use sqlx_impl::Database;
