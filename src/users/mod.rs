//! User & tenant domain layer: models, password hashing, and the authenticating
//! [`UserManager`] with concurrency and usage tracking.

pub mod manager;
pub mod model;
pub mod password;

pub use manager::{ConcurrencyGuard, Principal, UserManager};
pub use model::{ResetCycle, Tenant, TenantStats, User, UserStatus};
pub use password::{hash_password, verify_password};
