//! Low-level networking utilities shared by the SOCKS5 server: buffer pooling,
//! socket tuning, and the bidirectional relay engine.

pub mod buffer;
pub mod relay;
pub mod socket;

#[cfg(target_os = "linux")]
mod linux_tcp;

#[cfg(all(target_os = "linux", feature = "splice"))]
pub mod splice;

pub use buffer::{BufferPool, PooledBuffer};
pub use relay::{RelayStats, relay_bidirectional, relay_bidirectional_opts};
pub use socket::{build_listener, connect_timeout, tune_stream};
