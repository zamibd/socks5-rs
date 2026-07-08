//! SOCKS5 wire protocol: parsing and serialization of every message type.
//!
//! This module is deliberately transport-agnostic and free of business logic —
//! it only understands the bytes on the wire as defined by RFC 1928 (SOCKS5)
//! and RFC 1929 (username/password auth). Higher layers (the server) combine
//! these primitives with authentication, ACLs, and relaying.

pub mod address;
pub mod consts;
pub mod handshake;
pub mod reply;
pub mod request;
pub mod udp;

pub use address::{Address, unspecified_v4};
pub use handshake::{MethodRequest, write_method_reply};
pub use reply::{Reply, ReplyCode};
pub use request::{Command, Request};
pub use udp::UdpPacket;
