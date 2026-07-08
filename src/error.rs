//! Centralized error types for the SOCKS5 server.
//!
//! We use a single crate-level [`enum@Error`] enum with [`thiserror`] so that every
//! layer can propagate errors with `?` while preserving rich context. The
//! [`SocksError`] variants map 1:1 onto SOCKS5 reply codes (RFC 1928 §6) so the
//! protocol layer can translate failures into wire responses without guessing.

use std::io;

use thiserror::Error;

/// Convenient crate-wide result alias.
pub type Result<T> = std::result::Result<T, Error>;

/// Top-level error type covering every subsystem.
#[derive(Debug, Error)]
pub enum Error {
    /// Underlying I/O failure.
    #[error("io error: {0}")]
    Io(#[from] io::Error),

    /// A protocol-level SOCKS5 failure that maps onto a reply code.
    #[error("socks protocol error: {0}")]
    Socks(#[from] SocksError),

    /// Authentication failure (bad credentials, expired user, etc.).
    #[error("authentication failed: {0}")]
    Auth(String),

    /// Access denied by ACL / rate limiter / brute-force protection.
    #[error("access denied: {0}")]
    AccessDenied(String),

    /// DNS resolution failed.
    #[error("dns resolution failed: {0}")]
    Dns(String),

    /// Configuration loading or validation error.
    #[error("configuration error: {0}")]
    Config(String),

    /// Database / repository error.
    #[error("database error: {0}")]
    Database(String),

    /// TLS setup or handshake error.
    #[error("tls error: {0}")]
    Tls(String),

    /// Operation exceeded its deadline.
    #[error("operation timed out: {0}")]
    Timeout(String),

    /// Any other unexpected error.
    #[error("{0}")]
    Other(String),
}

impl Error {
    /// Build a generic error from any displayable value.
    pub fn other(msg: impl Into<String>) -> Self {
        Error::Other(msg.into())
    }

    /// Map an arbitrary error to the SOCKS reply code that best describes it.
    pub fn to_reply_code(&self) -> crate::protocol::ReplyCode {
        use crate::protocol::ReplyCode;
        match self {
            Error::Socks(s) => s.reply_code(),
            Error::AccessDenied(_) => ReplyCode::ConnectionNotAllowed,
            Error::Dns(_) => ReplyCode::HostUnreachable,
            Error::Timeout(_) => ReplyCode::TtlExpired,
            Error::Io(e) => match e.kind() {
                io::ErrorKind::ConnectionRefused => ReplyCode::ConnectionRefused,
                io::ErrorKind::TimedOut => ReplyCode::TtlExpired,
                io::ErrorKind::AddrNotAvailable | io::ErrorKind::NotFound => {
                    ReplyCode::HostUnreachable
                }
                _ => ReplyCode::NetworkUnreachable,
            },
            _ => ReplyCode::GeneralFailure,
        }
    }
}

/// Protocol-level errors, each mapping to a SOCKS5 reply code where relevant.
#[derive(Debug, Error)]
pub enum SocksError {
    /// The client sent a SOCKS version we do not support.
    #[error("unsupported SOCKS version: {0:#x}")]
    UnsupportedVersion(u8),

    /// No mutually acceptable authentication method.
    #[error("no acceptable authentication method")]
    NoAcceptableAuth,

    /// The requested command is not supported.
    #[error("unsupported command: {0:#x}")]
    UnsupportedCommand(u8),

    /// The requested address type is not supported.
    #[error("unsupported address type: {0:#x}")]
    UnsupportedAddressType(u8),

    /// The wire bytes could not be parsed as a valid message.
    #[error("malformed message: {0}")]
    Malformed(String),

    /// A domain name field was not valid UTF-8 / too long.
    #[error("invalid domain name")]
    InvalidDomain,
}

impl SocksError {
    /// Best-fit SOCKS5 reply code for this protocol error.
    pub fn reply_code(&self) -> crate::protocol::ReplyCode {
        use crate::protocol::ReplyCode;
        match self {
            SocksError::UnsupportedCommand(_) => ReplyCode::CommandNotSupported,
            SocksError::UnsupportedAddressType(_) => ReplyCode::AddressTypeNotSupported,
            _ => ReplyCode::GeneralFailure,
        }
    }
}
