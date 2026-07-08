//! Wire-level constants defined by RFC 1928 (SOCKS5) and RFC 1929 (user/pass auth).

/// SOCKS protocol version 5.
pub const SOCKS_VERSION: u8 = 0x05;

/// Version byte of the username/password authentication sub-negotiation (RFC 1929).
pub const AUTH_USERPASS_VERSION: u8 = 0x01;

// ---- Authentication method identifiers (RFC 1928 §3) ----

/// No authentication required.
pub const AUTH_METHOD_NONE: u8 = 0x00;
/// GSSAPI authentication.
pub const AUTH_METHOD_GSSAPI: u8 = 0x01;
/// Username/password authentication.
pub const AUTH_METHOD_USERPASS: u8 = 0x02;
/// Sentinel returned to the client when no offered method is acceptable.
pub const AUTH_METHOD_NO_ACCEPTABLE: u8 = 0xFF;

// ---- Commands (RFC 1928 §4) ----

/// CONNECT command.
pub const CMD_CONNECT: u8 = 0x01;
/// BIND command.
pub const CMD_BIND: u8 = 0x02;
/// UDP ASSOCIATE command.
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;

// ---- Address types (RFC 1928 §4) ----

/// IPv4 address.
pub const ATYP_IPV4: u8 = 0x01;
/// Fully-qualified domain name.
pub const ATYP_DOMAIN: u8 = 0x03;
/// IPv6 address.
pub const ATYP_IPV6: u8 = 0x04;

// ---- Reply field values (RFC 1928 §6) ----

/// Request granted.
pub const REPLY_SUCCEEDED: u8 = 0x00;
/// General SOCKS server failure.
pub const REPLY_GENERAL_FAILURE: u8 = 0x01;
/// Connection not allowed by ruleset.
pub const REPLY_CONNECTION_NOT_ALLOWED: u8 = 0x02;
/// Network unreachable.
pub const REPLY_NETWORK_UNREACHABLE: u8 = 0x03;
/// Host unreachable.
pub const REPLY_HOST_UNREACHABLE: u8 = 0x04;
/// Connection refused by destination host.
pub const REPLY_CONNECTION_REFUSED: u8 = 0x05;
/// TTL expired.
pub const REPLY_TTL_EXPIRED: u8 = 0x06;
/// Command not supported.
pub const REPLY_COMMAND_NOT_SUPPORTED: u8 = 0x07;
/// Address type not supported.
pub const REPLY_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

/// The "reserved" byte, always zero on the wire.
pub const RESERVED: u8 = 0x00;

/// Maximum length of a domain name field (single length byte prefix).
pub const MAX_DOMAIN_LEN: usize = 255;

/// Fixed size of the UDP request header preamble (RSV(2) + FRAG(1) + ATYP(1)).
pub const UDP_HEADER_PREFIX: usize = 4;
