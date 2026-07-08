//! SOCKS5 target address representation and (de)serialization.
//!
//! A SOCKS address is one of IPv4, IPv6, or a domain name plus a port. The
//! encoding used on the wire is shared by the request, reply, and UDP-relay
//! headers, so it lives in one place.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use bytes::{Buf, BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};

use super::consts::*;
use crate::error::{Result, SocksError};

/// A SOCKS5 destination address (host + port).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Address {
    /// A resolved socket address (IPv4 or IPv6).
    Socket(SocketAddr),
    /// A domain name that must be resolved (remote DNS) at connect time.
    Domain(String, u16),
}

impl Address {
    /// Port component regardless of variant.
    pub fn port(&self) -> u16 {
        match self {
            Address::Socket(sa) => sa.port(),
            Address::Domain(_, port) => *port,
        }
    }

    /// The host portion rendered as a string (IP literal or domain).
    pub fn host(&self) -> String {
        match self {
            Address::Socket(sa) => sa.ip().to_string(),
            Address::Domain(d, _) => d.clone(),
        }
    }

    /// Returns the resolved socket address, if this is already an IP literal.
    pub fn as_socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Address::Socket(sa) => Some(*sa),
            Address::Domain(_, _) => None,
        }
    }

    /// Number of bytes this address occupies on the wire (including ATYP + port).
    pub fn serialized_len(&self) -> usize {
        match self {
            Address::Socket(SocketAddr::V4(_)) => 1 + 4 + 2,
            Address::Socket(SocketAddr::V6(_)) => 1 + 16 + 2,
            Address::Domain(d, _) => 1 + 1 + d.len() + 2,
        }
    }

    /// Read an address (ATYP + addr + port) from an async stream.
    pub async fn read_from<R>(reader: &mut R) -> Result<Address>
    where
        R: AsyncRead + Unpin,
    {
        let atyp = reader.read_u8().await?;
        match atyp {
            ATYP_IPV4 => {
                let mut octets = [0u8; 4];
                reader.read_exact(&mut octets).await?;
                let port = reader.read_u16().await?;
                Ok(Address::Socket(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(octets),
                    port,
                ))))
            }
            ATYP_IPV6 => {
                let mut octets = [0u8; 16];
                reader.read_exact(&mut octets).await?;
                let port = reader.read_u16().await?;
                Ok(Address::Socket(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(octets),
                    port,
                    0,
                    0,
                ))))
            }
            ATYP_DOMAIN => {
                let len = reader.read_u8().await? as usize;
                let mut buf = vec![0u8; len];
                reader.read_exact(&mut buf).await?;
                let port = reader.read_u16().await?;
                let domain = String::from_utf8(buf).map_err(|_| SocksError::InvalidDomain)?;
                Ok(Address::Domain(domain, port))
            }
            other => Err(SocksError::UnsupportedAddressType(other).into()),
        }
    }

    /// Parse an address from an in-memory buffer, returning bytes consumed.
    ///
    /// Used by the UDP relay which receives whole datagrams at once.
    pub fn parse(buf: &[u8]) -> Result<(Address, usize)> {
        if buf.is_empty() {
            return Err(SocksError::Malformed("empty address buffer".into()).into());
        }
        let atyp = buf[0];
        match atyp {
            ATYP_IPV4 => {
                if buf.len() < 1 + 4 + 2 {
                    return Err(SocksError::Malformed("short ipv4 address".into()).into());
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((
                    Address::Socket(SocketAddr::V4(SocketAddrV4::new(ip, port))),
                    7,
                ))
            }
            ATYP_IPV6 => {
                if buf.len() < 1 + 16 + 2 {
                    return Err(SocksError::Malformed("short ipv6 address".into()).into());
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[1..17]);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((
                    Address::Socket(SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::from(octets),
                        port,
                        0,
                        0,
                    ))),
                    19,
                ))
            }
            ATYP_DOMAIN => {
                let len = buf[1] as usize;
                let end = 2 + len + 2;
                if buf.len() < end {
                    return Err(SocksError::Malformed("short domain address".into()).into());
                }
                let domain = String::from_utf8(buf[2..2 + len].to_vec())
                    .map_err(|_| SocksError::InvalidDomain)?;
                let port = u16::from_be_bytes([buf[end - 2], buf[end - 1]]);
                Ok((Address::Domain(domain, port), end))
            }
            other => Err(SocksError::UnsupportedAddressType(other).into()),
        }
    }

    /// Encode this address (ATYP + addr + port) into `buf`.
    pub fn encode(&self, buf: &mut BytesMut) {
        match self {
            Address::Socket(SocketAddr::V4(sa)) => {
                buf.put_u8(ATYP_IPV4);
                buf.put_slice(&sa.ip().octets());
                buf.put_u16(sa.port());
            }
            Address::Socket(SocketAddr::V6(sa)) => {
                buf.put_u8(ATYP_IPV6);
                buf.put_slice(&sa.ip().octets());
                buf.put_u16(sa.port());
            }
            Address::Domain(domain, port) => {
                buf.put_u8(ATYP_DOMAIN);
                buf.put_u8(domain.len() as u8);
                buf.put_slice(domain.as_bytes());
                buf.put_u16(*port);
            }
        }
    }

    /// Convenience: encode into a freshly allocated [`BytesMut`].
    pub fn to_bytes(&self) -> BytesMut {
        let mut buf = BytesMut::with_capacity(self.serialized_len());
        self.encode(&mut buf);
        buf
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Socket(sa) => write!(f, "{sa}"),
            Address::Domain(d, p) => write!(f, "{d}:{p}"),
        }
    }
}

impl From<SocketAddr> for Address {
    fn from(sa: SocketAddr) -> Self {
        Address::Socket(sa)
    }
}

impl From<(IpAddr, u16)> for Address {
    fn from((ip, port): (IpAddr, u16)) -> Self {
        Address::Socket(SocketAddr::new(ip, port))
    }
}

/// The unspecified IPv4 bind address `0.0.0.0:0`, used in replies where the
/// bound address is irrelevant.
pub fn unspecified_v4() -> Address {
    Address::Socket(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
}

/// Drain-safe helper for parsing an address out of a [`Buf`] (used in tests).
pub fn peek_address<B: Buf>(mut buf: B) -> Result<Address> {
    let bytes = buf.copy_to_bytes(buf.remaining());
    Address::parse(&bytes).map(|(a, _)| a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_roundtrip() {
        let addr = Address::Socket("93.184.216.34:443".parse().unwrap());
        let bytes = addr.to_bytes();
        assert_eq!(bytes[0], ATYP_IPV4);
        let (parsed, n) = Address::parse(&bytes).unwrap();
        assert_eq!(parsed, addr);
        assert_eq!(n, bytes.len());
    }

    #[test]
    fn ipv6_roundtrip() {
        let addr = Address::Socket("[2606:2800:220:1:248:1893:25c8:1946]:80".parse().unwrap());
        let bytes = addr.to_bytes();
        assert_eq!(bytes[0], ATYP_IPV6);
        let (parsed, n) = Address::parse(&bytes).unwrap();
        assert_eq!(parsed, addr);
        assert_eq!(n, bytes.len());
    }

    #[test]
    fn domain_roundtrip() {
        let addr = Address::Domain("example.com".to_string(), 8080);
        let bytes = addr.to_bytes();
        assert_eq!(bytes[0], ATYP_DOMAIN);
        let (parsed, n) = Address::parse(&bytes).unwrap();
        assert_eq!(parsed, addr);
        assert_eq!(n, bytes.len());
        assert_eq!(parsed.port(), 8080);
        assert_eq!(parsed.host(), "example.com");
    }

    #[test]
    fn short_buffers_are_rejected() {
        assert!(Address::parse(&[ATYP_IPV4, 1, 2]).is_err());
        assert!(Address::parse(&[]).is_err());
        assert!(Address::parse(&[0x09]).is_err()); // unknown atyp
    }

    #[tokio::test]
    async fn read_from_stream() {
        let addr = Address::Domain("rust-lang.org".into(), 443);
        let bytes = addr.to_bytes();
        let mut cursor = std::io::Cursor::new(bytes.to_vec());
        let parsed = Address::read_from(&mut cursor).await.unwrap();
        assert_eq!(parsed, addr);
    }
}
