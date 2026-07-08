//! SOCKS5 request parsing (RFC 1928 §4).
//!
//! ```text
//! VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT
//! ```

use tokio::io::{AsyncRead, AsyncReadExt};

use super::address::Address;
use super::consts::*;
use crate::error::{Result, SocksError};

/// The SOCKS5 command requested by the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// Establish a TCP connection to the destination.
    Connect,
    /// Establish a TCP listener and accept one inbound connection.
    Bind,
    /// Set up a UDP relay.
    UdpAssociate,
}

impl Command {
    /// Parse a command byte.
    pub fn from_u8(v: u8) -> Result<Command> {
        match v {
            CMD_CONNECT => Ok(Command::Connect),
            CMD_BIND => Ok(Command::Bind),
            CMD_UDP_ASSOCIATE => Ok(Command::UdpAssociate),
            other => Err(SocksError::UnsupportedCommand(other).into()),
        }
    }
}

/// A fully parsed SOCKS5 request.
#[derive(Debug, Clone)]
pub struct Request {
    /// Requested command.
    pub command: Command,
    /// Destination address (target for CONNECT/BIND, or client's expected
    /// source for UDP ASSOCIATE).
    pub address: Address,
}

impl Request {
    /// Read and parse a request from the stream.
    pub async fn read_from<R>(reader: &mut R) -> Result<Request>
    where
        R: AsyncRead + Unpin,
    {
        let version = reader.read_u8().await?;
        if version != SOCKS_VERSION {
            return Err(SocksError::UnsupportedVersion(version).into());
        }
        let cmd = reader.read_u8().await?;
        let _reserved = reader.read_u8().await?;
        let command = Command::from_u8(cmd)?;
        let address = Address::read_from(reader).await?;
        Ok(Request { command, address })
    }
}
