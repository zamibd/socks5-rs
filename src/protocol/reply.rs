//! SOCKS5 reply construction (RFC 1928 §6).
//!
//! ```text
//! VER | REP | RSV | ATYP | BND.ADDR | BND.PORT
//! ```

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::address::{Address, unspecified_v4};
use super::consts::*;
use crate::error::Result;

/// SOCKS5 reply status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[allow(missing_docs)]
pub enum ReplyCode {
    Succeeded = REPLY_SUCCEEDED,
    GeneralFailure = REPLY_GENERAL_FAILURE,
    ConnectionNotAllowed = REPLY_CONNECTION_NOT_ALLOWED,
    NetworkUnreachable = REPLY_NETWORK_UNREACHABLE,
    HostUnreachable = REPLY_HOST_UNREACHABLE,
    ConnectionRefused = REPLY_CONNECTION_REFUSED,
    TtlExpired = REPLY_TTL_EXPIRED,
    CommandNotSupported = REPLY_COMMAND_NOT_SUPPORTED,
    AddressTypeNotSupported = REPLY_ADDRESS_TYPE_NOT_SUPPORTED,
}

impl ReplyCode {
    /// The raw wire byte.
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// A SOCKS5 reply message.
#[derive(Debug, Clone)]
pub struct Reply {
    /// Status code.
    pub code: ReplyCode,
    /// Bound address reported back to the client.
    pub bind_address: Address,
}

impl Reply {
    /// A success reply advertising the given bound address.
    pub fn success(bind_address: Address) -> Self {
        Reply {
            code: ReplyCode::Succeeded,
            bind_address,
        }
    }

    /// An error reply with an unspecified bound address.
    pub fn error(code: ReplyCode) -> Self {
        Reply {
            code,
            bind_address: unspecified_v4(),
        }
    }

    /// Serialize this reply into a buffer.
    pub fn encode(&self) -> BytesMut {
        let mut buf = BytesMut::with_capacity(3 + self.bind_address.serialized_len());
        buf.put_u8(SOCKS_VERSION);
        buf.put_u8(self.code.as_u8());
        buf.put_u8(RESERVED);
        self.bind_address.encode(&mut buf);
        buf
    }

    /// Write this reply to the stream and flush.
    pub async fn write_to<W>(&self, writer: &mut W) -> Result<()>
    where
        W: AsyncWrite + Unpin,
    {
        let buf = self.encode();
        writer.write_all(&buf).await?;
        writer.flush().await?;
        Ok(())
    }
}
