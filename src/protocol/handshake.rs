//! SOCKS5 method-negotiation handshake (RFC 1928 §3).
//!
//! ```text
//! Client -> Server:  VER | NMETHODS | METHODS...
//! Server -> Client:  VER | METHOD
//! ```

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::consts::*;
use crate::error::{Result, SocksError};

/// The set of authentication methods offered by a client.
#[derive(Debug, Clone)]
pub struct MethodRequest {
    /// Raw method identifiers offered, in client-preference order.
    pub methods: Vec<u8>,
}

impl MethodRequest {
    /// Read the client's greeting from the stream.
    pub async fn read_from<R>(reader: &mut R) -> Result<MethodRequest>
    where
        R: AsyncRead + Unpin,
    {
        let version = reader.read_u8().await?;
        if version != SOCKS_VERSION {
            return Err(SocksError::UnsupportedVersion(version).into());
        }
        let nmethods = reader.read_u8().await? as usize;
        if nmethods == 0 {
            return Err(SocksError::Malformed("zero authentication methods".into()).into());
        }
        let mut methods = vec![0u8; nmethods];
        reader.read_exact(&mut methods).await?;
        Ok(MethodRequest { methods })
    }

    /// Whether the client offered a specific method.
    pub fn offers(&self, method: u8) -> bool {
        self.methods.contains(&method)
    }
}

/// Write the server's chosen method (`VER | METHOD`).
pub async fn write_method_reply<W>(writer: &mut W, method: u8) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer.write_all(&[SOCKS_VERSION, method]).await?;
    writer.flush().await?;
    Ok(())
}
