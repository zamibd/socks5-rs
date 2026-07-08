//! GSSAPI authentication message framing (RFC 1961).
//!
//! Full GSSAPI/Kerberos context establishment requires a platform GSS mechanism
//! and site-specific key material, which is out of scope for an embedded build.
//! We implement the *wire framing* faithfully so that a client attempting GSSAPI
//! receives a well-formed abort (per RFC 1961 §1.3) rather than a broken stream,
//! and so the negotiation can be extended with a real mechanism later.
//!
//! ```text
//! Token message: VER(1=0x01) | MTYP(1) | LEN(2) | TOKEN
//! ```

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{Error, Result};

/// RFC 1961 sub-negotiation version.
pub const GSSAPI_VERSION: u8 = 0x01;
/// Message type: authentication token.
pub const MTYP_AUTHENTICATION: u8 = 0x01;
/// Message type: abort (server refuses to continue).
pub const MTYP_ABORT: u8 = 0xFF;

/// Read one GSSAPI token message from the client.
pub async fn read_token<R>(reader: &mut R) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let version = reader.read_u8().await?;
    if version != GSSAPI_VERSION {
        return Err(Error::Auth(format!("bad gssapi version {version:#x}")));
    }
    let _mtyp = reader.read_u8().await?;
    let len = reader.read_u16().await? as usize;
    let mut token = vec![0u8; len];
    reader.read_exact(&mut token).await?;
    Ok(token)
}

/// Send an abort message, causing the client to fail GSSAPI negotiation cleanly.
pub async fn write_abort<W>(writer: &mut W) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer
        .write_all(&[GSSAPI_VERSION, MTYP_ABORT, 0x00, 0x00])
        .await?;
    writer.flush().await?;
    Ok(())
}
