//! Username/password authentication sub-negotiation (RFC 1929).
//!
//! ```text
//! Client -> Server: VER(1) | ULEN | UNAME | PLEN | PASSWD
//! Server -> Client: VER(1) | STATUS
//! ```

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{Error, Result, SocksError};
use crate::protocol::consts::AUTH_USERPASS_VERSION;

/// A parsed username/password credential.
#[derive(Debug, Clone)]
pub struct Credentials {
    /// The supplied username.
    pub username: String,
    /// The supplied password.
    pub password: String,
}

/// Read the RFC 1929 credential message from the stream.
pub async fn read_credentials<R>(reader: &mut R) -> Result<Credentials>
where
    R: AsyncRead + Unpin,
{
    let version = reader.read_u8().await?;
    if version != AUTH_USERPASS_VERSION {
        return Err(
            SocksError::Malformed(format!("bad userpass auth version {version:#x}")).into(),
        );
    }
    let ulen = reader.read_u8().await? as usize;
    let mut ubuf = vec![0u8; ulen];
    reader.read_exact(&mut ubuf).await?;
    let plen = reader.read_u8().await? as usize;
    let mut pbuf = vec![0u8; plen];
    reader.read_exact(&mut pbuf).await?;

    let username =
        String::from_utf8(ubuf).map_err(|_| Error::Auth("username is not valid UTF-8".into()))?;
    let password =
        String::from_utf8(pbuf).map_err(|_| Error::Auth("password is not valid UTF-8".into()))?;
    Ok(Credentials { username, password })
}

/// Write the RFC 1929 status reply. `success = true` sends 0x00, else 0x01.
pub async fn write_status<W>(writer: &mut W, success: bool) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let status = if success { 0x00 } else { 0x01 };
    writer.write_all(&[AUTH_USERPASS_VERSION, status]).await?;
    writer.flush().await?;
    Ok(())
}
