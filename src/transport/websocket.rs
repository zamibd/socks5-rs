//! WebSocket transport: after the HTTP upgrade, binary frames carry a SOCKS5 stream.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::tungstenite::Message;

use crate::error::{Error, Result};
use crate::net::tune_stream;
use crate::server::connection;
use crate::server::context::ServerContext;

/// Accept WebSocket upgrades and run SOCKS5 on the framed byte stream.
pub fn spawn(
    ctx: Arc<ServerContext>,
    listen: SocketAddr,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let listener = match TcpListener::bind(listen).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(%listen, error = %e, "websocket listener bind failed");
                return;
            }
        };
        tracing::info!(%listen, "websocket socks5 listener started");

        loop {
            tokio::select! {
                accept = listener.accept() => {
                    match accept {
                        Ok((socket, client_addr)) => {
                            let ctx = ctx.clone();
                            tokio::spawn(async move {
                                if let Err(e) = handle_socket(&ctx, socket, client_addr).await {
                                    tracing::debug!(client = %client_addr, error = %e, "websocket session ended");
                                }
                            });
                        }
                        Err(e) => tracing::error!(error = %e, "websocket accept failed"),
                    }
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    })
}

async fn handle_socket(
    ctx: &Arc<ServerContext>,
    socket: TcpStream,
    client_addr: SocketAddr,
) -> Result<()> {
    let local_addr = socket.local_addr().unwrap_or(client_addr);
    let cfg = ctx.config.load();
    tune_stream(&socket, &cfg.server)?;

    let ws = accept_async(socket)
        .await
        .map_err(|e| Error::other(format!("websocket handshake: {e}")))?;
    let (write, read) = ws.split();
    let mut io = WsStreamIo {
        read,
        write,
        pending: Vec::new(),
        pos: 0,
    };

    let cfg = ctx.config.load();
    connection::handle(ctx.clone(), cfg, &mut io, client_addr, local_addr).await
}

/// Framed WebSocket I/O adapter implementing [`AsyncRead`] / [`AsyncWrite`].
struct WsStreamIo<R, W> {
    read: R,
    write: W,
    pending: Vec<u8>,
    pos: usize,
}

impl<R, W> AsyncRead for WsStreamIo<R, W>
where
    R: StreamExt<Item = std::result::Result<Message, WsError>> + Unpin,
    W: Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.pos < this.pending.len() {
                let avail = &this.pending[this.pos..];
                let take = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..take]);
                this.pos += take;
                if this.pos == this.pending.len() {
                    this.pending.clear();
                    this.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut this.read).poll_next(cx) {
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    this.pending = data.to_vec();
                    this.pos = 0;
                }
                Poll::Ready(Some(Ok(Message::Text(text)))) => {
                    this.pending = text.as_bytes().to_vec();
                    this.pos = 0;
                }
                Poll::Ready(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {}
                Poll::Ready(Some(Ok(Message::Frame(_)))) => {}
                Poll::Ready(Some(Ok(Message::Close(_)))) | Poll::Ready(None) => {
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::other(e)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<R, W> AsyncWrite for WsStreamIo<R, W>
where
    W: SinkExt<Message, Error = WsError> + Unpin,
    R: Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.write).poll_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(std::io::Error::other(e))),
            Poll::Pending => return Poll::Pending,
        }
        if let Err(e) =
            Pin::new(&mut this.write).start_send(Message::Binary(Bytes::copy_from_slice(buf)))
        {
            return Poll::Ready(Err(std::io::Error::other(e)));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.write).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.write).poll_close(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(std::io::Error::other(e))),
            Poll::Pending => Poll::Pending,
        }
    }
}
