use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};

use futures_util::StreamExt;
use netstack_smoltcp::tcp::{TcpListener, TcpStream as NetstackTcpStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 基于官方 netstack 的 TUN TCP 连接入口。
pub struct TcpStack {
    listener: TcpListener,
}

/// 官方 netstack 提供的异步 TCP 字节流及原始端点。
pub struct TcpStream {
    stream: NetstackTcpStream,
    source: SocketAddr,
    destination: SocketAddr,
}

impl TcpStack {
    pub(crate) fn new(listener: TcpListener) -> Self {
        Self { listener }
    }

    /// 接收一个握手完成的 TCP 流，并保留原始 IP 源和目标端点。
    pub async fn accept(&mut self) -> io::Result<TcpStream> {
        let Some((stream, source, destination)) = self.listener.next().await else {
            return Err(super::cancelled_error());
        };

        Ok(TcpStream {
            stream,
            source,
            destination,
        })
    }
}

impl TcpStream {
    /// 返回 TUN 报文中的原始源端点。
    pub fn source(&self) -> SocketAddr {
        self.source
    }

    /// 返回 TUN 报文中的原始目标端点。
    pub fn destination(&self) -> SocketAddr {
        self.destination
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(context, buffer)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(context)
    }
}
