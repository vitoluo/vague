use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use shadowsocks::config::ServerAddr;
use shadowsocks::relay::tcprelay::ProxyClientStream;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};

use super::{
    ManagedSession, SsProxyClient, StopFuture, Target, cancellation_future, client_context,
};
use crate::outbound::direct::connect_nonblocking_socket_detailed;

pub(crate) const TCP_PREPARATION_BUDGET: Duration = Duration::from_secs(10);

/// 通过调用方提供的SS客户端建立目标流。
pub async fn connect_tcp(client: &SsProxyClient, target: Target) -> io::Result<TcpConnection> {
    let (_cancel_sender, mut cancel) = watch::channel(false);
    connect_tcp_with_deadline_and_cancel(
        client,
        target,
        Instant::now() + TCP_PREPARATION_BUDGET,
        &mut cancel,
    )
    .await
}

/// 在截止时间、外部取消或客户端停止时建立目标流。
pub async fn connect_tcp_with_deadline_and_cancel(
    client: &SsProxyClient,
    target: Target,
    deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
) -> io::Result<TcpConnection> {
    if client.is_stopped() {
        return Err(stopped_error());
    }
    let server_config = client.server_config()?;
    connect_tcp_with_server_config(client, server_config, target, deadline, cancel).await
}

/// 使用指定服务端配置建立 SS TCP 目标流，供单用户与多用户出站共用。
pub(crate) async fn connect_tcp_with_server_config(
    client: &SsProxyClient,
    server_config: &shadowsocks::config::ServerConfig,
    target: Target,
    deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
) -> io::Result<TcpConnection> {
    let target = target.shadowsocks_address()?;
    let context = client_context();
    let mut client_stop = client.stopped();
    if *client_stop.borrow() || *cancel.borrow() {
        return Err(stopped_error());
    }

    let connect = timeout_at(
        deadline,
        prepare_upstream(context, server_config, target, deadline, cancel),
    );
    tokio::pin!(connect);
    let upstream = tokio::select! {
        _ = client_stop.changed() => return Err(stopped_error()),
        result = &mut connect => match result {
            Ok(result) => result?,
            Err(_) => return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "SS上游准备超时",
            )),
        },
    };

    tcp_connection_from_stream_inner(client, Box::new(upstream))
}

fn tcp_connection_from_stream_inner(
    client: &SsProxyClient,
    upstream: Box<dyn TcpIo>,
) -> io::Result<TcpConnection> {
    let (stop, stop_receiver) = watch::channel(false);
    let state = Arc::new(TcpSession {
        stream: Mutex::new(Some(upstream)),
        stop,
    });
    let managed: Arc<dyn ManagedSession> = state.clone();
    if let Err(error) = client.register_session(&managed) {
        state.stop();
        return Err(error);
    }
    let cancel = cancellation_future(client.stopped(), stop_receiver, false);
    Ok(TcpConnection {
        state,
        cancel: Some(cancel),
    })
}

async fn prepare_upstream(
    context: shadowsocks::context::SharedContext,
    server_config: &shadowsocks::config::ServerConfig,
    target: shadowsocks::relay::Address,
    deadline: Instant,
    cancel: &mut watch::Receiver<bool>,
) -> io::Result<ProxyClientStream<TcpStream>> {
    let destination = match server_config.addr() {
        ServerAddr::SocketAddr(addr) => *addr,
        ServerAddr::DomainName(..) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SS 代理端点必须为 SocketAddr",
            ));
        }
    };
    let domain = if destination.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
        .map_err(|error| io::Error::new(error.kind(), format!("创建SS上游套接字失败：{error}")))?;
    let tcp_stream = connect_nonblocking_socket_detailed(socket, destination, deadline, cancel)
        .await
        .map_err(|error| {
            let error = error.into_io_error();
            io::Error::new(error.kind(), format!("连接SS代理失败：{error}"))
        })?;
    let mut upstream = ProxyClientStream::from_stream(context, tcp_stream, server_config, target);

    submit_target_handshake(&mut upstream).await?;
    Ok(upstream)
}

async fn submit_target_handshake(upstream: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
    // SS客户端首次flush会提交目标地址，不需要发送应用层载荷。
    upstream
        .write(&[])
        .await
        .map_err(|error| io::Error::new(error.kind(), format!("提交SS目标失败：{error}")))?;
    upstream
        .flush()
        .await
        .map_err(|error| io::Error::new(error.kind(), format!("刷新SS目标失败：{error}")))
}

trait TcpIo: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T> TcpIo for T where T: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

#[cfg(test)]
#[path = "tcp_test.rs"]
mod tests;

struct TcpSession {
    stream: Mutex<Option<Box<dyn TcpIo>>>,
    stop: watch::Sender<bool>,
}

impl TcpSession {
    fn stop(&self) {
        self.stop.send_replace(true);
        self.stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }

    fn poll_io<T>(
        &self,
        op: impl FnOnce(&mut dyn TcpIo) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let mut stream = self
            .stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(stream) = stream.as_mut() else {
            return Poll::Ready(Err(stopped_error()));
        };
        op(stream.as_mut())
    }
}

impl ManagedSession for TcpSession {
    fn stop(&self) {
        TcpSession::stop(self);
    }
}

/// 可独立触发停止的轻量句柄，避免上层二次封装锁与堆分配。
#[derive(Clone)]
pub struct TcpCloseHandle(Arc<TcpSession>);

impl TcpCloseHandle {
    pub fn close(&self) {
        self.0.stop();
    }
}

/// 持有SS协议流本身，不创建额外字节中转或后台转发任务。
pub struct TcpConnection {
    state: Arc<TcpSession>,
    cancel: Option<StopFuture>,
}

impl TcpConnection {
    /// 获取可独立取消此流的轻量句柄。
    pub fn close_handle(&self) -> TcpCloseHandle {
        TcpCloseHandle(Arc::clone(&self.state))
    }

    /// 判断当前连接或所属 SS 客户端是否已触发停止。
    pub fn is_stopped(&self) -> bool {
        self.cancel.is_none() || *self.state.stop.borrow()
    }

    /// 立即关闭SS流。
    pub fn close(self) -> io::Result<()> {
        self.state.stop();
        Ok(())
    }

    fn poll_cancelled(&mut self, context: &mut Context<'_>) -> bool {
        let Some(cancel) = self.cancel.as_mut() else {
            return true;
        };
        if cancel.as_mut().poll(context).is_ready() {
            self.cancel = None;
            self.state.stop();
            return true;
        }
        false
    }
}

impl Drop for TcpConnection {
    fn drop(&mut self) {
        self.state.stop();
    }
}

impl AsyncRead for TcpConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.poll_cancelled(context) {
            return Poll::Ready(Err(stopped_error()));
        }
        this.state
            .poll_io(|stream| Pin::new(stream).poll_read(context, buffer))
    }
}

impl AsyncWrite for TcpConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.poll_cancelled(context) {
            return Poll::Ready(Err(stopped_error()));
        }
        this.state
            .poll_io(|stream| Pin::new(stream).poll_write(context, buffer))
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.poll_cancelled(context) {
            return Poll::Ready(Err(stopped_error()));
        }
        this.state
            .poll_io(|stream| Pin::new(stream).poll_flush(context))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.poll_cancelled(context) {
            return Poll::Ready(Err(stopped_error()));
        }
        this.state
            .poll_io(|stream| Pin::new(stream).poll_shutdown(context))
    }
}

fn stopped_error() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "SS转发会话已停止")
}
