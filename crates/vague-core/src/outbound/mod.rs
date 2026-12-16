pub mod direct;
pub mod reject;
pub mod ss;

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::routing::{IpFamily, RouteAction};
use crate::ss::tcp::{TCP_PREPARATION_BUDGET, TcpConnection};
use crate::ss::udp::{ReceivedDatagram, UdpAssociation};

pub use direct::{DirectConnectError, DirectMode, DirectOutbound, DirectUdpSocket};
pub use reject::{RejectOutbound, RejectOutcome, UdpRejectResponder};
pub use ss::SsOutbound;

/// 出站目标地址：支持域名（保留原始主机名）或具体 IP 端口。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutboundTarget {
    Domain { host: String, port: u16 },
    Ip(SocketAddr),
}

impl OutboundTarget {
    /// 构造域名出站目标；校验域名非空且长度不超过 255 字节。
    pub fn domain(host: impl Into<String>, port: u16) -> io::Result<Self> {
        let host = host.into();
        if host.is_empty() || host.len() > u8::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "出站域名目标长度无效",
            ));
        }
        Ok(Self::Domain { host, port })
    }

    /// 构造 IP 出站目标。
    pub fn ip(address: SocketAddr) -> Self {
        Self::Ip(address)
    }

    /// 返回目标端口。
    pub fn port(&self) -> u16 {
        match self {
            Self::Domain { port, .. } => *port,
            Self::Ip(address) => address.port(),
        }
    }
}

impl From<SocketAddr> for OutboundTarget {
    fn from(address: SocketAddr) -> Self {
        Self::Ip(address)
    }
}

/// 统一出站错误类型，显式区分明确拒绝、静默丢弃、未知代理目标与底层 IO 失败。
#[derive(Debug)]
pub enum OutboundError {
    Rejected,
    Dropped,
    UnknownProxyTarget(String),
    DirectConnect(DirectConnectError),
    Io(io::Error),
}

impl OutboundError {
    /// 是否为明确拒绝动作导致的中止。
    pub fn is_rejected(&self) -> bool {
        matches!(self, Self::Rejected)
    }

    /// 是否为静默丢弃动作导致的中止。
    pub fn is_dropped(&self) -> bool {
        matches!(self, Self::Dropped)
    }

    /// 转换为通用 IO 错误，供底层仅接受 `io::Error` 的调用方使用。
    pub fn into_io_error(self) -> io::Error {
        match self {
            Self::Rejected => io::Error::new(io::ErrorKind::ConnectionRefused, "连接已被规则拒绝"),
            Self::Dropped => {
                io::Error::new(io::ErrorKind::ConnectionAborted, "连接已被规则静默丢弃")
            }
            Self::UnknownProxyTarget(target) => io::Error::new(
                io::ErrorKind::NotFound,
                format!("未找到代理目标凭据：{target}"),
            ),
            Self::DirectConnect(error) => error.into_io_error(),
            Self::Io(error) => error,
        }
    }
}

impl fmt::Display for OutboundError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected => formatter.write_str("请求已被路由规则明确拒绝"),
            Self::Dropped => formatter.write_str("请求已被路由规则静默丢弃"),
            Self::UnknownProxyTarget(target) => {
                write!(formatter, "找不到路由目标对应的代理凭据：{target}")
            }
            Self::DirectConnect(error) => write!(formatter, "{error}"),
            Self::Io(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for OutboundError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::DirectConnect(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Rejected | Self::Dropped | Self::UnknownProxyTarget(_) => None,
        }
    }
}

impl From<io::Error> for OutboundError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// 统一直连与 SS2022 代理的 TCP 出站流。
pub enum OutboundTcpStream {
    Direct(tokio::net::TcpStream),
    Ss(TcpConnection),
}

impl OutboundTcpStream {
    /// 关闭出站 TCP 流；SS 流同步立即注销会话。
    pub async fn close(self) -> io::Result<()> {
        match self {
            Self::Direct(_) => Ok(()),
            Self::Ss(connection) => connection.close().await,
        }
    }
}

fn map_ss_io_result<T>(stream: &TcpConnection, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
    match poll {
        Poll::Ready(Err(error))
            if error.kind() == io::ErrorKind::Interrupted && stream.is_stopped() =>
        {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                error.to_string(),
            )))
        }
        other => other,
    }
}

impl AsyncRead for OutboundTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Direct(stream) => Pin::new(stream).poll_read(context, buffer),
            Self::Ss(stream) => {
                let poll = Pin::new(&mut *stream).poll_read(context, buffer);
                map_ss_io_result(stream, poll)
            }
        }
    }
}

impl AsyncWrite for OutboundTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Direct(stream) => Pin::new(stream).poll_write(context, buffer),
            Self::Ss(stream) => {
                let poll = Pin::new(&mut *stream).poll_write(context, buffer);
                map_ss_io_result(stream, poll)
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Direct(stream) => Pin::new(stream).poll_flush(context),
            Self::Ss(stream) => {
                let poll = Pin::new(&mut *stream).poll_flush(context);
                map_ss_io_result(stream, poll)
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Direct(stream) => Pin::new(stream).poll_shutdown(context),
            Self::Ss(stream) => {
                let poll = Pin::new(&mut *stream).poll_shutdown(context);
                map_ss_io_result(stream, poll)
            }
        }
    }
}

/// 统一出站接收到的 UDP 数据报。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboundDatagram {
    pub source: OutboundTarget,
    pub payload: Bytes,
}

impl From<ReceivedDatagram> for OutboundDatagram {
    fn from(datagram: ReceivedDatagram) -> Self {
        let source = match datagram.source {
            crate::ss::Target::Domain { host, port } => OutboundTarget::Domain { host, port },
            crate::ss::Target::Ip(address) => OutboundTarget::Ip(address),
        };
        Self {
            source,
            payload: datagram.payload,
        }
    }
}

/// 统一直连与 SS2022 代理的 UDP 会话。
pub enum OutboundUdpSession {
    Direct(DirectUdpSocket),
    Ss(UdpAssociation),
}

impl OutboundUdpSession {
    /// 发送一个 UDP 数据报；直连使用 `resolved_ips` 或内部 DNS 解析，代理保留原始域名。
    pub async fn send(
        &self,
        target: OutboundTarget,
        resolved_ips: &[IpAddr],
        family_hint: Option<IpFamily>,
        payload: &[u8],
    ) -> Result<usize, OutboundError> {
        match self {
            Self::Direct(socket) => socket
                .send(target, resolved_ips, family_hint, payload)
                .await
                .map_err(OutboundError::Io),
            Self::Ss(association) => {
                let ss_target = ss::to_ss_target(target)?;
                association
                    .send(ss_target, payload)
                    .await
                    .map_err(OutboundError::Io)
            }
        }
    }

    /// 接收一条 UDP 响应数据报。
    pub async fn recv(&self) -> Result<OutboundDatagram, OutboundError> {
        match self {
            Self::Direct(socket) => socket.recv().await.map_err(OutboundError::Io),
            Self::Ss(association) => association
                .recv()
                .await
                .map(OutboundDatagram::from)
                .map_err(OutboundError::Io),
        }
    }

    /// 返回底层本地绑定地址；直连延迟绑定且尚未发送时返回 None。
    pub fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        match self {
            Self::Direct(socket) => socket.local_addr(),
            Self::Ss(association) => Ok(Some(association.local_addr())),
        }
    }

    /// 关闭 UDP 出站会话。
    pub async fn close(&self) -> io::Result<()> {
        match self {
            Self::Direct(socket) => socket.close().await,
            Self::Ss(association) => association.close().await,
        }
    }
}

/// 统一出站门面：按路由动作分发至 direct、ss 或 reject/reject-drop。
#[derive(Clone)]
pub struct Outbound {
    direct: DirectOutbound,
    ss: SsOutbound,
    reject: RejectOutbound,
}

impl Outbound {
    /// 使用直连与 SS2022 多用户出站构造统一出站入口。
    pub fn new(direct: DirectOutbound, ss: SsOutbound) -> Self {
        Self {
            direct,
            ss,
            reject: RejectOutbound,
        }
    }

    pub fn direct(&self) -> &DirectOutbound {
        &self.direct
    }

    pub fn ss(&self) -> &SsOutbound {
        &self.ss
    }

    pub fn reject(&self) -> &RejectOutbound {
        &self.reject
    }

    /// 按路由动作建立出站 TCP 流。
    pub async fn connect_tcp(
        &self,
        action: &RouteAction,
        target: OutboundTarget,
        resolved_ips: &[IpAddr],
        family_hint: Option<IpFamily>,
    ) -> Result<OutboundTcpStream, OutboundError> {
        let (_cancel_tx, mut cancel_rx) = watch::channel(false);
        self.connect_tcp_with_deadline_and_cancel(
            action,
            target,
            resolved_ips,
            family_hint,
            Instant::now() + TCP_PREPARATION_BUDGET,
            &mut cancel_rx,
        )
        .await
    }

    /// 按路由动作在截止时间与外部取消控制下建立出站 TCP 流。
    pub async fn connect_tcp_with_deadline_and_cancel(
        &self,
        action: &RouteAction,
        target: OutboundTarget,
        resolved_ips: &[IpAddr],
        family_hint: Option<IpFamily>,
        deadline: Instant,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<OutboundTcpStream, OutboundError> {
        match action {
            RouteAction::Direct => self
                .direct
                .connect_tcp_with_deadline_and_cancel(
                    target,
                    resolved_ips,
                    family_hint,
                    deadline,
                    cancel,
                )
                .await
                .map(OutboundTcpStream::Direct)
                .map_err(OutboundError::Io),
            RouteAction::Proxy(target_name) => self
                .ss
                .connect_tcp_with_deadline_and_cancel(target_name, target, deadline, cancel)
                .await
                .map(OutboundTcpStream::Ss),
            RouteAction::Reject => Err(OutboundError::Rejected),
            RouteAction::RejectDrop => Err(OutboundError::Dropped),
        }
    }

    /// 按路由动作打开出站 UDP 会话。
    pub async fn open_udp(
        &self,
        action: &RouteAction,
    ) -> Result<OutboundUdpSession, OutboundError> {
        match action {
            RouteAction::Direct => Ok(OutboundUdpSession::Direct(self.direct.open_udp())),
            RouteAction::Proxy(target_name) => self
                .ss
                .open_udp(target_name)
                .await
                .map(OutboundUdpSession::Ss),
            RouteAction::Reject => Err(OutboundError::Rejected),
            RouteAction::RejectDrop => Err(OutboundError::Dropped),
        }
    }
}

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
