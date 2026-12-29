use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;

use crate::outbound::OutboundTcpStream;
use crate::probe::{ProxyVerifyHandle, ProxyVerifyIo};
use crate::ss::tcp::TcpCloseHandle;
use crate::tracker::{ConnectionGuard, MaybeTrackedIo};

/// 受管 TCP 出站流底层类型别名。
pub type ManagedOutboundIo = MaybeTrackedIo<ProxyVerifyIo<OutboundTcpStream>>;

/// `ManagedTcpStream::into_parts` 返回的拆分部件元组。
pub type ManagedTcpParts = (
    ManagedOutboundIo,
    Option<ConnectionGuard>,
    watch::Sender<bool>,
    watch::Receiver<bool>,
    Option<TcpCloseHandle>,
    Option<ProxyVerifyHandle>,
);

/// 统一 TCP 出站流封装：字段顺序固定 `io` 位于 `guard` 之前，
/// 保证析构时底层出站流先于连接守卫释放，避免连接未关即移出追踪表。
pub struct ManagedTcpStream {
    io: ManagedOutboundIo,
    guard: Option<ConnectionGuard>,
    force_close_tx: watch::Sender<bool>,
    force_close_rx: watch::Receiver<bool>,
    ss_close_handle: Option<TcpCloseHandle>,
    probe_verify: Option<ProxyVerifyHandle>,
}

impl ManagedTcpStream {
    /// 构造未登记追踪器的受管 TCP 出站流。
    pub fn untracked(stream: OutboundTcpStream) -> Self {
        let ss_close_handle = match &stream {
            OutboundTcpStream::Direct(_) => None,
            OutboundTcpStream::Ss(conn) => Some(conn.close_handle()),
        };
        let (force_close_tx, force_close_rx) = watch::channel(false);
        Self {
            io: MaybeTrackedIo::Untracked(ProxyVerifyIo::new_untracked(stream)),
            guard: None,
            force_close_tx,
            force_close_rx,
            ss_close_handle,
            probe_verify: None,
        }
    }

    /// 按显式部件构造受管 TCP 出站流（供单元测试或内部复用）。
    pub fn from_parts(
        io: ManagedOutboundIo,
        guard: Option<ConnectionGuard>,
        force_close_tx: watch::Sender<bool>,
        force_close_rx: watch::Receiver<bool>,
        ss_close_handle: Option<TcpCloseHandle>,
        probe_verify: Option<ProxyVerifyHandle>,
    ) -> Self {
        Self {
            io,
            guard,
            force_close_tx,
            force_close_rx,
            ss_close_handle,
            probe_verify,
        }
    }

    /// 解除临时代理验证失败归因（外部取消、停机或淘汰路径在关流前调用）。
    pub(crate) fn disarm_probe_verify(&self) {
        if let Some(handle) = &self.probe_verify {
            handle.disarm();
        }
    }

    /// 返回关联的连接追踪守卫（未追踪时为 `None`）。
    pub fn guard(&self) -> Option<&ConnectionGuard> {
        self.guard.as_ref()
    }

    /// 返回连接追踪编号（未追踪时为 `None`）。
    pub fn connection_id(&self) -> Option<u64> {
        self.guard.as_ref().map(ConnectionGuard::id)
    }

    /// 当前流是否处于追踪状态。
    pub fn is_tracked(&self) -> bool {
        self.guard.is_some()
    }

    /// 主动触发强制关闭信号并关闭关联 SS 句柄。
    pub fn trigger_force_close(&self) {
        self.disarm_probe_verify();
        self.force_close_tx.send_replace(true);
        if let Some(handle) = &self.ss_close_handle {
            handle.close();
        }
    }

    /// 订阅强制关闭信号（包含 `ConnectionTracker` 关闭回调触发）。
    pub fn cancel_signal(&self) -> watch::Receiver<bool> {
        self.force_close_tx.subscribe()
    }

    /// 当前是否已收到强制关闭或追踪器关闭信号。
    pub fn is_cancelled(&self) -> bool {
        *self.force_close_tx.borrow()
            || self
                .guard
                .as_ref()
                .is_some_and(ConnectionGuard::is_cancelled)
    }

    /// 返回关联追踪器守卫记录的关闭原因（若存在）。
    pub fn close_reason(&self) -> Option<crate::tracker::CloseReason> {
        self.guard.as_ref().and_then(ConnectionGuard::close_reason)
    }

    /// 补记下载字节数（同时覆盖追踪计数器与轻量流级探测计数器）。
    pub fn add_download(&self, bytes: u64) {
        self.io.add_download(bytes);
        self.io.inner().add_download(bytes);
    }

    /// 显式关闭底层出站流后再释放连接守卫。
    pub fn close_now(self) -> io::Result<()> {
        let Self {
            io,
            guard,
            force_close_tx,
            force_close_rx: _force_close_rx,
            ss_close_handle,
            probe_verify: _probe_verify,
        } = self;
        force_close_tx.send_replace(true);
        if let Some(handle) = ss_close_handle {
            handle.close();
        }
        let result = io.into_inner().into_inner().close();
        drop(guard);
        result
    }

    /// 拆分内部部件供 HTTP Origin 连接池复用同一条关闭信号通道；
    /// 调用方必须以具名变量持有返回的 `guard`，禁止直接丢弃。
    pub fn into_parts(self) -> ManagedTcpParts {
        (
            self.io,
            self.guard,
            self.force_close_tx,
            self.force_close_rx,
            self.ss_close_handle,
            self.probe_verify,
        )
    }
}

impl AsyncRead for ManagedTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(context, buffer)
    }
}

impl AsyncWrite for ManagedTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(context, buffer)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(context)
    }
}
