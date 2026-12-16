use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::verify::{ProxyVerifyToken, TempProbeCoordinator};

/// 代理验证外部取消句柄（轻量化克隆，与 `ProxyVerifyIo` 内守卫解耦，消除双 Drop 冲突）。
#[derive(Clone, Debug)]
pub struct ProxyVerifyHandle {
    disarmed: Arc<AtomicBool>,
}

impl ProxyVerifyHandle {
    pub(crate) fn new_shared() -> (Self, Arc<AtomicBool>) {
        let disarmed = Arc::new(AtomicBool::new(false));
        (
            Self {
                disarmed: Arc::clone(&disarmed),
            },
            disarmed,
        )
    }

    /// 解除验证失败归因（用于停机、手动关闭、规则重载或连接池淘汰等外部取消场景）。
    pub fn disarm(&self) {
        self.disarmed.store(true, Ordering::Release);
    }
}

pub(crate) struct ProxyVerifyGuard {
    coordinator: Arc<TempProbeCoordinator>,
    token: ProxyVerifyToken,
    disarmed: Arc<AtomicBool>,
    saw_downlink: bool,
    finished: bool,
}

impl ProxyVerifyGuard {
    #[cfg(test)]
    pub(crate) fn new(
        coordinator: Arc<TempProbeCoordinator>,
        token: ProxyVerifyToken,
    ) -> (Self, ProxyVerifyHandle) {
        let (handle, disarmed) = ProxyVerifyHandle::new_shared();
        let guard = Self::with_flag(coordinator, token, disarmed);
        (guard, handle)
    }

    pub(crate) fn with_flag(
        coordinator: Arc<TempProbeCoordinator>,
        token: ProxyVerifyToken,
        disarmed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            coordinator,
            token,
            disarmed,
            saw_downlink: false,
            finished: false,
        }
    }

    pub(crate) fn on_downlink(&mut self) {
        if !self.saw_downlink {
            self.saw_downlink = true;
            if !self.finished && !self.disarmed.load(Ordering::Acquire) {
                self.coordinator.on_first_downlink(&self.token);
            }
        }
    }

    pub(crate) fn on_eof_or_error(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        if self.disarmed.load(Ordering::Acquire) {
            self.coordinator.on_external_cancel(&self.token);
        } else if self.saw_downlink {
            self.coordinator.on_data_close(&self.token);
        } else {
            self.coordinator.on_zero_byte_close(&self.token);
        }
    }
}

impl Drop for ProxyVerifyGuard {
    fn drop(&mut self) {
        self.on_eof_or_error();
    }
}

/// 包装出站异步流并观测首包与关闭状态的透传适配器。
pub struct ProxyVerifyIo<T> {
    inner: T,
    guard: Option<ProxyVerifyGuard>,
}

impl<T> ProxyVerifyIo<T> {
    /// 构造未启用代理验证的纯透传包装器。
    pub fn new_untracked(inner: T) -> Self {
        Self { inner, guard: None }
    }

    pub(crate) fn with_guard(inner: T, guard: ProxyVerifyGuard) -> Self {
        Self {
            inner,
            guard: Some(guard),
        }
    }

    /// 借用底层流。
    pub fn inner(&self) -> &T {
        &self.inner
    }

    /// 可变借用底层流。
    pub fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    /// 释放验证守卫后解包底层流（供主动关闭时调用底层关流）。
    pub fn into_inner(mut self) -> T {
        drop(self.guard.take());
        self.inner
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ProxyVerifyIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Some(guard) = this.guard.as_mut() {
            match &poll {
                Poll::Ready(Ok(())) => {
                    if buf.filled().len() > before {
                        guard.on_downlink();
                    } else {
                        guard.on_eof_or_error();
                    }
                }
                Poll::Ready(Err(_)) => {
                    guard.on_eof_or_error();
                }
                Poll::Pending => {}
            }
        }
        poll
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ProxyVerifyIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
#[path = "verify_io_test.rs"]
mod tests;
