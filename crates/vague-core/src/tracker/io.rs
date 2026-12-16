use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::TrafficCounter;

/// 上游流字节统计包装器：写入记为 upload，读取记为 download。
pub struct TrackedIo<S> {
    inner: S,
    counter: TrafficCounter,
}

impl<S> TrackedIo<S> {
    pub fn new(inner: S, counter: TrafficCounter) -> Self {
        Self { inner, counter }
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TrackedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(context, buffer);
        if let Poll::Ready(Ok(())) = &poll {
            let delta = buffer.filled().len().saturating_sub(before) as u64;
            self.counter.add_download(delta);
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TrackedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(context, buffer);
        if let Poll::Ready(Ok(written)) = &poll {
            self.counter.add_upload(*written as u64);
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

/// 按追踪策略条件包装的旁路流适配器：追踪时透传计数，不追踪时零开销直通底层流。
pub enum MaybeTrackedIo<S> {
    Tracked(TrackedIo<S>),
    Untracked(S),
}

impl<S> MaybeTrackedIo<S> {
    /// 若处于追踪模式则显式补记下载字节（如协议嗅探阶段预读的首包）。
    pub fn add_download(&self, bytes: u64) {
        if let Self::Tracked(tracked) = self {
            tracked.counter.add_download(bytes);
        }
    }

    pub fn inner(&self) -> &S {
        match self {
            Self::Tracked(tracked) => tracked.inner(),
            Self::Untracked(inner) => inner,
        }
    }

    pub fn inner_mut(&mut self) -> &mut S {
        match self {
            Self::Tracked(tracked) => tracked.inner_mut(),
            Self::Untracked(inner) => inner,
        }
    }

    pub fn into_inner(self) -> S {
        match self {
            Self::Tracked(tracked) => tracked.into_inner(),
            Self::Untracked(inner) => inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MaybeTrackedIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tracked(tracked) => Pin::new(tracked).poll_read(context, buffer),
            Self::Untracked(inner) => Pin::new(inner).poll_read(context, buffer),
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MaybeTrackedIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tracked(tracked) => Pin::new(tracked).poll_write(context, buffer),
            Self::Untracked(inner) => Pin::new(inner).poll_write(context, buffer),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tracked(tracked) => Pin::new(tracked).poll_flush(context),
            Self::Untracked(inner) => Pin::new(inner).poll_flush(context),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tracked(tracked) => Pin::new(tracked).poll_shutdown(context),
            Self::Untracked(inner) => Pin::new(inner).poll_shutdown(context),
        }
    }
}
