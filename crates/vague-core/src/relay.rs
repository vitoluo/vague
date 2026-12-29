use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep},
};

pub(crate) const CLIENT_EOF_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const UPSTREAM_EOF_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
const COPY_BUF_SIZE: usize = 8192;
const MAX_ITERS_PER_POLL: usize = 8;

#[derive(Clone, Copy, Eq, PartialEq)]
enum EofSide {
    Client,
    Upstream,
}

struct HalfCopy {
    buf: Box<[u8; COPY_BUF_SIZE]>,
    pos: usize,
    cap: usize,
    read_eof: bool,
    shutdown_done: bool,
}

impl HalfCopy {
    fn new() -> Self {
        Self {
            buf: Box::new([0u8; COPY_BUF_SIZE]),
            pos: 0,
            cap: 0,
            read_eof: false,
            shutdown_done: false,
        }
    }

    fn is_drained(&self) -> bool {
        self.read_eof && self.pos == self.cap
    }

    fn poll_step<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        direction: &str,
        reader: &mut R,
        writer: &mut W,
    ) -> io::Result<(bool, bool)>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut made_progress = false;
        let mut hit_iter_limit = false;

        for iter in 0..MAX_ITERS_PER_POLL {
            if self.pos == self.cap && !self.read_eof {
                let mut read_buf = ReadBuf::new(&mut self.buf[..]);
                match Pin::new(&mut *reader).poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => {
                        let filled = read_buf.filled().len();
                        if filled == 0 {
                            self.read_eof = true;
                        } else {
                            self.pos = 0;
                            self.cap = filled;
                            made_progress = true;
                        }
                    }
                    Poll::Ready(Err(error)) => {
                        return Err(io::Error::new(
                            error.kind(),
                            format!("{direction} read: {error}"),
                        ));
                    }
                    Poll::Pending => break,
                }
            }

            while self.pos < self.cap {
                #[allow(
                    clippy::indexing_slicing,
                    reason = "while pos < cap 且 cap <= COPY_BUF_SIZE"
                )]
                let pending = &self.buf[self.pos..self.cap];
                match Pin::new(&mut *writer).poll_write(cx, pending) {
                    Poll::Ready(Ok(0)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            format!("{direction} write: 写入对端时返回零字节"),
                        ));
                    }
                    Poll::Ready(Ok(written)) => {
                        self.pos += written;
                        made_progress = true;
                    }
                    Poll::Ready(Err(error)) => {
                        return Err(io::Error::new(
                            error.kind(),
                            format!("{direction} write: {error}"),
                        ));
                    }
                    Poll::Pending => break,
                }
            }

            if self.pos < self.cap || self.read_eof {
                break;
            }
            if iter + 1 == MAX_ITERS_PER_POLL {
                hit_iter_limit = true;
            }
        }

        if self.is_drained() && !self.shutdown_done {
            match Pin::new(&mut *writer).poll_shutdown(cx) {
                Poll::Ready(Ok(())) => self.shutdown_done = true,
                Poll::Ready(Err(error)) => {
                    return Err(io::Error::new(
                        error.kind(),
                        format!("{direction} shutdown: {error}"),
                    ));
                }
                Poll::Pending => {}
            }
        }

        Ok((made_progress, hit_iter_limit))
    }
}

/// 双向转发 TCP 流；任意一侧读到 EOF 即触发对端 `poll_shutdown` 并启用分方向半关闭空闲超时。
/// 在未关闭方向持续有字节读写时重置空闲计时，避免误截断合法半关闭长响应或大文件传输。
pub(crate) async fn relay_bidirectional<C, U>(client: &mut C, upstream: &mut U) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    relay_bidirectional_with_timeouts(
        client,
        upstream,
        CLIENT_EOF_IDLE_TIMEOUT,
        UPSTREAM_EOF_IDLE_TIMEOUT,
    )
    .await
}

pub(crate) async fn relay_bidirectional_with_timeouts<C, U>(
    client: &mut C,
    upstream: &mut U,
    client_eof_idle_timeout: Duration,
    upstream_eof_idle_timeout: Duration,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let mut c2u = HalfCopy::new();
    let mut u2c = HalfCopy::new();
    let mut first_eof: Option<EofSide> = None;
    let mut idle_sleep: Option<Pin<Box<Sleep>>> = None;

    poll_fn(|cx| {
        let (c2u_progress, c2u_more) = c2u.poll_step(cx, "client->upstream", client, upstream)?;
        let (u2c_progress, u2c_more) = u2c.poll_step(cx, "upstream->client", upstream, client)?;

        if c2u.shutdown_done && u2c.shutdown_done {
            return Poll::Ready(Ok(()));
        }

        if first_eof.is_none() {
            if c2u.is_drained() {
                first_eof = Some(EofSide::Client);
                idle_sleep = Some(Box::pin(tokio::time::sleep(client_eof_idle_timeout)));
            } else if u2c.is_drained() {
                first_eof = Some(EofSide::Upstream);
                idle_sleep = Some(Box::pin(tokio::time::sleep(upstream_eof_idle_timeout)));
            }
        }

        if let (Some(side), Some(sleep)) = (first_eof, idle_sleep.as_mut()) {
            let timeout = match side {
                EofSide::Client => client_eof_idle_timeout,
                EofSide::Upstream => upstream_eof_idle_timeout,
            };
            if c2u_progress || u2c_progress {
                sleep.as_mut().reset(Instant::now() + timeout);
            }
            if sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Ok(()));
            }
        }

        if c2u_more || u2c_more {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
#[path = "relay_test.rs"]
mod tests;
