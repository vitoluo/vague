use std::fs;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Semaphore, watch};

use super::super::body::{BodyKind, SessionBody};
use super::super::test_support::setup_deferred_http_probe;
use super::*;

struct HalfCloseStub {
    eof_immediately: bool,
    shutdown_pending: bool,
}

impl AsyncRead for HalfCloseStub {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof_immediately { Poll::Ready(Ok(())) } else { Poll::Pending }
    }
}

impl AsyncWrite for HalfCloseStub {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_pending { Poll::Pending } else { Poll::Ready(Ok(())) }
    }
}

#[tokio::test(start_paused = true)]
async fn relay_tunnel_times_out_half_closed_pending_shutdown() {
    let (_c_tx, c_rx) = watch::channel(false);
    let (_t_tx, t_rx) = watch::channel(false);
    let (_f_tx, f_rx) = watch::channel(false);

    let task = tokio::spawn(relay_tunnel(
        HalfCloseStub { eof_immediately: false, shutdown_pending: true },
        HalfCloseStub { eof_immediately: true, shutdown_pending: false },
        c_rx,
        Some(t_rx),
        f_rx,
    ));

    tokio::time::advance(Duration::from_secs(4)).await;
    tokio::task::yield_now().await;
    assert!(!task.is_finished());

    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    task.await.unwrap();
}

#[tokio::test]
async fn session_body_finish_ends_transfer_before_releasing_permit_and_is_idempotent() {
    let (dir, pipeline, guard) = setup_deferred_http_probe("session_body_order");
    let conn_id = guard.id();
    pipeline.probe().begin_transfer(conn_id);

    let gate = Arc::new(Semaphore::new(1));
    let permit = Arc::clone(&gate).acquire_owned().await.unwrap();
    let (close_tx, close_rx) = tokio::sync::oneshot::channel();
    let mut body = SessionBody {
        kind: BodyKind::Empty,
        permit: Some(permit),
        close_signal: Some(close_tx),
        cancellation: None,
        probe_transfer_end: Some((pipeline.probe_arc(), pipeline.temp_probe_arc(), conn_id)),
    };

    body.finish();
    assert!(gate.try_acquire().is_ok());
    assert!(close_rx.await.is_ok());

    pipeline.probe().begin_transfer(conn_id);
    body.finish();
    drop(body);
    drop(guard);
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}
