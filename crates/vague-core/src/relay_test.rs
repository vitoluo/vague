use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, duplex},
    time::advance,
};

use super::*;

#[derive(Default)]
struct HalfDuplexState {
    incoming: VecDeque<u8>,
    incoming_eof: bool,
    outgoing: Vec<u8>,
    shutdown_called: bool,
    read_waker: Option<Waker>,
}

/// 模拟 `netstack-smoltcp` 行为：`poll_shutdown` 始终返回 `Pending`，但读写正常推进。
#[derive(Clone)]
struct PendingShutdownStream {
    state: Arc<Mutex<HalfDuplexState>>,
}

impl PendingShutdownStream {
    fn new() -> (Self, Arc<Mutex<HalfDuplexState>>) {
        let state = Arc::new(Mutex::new(HalfDuplexState::default()));
        (
            Self {
                state: Arc::clone(&state),
            },
            state,
        )
    }
}

impl AsyncRead for PendingShutdownStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.state.lock().unwrap();
        if !state.incoming.is_empty() {
            let take = buf.remaining().min(state.incoming.len());
            let chunk: Vec<u8> = state.incoming.drain(..take).collect();
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }
        if state.incoming_eof {
            return Poll::Ready(Ok(()));
        }
        state.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for PendingShutdownStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.state.lock().unwrap();
        state.outgoing.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.state.lock().unwrap().shutdown_called = true;
        Poll::Pending
    }
}

#[tokio::test]
async fn completes_normally_when_both_sides_close() {
    let (mut client_app, mut client_relay) = duplex(1024);
    let (mut upstream_relay, mut upstream_app) = duplex(1024);

    let relay_task = tokio::spawn(async move {
        relay_bidirectional(&mut client_relay, &mut upstream_relay)
            .await
            .unwrap();
    });

    client_app.write_all(b"hello").await.unwrap();
    client_app.shutdown().await.unwrap();

    let mut req = Vec::new();
    upstream_app.read_to_end(&mut req).await.unwrap();
    assert_eq!(req, b"hello");
    upstream_app.write_all(b"world").await.unwrap();
    upstream_app.shutdown().await.unwrap();

    let mut resp = Vec::new();
    client_app.read_to_end(&mut resp).await.unwrap();
    assert_eq!(resp, b"world");
    relay_task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn client_eof_with_pending_shutdown_times_out_at_15s_and_resets_on_progress() {
    let (mut client, client_state) = PendingShutdownStream::new();
    let (mut upstream, upstream_state) = PendingShutdownStream::new();

    {
        let mut c = client_state.lock().unwrap();
        c.incoming.extend(b"GET / HTTP/1.1\r\n\r\n");
        c.incoming_eof = true;
    }

    let relay_task =
        tokio::spawn(async move { relay_bidirectional(&mut client, &mut upstream).await });
    tokio::task::yield_now().await;

    assert_eq!(
        upstream_state.lock().unwrap().outgoing,
        b"GET / HTTP/1.1\r\n\r\n"
    );
    assert!(upstream_state.lock().unwrap().shutdown_called);

    // 10s 内尚有持续响应到达时应重置 15s 半关闭空闲计时。
    advance(Duration::from_secs(10)).await;
    tokio::task::yield_now().await;
    assert!(!relay_task.is_finished());

    {
        let mut u = upstream_state.lock().unwrap();
        u.incoming.extend(b"HTTP/1.1 200 OK\r\n");
        if let Some(waker) = u.read_waker.take() {
            waker.wake();
        }
    }
    tokio::task::yield_now().await;
    assert_eq!(
        client_state.lock().unwrap().outgoing,
        b"HTTP/1.1 200 OK\r\n"
    );

    // 推进 14s（距上次数据流动未满 15s）仍存活，再推进 1s 后主动结束。
    advance(Duration::from_secs(14)).await;
    tokio::task::yield_now().await;
    assert!(!relay_task.is_finished());

    advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    relay_task.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn upstream_eof_with_pending_shutdown_times_out_at_5s() {
    let (mut client, client_state) = PendingShutdownStream::new();
    let (mut upstream, upstream_state) = PendingShutdownStream::new();

    {
        let mut u = upstream_state.lock().unwrap();
        u.incoming.extend(b"bye");
        u.incoming_eof = true;
    }

    let relay_task =
        tokio::spawn(async move { relay_bidirectional(&mut client, &mut upstream).await });
    tokio::task::yield_now().await;

    assert_eq!(client_state.lock().unwrap().outgoing, b"bye");
    assert!(client_state.lock().unwrap().shutdown_called);

    advance(Duration::from_secs(4)).await;
    tokio::task::yield_now().await;
    assert!(!relay_task.is_finished());

    advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    relay_task.await.unwrap().unwrap();
}
