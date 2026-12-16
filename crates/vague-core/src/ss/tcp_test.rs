use super::*;
use crate::ss::{SsProxyClient, SsProxyConfig, Target};
use std::net::SocketAddr;
use std::task::{Context, Poll};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf, duplex};
use tokio::sync::oneshot;
use tokio::time::{Duration, timeout};

const TEST_PASSWORD: &str = "EREREREREREREREREREREQ==";

fn test_client() -> SsProxyClient {
    SsProxyClient::new(SsProxyConfig::new(
        SocketAddr::from(([127, 0, 0, 1], 1)),
        TEST_PASSWORD,
    ))
    .unwrap()
}

struct PendingReadStream(Option<oneshot::Sender<()>>);

impl PendingReadStream {
    fn new(started: oneshot::Sender<()>) -> Self {
        Self(Some(started))
    }
}

impl AsyncRead for PendingReadStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        _buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(started) = self.0.take() {
            let _ = started.send(());
        }
        Poll::Pending
    }
}

impl AsyncWrite for PendingReadStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buffer.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[derive(Default)]
struct HandshakeCapture {
    application_writes: Vec<Vec<u8>>,
    flushes: usize,
}

struct RecordingWriter(Arc<Mutex<HandshakeCapture>>);

impl AsyncWrite for RecordingWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !buffer.is_empty() {
            self.0
                .lock()
                .unwrap()
                .application_writes
                .push(buffer.to_vec());
        }
        Poll::Ready(Ok(buffer.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.lock().unwrap().flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn target_handshake_flushes_without_application_payload() {
    let capture = Arc::new(Mutex::new(HandshakeCapture::default()));
    let mut writer = RecordingWriter(Arc::clone(&capture));

    submit_target_handshake(&mut writer).await.unwrap();

    let capture = capture.lock().unwrap();
    assert!(capture.application_writes.is_empty());
    assert_eq!(capture.flushes, 1);
}

#[tokio::test]
async fn stop_cancels_existing_tcp_udp_operations_and_rejects_new_flows() {
    let client = test_client();
    let (started_sender, started_receiver) = oneshot::channel();
    let tcp =
        tcp_connection_from_stream_inner(&client, Box::new(PendingReadStream::new(started_sender)))
            .unwrap();
    let (unpolled_stream, _peer) = duplex(16);
    let unpolled_connection =
        tcp_connection_from_stream_inner(&client, Box::new(unpolled_stream)).unwrap();
    let unpolled_read = Box::pin(async move {
        let mut connection = unpolled_connection;
        let mut buffer = [0_u8; 1];
        connection.read(&mut buffer).await
    });
    let tcp_operation = tokio::spawn(async move {
        let mut tcp = tcp;
        let mut buffer = [0_u8; 1];
        tcp.read(&mut buffer).await
    });
    timeout(Duration::from_secs(2), started_receiver)
        .await
        .unwrap()
        .unwrap();

    let udp = client.open_udp().await.unwrap();
    let udp_operation = tokio::spawn(async move { udp.recv().await });
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;

    client.stop();

    let tcp_error = timeout(Duration::from_secs(2), tcp_operation)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(tcp_error.kind(), io::ErrorKind::Interrupted);
    let udp_error = timeout(Duration::from_secs(2), udp_operation)
        .await
        .unwrap()
        .unwrap()
        .err()
        .unwrap();
    assert_eq!(udp_error.kind(), io::ErrorKind::Interrupted);

    let tcp_error = client
        .connect_tcp(Target::ip(SocketAddr::from(([127, 0, 0, 1], 80))))
        .await
        .err()
        .unwrap();
    assert_eq!(tcp_error.kind(), io::ErrorKind::Interrupted);
    let udp_error = client.open_udp().await.err().unwrap();
    assert_eq!(udp_error.kind(), io::ErrorKind::Interrupted);
    drop(unpolled_read);
}

#[tokio::test]
async fn tcp_shutdown_preserves_reverse_direction() {
    let client = test_client();
    let (upstream, mut peer) = duplex(128);
    let mut connection = tcp_connection_from_stream_inner(&client, Box::new(upstream)).unwrap();

    connection.write_all(b"request").await.unwrap();
    connection.shutdown().await.unwrap();

    let mut request = [0_u8; 7];
    peer.read_exact(&mut request).await.unwrap();
    assert_eq!(&request, b"request");
    let mut extra = [0_u8; 1];
    assert_eq!(peer.read(&mut extra).await.unwrap(), 0);

    peer.write_all(b"response").await.unwrap();
    let mut response = [0_u8; 8];
    connection.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"response");
}
