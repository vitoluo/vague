use std::net::{Ipv4Addr, SocketAddr};

use shadowsocks::relay::udprelay::options::UdpSocketControlData;
use tokio::time::Instant;

use super::{PacketSequence, ServerReplay, accept_received_identity};

#[test]
fn socket_send_buffer_is_raised_before_use() {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .unwrap();
    super::ensure_min_udp_send_buffer(socket2::SockRef::from(&socket)).unwrap();
    assert!(socket.send_buffer_size().unwrap() >= super::UDP_SEND_BUFFER_BYTES);
}

#[tokio::test]
async fn closing_udp_session_cancels_receive_gate_waiter_and_marks_stopped() {
    use crate::ss::{SsProxyClient, SsProxyConfig};
    use std::time::Duration;
    use tokio::time::timeout;

    let client = SsProxyClient::new(SsProxyConfig::new(
        SocketAddr::from(([127, 0, 0, 1], 1)),
        "EREREREREREREREREREREQ==",
    ))
    .unwrap();
    let association = client.open_udp().await.unwrap();
    let receive_lock = association.session.receive_buffer.lock().await;

    let waiting_association = super::UdpAssociation {
        session: std::sync::Arc::clone(&association.session),
    };
    let waiting_receive = tokio::spawn(async move { waiting_association.recv().await });
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;

    let closing_association = super::UdpAssociation {
        session: std::sync::Arc::clone(&association.session),
    };
    let closing = tokio::spawn(async move { closing_association.close().await });
    let mut close_receiver = association.session.close_receiver.clone();
    timeout(Duration::from_secs(2), async {
        while *close_receiver.borrow() == super::UdpCloseReason::Open {
            close_receiver.changed().await.unwrap();
        }
    })
    .await
    .unwrap();

    timeout(Duration::from_secs(2), closing)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let receive_error = timeout(Duration::from_secs(2), waiting_receive)
        .await
        .unwrap()
        .unwrap()
        .err()
        .unwrap();
    assert_eq!(receive_error.kind(), std::io::ErrorKind::Interrupted);
    drop(receive_lock);
    assert_eq!(
        *association.session.close_receiver.borrow(),
        super::UdpCloseReason::Stopped
    );
    let error = association.recv().await.err().unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
}

#[test]
fn packet_sequence_stops_at_maximum_without_wrapping() {
    let mut sequence = PacketSequence::new();
    assert_eq!(sequence.take(), Some(0));
    assert_eq!(sequence.take(), Some(1));
}

#[test]
fn receive_gate_rejects_wrong_source_client_and_duplicate_packets() {
    let expected = SocketAddr::from((Ipv4Addr::LOCALHOST, 18080));
    let mut replay = ServerReplay::new();
    let mut control = UdpSocketControlData::default();
    control.client_session_id = 42;
    control.server_session_id = 7;
    control.packet_id = 0;
    let now = Instant::now();

    assert!(!accept_received_identity(
        expected,
        SocketAddr::from(([127, 0, 0, 2], 18080)),
        42,
        Some(&control),
        &mut replay,
        now,
    ));
    assert!(accept_received_identity(
        expected,
        expected,
        42,
        Some(&control),
        &mut replay,
        now,
    ));
    assert!(!accept_received_identity(
        expected,
        expected,
        42,
        Some(&control),
        &mut replay,
        now,
    ));
}
