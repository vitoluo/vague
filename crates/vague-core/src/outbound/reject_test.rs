use std::io;

use tokio::io::{AsyncReadExt, duplex};

use super::*;
use crate::routing::RouteAction;

#[test]
fn classifies_and_maps_reject_variants() {
    let reject = RejectOutbound;

    assert_eq!(
        reject.classify(&RouteAction::Reject),
        Some(RejectOutcome::Rejected)
    );
    assert_eq!(
        reject.classify(&RouteAction::RejectDrop),
        Some(RejectOutcome::Dropped)
    );
    assert_eq!(reject.classify(&RouteAction::Direct), None);
    assert_eq!(reject.classify(&RouteAction::Proxy("Group".into())), None);

    assert!(matches!(
        reject.into_error(&RouteAction::Reject),
        Some(OutboundError::Rejected)
    ));
    assert!(matches!(
        reject.into_error(&RouteAction::RejectDrop),
        Some(OutboundError::Dropped)
    ));
    assert!(reject.into_error(&RouteAction::Direct).is_none());
}

#[tokio::test]
async fn tcp_and_udp_reject_vs_drop_behave_distinctly() {
    let reject = RejectOutbound;

    // REJECT 关闭 TCP 写端，对端立即可观测 EOF。
    let (mut reject_stream, mut reject_peer) = duplex(16);
    assert_eq!(
        reject
            .reject_tcp(&RouteAction::Reject, &mut reject_stream)
            .await
            .unwrap(),
        RejectOutcome::Rejected
    );
    let mut buf = [0_u8; 4];
    assert_eq!(reject_peer.read(&mut buf).await.unwrap(), 0);

    // REJECT-DROP 静默丢弃，不向对端发送关闭或拒绝帧（对端保持待读直到本地主动丢弃）。
    let (mut drop_stream, mut drop_peer) = duplex(16);
    assert_eq!(
        reject
            .reject_tcp(&RouteAction::RejectDrop, &mut drop_stream)
            .await
            .unwrap(),
        RejectOutcome::Dropped
    );
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(20),
            drop_peer.read(&mut buf),
        )
        .await
        .is_err()
    );

    struct CountingResponder(std::sync::atomic::AtomicUsize);

    impl UdpRejectResponder for CountingResponder {
        fn send_port_unreachable(&self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    let responder = CountingResponder(std::sync::atomic::AtomicUsize::new(0));
    assert_eq!(
        reject.reject_udp(&RouteAction::Reject, &responder).unwrap(),
        RejectOutcome::Rejected
    );
    assert_eq!(responder.0.load(std::sync::atomic::Ordering::SeqCst), 1);

    assert_eq!(
        reject
            .reject_udp(&RouteAction::RejectDrop, &responder)
            .unwrap(),
        RejectOutcome::Dropped
    );
    assert_eq!(responder.0.load(std::sync::atomic::Ordering::SeqCst), 1);

    assert_eq!(
        reject
            .reject_tcp(&RouteAction::Direct, &mut drop_stream)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        reject
            .reject_udp(&RouteAction::Proxy("Group".into()), &responder)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(responder.0.load(std::sync::atomic::Ordering::SeqCst), 1);
}
