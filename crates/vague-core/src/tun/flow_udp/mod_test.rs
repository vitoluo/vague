use std::net::SocketAddr;
use std::sync::{Arc, Mutex, atomic::Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout};

use super::forward::forward_dns_packet;
use super::logical::UdpFlows;
use super::reject::classify_udp_path;
use super::test_support::{
    MemorySender, StubUdpOps, direct_decision, proxy_decision, reject_decision,
    sample_dns_query_datagram, sample_quic_initial_datagram, send_packet, test_session,
};
use super::*;
use crate::dns::FakeIpManager;
use crate::routing::MatchSource;
use crate::tracker::ConnectionTracker;

#[tokio::test]
async fn reject_and_reject_drop_do_not_create_flows_and_dns_respects_tun_exclusion() {
    let tracker = Arc::new(ConnectionTracker::new());
    let source: SocketAddr = "198.18.0.1:41000".parse().unwrap();
    let (rej_dst, drp_dst, exc_dns, dir_dns) = (
        "203.0.113.10:9000".parse().unwrap(),
        "203.0.113.11:9000".parse().unwrap(),
        "198.18.0.2:53".parse().unwrap(),
        "8.8.8.8:53".parse().unwrap(),
    );
    let ops = Arc::new(StubUdpOps::new(
        [
            reject_decision(source, rej_dst, false),
            reject_decision(source, drp_dst, true),
            direct_decision(source, exc_dns, true),
            direct_decision(source, dir_dns, false),
        ],
        Arc::new(FakeIpManager::default()),
        Arc::clone(&tracker),
        None,
    ));
    let dns_wire = sample_dns_query_datagram();
    let d1 = ops.resolve(FlowEndpoints::from_udp(source, rej_dst), b"bad", Instant::now()).await.unwrap();
    let d2 = ops.resolve(FlowEndpoints::from_udp(source, drp_dst), b"drop", Instant::now()).await.unwrap();
    let d3 = ops.resolve(FlowEndpoints::from_udp(source, exc_dns), &dns_wire, Instant::now()).await.unwrap();
    let d4 = ops.resolve(FlowEndpoints::from_udp(source, dir_dns), &dns_wire, Instant::now()).await.unwrap();
    let pools = vague_rule::FakeIpPools::default();
    assert_eq!(classify_udp_path(&d1, rej_dst, b"bad", &pools), UdpFlowPath::Rejected);
    assert_eq!(classify_udp_path(&d2, drp_dst, b"drop", &pools), UdpFlowPath::Dropped);
    assert_eq!(classify_udp_path(&d3, exc_dns, &dns_wire, &pools), UdpFlowPath::Dns);
    assert_eq!(classify_udp_path(&d4, dir_dns, &dns_wire, &pools), UdpFlowPath::Dns);

    let sender = MemorySender { sent: mpsc::unbounded_channel().0 };
    forward_dns_packet(ops.as_ref(), &sender, None, 1, &d3, &dns_wire, source, exc_dns).await.unwrap();
    forward_dns_packet(ops.as_ref(), &sender, None, 2, &d4, &dns_wire, source, dir_dns).await.unwrap();
    assert_eq!((ops.real_dns_calls.load(Ordering::Relaxed), ops.dns_calls.load(Ordering::Relaxed)), (1, 1));
    assert!(tracker.snapshot().connections.is_empty());
    tracker.shutdown();
}

#[test]
fn tun_dns_endpoints_take_highest_priority_and_drop_non_dns_silently() {
    let dns_wire = sample_dns_query_datagram();
    let quic_wire = sample_quic_initial_datagram();
    let pools = vague_rule::FakeIpPools::default();
    for (src, dst) in [
        ("198.18.0.1:50001".parse().unwrap(), "198.18.0.2:53".parse().unwrap()),
        ("[2001:2::1]:50002".parse().unwrap(), "[2001:2::2]:53".parse().unwrap()),
    ] {
        for dec in [
            reject_decision(src, dst, false),
            reject_decision(src, dst, true),
            proxy_decision(src, dst, "GLOBAL"),
        ] {
            assert_eq!(classify_udp_path(&dec, dst, &dns_wire, &pools), UdpFlowPath::Dns);
            assert_eq!(classify_udp_path(&dec, dst, &quic_wire, &pools), UdpFlowPath::Dropped);
        }
    }
}

#[tokio::test]
async fn process_exclusion_udp_flow_skips_tracker_while_address_exclusion_tracks() {
    let echo = UdpSocket::bind("[::1]:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0_u8; 64];
        for _ in 0..2 {
            let (len, peer) = echo.recv_from(&mut buf).await.unwrap();
            echo.send_to(&buf[..len], peer).await.unwrap();
        }
    });
    let mut proc_dec = direct_decision("[2001:db8::1]:42001".parse().unwrap(), echo_addr, true);
    proc_dec.decision.source = MatchSource::TunProcessExclusion;
    let mut addr_dec = direct_decision("[2001:db8::1]:42002".parse().unwrap(), echo_addr, false);
    addr_dec.decision.source = MatchSource::TunAddressExclusion;

    let tracker = Arc::new(ConnectionTracker::new());
    let ops = Arc::new(StubUdpOps::new(Vec::new(), Arc::new(FakeIpManager::default()), Arc::clone(&tracker), None));
    let (sent_tx, mut sent_rx) = mpsc::unbounded_channel();
    let (_stop, session) = test_session();
    let flows = Arc::new(Mutex::new(UdpFlows::new(Arc::new(MemorySender { sent: sent_tx }), ops.clone(), session, None, UdpLimits::default())));

    send_packet(&flows, &ops, &proc_dec, b"clash-loop").await.unwrap();
    assert_eq!(timeout(Duration::from_secs(2), sent_rx.recv()).await.unwrap().unwrap().payload, b"clash-loop");
    assert!(tracker.snapshot().connections.is_empty());
    assert_eq!(tracker.sample_once().summary.total_upload, 0);

    send_packet(&flows, &ops, &addr_dec, b"lan-direct").await.unwrap();
    assert_eq!(timeout(Duration::from_secs(2), sent_rx.recv()).await.unwrap().unwrap().payload, b"lan-direct");
    let snap = tracker.sample_once();
    assert_eq!((snap.connections.len(), snap.summary.total_upload, snap.summary.total_download), (1, 10, 10));

    echo_task.await.unwrap();
    let cleanup = lock(&flows).stop();
    cleanup.finish();
    tracker.shutdown();
}
