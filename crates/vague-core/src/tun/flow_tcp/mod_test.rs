use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, atomic::Ordering};
use std::time::Duration;

use dnsbox::{Class as WireClass, Flags, Message as WireMessage, MessageBuilder, NameBuf, Rtype, Section, rdata::A};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::TcpListener;
use tokio::time::Instant;

use super::test_support::{
    MemoryTcpFlow, StubTcpOps, setup_tun_probe_pipeline, test_tcp_session,
};
use super::*;
use crate::dns::{DnsResolver, FakeIpManager, TcpDnsClassifier, TcpDnsProbe};
use crate::routing::{MatchSource, RouteAction, RouteDecision, TrackPolicy};
use crate::tracker::{ConnectionTracker, InboundType};

fn excluded_tcp_decision(
    source: SocketAddr,
    dst: SocketAddr,
    match_source: MatchSource,
    track_policy: TrackPolicy,
) -> TunFlowDecision {
    TunFlowDecision {
        original: FlowEndpoints::from_tcp(source, dst),
        target: OutboundTarget::Ip(dst),
        fake_ip: None,
        process: Some(ProcessInfo { name: "clash.exe".to_owned(), path: None }),
        decision: RouteDecision {
            source: match_source,
            action: RouteAction::Direct,
            rule_type: "TUN-EXCLUDE".to_owned(),
            rule_payload: String::new(),
            outbound: "DIRECT".to_owned(),
            resolved_ips: vec![dst.ip()],
            track_policy,
        },
        deadline: Instant::now() + Duration::from_secs(5),
    }
}

#[tokio::test]
async fn excluded_dns_looking_tcp_flow_uses_direct_outbound_before_dns_or_ss() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let source: SocketAddr = "192.0.2.10:50000".parse().unwrap();
    let (client_stream, mut client_peer) = MemoryTcpFlow::new(source, server_addr, 1024);
    let decision = excluded_tcp_decision(source, server_addr, MatchSource::TunProcessExclusion, TrackPolicy::Untracked);
    let tracker = Arc::new(ConnectionTracker::new());
    let ops = StubTcpOps::new(decision, Arc::clone(&tracker), None);
    let (_stop, session) = test_tcp_session();

    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut head = [0_u8; 4];
        socket.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"\x00\x05hi");
        socket.write_all(b"ok").await.unwrap();
        socket.shutdown().await.unwrap();
    });
    let forward_task = tokio::spawn(async move { forward_tcp_with(Box::new(client_stream), session, &ops).await });
    client_peer.write_all(b"\x00\x05hi").await.unwrap();
    client_peer.shutdown().await.unwrap();
    let mut reply = Vec::new();
    client_peer.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"ok");

    let report = forward_task.await.unwrap();
    server_task.await.unwrap();
    assert_eq!((report.path, report.close_reason, report.excluded_dns), (TcpFlowPath::Direct, TcpCloseReason::Completed, true));
    let snap = tracker.sample_once();
    assert!(snap.connections.is_empty() && snap.closed_connections.is_empty());
    assert_eq!((snap.summary.total_upload, snap.summary.total_download), (0, 0));
    tracker.shutdown();
}

#[tokio::test]
async fn address_exclusion_tcp_flow_still_tracks_connection_and_traffic() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let source: SocketAddr = "192.0.2.11:50001".parse().unwrap();
    let (client_stream, mut client_peer) = MemoryTcpFlow::new(source, server_addr, 1024);
    let decision = excluded_tcp_decision(source, server_addr, MatchSource::TunAddressExclusion, TrackPolicy::Tracked);
    let tracker = Arc::new(ConnectionTracker::new());
    let ops = StubTcpOps::new(decision, Arc::clone(&tracker), None);
    let (_stop, session) = test_tcp_session();

    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 4];
        socket.read_exact(&mut buf).await.unwrap();
        socket.write_all(b"pong").await.unwrap();
        socket.shutdown().await.unwrap();
    });
    let forward_task = tokio::spawn(async move { forward_tcp_with(Box::new(client_stream), session, &ops).await });
    client_peer.write_all(b"ping").await.unwrap();
    client_peer.shutdown().await.unwrap();
    let mut reply = Vec::new();
    client_peer.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"pong");

    let report = forward_task.await.unwrap();
    server_task.await.unwrap();
    assert!(report.excluded_dns);
    let snap = tracker.sample_once();
    assert_eq!((snap.closed_connections.len(), snap.summary.total_upload, snap.summary.total_download), (1, 4, 4));
    tracker.shutdown();
}

#[tokio::test]
async fn reject_and_reject_drop_do_not_contact_outbound_or_tracker() {
    for action in [RouteAction::Reject, RouteAction::RejectDrop] {
        let source: SocketAddr = "192.0.2.10:50001".parse().unwrap();
        let dst: SocketAddr = "203.0.113.55:443".parse().unwrap();
        let (client_stream, mut client_peer) = MemoryTcpFlow::new(source, dst, 256);
        let decision = TunFlowDecision {
            original: FlowEndpoints::from_tcp(source, dst),
            target: OutboundTarget::Ip(dst),
            fake_ip: None,
            process: None,
            decision: RouteDecision { source: MatchSource::Rule, action, rule_type: "IP-CIDR".to_owned(), rule_payload: "203.0.113.0/24".to_owned(), outbound: "REJECT".to_owned(), resolved_ips: Vec::new(), track_policy: TrackPolicy::Untracked },
            deadline: Instant::now() + Duration::from_secs(5),
        };
        let tracker = Arc::new(ConnectionTracker::new());
        let ops = StubTcpOps::new(decision, Arc::clone(&tracker), None);
        let (_stop, session) = test_tcp_session();

        let report = forward_tcp_with(Box::new(client_stream), session, &ops).await;
        assert_eq!((report.path, report.close_reason), (TcpFlowPath::Rejected, TcpCloseReason::Rejected));
        assert_eq!(ops.connect_attempts.load(Ordering::Relaxed), 0);
        assert!(tracker.snapshot().connections.is_empty());
        let mut eof = [0_u8; 4];
        assert!(matches!(client_peer.read(&mut eof).await, Ok(0) | Err(_)));
        tracker.shutdown();
    }
}

async fn spawn_dns_udp_responder() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = upstream.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        let (len, peer) = upstream.recv_from(&mut buf).await.unwrap();
        let req = WireMessage::parse_validated(&buf[..len]).unwrap();
        let q = req.questions().next().unwrap().unwrap();
        let mut builder = MessageBuilder::new_vec();
        builder.set_id(req.id());
        builder.set_flags(Flags::default().with_qr(true).with_rd(true).with_ra(true));
        builder.push_question(q.name(), q.qtype(), q.qclass()).unwrap();
        builder.push_record(Section::Answer, q.name(), WireClass::IN, 60, &A::new(Ipv4Addr::new(93, 184, 216, 34))).unwrap();
        upstream.send_to(&builder.finish(), peer).await.unwrap();
    });
    (addr, task)
}

#[tokio::test]
async fn tcp_dns_session_does_not_bypass_global_traffic_tracker() {
    let (upstream_addr, server_task) = spawn_dns_udp_responder().await;
    let resolver = DnsResolver::with_server_for_test(Arc::new(FakeIpManager::default()), upstream_addr);
    let tracker = ConnectionTracker::new();
    let mut req_builder = MessageBuilder::new_vec();
    req_builder.set_id(0x3344);
    req_builder.set_flags(Flags::default().with_rd(true));
    req_builder.push_question(NameBuf::from_str("tcp-dns.example.").unwrap(), Rtype::A, WireClass::IN).unwrap();
    let req_wire = req_builder.finish();
    let mut framed = Vec::new();
    framed.extend_from_slice(&(req_wire.len() as u16).to_be_bytes());
    framed.extend_from_slice(&req_wire);
    let mut two_frames = framed.clone();
    two_frames.extend_from_slice(&framed);

    let (mut client_end, mut server_end) = duplex(1024);
    let client_task = tokio::spawn(async move {
        client_end.write_all(&two_frames).await.unwrap();
        client_end.shutdown().await.unwrap();
        let mut replies = Vec::new();
        client_end.read_to_end(&mut replies).await.unwrap();
        assert!(!replies.is_empty());
    });
    let mut classifier = TcpDnsClassifier::new();
    while matches!(classifier.read_next(&mut server_end).await.unwrap(), TcpDnsProbe::NeedMore) {}
    classifier.into_dns_session().unwrap().serve_for_session(&mut server_end, &resolver, TunSessionId::test_id(99)).await.unwrap();
    drop(server_end);
    client_task.await.unwrap();
    server_task.await.unwrap();

    let snap = tracker.sample_once();
    assert!(snap.connections.is_empty() && snap.closed_connections.is_empty());
    assert_eq!((snap.summary.total_upload, snap.summary.total_download), (0, 0));
    tracker.shutdown();
}

#[tokio::test]
async fn tun_tcp_direct_dial_failure_emits_probe_event() {
    let (dir, pipeline) = setup_tun_probe_pipeline("dial_fail", false);
    let mut rx = pipeline.probe().subscribe();
    let dst = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let (client_stream, mut client_peer) = MemoryTcpFlow::new("198.18.0.1:54100".parse().unwrap(), dst, 1024);
    client_peer.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let (_stop, session) = test_tcp_session();
    let ops = ProductionTcpFlowOperations { pipeline: &pipeline, resolver: pipeline.dns(), session_id: session.id() };
    let report = forward_tcp_with(Box::new(client_stream), session, &ops).await;
    assert_eq!(report.close_reason, TcpCloseReason::PreparationFailed);
    let event = rx.try_recv().unwrap();
    assert_eq!((event.inbound, event.protocol, event.connection_id, event.destination_port), (InboundType::Tun, crate::probe::ProbeProtocol::Tcp, None, dst.port()));
    pipeline.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
