use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::{Duration, Instant, timeout};

use super::super::test_support::{
    MemoryTcpFlow, PendingClientStream, StubTcpOps, setup_tun_probe_pipeline, test_tcp_session,
};
use super::super::{ProductionTcpFlowOperations, TcpFlowPath, forward_tcp_with};
use crate::inbound::tun::TunFlowDecision;
use crate::outbound::OutboundTarget;
use crate::probe::ProbeTrigger;
use crate::routing::process_exclusion::FlowEndpoints;
use crate::routing::process_lookup::ProcessInfo;
use crate::routing::{MatchSource, RouteAction, RouteDecision, TrackPolicy};
use crate::tracker::{ConnectionTracker, InboundType, NetworkType};
use crate::tun::flow_tcp::TcpCloseReason;

fn tracked_direct_decision(source: SocketAddr, server_addr: SocketAddr, use_domain: bool) -> TunFlowDecision {
    let target = if use_domain {
        OutboundTarget::Domain { host: "tun.direct.invalid".to_owned(), port: server_addr.port() }
    } else {
        OutboundTarget::Ip(server_addr)
    };
    TunFlowDecision {
        original: FlowEndpoints::from_tcp(source, server_addr),
        target,
        fake_ip: use_domain.then_some(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 55))),
        process: use_domain.then_some(ProcessInfo { name: "app.exe".to_owned(), path: None }),
        decision: RouteDecision {
            source: MatchSource::Rule,
            action: RouteAction::Direct,
            rule_type: "DOMAIN".to_owned(),
            rule_payload: "tun.direct.invalid".to_owned(),
            outbound: "DIRECT".to_owned(),
            resolved_ips: vec![server_addr.ip()],
            track_policy: TrackPolicy::Tracked,
        },
        deadline: Instant::now() + Duration::from_secs(5),
    }
}

async fn run_direct_close_iteration(
    listener: &Arc<TcpListener>,
    tracker: &Arc<ConnectionTracker>,
    session: crate::tun_flow::TunSessionContext,
    use_close_all: bool,
) {
    let server_addr = listener.local_addr().unwrap();
    let (accepted_tx, accepted_rx) = oneshot::channel();
    let srv_listener = Arc::clone(listener);
    let srv = tokio::spawn(async move {
        let (mut sock, _) = srv_listener.accept().await.unwrap();
        let mut buf = [0_u8; 4];
        sock.read_exact(&mut buf).await.unwrap();
        sock.write_all(b"pong").await.unwrap();
        let _ = accepted_tx.send(());
        let mut tail = [0_u8; 8];
        let _ = sock.read(&mut tail).await;
    });

    let source: SocketAddr = "198.18.0.1:52000".parse().unwrap();
    let (client_stream, mut client_peer) = MemoryTcpFlow::new(source, server_addr, 1024);
    let ops = Arc::new(StubTcpOps::new(tracked_direct_decision(source, server_addr, true), Arc::clone(tracker), None));
    let ops_bg = Arc::clone(&ops);
    let forward_task = tokio::spawn(async move { forward_tcp_with(Box::new(client_stream), 1, session, ops_bg.as_ref()).await });

    client_peer.write_all(b"ping").await.unwrap();
    timeout(Duration::from_secs(2), accepted_rx).await.unwrap().unwrap();
    let mut pong = [0_u8; 4];
    timeout(Duration::from_secs(2), client_peer.read_exact(&mut pong)).await.unwrap().unwrap();
    assert_eq!(&pong, b"pong");

    let snap = tracker.snapshot();
    assert_eq!(snap.connections.len(), 1);
    let conn = &snap.connections[0];
    assert_eq!((conn.inbound_type, conn.network, conn.host.as_str(), conn.upload_bytes, conn.download_bytes), (InboundType::Tun, NetworkType::Tcp, "tun.direct.invalid", 4, 4));
    assert!(if use_close_all { tracker.close_all_connections() == 1 } else { tracker.close_connection(conn.id) });
    assert!(tracker.snapshot().connections.is_empty());
    let report = timeout(Duration::from_secs(2), forward_task).await.unwrap().unwrap();
    assert_eq!(report.path, TcpFlowPath::Direct);
    srv.await.unwrap();
}

#[tokio::test]
async fn direct_tcp_registers_tracker_and_closes_on_close_connection_and_close_all() {
    let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
    let tracker = Arc::new(ConnectionTracker::new());
    let (_stop, session) = test_tcp_session();
    for use_close_all in [false, true] {
        run_direct_close_iteration(&listener, &tracker, session.clone(), use_close_all).await;
    }
    tracker.shutdown();
}

#[tokio::test]
async fn tcp_half_close_idle_timeout_recovers_pending_shutdown_flow() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let source: SocketAddr = "198.18.0.1:50505".parse().unwrap();
    let (eof_tx, eof_rx) = oneshot::channel();
    let (_hold_tx, hold_rx) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        socket.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"GET /slow HTTP/1.1\r\n\r\n");
        let _ = eof_tx.send(());
        let _ = hold_rx.await;
    });

    let tracker = Arc::new(ConnectionTracker::new());
    let ops = StubTcpOps::new(tracked_direct_decision(source, server_addr, false), Arc::clone(&tracker), None);
    let (_stop, session) = test_tcp_session();
    let client = PendingClientStream { source, destination: server_addr, sent_req: false, eof_sent: false, outgoing: Arc::new(Mutex::new(Vec::new())) };
    let forward_task = tokio::spawn(async move { forward_tcp_with(Box::new(client), 2, session, &ops).await });

    timeout(Duration::from_secs(5), eof_rx).await.unwrap().unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(14)).await;
    tokio::task::yield_now().await;
    assert!(!forward_task.is_finished());
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    let report = forward_task.await.unwrap();
    assert_eq!(report.close_reason, TcpCloseReason::Completed);
    assert!(tracker.snapshot().connections.is_empty());
    server_task.abort();
    tracker.shutdown();
}

#[tokio::test]
async fn tun_tcp_direct_low_speed_triggers_probe_event() {
    let (dir, pipeline) = setup_tun_probe_pipeline("low_speed", true);
    let mut rx = pipeline.probe().subscribe();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dst = listener.local_addr().unwrap();
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let (tick_tx, mut tick_rx) = tokio::sync::mpsc::channel::<()>(8);
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0_u8; 4];
        sock.read_exact(&mut buf).await.unwrap();
        sock.write_all(b"s").await.unwrap();
        while tick_rx.recv().await.is_some() {
            let _ = sock.write_all(b"s").await;
        }
        let _ = done_rx.await;
    });
    let (client_stream, mut client_peer) = MemoryTcpFlow::new("198.18.0.1:54101".parse().unwrap(), dst, 1024);
    let (_stop, session) = test_tcp_session();
    let p_clone = pipeline.clone();
    let task = tokio::spawn(async move {
        let ops = ProductionTcpFlowOperations { pipeline: &p_clone, resolver: p_clone.dns(), flow_id: 3 };
        forward_tcp_with(Box::new(client_stream), 3, session, &ops).await
    });
    client_peer.write_all(b"ping").await.unwrap();
    let mut byte = [0_u8; 1];
    client_peer.read_exact(&mut byte).await.unwrap();
    pipeline.probe().sample_once(tokio::time::Instant::now());
    for _ in 0..3 {
        let _ = tick_tx.send(()).await;
        client_peer.read_exact(&mut byte).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        pipeline.probe().sample_once(tokio::time::Instant::now());
    }
    drop(tick_tx);
    let event = rx.try_recv().unwrap();
    assert_eq!(event.inbound, crate::routing::InboundKind::Tun);
    assert!(matches!(event.trigger, ProbeTrigger::LowSpeed { .. }));
    let _ = done_tx.send(());
    client_peer.shutdown().await.unwrap();
    let _ = task.await.unwrap();
    server.await.unwrap();
    pipeline.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
