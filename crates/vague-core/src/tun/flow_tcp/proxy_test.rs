use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, atomic::{AtomicBool, AtomicUsize, Ordering}};

use shadowsocks::{
    config::{ServerConfig, ServerType, ServerUser, ServerUserManager},
    context::Context as SsContext,
    crypto::CipherKind,
    relay::tcprelay::ProxyServerStream,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::{Duration, Instant, timeout};

use super::super::tcp_io::CountedIo;
use super::super::test_support::{
    MemoryTcpFlow, StubTcpOps, TestIo, build_tcp_dns_frame, setup_tun_probe_pipeline,
    test_tcp_session,
};
use super::super::{ProductionTcpFlowOperations, TcpCloseReason, TcpFlowPath, forward_tcp_with};
use super::*;
use crate::SsProxyConfig;
use crate::outbound::{OutboundError, OutboundTarget};
use crate::pipeline::CorePipeline;
use crate::probe::{ProbeEvent, ProbeProtocol, ProbeTarget, ProbeTrigger};
use crate::routing::process_exclusion::FlowEndpoints;
use crate::routing::{MatchSource, RouteAction, RouteDecision, TrackPolicy};
use crate::ss::SsProxyClient;
use crate::tracker::{ConnectionTracker, InboundType};

#[tokio::test]
async fn preparation_failure_does_not_prevent_dns_classification() {
    let (client_stream, mut client_peer) = duplex(128);
    let mut client = CountedIo::new(client_stream);
    let (_stop, mut session) = test_tcp_session();
    let frame = build_tcp_dns_frame(0x1122, "example.com");
    let preparation = async move {
        Err::<TestIo<tokio::io::DuplexStream>, OutboundError>(io::Error::other("ss failed").into())
    };
    let writer = async move {
        client_peer.write_all(&frame[..2]).await.unwrap();
        tokio::task::yield_now().await;
        client_peer.write_all(&frame[2..]).await.unwrap();
    };
    let (classification, _) = tokio::join!(classify_proxy(&mut client, &mut session, preparation), writer);
    assert!(matches!(classification, ProxyClassification::Dns(_)));
}

#[tokio::test]
async fn preparation_runs_during_dns_detection_and_dns_drops_ss_without_payload() {
    let (client_stream, mut client_peer) = duplex(128);
    let mut client = CountedIo::new(client_stream);
    let (_stop, mut session) = test_tcp_session();
    let (_upstream_peer, upstream_stream) = duplex(128);
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let writes = Arc::new(AtomicUsize::new(0));
    let (prepared_tx, prepared_rx) = oneshot::channel();
    let preparation = {
        let writes = Arc::clone(&writes);
        async move {
            let _ = prepared_tx.send(());
            Ok::<_, OutboundError>(TestIo::new(upstream_stream, writes, dropped_tx))
        }
    };
    let frame = build_tcp_dns_frame(0x3344, "dns.example.com");
    let writer = async move {
        client_peer.write_all(&frame[..4]).await.unwrap();
        timeout(Duration::from_secs(1), prepared_rx).await.unwrap().unwrap();
        client_peer.write_all(&frame[4..]).await.unwrap();
    };
    let (classification, _) = tokio::join!(classify_proxy(&mut client, &mut session, preparation), writer);
    assert!(matches!(classification, ProxyClassification::Dns(_)));
    assert_eq!(writes.load(Ordering::Relaxed), 0);
    timeout(Duration::from_secs(1), dropped_rx).await.unwrap().unwrap();
}

#[tokio::test]
async fn upstream_server_can_send_before_client_classification_finishes() {
    let (client_stream, mut client_peer) = duplex(128);
    let mut client = CountedIo::new(client_stream);
    let (_stop, mut session) = test_tcp_session();
    let (mut upstream_peer, upstream_stream) = duplex(128);
    upstream_peer.write_all(b"server-first").await.unwrap();
    let (dropped_tx, _dropped_rx) = oneshot::channel();
    let preparation = async move { Ok::<_, OutboundError>(TestIo::new(upstream_stream, Arc::new(AtomicUsize::new(0)), dropped_tx)) };
    let ProxyClassification::Plain(plain) = classify_proxy(&mut client, &mut session, preparation).await else {
        panic!("预期识别为服务端先发的普通流");
    };
    assert!(plain.classifier.into_buffered().is_empty() && plain.upstream.is_some());
    assert_eq!(plain.early_server_data.as_deref(), Some(&b"server-first"[..]));
    client.write_all(plain.early_server_data.as_deref().unwrap()).await.unwrap();
    let mut visible = [0_u8; 12];
    client_peer.read_exact(&mut visible).await.unwrap();
    assert_eq!(&visible, b"server-first");
}

#[tokio::test]
async fn stopping_session_rejects_new_classification_and_drops_existing_upstream() {
    let (client_stream, _client_peer) = duplex(128);
    let mut client = CountedIo::new(client_stream);
    let (stop, mut session) = test_tcp_session();
    let (prepared_tx, prepared_rx) = oneshot::channel();
    let (dropped_tx, dropped_rx) = oneshot::channel();
    let (upstream_peer, upstream_stream) = duplex(128);
    let preparation = async move {
        let _ = prepared_tx.send(());
        Ok::<_, OutboundError>(TestIo::new(upstream_stream, Arc::new(AtomicUsize::new(0)), dropped_tx))
    };
    let task = tokio::spawn(async move { classify_proxy(&mut client, &mut session, preparation).await });
    timeout(Duration::from_secs(1), prepared_rx).await.unwrap().unwrap();
    stop.send_replace(true);
    let classification = timeout(Duration::from_secs(1), task).await.unwrap().unwrap();
    assert!(matches!(classification, ProxyClassification::Stopped));
    timeout(Duration::from_secs(1), dropped_rx).await.unwrap().unwrap();
    drop(upstream_peer);
}

#[tokio::test]
async fn proxy_tcp_counts_replayed_client_upload_and_early_server_download() {
    let ss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ss_endpoint = ss_listener.local_addr().unwrap();
    let server_psk = "BwcHBwcHBwcHBwcHBwcHBw==";
    let server_cfg = ServerConfig::new(ss_endpoint, server_psk.to_owned(), CipherKind::AEAD2022_BLAKE3_AES_128_GCM).unwrap();
    let (send_tx, send_rx) = oneshot::channel::<()>();
    let ss_task = tokio::spawn(async move {
        let (tcp, _) = ss_listener.accept().await.unwrap();
        let mut stream = ProxyServerStream::from_stream(SsContext::new_shared(ServerType::Server), tcp, server_cfg.method(), server_cfg.key());
        let _ = stream.handshake().await.unwrap();
        send_rx.await.unwrap();
        stream.write_all(b"EARLY-BANNER").await.unwrap();
        stream.flush().await.unwrap();
        let mut req = [0_u8; 11];
        stream.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"\x00CLIENT-REQ");
        stream.shutdown().await.unwrap();
    });

    let ss_client = SsProxyClient::new(SsProxyConfig::new(ss_endpoint, server_psk)).unwrap();
    let source: SocketAddr = "198.18.0.1:53000".parse().unwrap();
    let dst: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let (client_stream, mut client_peer) = MemoryTcpFlow::new(source, dst, 1024);
    let decision = TunFlowDecision {
        original: FlowEndpoints::from_tcp(source, dst),
        target: OutboundTarget::Ip(dst),
        fake_ip: None,
        process: None,
        decision: RouteDecision { source: MatchSource::Rule, action: RouteAction::Proxy("GroupA".to_owned()), rule_type: "MATCH".to_owned(), rule_payload: String::new(), outbound: "GroupA".to_owned(), resolved_ips: Vec::new(), track_policy: TrackPolicy::Tracked },
        deadline: Instant::now() + Duration::from_secs(5),
    };
    let tracker = Arc::new(ConnectionTracker::new());
    let ops = StubTcpOps::new(decision, Arc::clone(&tracker), Some(ss_client));
    let (_stop, session) = test_tcp_session();
    let forward_task = tokio::spawn(async move { forward_tcp_with(Box::new(client_stream), session, &ops).await });

    client_peer.write_all(b"\x00").await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = send_tx.send(());
    let mut banner = [0_u8; 12];
    timeout(Duration::from_secs(3), client_peer.read_exact(&mut banner)).await.unwrap().unwrap();
    assert_eq!(&banner, b"EARLY-BANNER");
    client_peer.write_all(b"CLIENT-REQ").await.unwrap();
    client_peer.shutdown().await.unwrap();
    let _ = client_peer.read_to_end(&mut Vec::new()).await;

    let report = forward_task.await.unwrap();
    ss_task.await.unwrap();
    assert_eq!(report.path, TcpFlowPath::SsProxy);
    let snap = tracker.sample_once();
    assert_eq!((snap.closed_connections.len(), snap.summary.total_upload, snap.summary.total_download), (1, 11, 12));
    tracker.shutdown();
}

async fn spawn_temp_probe_ss(send_early: Arc<AtomicBool>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let mut cfg = ServerConfig::new(endpoint, "BwcHBwcHBwcHBwcHBwcHBw==".to_owned(), CipherKind::AEAD2022_BLAKE3_AES_128_GCM).unwrap();
    let mut um = ServerUserManager::new();
    um.add_user(ServerUser::with_encoded_key("__vague_probe__", "AQEBAQEBAQEBAQEBAQEBAQ==").unwrap());
    cfg.set_user_manager(um);
    let um = Arc::new(cfg.user_manager().unwrap().clone());
    let cipher = cfg.method();
    let key = cfg.key().to_vec();
    let ctx = SsContext::new_shared(ServerType::Server);
    let task = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (ctx, um, key, early) = (ctx.clone(), Arc::clone(&um), key.clone(), send_early.load(Ordering::Acquire));
            tokio::spawn(async move {
                let mut stream = ProxyServerStream::from_stream_with_user_manager(ctx, sock, cipher, &key, Some(um));
                if stream.handshake().await.is_err() { return; }
                if early {
                    let _ = stream.write_all(b"EARLY-OK").await;
                    let _ = stream.flush().await;
                }
                let mut sink = [0_u8; 64];
                let _ = stream.read(&mut sink).await;
            });
        }
    });
    (endpoint, task)
}

fn emit_probe_ip(pipeline: &CorePipeline, ip: IpAddr) {
    pipeline.probe().emit_event(ProbeEvent {
        target: ProbeTarget::Ip(ip),
        protocol: ProbeProtocol::Tcp,
        trigger: ProbeTrigger::TcpConnectFailed,
        inbound: InboundType::Tun,
        connection_id: None,
        flow_id: None,
        destination_port: 443,
        source_ip: "198.18.0.1".parse().unwrap(),
        source_port: 54110,
    });
}

#[tokio::test]
async fn tun_tcp_temp_probe_handles_classification_eof_early_data_and_unknown_target() {
    let (dir, pipeline) = setup_tun_probe_pipeline("temp_verify", false);
    let send_early = Arc::new(AtomicBool::new(false));
    let (ss_endpoint, ss_task) = spawn_temp_probe_ss(Arc::clone(&send_early)).await;
    pipeline.update_ss_proxy(SsProxyConfig::with_user_psks(ss_endpoint, "BwcHBwcHBwcHBwcHBwcHBw==", [("__vague_probe__".to_owned(), "AQEBAQEBAQEBAQEBAQEBAQ==".to_owned())])).unwrap();
    pipeline.set_probe_group(Some("__vague_probe__".to_owned()));

    let dst_eof: SocketAddr = "93.184.216.51:443".parse().unwrap();
    emit_probe_ip(&pipeline, dst_eof.ip());
    let (client_stream, mut client_peer) = MemoryTcpFlow::new("198.18.0.1:54110".parse().unwrap(), dst_eof, 1024);
    client_peer.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
    let (_stop, session) = test_tcp_session();
    let ops = ProductionTcpFlowOperations { pipeline: &pipeline, resolver: pipeline.dns(), session_id: session.id() };
    let report = forward_tcp_with(Box::new(client_stream), session, &ops).await;
    assert_eq!(report.close_reason, TcpCloseReason::IoError);
    assert!(!pipeline.temp_probe().has_temp_route(&ProbeTarget::Ip(dst_eof.ip())));

    let dst_unknown: SocketAddr = "93.184.216.52:443".parse().unwrap();
    emit_probe_ip(&pipeline, dst_unknown.ip());
    let (_stop2, session2) = test_tcp_session();
    let flow_unknown = TunFlowDecision {
        original: FlowEndpoints { protocol: crate::routing::FlowProtocol::Tcp, source: "198.18.0.1:54111".parse().unwrap(), destination: dst_unknown },
        target: OutboundTarget::Ip(dst_unknown),
        fake_ip: None,
        process: None,
        decision: RouteDecision { source: MatchSource::TempProbe, action: RouteAction::Proxy("MissingGroup".to_owned()), rule_type: "TEMP-PROBE".to_owned(), rule_payload: dst_unknown.ip().to_string(), outbound: "MissingGroup".to_owned(), resolved_ips: Vec::new(), track_policy: TrackPolicy::Tracked },
        deadline: Instant::now() + Duration::from_secs(2),
    };
    report_proxy_tcp_prep_failure(&ops, &flow_unknown, &session2, &OutboundError::UnknownProxyTarget("MissingGroup".to_owned()));
    assert!(pipeline.temp_probe().has_temp_route(&ProbeTarget::Ip(dst_unknown.ip())));

    send_early.store(true, Ordering::Release);
    let mut verified_rx = pipeline.subscribe_verified_probes();
    let dst_early: SocketAddr = "93.184.216.53:443".parse().unwrap();
    emit_probe_ip(&pipeline, dst_early.ip());
    let (client_stream3, mut client_peer3) = MemoryTcpFlow::new("198.18.0.1:54112".parse().unwrap(), dst_early, 1024);
    let (_stop3, session3) = test_tcp_session();
    let p_clone = pipeline.clone();
    let task3 = tokio::spawn(async move {
        let ops3 = ProductionTcpFlowOperations { pipeline: &p_clone, resolver: p_clone.dns(), session_id: session3.id() };
        forward_tcp_with(Box::new(client_stream3), session3, &ops3).await
    });
    client_peer3.write_all(b"\x00").await.unwrap();
    let mut early_buf = [0_u8; 8];
    client_peer3.read_exact(&mut early_buf).await.unwrap();
    assert_eq!(&early_buf, b"EARLY-OK");
    assert_eq!(verified_rx.try_recv().unwrap().target, ProbeTarget::Ip(dst_early.ip()));
    client_peer3.shutdown().await.unwrap();
    let _ = task3.await.unwrap();
    ss_task.abort();
    pipeline.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
