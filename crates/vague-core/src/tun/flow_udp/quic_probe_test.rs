use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, timeout};

use super::super::forward::{PreparedUdpForward, build_keys};
use super::super::logical::{DeferredCleanup, LogicalUdpFlow, PhysicalAssociation, UdpFlows};
use super::super::test_support::{
    MemorySender, SERVER_PSK, StubUdpOps, USER_A_PSK, direct_decision, quic_probe_cfg,
    sample_quic_initial_datagram, send_packet, start_multi_user_ss_udp_server, test_session,
};
use super::super::{PhysicalKey, UdpCloseReason, UdpFlowOperations, UdpFlowPath, UdpLimits, UdpOutboundKey, lock};
use super::*;
use crate::dns::FakeIpManager;
use crate::outbound::{OutboundTarget, SsOutbound};
use crate::probe::{ProbeDetector, ProbeEvent, ProbeProtocol, ProbeTarget, ProbeTrigger, TempProbeCoordinator, TempProbeRouteTable};
use crate::routing::process_exclusion::FlowEndpoints;
use crate::routing::{MatchSource, RouteAction, RouteDecision, RoutingMode, RoutingPaths, TrackPolicy};
use crate::tracker::{ConnectionTracker, TrafficCounter};
use crate::SsProxyConfig;

#[tokio::test]
async fn quic_probe_state_handles_first_send_rollback_and_concurrent_in_flight() {
    let (source, dst): (SocketAddr, SocketAddr) = ("198.18.0.1:56001".parse().unwrap(), "93.184.216.34:443".parse().unwrap());
    let tracker = Arc::new(ConnectionTracker::new());
    let logical = Arc::new(LogicalUdpFlow::new(
        Some(1),
        PhysicalKey { source, outbound: UdpOutboundKey::Direct { ipv4: true, interface_index: 7 } },
        None,
        None,
        Instant::now(),
    ));
    let ctx = QuicProbeContext {
        flow_id: None,
        target: ProbeTarget::Ip(dst.ip()),
        destination_port: 443,
        source_ip: source.ip(),
        source_port: source.port(),
        dst_ip: Some(dst.ip()),
        process_name: None,
        process_path: None,
    };
    let fake_dec = direct_decision(source, dst, false);
    logical.mark_quic_initial_in_flight(ctx.clone(), Some((fake_dec.clone(), b"init1".to_vec())));
    logical.rollback_quic_initial_in_flight();
    assert!(lock(&logical.quic_probe).context.is_none());
    assert!(lock(&logical.quic_probe).cached_initial.is_none());

    logical.mark_quic_initial_in_flight(ctx.clone(), Some((fake_dec.clone(), b"init1".to_vec())));
    logical.mark_quic_initial_in_flight(ctx, Some((fake_dec, b"init2".to_vec())));
    logical.rollback_quic_initial_in_flight();
    assert!(lock(&logical.quic_probe).context.is_some());
    assert_eq!(
        lock(&logical.quic_probe).cached_initial.as_ref().map(|(_, p)| p.as_slice()),
        Some(b"init1".as_slice())
    );
    assert!(matches!(logical.complete_quic_probe_send(true), QuicPostSendAction::SpawnTimeout(_, _)));
    logical.cancel_quic_timeout_on_inbound();
    assert!(lock(&logical.quic_probe).cached_initial.is_none());
    assert!(matches!(logical.complete_quic_probe_send(false), QuicPostSendAction::RegisterLowSpeed(_)));
    tracker.shutdown();
}

#[tokio::test(start_paused = true)]
async fn quic_initial_timeout_uses_connect_timeout_and_retransmission_is_idempotent() {
    let (source, dst): (SocketAddr, SocketAddr) = ("198.18.0.1:56002".parse().unwrap(), "93.184.216.34:8443".parse().unwrap());
    let tracker = Arc::new(ConnectionTracker::new());
    let detector = Arc::new(ProbeDetector::new_with_config(quic_probe_cfg(4, false)));
    let mut rx = detector.subscribe();
    let ops = Arc::new(StubUdpOps::new(Vec::new(), Arc::new(FakeIpManager::default()), Arc::clone(&tracker), None).with_probe(Arc::clone(&detector), RoutingMode::Rule));
    let (_stop, session) = test_session();
    let flows = Arc::new(Mutex::new(UdpFlows::new(Arc::new(MemorySender { sent: mpsc::unbounded_channel().0 }), ops.clone(), session, None, UdpLimits::default())));

    let decision = direct_decision(source, dst, false);
    let quic = sample_quic_initial_datagram();
    crate::flow_log::scope_flow_id(777, send_packet(&flows, &ops, &decision, &quic))
        .await
        .unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(3)).await;
    crate::flow_log::scope_flow_id(778, send_packet(&flows, &ops, &decision, &quic))
        .await
        .unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;

    let event = rx.try_recv().unwrap();
    assert_eq!((event.protocol, event.trigger, event.destination_port), (ProbeProtocol::Quic, ProbeTrigger::QuicInitialTimeout, 8443));
    assert_eq!(event.flow_id, Some(777));
    assert_eq!(event.inbound, crate::routing::InboundKind::Tun);
    tracker.shutdown();
}

fn setup_quic_logical_with_history(source: SocketAddr, dst: SocketAddr, ops: &Arc<dyn UdpFlowOperations>) -> (LogicalUdpFlow, TrafficCounter, u64) {
    let guard = ops.register_connection(&direct_decision(source, dst, false), None);
    let (conn_id, counter) = (guard.id(), guard.counter());
    counter.add_download(10_000);
    let logical = LogicalUdpFlow::new(
        Some(conn_id),
        PhysicalKey { source, outbound: UdpOutboundKey::Direct { ipv4: true, interface_index: 7 } },
        Some(guard),
        Some(counter.clone()),
        Instant::now(),
    );
    logical.flow_counter.add_download(10_000);
    (logical, counter, conn_id)
}

#[tokio::test(start_paused = true)]
async fn quic_recv_isolates_historical_udp_bytes_and_ignores_non_quic_udp() {
    let (source, dst): (SocketAddr, SocketAddr) = ("198.18.0.1:56003".parse().unwrap(), "93.184.216.34:443".parse().unwrap());
    let tracker = Arc::new(ConnectionTracker::new());
    let detector = Arc::new(ProbeDetector::new_with_config(quic_probe_cfg(3, true)));
    detector.set_mode_getter(Arc::new(|| RoutingMode::Rule));
    let mut rx = detector.subscribe();
    let ops: Arc<dyn UdpFlowOperations> = Arc::new(StubUdpOps::new(Vec::new(), Arc::new(FakeIpManager::default()), Arc::clone(&tracker), None).with_probe(Arc::clone(&detector), RoutingMode::Rule));
    let (logical, counter, _conn_id) = setup_quic_logical_with_history(source, dst, &ops);
    logical.mark_quic_initial_in_flight(
        QuicProbeContext { flow_id: None, target: ProbeTarget::Ip(dst.ip()), destination_port: 443, source_ip: source.ip(), source_port: source.port(), dst_ip: Some(dst.ip()), process_name: None, process_path: None },
        None,
    );
    assert!(matches!(logical.complete_quic_probe_send(true), QuicPostSendAction::SpawnTimeout(_, _)));
    logical.cancel_quic_timeout_on_inbound();
    maybe_register_quic_low_speed_on_recv(&logical, ops.as_ref());
    counter.add_download(64);
    logical.flow_counter.add_download(64);

    detector.sample_once(Instant::now());
    for _ in 0..3 {
        counter.add_download(64);
        logical.flow_counter.add_download(64);
        tokio::time::advance(Duration::from_secs(1)).await;
        detector.sample_once(Instant::now());
    }
    let event = rx.try_recv().unwrap();
    assert_eq!(event.protocol, ProbeProtocol::Quic);
    assert!(matches!(event.trigger, ProbeTrigger::LowSpeed { .. }));
    detector.shutdown_sampler();
    tracker.shutdown();
}

#[test]
fn non_quic_udp_does_not_trigger_quic_probe() {
    let source: SocketAddr = "198.18.0.1:56004".parse().unwrap();
    let non_quic = LogicalUdpFlow::new(Some(999), PhysicalKey { source, outbound: UdpOutboundKey::Direct { ipv4: true, interface_index: 7 } }, None, None, Instant::now());
    assert!(matches!(non_quic.complete_quic_probe_send(false), QuicPostSendAction::None));
}

#[tokio::test(start_paused = true)]
async fn skipped_quic_target_does_not_mark_probe_or_emit_timeout_event() {
    let (source, dst): (SocketAddr, SocketAddr) = ("198.18.0.1:56005".parse().unwrap(), "93.184.216.34:443".parse().unwrap());
    let tracker = Arc::new(ConnectionTracker::new());
    let mut cfg = quic_probe_cfg(2, true);
    cfg.skip_list = vec!["IP-CIDR,93.184.216.0/24".to_owned()];
    let detector = Arc::new(ProbeDetector::new_with_config(cfg));
    let mut rx = detector.subscribe();
    let ops: Arc<dyn UdpFlowOperations> = Arc::new(StubUdpOps::new(Vec::new(), Arc::new(FakeIpManager::default()), Arc::clone(&tracker), None).with_probe(Arc::clone(&detector), RoutingMode::Rule));
    let physical_key = PhysicalKey { source, outbound: UdpOutboundKey::Direct { ipv4: true, interface_index: 7 } };
    let logical = Arc::new(LogicalUdpFlow::new(None, physical_key.clone(), None, None, Instant::now()));
    let physical = Arc::new(PhysicalAssociation::new(physical_key, ops.open_udp(&RouteAction::Direct).await.unwrap(), crate::flow_log::next_flow_id(), false));
    let (_stop, session) = test_session();
    let logical_key = build_keys(ops.as_ref(), &direct_decision(source, dst, false), UdpFlowPath::Direct).unwrap().1;
    let forward = PreparedUdpForward { path: UdpFlowPath::Direct, logical_key, flows_weak: std::sync::Weak::new(), session, logical: Arc::clone(&logical), is_new_logical: false, physical, operations: Arc::clone(&ops), resolved_candidates: Vec::new(), observer: None };
    let mut quic_initial = vec![0u8; 1200];
    quic_initial[0] = 0xc0;
    assert!(!forward.begin_quic_probe_send(&direct_decision(source, dst, false), &quic_initial));

    let unskipped = ProbeTarget::Domain("timeout-skip.example".to_owned());
    let (_tx, cancel_rx) = oneshot::channel();
    spawn_quic_timeout(logical, ops, QuicProbeContext { flow_id: None, target: unskipped.clone(), destination_port: 443, source_ip: source.ip(), source_port: source.port(), dst_ip: None, process_name: None, process_path: None }, cancel_rx, None);
    assert!(detector.auto_skip().insert(unskipped));
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(rx.try_recv().is_err());
    tracker.shutdown();
}

fn make_temp_probe_udp_decision(source: SocketAddr, dst: SocketAddr) -> TunFlowDecision {
    TunFlowDecision {
        original: FlowEndpoints::from_udp(source, dst),
        target: OutboundTarget::Ip(dst),
        fake_ip: None,
        process: None,
        decision: RouteDecision {
            source: MatchSource::TempProbe,
            action: RouteAction::Proxy("GroupA".to_owned()),
            rule_type: "TEMP-PROBE".to_owned(),
            rule_payload: dst.ip().to_string(),
            outbound: "GroupA".to_owned(),
            resolved_ips: vec![dst.ip()],
            track_policy: TrackPolicy::Tracked,
        },
        deadline: Instant::now() + Duration::from_secs(3),
    }
}

async fn verify_proxy_quic_close_case(
    ops: &Arc<StubUdpOps>,
    temp_probe: &Arc<TempProbeCoordinator>,
    decision: &TunFlowDecision,
    quic: &[u8],
    reason: UdpCloseReason,
) {
    let (phys_key, logical_key) = build_keys(ops.as_ref(), decision, UdpFlowPath::Proxy).unwrap();
    let (_stop, session) = test_session();
    let logical = Arc::new(LogicalUdpFlow::new(None, phys_key.clone(), None, None, Instant::now()));
    let assoc = Arc::new(PhysicalAssociation::new(phys_key, ops.open_udp(&RouteAction::Proxy("GroupA".to_owned())).await.unwrap(), crate::flow_log::next_flow_id(), false));
    let fwd = PreparedUdpForward { path: UdpFlowPath::Proxy, logical_key, flows_weak: std::sync::Weak::new(), session, logical: Arc::clone(&logical), is_new_logical: false, physical: assoc, operations: Arc::clone(ops) as Arc<dyn UdpFlowOperations>, resolved_candidates: Vec::new(), observer: None };
    fwd.finish_proxy_quic_verify(decision, fwd.begin_proxy_quic_verify(decision, quic));
    let mut cleanup = DeferredCleanup::default();
    let (tok, had_in) = logical.close_quic_probe();
    cleanup.temp_probe = Some(Arc::clone(temp_probe));
    cleanup.proxy_verify_closes.push((tok.unwrap(), had_in, reason));
    cleanup.finish();
}

struct ProxyQuicTestEnv {
    _stop: tokio::sync::watch::Sender<bool>,
    dir: std::path::PathBuf,
    temp_routes: Arc<TempProbeRouteTable>,
    tracker: Arc<ConnectionTracker>,
    temp_probe: Arc<TempProbeCoordinator>,
    verified_rx: tokio::sync::broadcast::Receiver<crate::probe::VerifiedProbeTarget>,
    ops: Arc<StubUdpOps>,
    flows: Arc<Mutex<UdpFlows>>,
    sent_rx: mpsc::UnboundedReceiver<super::super::test_support::SentDatagram>,
    ss_task: tokio::task::JoinHandle<()>,
}

async fn setup_proxy_quic_probe_env(decisions: &[TunFlowDecision]) -> ProxyQuicTestEnv {
    let dir = std::env::temp_dir().join(format!("vague_proxy_quic_probe_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let paths = RoutingPaths::from_data_dir(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(&paths.probe_config_yaml, "enabled: true\nprobe_proxy: GroupA\nconnect_timeout_seconds: 2\nlow_speed:\n  enabled: false\n  window_seconds: 3\n  direct_kb_per_second: 50\n  proxy_kb_per_second: 500\n").unwrap();

    let (ss_endpoint, _, _, _, ss_task) = start_multi_user_ss_udp_server().await;
    let ss_cfg = SsProxyConfig::with_user_psks(ss_endpoint, SERVER_PSK, [("GroupA".to_owned(), USER_A_PSK.to_owned())]);
    let ss_outbound = SsOutbound::new(ss_cfg.clone()).unwrap();
    let ss_holder = Arc::new(arc_swap::ArcSwapOption::from_pointee(SsOutbound::new(ss_cfg).unwrap()));
    let detector = Arc::new(ProbeDetector::new_from_paths(&paths.probe_config_yaml, &paths.skip_probe_auto_yaml));
    let temp_routes = Arc::new(TempProbeRouteTable::new());
    temp_routes.set_probe_group(Some("GroupA".to_owned()));
    temp_routes.attach_ss_outbound(Arc::clone(&ss_holder));
    let tracker = Arc::new(ConnectionTracker::new());
    let temp_probe = Arc::new(TempProbeCoordinator::new(Arc::clone(&detector), Arc::clone(&temp_routes), ss_holder));
    let verified_rx = temp_probe.subscribe_verified();
    let ops = Arc::new(StubUdpOps::new(decisions.to_vec(), Arc::new(FakeIpManager::default()), Arc::clone(&tracker), Some(ss_outbound)).with_probe(Arc::clone(&detector), RoutingMode::Rule).with_temp_probe(Arc::clone(&temp_probe)));
    let (sent_tx, sent_rx) = mpsc::unbounded_channel();
    let (stop, session) = test_session();
    let flows = Arc::new(Mutex::new(UdpFlows::new(Arc::new(MemorySender { sent: sent_tx }), ops.clone(), session, None, UdpLimits::default())));
    ProxyQuicTestEnv { _stop: stop, dir, temp_routes, tracker, temp_probe, verified_rx, ops, flows, sent_rx, ss_task }
}

#[tokio::test]
async fn proxy_quic_temp_probe_verifies_downlink_idempotently_and_rolls_back_zero_byte() {
    let source: SocketAddr = "198.18.0.1:56010".parse().unwrap();
    let (dec_pass, dec_zero, dec_cancel) = (
        make_temp_probe_udp_decision(source, "93.184.216.61:443".parse().unwrap()),
        make_temp_probe_udp_decision(source, "93.184.216.62:443".parse().unwrap()),
        make_temp_probe_udp_decision(source, "93.184.216.63:443".parse().unwrap()),
    );
    let mut env = setup_proxy_quic_probe_env(&[dec_pass.clone(), dec_zero.clone(), dec_cancel.clone()]).await;
    let quic = sample_quic_initial_datagram();
    for dec in [&dec_pass, &dec_zero, &dec_cancel] {
        let target_ip = dec.original.destination.ip();
        env.temp_probe.on_probe_event(&ProbeEvent { flow_id: None, target: ProbeTarget::Ip(target_ip), protocol: ProbeProtocol::Quic, trigger: ProbeTrigger::QuicInitialTimeout, inbound: crate::routing::InboundKind::Tun, destination_port: 443, source_ip: source.ip(), source_port: source.port() }, RoutingMode::Rule);
    }
    send_packet(&env.flows, &env.ops, &dec_pass, &quic).await.unwrap();
    send_packet(&env.flows, &env.ops, &dec_pass, &quic).await.unwrap();
    let _ = timeout(Duration::from_secs(2), env.sent_rx.recv()).await.unwrap().unwrap();
    assert_eq!(timeout(Duration::from_secs(2), env.verified_rx.recv()).await.unwrap().unwrap().target, ProbeTarget::Ip(dec_pass.original.destination.ip()));

    verify_proxy_quic_close_case(&env.ops, &env.temp_probe, &dec_zero, &quic, UdpCloseReason::Idle).await;
    assert!(!env.temp_routes.contains(&ProbeTarget::Ip(dec_zero.original.destination.ip())));
    verify_proxy_quic_close_case(&env.ops, &env.temp_probe, &dec_cancel, &quic, UdpCloseReason::ClosedByTracker).await;
    assert!(env.temp_routes.contains(&ProbeTarget::Ip(dec_cancel.original.destination.ip())));

    let cleanup = lock(&env.flows).stop();
    cleanup.finish();
    env.ss_task.abort();
    env.tracker.shutdown();
    let _ = std::fs::remove_dir_all(&env.dir);
}
