use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::Instant;

use super::*;
use crate::SsProxyConfig;
use crate::outbound::{OutboundTarget, OutboundTcpStream};
use crate::pipeline::test_support::{
    StubDomainResolver, build_test_pipeline, spawn_mock_ss_server, temp_data_dir,
};
use crate::routing::process_lookup::ProcessLookupCoordinator;
use crate::routing::{DomainResolver, InboundKind, MatchSource, RouteAction, RouteDecision, TrackPolicy};
use crate::tracker::{ConnectionMeta, InboundType, NetworkType};

const SERVER_PSK: &str = "BwcHBwcHBwcHBwcHBwcHBw==";
const PROBE_PSK: &str = "AQEBAQEBAQEBAQEBAQEBAQ==";
const PROBE_GROUP: &str = "__vague_probe__";

fn setup_replay_env(
    tag: &str,
    ss_endpoint: Option<SocketAddr>,
    connect_timeout_secs: u32,
) -> (std::path::PathBuf, CorePipeline) {
    let dir = temp_data_dir(tag);
    let resolver: Arc<dyn DomainResolver> =
        Arc::new(StubDomainResolver(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let (pipeline, _paths) = build_test_pipeline(&dir, resolver, ProcessLookupCoordinator::new());
    let probe_cfg_path = pipeline.routing().paths().probe_config_yaml.clone();
    fs::write(
        &probe_cfg_path,
        format!(
            "enabled: true\nprobe_proxy: ProxyA\nconnect_timeout_seconds: {connect_timeout_secs}\nlow_speed:\n  enabled: false\n  window_seconds: 3\n  direct_kb_per_second: 50\n  proxy_kb_per_second: 500\n"
        ),
    )
    .unwrap();
    pipeline.probe().reload_from_path(&probe_cfg_path).unwrap();
    if let Some(ep) = ss_endpoint {
        pipeline
            .update_ss_proxy(SsProxyConfig::with_user_psks(
                ep,
                SERVER_PSK,
                [(PROBE_GROUP.to_owned(), PROBE_PSK.to_owned())],
            ))
            .unwrap();
        pipeline.set_probe_group(Some(PROBE_GROUP.to_owned()));
    }
    (dir, pipeline)
}

fn direct_replay_ctx(pipeline: &CorePipeline, host: &str, port: u16, deadline: Instant) -> TcpReplayContext {
    let decision = RouteDecision {
        action: RouteAction::Direct,
        source: MatchSource::Rule,
        rule_type: "MATCH".to_owned(),
        rule_payload: String::new(),
        outbound: "DIRECT".to_owned(),
        resolved_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        track_policy: TrackPolicy::Tracked,
    };
    let meta = ConnectionMeta {
        inbound_type: InboundType::Http,
        network: NetworkType::Tcp,
        host: host.to_owned(),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        destination_port: port,
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port: 40001,
        process_name: None,
        process_path: None,
        rule_type: "MATCH".to_owned(),
        rule_payload: String::new(),
        outbound: "DIRECT".to_owned(),
    };
    TcpReplayContext {
        pipeline: pipeline.clone(),
        decision,
        target: OutboundTarget::domain(host, port).unwrap(),
        family_hint: None,
        inbound: InboundKind::Http,
        meta,
        original_deadline: deadline,
        probe_target: ProbeTarget::Domain(host.to_owned()),
    }
}

async fn connect_hanging_direct(pipeline: &CorePipeline, ctx: &TcpReplayContext) -> ManagedTcpStream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        let (_sock, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let managed = pipeline.attach_tcp_tracking(
        OutboundTcpStream::Direct(tcp),
        ctx.decision.track_policy,
        ctx.meta.clone(),
    );
    drop(accept_task);
    managed
}

#[test]
fn compute_replay_deadline_enforces_five_second_minimum_budget() {
    let soon = Instant::now() + Duration::from_secs(1);
    let extended = compute_replay_deadline(soon);
    assert!(extended >= Instant::now() + Duration::from_secs(4));

    let far = Instant::now() + Duration::from_secs(12);
    assert_eq!(compute_replay_deadline(far), far);
}

#[tokio::test]
async fn ttfb_timeout_replays_initial_prefix_and_marks_proxy_meta() {
    let (ss_endpoint, ss_task) =
        spawn_mock_ss_server(PROBE_GROUP, PROBE_PSK, SERVER_PSK, "ttfb.test", 8443).await;
    let (dir, pipeline) = setup_replay_env("ttfb_replay", Some(ss_endpoint), 2);
    let ctx = direct_replay_ctx(&pipeline, "ttfb.test", 8443, Instant::now() + Duration::from_secs(1));
    let direct = connect_hanging_direct(&pipeline, &ctx).await;

    let (client_end, mut peer_end) = duplex(1024);
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let relay_task = tokio::spawn(relay_with_ttfb_replay(
        client_end,
        direct,
        b"hello".to_vec(),
        Instant::now() + Duration::from_millis(80),
        ctx.clone(),
        cancel_rx,
    ));

    let mut reply = [0_u8; 5];
    peer_end.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"world");

    // 验证重放代理流元数据已切至专属代理组，不被二次 close_direct_hook 误杀。
    let metas = pipeline.tracker().active_connection_metas();
    assert!(metas.iter().any(|(_, m)| m.outbound == PROBE_GROUP && m.rule_type == "TEMP-PROBE"));
    let closed_again = pipeline.tracker().close_connections_matching(|m| {
        crate::pipeline::is_direct_conn_for_target(m, &ctx.probe_target)
    });
    assert_eq!(closed_again, 0);

    peer_end.shutdown().await.unwrap();
    let outcome = relay_task.await.unwrap();
    assert!(outcome.replayed);
    assert!(!outcome.stopped);
    ss_task.await.unwrap();
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(start_paused = true)]
async fn idle_client_without_uplink_does_not_trigger_ttfb_timeout() {
    let (dir, pipeline) = setup_replay_env("ttfb_idle", None, 2);
    let ctx = direct_replay_ctx(&pipeline, "idle.test", 443, Instant::now() + Duration::from_secs(10));
    let (srv_guard, client_std) = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let (srv, _) = listener.accept().unwrap();
        client.set_nonblocking(true).unwrap();
        (srv, client)
    };
    let direct = ManagedTcpStream::from_parts(
        crate::pipeline::ManagedOutboundIo::Untracked(crate::probe::ProxyVerifyIo::new_untracked(
            OutboundTcpStream::Direct(tokio::net::TcpStream::from_std(client_std).unwrap()),
        )),
        None,
        watch::channel(false).0,
        watch::channel(false).1,
        None,
        None,
    );
    let _keep_srv = srv_guard;
    let (client_end, _peer_end) = duplex(1024);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let mut probe_rx = pipeline.probe().subscribe();

    let relay_task = tokio::spawn(relay_with_ttfb_replay(
        client_end,
        direct,
        Vec::new(),
        Instant::now() + Duration::from_millis(50),
        ctx,
        cancel_rx,
    ));

    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(!relay_task.is_finished());
    assert!(probe_rx.try_recv().is_err());

    cancel_tx.send_replace(true);
    let outcome = relay_task.await.unwrap();
    assert!(!outcome.replayed);
    assert!(outcome.stopped);
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn client_eof_half_close_replays_buffered_request_and_receives_response() {
    let (ss_endpoint, ss_task) =
        spawn_mock_ss_server(PROBE_GROUP, PROBE_PSK, SERVER_PSK, "eof.test", 8443).await;
    let (dir, pipeline) = setup_replay_env("ttfb_eof", Some(ss_endpoint), 2);
    let ctx = direct_replay_ctx(&pipeline, "eof.test", 8443, Instant::now() + Duration::from_secs(5));
    let direct = connect_hanging_direct(&pipeline, &ctx).await;

    let (client_end, mut peer_end) = duplex(1024);
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let relay_task = tokio::spawn(relay_with_ttfb_replay(
        client_end,
        direct,
        Vec::new(),
        Instant::now() + Duration::from_millis(100),
        ctx,
        cancel_rx,
    ));

    peer_end.write_all(b"hello").await.unwrap();
    peer_end.shutdown().await.unwrap();
    let mut reply = [0_u8; 5];
    peer_end.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"world");

    let outcome = relay_task.await.unwrap();
    assert!(outcome.replayed);
    ss_task.await.unwrap();
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn over_64k_prefix_skips_replay_and_only_emits_timeout_event() {
    let (dir, pipeline) = setup_replay_env("ttfb_over64k", None, 2);
    let ctx = direct_replay_ctx(&pipeline, "big.test", 443, Instant::now() + Duration::from_secs(5));
    let direct = connect_hanging_direct(&pipeline, &ctx).await;
    let mut probe_rx = pipeline.probe().subscribe();

    let (client_end, _peer_end) = duplex(1024);
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let big = vec![b'a'; FIRST_PACKET_BUFFER_LIMIT + 1];
    let outcome = relay_with_ttfb_replay(
        client_end,
        direct,
        big,
        Instant::now() + Duration::from_millis(50),
        ctx,
        cancel_rx,
    )
    .await;

    assert!(!outcome.replayed);
    assert!(outcome.io_error.is_some());
    assert_eq!(probe_rx.try_recv().unwrap().trigger, ProbeTrigger::TcpConnectTimeout);
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn force_close_with_temp_route_triggers_replay_instead_of_cancel() {
    let (ss_endpoint, ss_task) =
        spawn_mock_ss_server(PROBE_GROUP, PROBE_PSK, SERVER_PSK, "force.test", 8443).await;
    let (dir, pipeline) = setup_replay_env("ttfb_force_close", Some(ss_endpoint), 2);
    let ctx = direct_replay_ctx(&pipeline, "force.test", 8443, Instant::now() + Duration::from_secs(5));
    let direct = connect_hanging_direct(&pipeline, &ctx).await;
    let conn_id = direct.connection_id().unwrap();

    pipeline.probe().emit_event(ProbeEvent {
        target: ctx.probe_target.clone(),
        protocol: ProbeProtocol::Tcp,
        trigger: ProbeTrigger::TcpConnectTimeout,
        inbound: InboundKind::Http,
        flow_id: None,
        destination_port: 8443,
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port: 40001,
    });
    assert!(pipeline.temp_probe().has_temp_route(&ctx.probe_target));

    let (client_end, mut peer_end) = duplex(1024);
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let relay_task = tokio::spawn(relay_with_ttfb_replay(
        client_end,
        direct,
        b"hello".to_vec(),
        Instant::now() + Duration::from_secs(10),
        ctx,
        cancel_rx,
    ));

    let _ = pipeline.tracker().close_connection(conn_id);
    let mut reply = [0_u8; 5];
    peer_end.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"world");
    peer_end.shutdown().await.unwrap();
    let outcome = relay_task.await.unwrap();
    assert!(outcome.replayed);
    ss_task.await.unwrap();
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn failed_replay_does_not_retry_twice() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_ep = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_clone = Arc::clone(&accepts);
    let srv = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            accepts_clone.fetch_add(1, Ordering::Relaxed);
            drop(sock);
        }
    });
    let (dir, pipeline) = setup_replay_env("ttfb_no_retry", Some(dead_ep), 1);
    let ctx = direct_replay_ctx(&pipeline, "noretry.test", 8443, Instant::now() + Duration::from_secs(5));
    let direct = connect_hanging_direct(&pipeline, &ctx).await;

    let (client_end, _peer_end) = duplex(1024);
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let outcome = relay_with_ttfb_replay(
        client_end,
        direct,
        b"hello".to_vec(),
        Instant::now() + Duration::from_millis(60),
        ctx,
        cancel_rx,
    )
    .await;

    assert!(outcome.replayed);
    assert!(outcome.io_error.is_some());
    assert!(accepts.load(Ordering::Relaxed) <= 1);
    srv.abort();
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}
