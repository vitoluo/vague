use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::super::CorePipeline;
use super::super::test_support::{
    StubDomainResolver, build_test_pipeline, sample_probe_tcp_inputs, spawn_mock_ss_server,
    temp_data_dir,
};
use crate::SsProxyConfig;
use crate::outbound::{OutboundError, OutboundTarget};
use crate::probe::ProbeTarget;
use crate::routing::process_lookup::ProcessLookupCoordinator;
use crate::routing::{DomainResolver, IpFamily, MatchSource, RouteAction, RouteDecision, RoutingMode, RoutingPaths, TrackPolicy};
use crate::tracker::{ConnectionMeta, InboundType, NetworkType};

async fn spawn_single_echo_server(expected: &'static [u8], reply: &'static [u8]) -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0_u8; expected.len()];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf.as_slice(), expected);
        stream.write_all(reply).await.unwrap();
    });
    (port, handle)
}

async fn verify_internal_direct(pipeline: &CorePipeline) {
    let (echo_port, echo_task) = spawn_single_echo_server(b"direct", b"reply!").await;
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);
    let mut stream = pipeline
        .connect_internal_tcp(
            OutboundTarget::domain("direct.internal.test", echo_port).unwrap(),
            Instant::now() + Duration::from_secs(3),
            &mut cancel_rx,
        )
        .await
        .unwrap();
    assert!(stream.is_tracked());
    stream.write_all(b"direct").await.unwrap();
    let mut reply = [0_u8; 6];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"reply!");
    echo_task.await.unwrap();

    let snap = pipeline.tracker().snapshot();
    assert_eq!(snap.connections.len(), 1);
    assert_eq!(snap.connections[0].inbound_type, InboundType::Internal);
    assert_eq!(snap.connections[0].outbound, "DIRECT");
    assert_eq!(snap.connections[0].upload_bytes, 6);
    assert_eq!(snap.connections[0].download_bytes, 6);
    stream.close_now().unwrap();
}

async fn verify_internal_proxy_and_reject(pipeline: &CorePipeline, ss_task: JoinHandle<()>) {
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);
    let mut proxy = pipeline
        .connect_internal_tcp(
            OutboundTarget::domain("proxy.internal.test", 8443).unwrap(),
            Instant::now() + Duration::from_secs(3),
            &mut cancel_rx,
        )
        .await
        .unwrap();
    proxy.write_all(b"hello").await.unwrap();
    proxy.flush().await.unwrap();
    let mut reply = [0_u8; 5];
    proxy.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"world");

    let proxy_id = proxy.connection_id().unwrap();
    let mut force_close_rx = proxy.cancel_signal();
    assert!(pipeline.tracker().close_connection(proxy_id));
    assert!(proxy.is_cancelled());
    assert!(*force_close_rx.borrow_and_update());
    let mut eof = [0_u8; 4];
    assert!(proxy.read(&mut eof).await.is_err());
    ss_task.await.unwrap();
    proxy.close_now().unwrap();

    for (host, expected_err) in [
        ("reject.internal.test", true),
        ("drop.internal.test", false),
    ] {
        let res = pipeline
            .connect_internal_tcp(
                OutboundTarget::domain(host, 443).unwrap(),
                Instant::now() + Duration::from_secs(2),
                &mut cancel_rx,
            )
            .await;
        assert!(if expected_err { matches!(res, Err(OutboundError::Rejected)) } else { matches!(res, Err(OutboundError::Dropped)) });
    }
}

#[tokio::test]
async fn connect_internal_tcp_routes_direct_and_proxy_and_tracks_traffic() {
    let dir = temp_data_dir("internal_tcp");
    let paths = RoutingPaths::from_data_dir(&dir);
    fs::write(
        &paths.rule_yaml,
        "rules:\n  - DOMAIN,direct.internal.test,DIRECT\n  - DOMAIN,proxy.internal.test,GroupA\n  - DOMAIN,reject.internal.test,REJECT\n  - DOMAIN,drop.internal.test,REJECT-DROP\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    let server_psk = "BwcHBwcHBwcHBwcHBwcHBw==";
    let user_a_psk = "AQEBAQEBAQEBAQEBAQEBAQ==";
    let (ss_endpoint, ss_task) = spawn_mock_ss_server("GroupA", user_a_psk, server_psk, "proxy.internal.test", 8443).await;
    let resolver: Arc<dyn DomainResolver> = Arc::new(StubDomainResolver(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let (pipeline, _) = build_test_pipeline(&dir, resolver, ProcessLookupCoordinator::new());
    pipeline.update_ss_proxy(SsProxyConfig::with_user_psks(ss_endpoint, server_psk, [("GroupA".to_owned(), user_a_psk.to_owned())])).unwrap();

    verify_internal_direct(&pipeline).await;
    verify_internal_proxy_and_reject(&pipeline, ss_task).await;

    let summary = pipeline.tracker().sample_once().summary;
    assert_eq!(summary.total_upload, 11);
    assert_eq!(summary.total_download, 11);
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

fn sample_managed_meta(addr: SocketAddr, rule_type: &str, rule_payload: &str) -> ConnectionMeta {
    ConnectionMeta {
        inbound_type: InboundType::Tun,
        network: NetworkType::Tcp,
        host: addr.ip().to_string(),
        destination_ip: None,
        destination_port: addr.port(),
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port: 50001,
        process_name: None,
        process_path: None,
        rule_type: rule_type.to_owned(),
        rule_payload: rule_payload.to_owned(),
        outbound: "DIRECT".to_owned(),
    }
}

#[tokio::test]
async fn connect_managed_tcp_and_attach_tracking_respect_policy_and_drop_order() {
    let dir = temp_data_dir("managed_tcp");
    let paths = RoutingPaths::from_data_dir(&dir);
    fs::write(&paths.rule_yaml, "rules:\n  - MATCH,DIRECT\n").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0_u8; 4];
            if sock.read_exact(&mut buf).await.is_ok() {
                let _ = sock.write_all(b"pong").await;
            }
        }
    });

    let pipeline = CorePipeline::new(paths, RoutingMode::Rule);
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);
    let meta = sample_managed_meta(server_addr, "TUN-EXCLUDE-PROCESS", "clash.exe");
    let untracked_dec = RouteDecision {
        action: RouteAction::Direct,
        source: MatchSource::TunProcessExclusion,
        rule_type: "TUN-EXCLUDE-PROCESS".to_owned(),
        rule_payload: "clash.exe".to_owned(),
        outbound: "DIRECT".to_owned(),
        resolved_ips: vec![server_addr.ip()],
        track_policy: TrackPolicy::Untracked,
    };
    let mut untracked = pipeline.connect_managed_tcp(&untracked_dec, OutboundTarget::Ip(server_addr), Some(IpFamily::V4), meta.clone(), Instant::now() + Duration::from_secs(3), &mut cancel_rx).await.unwrap();
    assert!(!untracked.is_tracked());
    untracked.write_all(b"ping").await.unwrap();
    let mut reply = [0_u8; 4];
    untracked.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong");
    assert!(pipeline.tracker().snapshot().connections.is_empty());
    drop(untracked);

    let tracked_dec = RouteDecision { source: MatchSource::Rule, rule_type: "MATCH".to_owned(), rule_payload: String::new(), resolved_ips: Vec::new(), track_policy: TrackPolicy::Tracked, ..untracked_dec };
    let mut tracked = pipeline.connect_managed_tcp(&tracked_dec, OutboundTarget::Ip(server_addr), Some(IpFamily::V4), meta, Instant::now() + Duration::from_secs(3), &mut cancel_rx).await.unwrap();
    assert!(tracked.is_tracked());
    tracked.write_all(b"ping").await.unwrap();
    tracked.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong");
    assert_eq!(pipeline.tracker().snapshot().connections[0].destination_ip, Some(server_addr.ip()));
    drop(tracked);
    assert!(pipeline.tracker().snapshot().connections.is_empty());

    server_task.await.unwrap();
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn probe_hook_mode_clear_and_async_reload_work_via_pipeline() {
    let dir = temp_data_dir("probe_pipeline");
    let paths = RoutingPaths::from_data_dir(&dir);
    let initial = "enabled: true\nprobe_proxy: ProxyA\nconnect_timeout_seconds: 4\nlow_speed:\n  enabled: true\n  window_seconds: 4\n  direct_kb_per_second: 50\n  proxy_kb_per_second: 500\n";
    fs::write(&paths.probe_config_yaml, initial).unwrap();
    let pipeline = CorePipeline::new(paths.clone(), RoutingMode::Rule);
    assert!(pipeline.probe().config().enabled);
    assert_eq!(pipeline.probe().config().connect_timeout_seconds, 4);

    pipeline.set_mode(RoutingMode::Direct);
    assert_eq!(pipeline.routing().mode(), RoutingMode::Direct);
    pipeline.set_mode(RoutingMode::Rule);

    let updated = "enabled: true\nprobe_proxy: ProxyB\nconnect_timeout_seconds: 8\nlow_speed:\n  enabled: false\n  window_seconds: 5\n  direct_kb_per_second: 50\n  proxy_kb_per_second: 500\n";
    fs::write(&paths.probe_config_yaml, updated).unwrap();
    pipeline.reload_probe_config().await.unwrap();
    assert_eq!(pipeline.probe().config().probe_proxy.as_deref(), Some("ProxyB"));
    assert_eq!(pipeline.probe().config().connect_timeout_seconds, 8);
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn connect_managed_tcp_emits_probe_only_on_eligible_direct_failure() {
    let dir = temp_data_dir("probe_tcp");
    let paths = RoutingPaths::from_data_dir(&dir);
    fs::write(&paths.probe_config_yaml, "enabled: true\nprobe_proxy: ProxyA\nconnect_timeout_seconds: 2\nlow_speed:\n  enabled: true\n  window_seconds: 3\n  direct_kb_per_second: 50\n  proxy_kb_per_second: 500\n").unwrap();
    let pipeline = CorePipeline::new(paths, RoutingMode::Rule);
    let mut rx = pipeline.probe().subscribe();
    let closed_addr = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    let (_tx, mut cancel_rx) = watch::channel(false);
    let (meta, rule_direct) = sample_probe_tcp_inputs(closed_addr);
    assert!(pipeline.connect_managed_tcp(&rule_direct, OutboundTarget::domain("Fail.EXAMPLE.", closed_addr.port()).unwrap(), Some(IpFamily::V4), meta.clone(), Instant::now() + Duration::from_secs(3), &mut cancel_rx).await.is_err());
    let event = rx.try_recv().unwrap();
    assert_eq!(event.target, ProbeTarget::Domain("fail.example".to_owned()));
    assert_eq!(event.inbound, crate::routing::InboundKind::Tun);

    let mode_direct = RouteDecision { source: MatchSource::Mode, ..rule_direct };
    assert!(pipeline.connect_managed_tcp(&mode_direct, OutboundTarget::Ip(closed_addr), Some(IpFamily::V4), meta, Instant::now() + Duration::from_secs(3), &mut cancel_rx).await.is_err());
    assert!(rx.try_recv().is_err());
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn connect_managed_tcp_skips_targets_in_skip_list_and_auto_skip() {
    let dir = temp_data_dir("probe_tcp_skip");
    let paths = RoutingPaths::from_data_dir(&dir);
    fs::write(&paths.probe_config_yaml, "enabled: true\nprobe_proxy: ProxyA\nconnect_timeout_seconds: 2\nlow_speed:\n  enabled: true\n  window_seconds: 3\n  direct_kb_per_second: 50\n  proxy_kb_per_second: 500\nskip_list:\n  - 'DOMAIN-SUFFIX,manual-skip.example'\n").unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    fs::write(
        &paths.skip_probe_auto_yaml,
        format!("targets:\n  - target: auto-skip.example\n    skipped_at: {now}\n"),
    )
    .unwrap();

    let pipeline = CorePipeline::new(paths, RoutingMode::Rule);
    let mut rx = pipeline.probe().subscribe();
    let closed_addr = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    let (_tx, mut cancel_rx) = watch::channel(false);
    let (meta, rule_direct) = sample_probe_tcp_inputs(closed_addr);
    for host in ["a.manual-skip.example", "auto-skip.example"] {
        assert!(pipeline.connect_managed_tcp(&rule_direct, OutboundTarget::domain(host, closed_addr.port()).unwrap(), Some(IpFamily::V4), meta.clone(), Instant::now() + Duration::from_secs(3), &mut cancel_rx).await.is_err());
    }
    assert!(rx.try_recv().is_err());
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}
