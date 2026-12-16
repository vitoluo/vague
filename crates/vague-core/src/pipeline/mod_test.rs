use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;
use vague_platform::socket_process::{ProcessIdentity, SocketQuery};

use super::test_support::{
    FailingDomainResolver, MockProcessBackend, build_test_pipeline, temp_data_dir,
};
use super::*;
use crate::SsProxyConfig;
use crate::outbound::{OutboundError, OutboundTarget};
use crate::probe::{ProbeEvent, ProbeProtocol, ProbeTarget, ProbeTrigger};
use crate::routing::process_exclusion::FlowEndpoints;
use crate::routing::process_lookup::ProcessLookupCoordinator;
use crate::routing::{ReloadTarget, RouteAction, RoutingMode, RoutingPaths};
use crate::tracker::{ConnectionMeta, InboundType, NetworkType};

fn emit_tcp_fail_probe(pipeline: &CorePipeline, host: &str, source_port: u16) {
    pipeline.probe().emit_event(ProbeEvent {
        target: ProbeTarget::Domain(host.to_owned()),
        protocol: ProbeProtocol::Tcp,
        trigger: ProbeTrigger::TcpConnectFailed,
        inbound: InboundType::Http,
        connection_id: None,
        flow_id: None,
        destination_port: 443,
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port,
    });
}

async fn assert_proxy_connect_interrupted(pipeline: &CorePipeline) {
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);
    let err = match pipeline
        .connect_tcp(
            &RouteAction::Proxy("GLOBAL".to_owned()),
            OutboundTarget::Ip(SocketAddr::from(([127, 0, 0, 1], 443))),
            &[],
            None,
            Instant::now() + Duration::from_secs(2),
            &mut cancel_rx,
        )
        .await
    {
        Ok(_) => panic!("核心不可用时必须拒绝建立 SS 连接"),
        Err(err) => err,
    };
    assert_eq!(err.into_io_error().kind(), io::ErrorKind::Interrupted);
}

#[tokio::test]
async fn ss_hot_update_and_core_unavailable_enforce_session_barrier() {
    let dir = temp_data_dir("ss_update");
    let pipeline = CorePipeline::new(RoutingPaths::from_data_dir(&dir), RoutingMode::Global);

    let cfg1 = SsProxyConfig::with_user_psks(
        SocketAddr::from(([127, 0, 0, 1], 18388)),
        "BwcHBwcHBwcHBwcHBwcHBw==",
        [("GLOBAL".to_owned(), "AQEBAQEBAQEBAQEBAQEBAQ==".to_owned())],
    );
    assert!(pipeline.update_ss_proxy(cfg1.clone()).unwrap());
    let first = pipeline.ss_outbound().unwrap();
    assert!(!first.is_stopped());
    assert!(!pipeline.update_ss_proxy(cfg1).unwrap());
    assert!(
        first
            .client()
            .shares_lifecycle_with(pipeline.ss_outbound().unwrap().client())
    );

    let cfg2 = SsProxyConfig::with_user_psks(
        SocketAddr::from(([127, 0, 0, 1], 18389)),
        "BwcHBwcHBwcHBwcHBwcHBw==",
        [("GLOBAL".to_owned(), "AgICAgICAgICAgICAgICAg==".to_owned())],
    );
    assert!(pipeline.update_ss_proxy(cfg2).unwrap());
    assert!(first.is_stopped());
    let second = pipeline.ss_outbound().unwrap();
    assert!(!second.is_stopped());

    pipeline.mark_core_unavailable();
    assert!(second.is_stopped());
    assert!(pipeline.ss_outbound().is_none());
    assert_proxy_connect_interrupted(&pipeline).await;

    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn lookup_process_populates_full_path_even_without_process_path_rules() {
    let dir = temp_data_dir("process_full_path");
    let paths = RoutingPaths::from_data_dir(&dir);
    let plain_path = if cfg!(windows) { r"C:\Tools\plain.exe" } else { "/opt/tools/plain" };
    let plain_name = if cfg!(windows) { "plain.exe" } else { "plain" };
    fs::write(&paths.rule_yaml, "rules:\n  - MATCH,DIRECT\n").unwrap();

    let ep_plain = FlowEndpoints::from_tcp(
        "127.0.0.1:41002".parse().unwrap(),
        "127.0.0.1:7890".parse().unwrap(),
    );
    let mut responses = HashMap::new();
    responses.insert(
        SocketQuery::tcp(ep_plain.source, ep_plain.destination),
        ProcessIdentity {
            pid: 102,
            name: plain_name.to_owned(),
            path: Some(plain_path.to_owned()),
        },
    );
    let coordinator = ProcessLookupCoordinator::with_backend(Arc::new(MockProcessBackend { responses }));
    let (pipeline, _) = build_test_pipeline(&dir, Arc::new(FailingDomainResolver), coordinator);

    let plain_info = pipeline.lookup_process(ep_plain).await.unwrap();
    assert_eq!(plain_info.name, plain_name);
    assert_eq!(plain_info.path.as_deref(), Some(plain_path));

    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

fn setup_temp_probe_pipeline(dir: &std::path::Path) -> (CorePipeline, RoutingPaths) {
    let paths = RoutingPaths::from_data_dir(dir);
    fs::write(&paths.rule_yaml, "rules:\n  - DOMAIN,keep.test,DIRECT\n  - MATCH,DIRECT\n").unwrap();
    fs::write(
        &paths.probe_config_yaml,
        "enabled: true\nprobe_proxy: ProxyA\nconnect_timeout_seconds: 2\nlow_speed:\n  enabled: false\n  window_seconds: 3\n  direct_kb_per_second: 50\n  proxy_kb_per_second: 500\n",
    )
    .unwrap();
    let pipeline = CorePipeline::new(paths.clone(), RoutingMode::Rule);
    let ss_cfg = SsProxyConfig::with_user_psks(
        "127.0.0.1:18391".parse().unwrap(),
        "EREREREREREREREREREREQ==",
        [("__vague_probe__".to_owned(), "AAAAAAAAAAAAAAAAAAAAAA==".to_owned())],
    );
    pipeline.update_ss_proxy(ss_cfg).unwrap();
    pipeline.set_probe_group(Some("__vague_probe__".to_owned()));
    (pipeline, paths)
}

#[tokio::test]
async fn temp_probe_coordinator_clears_on_reload_group_mode_and_unavailable() {
    let dir = temp_data_dir("temp_probe_pipeline");
    let (pipeline, paths) = setup_temp_probe_pipeline(&dir);
    let direct_guard = pipeline.tracker().register(
        ConnectionMeta {
            inbound_type: InboundType::Http,
            network: NetworkType::Tcp,
            host: "fail.test".to_owned(),
            destination_ip: None,
            destination_port: 443,
            source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            source_port: 22222,
            process_name: None,
            process_path: None,
            rule_type: "MATCH".to_owned(),
            rule_payload: String::new(),
            outbound: "DIRECT".to_owned(),
        },
        None,
    );
    let mut direct_cancel = direct_guard.cancel_signal();

    emit_tcp_fail_probe(&pipeline, "fail.test", 22222);
    assert!(*direct_cancel.borrow_and_update());
    assert!(pipeline.temp_probe().has_temp_route(&ProbeTarget::Domain("fail.test".to_owned())));

    fs::write(&paths.rule_yaml, "rules:\n  - DOMAIN,keep.test,ProxyA\n  - MATCH,DIRECT\n").unwrap();
    assert!(pipeline.reload_routing(ReloadTarget::All).await.unwrap());
    assert!(!pipeline.temp_probe().has_temp_route(&ProbeTarget::Domain("fail.test".to_owned())));

    emit_tcp_fail_probe(&pipeline, "mode.test", 22223);
    assert!(pipeline.temp_probe().has_temp_route(&ProbeTarget::Domain("mode.test".to_owned())));
    pipeline.set_mode(RoutingMode::Direct);
    assert!(!pipeline.temp_probe().has_temp_route(&ProbeTarget::Domain("mode.test".to_owned())));

    pipeline.set_mode(RoutingMode::Rule);
    emit_tcp_fail_probe(&pipeline, "mode.test", 22223);
    assert!(pipeline.temp_probe().has_temp_route(&ProbeTarget::Domain("mode.test".to_owned())));
    pipeline.mark_core_unavailable();
    assert!(!pipeline.temp_probe().has_temp_route(&ProbeTarget::Domain("mode.test".to_owned())));

    drop(direct_guard);
    pipeline.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn shutdown_drains_probe_persister_before_directory_cleanup() {
    let dir = temp_data_dir("shutdown_persister");
    let (pipeline, paths) = setup_temp_probe_pipeline(&dir);
    pipeline.probe().emit_event(ProbeEvent {
        target: ProbeTarget::Domain("drain.example".to_owned()),
        protocol: ProbeProtocol::Tcp,
        trigger: ProbeTrigger::TcpConnectFailed,
        inbound: InboundType::Http,
        connection_id: None,
        flow_id: None,
        destination_port: 443,
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port: 33333,
    });
    let token = pipeline
        .temp_probe_arc()
        .begin_proxy_conn(
            &ProbeTarget::Domain("drain.example".to_owned()),
            None,
            None,
            crate::probe::LowSpeedStartMode::Immediate { baseline_bytes: 0 },
        )
        .unwrap();
    pipeline.temp_probe().on_first_downlink(&token);
    pipeline.shutdown().await;

    let probe_text = fs::read_to_string(&paths.probe_yaml).unwrap();
    assert!(probe_text.contains("DOMAIN,drain.example"));
    assert!(!pipeline.temp_probe().has_temp_route(&ProbeTarget::Domain("drain.example".to_owned())));
    let _ = fs::remove_dir_all(&dir);
}

fn _keep_outbound_err_imported(_: OutboundError) {}
