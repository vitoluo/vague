use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

use super::*;
use crate::SsProxyConfig;
use crate::outbound::SsOutbound;
use crate::probe::config::{LowSpeedConfig, ProbeConfig};
use crate::probe::detector::{
    FlowTrafficCounter, ProbeDetector, ProbeEvent, ProbeProtocol, ProbeTarget, ProbeTrigger,
};
use crate::probe::route::TempProbeRouteTable;
use crate::routing::{InboundKind, RoutingMode};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vague_core_verify_io_{tag}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn setup_coord(dir: &Path) -> (Arc<TempProbeCoordinator>, Arc<TempProbeRouteTable>) {
    let cfg_path = dir.join("probe-config.yaml");
    let auto_path = dir.join("skip-probe-auto.yaml");
    let cfg = ProbeConfig {
        enabled: true,
        probe_proxy: Some("ProxyA".to_owned()),
        connect_timeout_seconds: 3,
        low_speed: LowSpeedConfig::default(),
        skip_list: Vec::new(),
        persist_ip_rules: false,
        subdomain_aggregate_threshold: 5,
        auto_skip_ttl_days: 7,
    };
    fs::write(&cfg_path, serde_saphyr::to_string(&cfg).unwrap()).unwrap();
    let probe = Arc::new(ProbeDetector::new_from_paths(&cfg_path, &auto_path));
    let routes = Arc::new(TempProbeRouteTable::new());
    routes.set_probe_group(Some("__vague_probe__".to_owned()));
    let endpoint: SocketAddr = "127.0.0.1:18390".parse().unwrap();
    let ss = SsOutbound::new(SsProxyConfig::with_user_psks(
        endpoint,
        "EREREREREREREREREREREQ==",
        [("__vague_probe__".to_owned(), "AAAAAAAAAAAAAAAAAAAAAA==".to_owned())],
    ))
    .unwrap();
    let ss_holder = Arc::new(ArcSwapOption::from_pointee(ss));
    routes.attach_ss_outbound(Arc::clone(&ss_holder));
    let coord = Arc::new(TempProbeCoordinator::new(probe, routes.clone(), ss_holder));
    (coord, routes)
}

fn trigger_target(coord: &TempProbeCoordinator, target: &ProbeTarget) {
    coord.on_probe_event(
        &ProbeEvent {
            target: target.clone(),
            protocol: ProbeProtocol::Tcp,
            trigger: ProbeTrigger::TcpConnectFailed,
            inbound: InboundKind::Http,
            flow_id: None,
            destination_port: 443,
            source_ip: "127.0.0.1".parse().unwrap(),
            source_port: 50000,
        },
        RoutingMode::Rule,
    );
}

#[tokio::test]
async fn verify_io_rolls_back_on_zero_byte_eof_and_keeps_route_on_disarm() {
    let dir = temp_dir("io_eof_disarm");
    let (coord, routes) = setup_coord(&dir);

    let t1 = ProbeTarget::Domain("eof.test".to_owned());
    trigger_target(&coord, &t1);
    let tok1 = coord.begin_proxy_conn(&t1, None).unwrap();
    let (guard1, _handle1) = ProxyVerifyGuard::new(Arc::clone(&coord), tok1);
    let (client1, server1) = duplex(64);
    let mut io1 = ProxyVerifyIo::with_guard(client1, guard1);
    drop(server1);
    let mut buf = [0_u8; 16];
    assert_eq!(io1.read(&mut buf).await.unwrap(), 0);
    drop(io1);
    assert!(!routes.contains(&t1));

    let t2 = ProbeTarget::Domain("disarm.test".to_owned());
    trigger_target(&coord, &t2);
    let tok2 = coord.begin_proxy_conn(&t2, None).unwrap();
    let (guard2, handle2) = ProxyVerifyGuard::new(Arc::clone(&coord), tok2);
    let (client2, server2) = duplex(64);
    let counter2 = FlowTrafficCounter::new();
    let io2 = ProxyVerifyIo::with_guard_and_counter(client2, guard2, counter2.clone());
    handle2.disarm();
    drop(server2);
    let _raw = io2.into_inner();
    assert!(routes.contains(&t2));
    assert!(!counter2.is_alive());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn verify_io_passes_verification_on_first_downlink_bytes_and_counts_download() {
    let dir = temp_dir("io_pass");
    let (coord, _routes) = setup_coord(&dir);

    let t3 = ProbeTarget::Domain("pass.test".to_owned());
    trigger_target(&coord, &t3);
    let mut verified_rx = coord.subscribe_verified();
    let counter = FlowTrafficCounter::new();
    let tok3 = coord.begin_proxy_conn(&t3, Some(counter.clone())).unwrap();
    let (guard3, _handle3) = ProxyVerifyGuard::new(Arc::clone(&coord), tok3);
    let (client3, mut server3) = duplex(64);
    let mut io3 = ProxyVerifyIo::with_guard_and_counter(client3, guard3, counter.clone());
    io3.add_download(4);
    server3.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
    let mut buf = [0_u8; 16];
    let n = io3.read(&mut buf).await.unwrap();
    assert!(n > 0);
    assert_eq!(counter.download_bytes(), 4 + n as u64);
    assert_eq!(verified_rx.try_recv().unwrap().target, t3);
    drop(io3);
    assert!(!counter.is_alive());

    let _ = fs::remove_dir_all(&dir);
}
