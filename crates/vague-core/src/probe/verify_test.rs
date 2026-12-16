use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use tokio::time::Instant;

use super::*;
use crate::SsProxyConfig;
use crate::probe::config::{LowSpeedConfig, ProbeConfig};
use crate::probe::detector::{ProbeEvent, ProbeProtocol, ProbeTrigger};
use crate::routing::RoutingMode;
use crate::tracker::{ConnectionMeta, ConnectionTracker, InboundType, NetworkType};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vague_core_verify_{tag}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn setup_coordinator(dir: &Path) -> (Arc<TempProbeCoordinator>, Arc<ProbeDetector>, Arc<TempProbeRouteTable>, Arc<ConnectionTracker>) {
    let cfg_path = dir.join("probe-config.yaml");
    let auto_path = dir.join("skip-probe-auto.yaml");
    let cfg = ProbeConfig {
        enabled: true,
        probe_proxy: Some("ProxyA".to_owned()),
        connect_timeout_seconds: 2,
        low_speed: LowSpeedConfig {
            enabled: true,
            window_seconds: 3,
            direct_kb_per_second: 50,
            proxy_kb_per_second: 500,
        },
        skip_list: Vec::new(),
    };
    fs::write(&cfg_path, serde_saphyr::to_string(&cfg).unwrap()).unwrap();
    let probe = Arc::new(ProbeDetector::new_from_paths(&cfg_path, &auto_path));
    let temp_routes = Arc::new(TempProbeRouteTable::new());
    temp_routes.set_probe_group(Some("__vague_probe__".to_owned()));
    let tracker = Arc::new(ConnectionTracker::new());

    let endpoint: SocketAddr = "127.0.0.1:18389".parse().unwrap();
    let ss = SsOutbound::new(SsProxyConfig::with_user_psks(
        endpoint,
        "EREREREREREREREREREREQ==",
        [("__vague_probe__".to_owned(), "AAAAAAAAAAAAAAAAAAAAAA==".to_owned())],
    ))
    .unwrap();
    let ss_holder = Arc::new(ArcSwapOption::from_pointee(ss));
    temp_routes.attach_ss_outbound(Arc::clone(&ss_holder));

    let coordinator = Arc::new(TempProbeCoordinator::new(
        probe.clone(),
        temp_routes.clone(),
        tracker.clone(),
        ss_holder,
    ));
    (coordinator, probe, temp_routes, tracker)
}

fn sample_event(target: ProbeTarget, trigger: ProbeTrigger) -> ProbeEvent {
    ProbeEvent {
        target,
        protocol: ProbeProtocol::Tcp,
        trigger,
        inbound: InboundType::Http,
        connection_id: None,
        flow_id: None,
        destination_port: 443,
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port: 50000,
    }
}

#[test]
fn sync_unit_test_without_tokio_runtime_does_not_panic() {
    let dir = temp_dir("sync");
    let (coord, probe, routes, tracker) = setup_coordinator(&dir);
    let target = ProbeTarget::Domain("sync.test".to_owned());

    // 注册一条合格直连连接与一条不匹配的代理连接。
    let direct_guard = tracker.register(
        ConnectionMeta {
            inbound_type: InboundType::Http,
            network: NetworkType::Tcp,
            host: "sync.test".to_owned(),
            destination_ip: None,
            destination_port: 443,
            source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            source_port: 1001,
            process_name: None,
            process_path: None,
            rule_type: "MATCH".to_owned(),
            rule_payload: String::new(),
            outbound: "DIRECT".to_owned(),
        },
        None,
    );
    let mut direct_cancel = direct_guard.cancel_signal();

    coord.on_probe_event(
        &sample_event(target.clone(), ProbeTrigger::TcpConnectFailed),
        RoutingMode::Rule,
    );
    assert!(routes.contains(&target));
    assert!(*direct_cancel.borrow_and_update());

    // 无运行时下 begin_proxy_conn 与 5 次失败持久化均不 panic。
    for _ in 0..5 {
        coord.on_probe_event(
            &sample_event(target.clone(), ProbeTrigger::TcpConnectFailed),
            RoutingMode::Rule,
        );
        let tok = coord
            .begin_proxy_conn(&target, None, None, LowSpeedStartMode::Deferred)
            .unwrap();
        coord.on_zero_byte_close(&tok);
    }
    assert!(probe.is_skipped(&target));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(start_paused = true)]
async fn async_first_byte_timeout_rolls_back_route() {
    let dir = temp_dir("async_timeout");
    let (coord, _probe, routes, tracker) = setup_coordinator(&dir);
    let target = ProbeTarget::Domain("timeout.test".to_owned());

    coord.on_probe_event(
        &sample_event(target.clone(), ProbeTrigger::TcpConnectTimeout),
        RoutingMode::Rule,
    );
    let _tok = coord
        .begin_proxy_conn(&target, None, None, LowSpeedStartMode::Deferred)
        .unwrap();
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(!routes.contains(&target));

    let _ = Instant::now();
    tracker.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(start_paused = true)]
async fn config_reload_disabling_low_speed_keeps_verified_first_byte_route() {
    let dir = temp_dir("async_reload");
    let (coord, probe, routes, tracker) = setup_coordinator(&dir);
    let mut verified_rx = coord.subscribe_verified();

    let ok_target = ProbeTarget::Domain("ok.test".to_owned());
    coord.on_probe_event(
        &sample_event(ok_target.clone(), ProbeTrigger::TcpConnectFailed),
        RoutingMode::Rule,
    );
    let ok_tok = coord
        .begin_proxy_conn(&ok_target, None, None, LowSpeedStartMode::Deferred)
        .unwrap();
    coord.on_first_downlink(&ok_tok);
    assert_eq!(verified_rx.try_recv().unwrap().target, ok_target);

    let slow_target = ProbeTarget::Domain("slow.test".to_owned());
    coord.on_probe_event(
        &sample_event(
            slow_target.clone(),
            ProbeTrigger::LowSpeed {
                avg_bytes_per_second: 100,
                threshold_bytes_per_second: 50 * 1024,
                window_seconds: 3,
            },
        ),
        RoutingMode::Rule,
    );
    assert!(routes.contains(&slow_target));

    let cfg_path = dir.join("probe-config.yaml");
    let mut next_cfg = (*probe.config()).clone();
    next_cfg.low_speed.enabled = false;
    fs::write(&cfg_path, serde_saphyr::to_string(&next_cfg).unwrap()).unwrap();
    let outcome = probe.reload_from_path(&cfg_path).unwrap();
    coord.on_probe_config_reloaded(outcome, &probe.config());
    assert!(!routes.contains(&slow_target));
    assert!(routes.contains(&ok_target));

    tracker.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
