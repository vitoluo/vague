use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use tokio::time::Instant;

use super::*;
use crate::SsProxyConfig;
use crate::probe::config::{LowSpeedConfig, ProbeConfig};
use crate::probe::detector::{ProbeEvent, ProbeProtocol, ProbeTrigger};
use crate::routing::{InboundKind, RoutingMode};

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

fn setup_coordinator(
    dir: &Path,
) -> (
    Arc<TempProbeCoordinator>,
    Arc<ProbeDetector>,
    Arc<TempProbeRouteTable>,
    Arc<AtomicUsize>,
) {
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
            proxy_speed_ratio: 3.0,
            min_proxy_kb_per_second: 50,
        },
        skip_list: Vec::new(),
        persist_ip_rules: false,
        subdomain_aggregate_threshold: 5,
        auto_skip_ttl_days: 7,
    };
    fs::write(&cfg_path, serde_saphyr::to_string(&cfg).unwrap()).unwrap();
    let probe = Arc::new(ProbeDetector::new_from_paths(&cfg_path, &auto_path));
    let temp_routes = Arc::new(TempProbeRouteTable::new());
    temp_routes.set_probe_group(Some("__vague_probe__".to_owned()));
    let closed_hits = Arc::new(AtomicUsize::new(0));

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
        ss_holder,
    ));
    let hits_clone = Arc::clone(&closed_hits);
    coordinator.set_close_direct_hook(Arc::new(move |_target| {
        hits_clone.fetch_add(1, Ordering::Relaxed);
        1
    }));
    (coordinator, probe, temp_routes, closed_hits)
}

fn sample_event(target: ProbeTarget, trigger: ProbeTrigger) -> ProbeEvent {
    ProbeEvent {
        target,
        protocol: ProbeProtocol::Tcp,
        trigger,
        inbound: InboundKind::Http,
        flow_id: None,
        destination_port: 443,
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port: 50000,
    }
}

#[test]
fn sync_unit_test_without_tokio_runtime_does_not_panic() {
    let dir = temp_dir("sync");
    let (coord, probe, routes, closed_hits) = setup_coordinator(&dir);
    let target = ProbeTarget::Domain("sync.test".to_owned());

    coord.on_probe_event(
        &sample_event(target.clone(), ProbeTrigger::TcpConnectFailed),
        RoutingMode::Rule,
    );
    assert!(routes.contains(&target));
    assert_eq!(closed_hits.load(Ordering::Relaxed), 1);

    for _ in 0..5 {
        coord.on_probe_event(
            &sample_event(target.clone(), ProbeTrigger::TcpConnectFailed),
            RoutingMode::Rule,
        );
        let tok = coord.begin_proxy_conn(&target, None).unwrap();
        coord.on_zero_byte_close(&tok);
    }
    assert!(probe.is_skipped(&target));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(start_paused = true)]
async fn async_first_byte_timeout_rolls_back_route() {
    let dir = temp_dir("async_timeout");
    let (coord, _probe, routes, _closed_hits) = setup_coordinator(&dir);
    let target = ProbeTarget::Domain("timeout.test".to_owned());

    coord.on_probe_event(
        &sample_event(target.clone(), ProbeTrigger::TcpConnectTimeout),
        RoutingMode::Rule,
    );
    let _tok = coord.begin_proxy_conn(&target, None).unwrap();
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert!(!routes.contains(&target));

    let _ = Instant::now();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(start_paused = true)]
async fn config_reload_disabling_low_speed_keeps_verified_first_byte_route() {
    let dir = temp_dir("async_reload");
    let (coord, probe, routes, _closed_hits) = setup_coordinator(&dir);
    let mut verified_rx = coord.subscribe_verified();

    let ok_target = ProbeTarget::Domain("ok.test".to_owned());
    coord.on_probe_event(
        &sample_event(ok_target.clone(), ProbeTrigger::TcpConnectFailed),
        RoutingMode::Rule,
    );
    let ok_tok = coord.begin_proxy_conn(&ok_target, None).unwrap();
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

    let _ = fs::remove_dir_all(&dir);
}
