use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use tokio::time::Instant;

use super::*;
use crate::probe::config::LowSpeedConfig;
use crate::tracker::{ConnectionMeta, ConnectionTracker, NetworkType};

fn enabled_probe_config(window_seconds: u32, direct_kbps: u32) -> ProbeConfig {
    ProbeConfig {
        enabled: true,
        probe_proxy: Some("ProxyA".to_owned()),
        connect_timeout_seconds: 3,
        low_speed: LowSpeedConfig {
            enabled: true,
            window_seconds,
            direct_kb_per_second: direct_kbps,
            proxy_kb_per_second: direct_kbps + 100,
        },
        skip_list: Vec::new(),
    }
}

fn sample_registration(target: &str, protocol: ProbeProtocol) -> LowSpeedRegistration {
    LowSpeedRegistration {
        target: ProbeTarget::Domain(target.to_owned()),
        protocol,
        inbound: InboundType::Http,
        flow_id: None,
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port: 12345,
        destination_port: 443,
    }
}

fn sample_meta() -> ConnectionMeta {
    ConnectionMeta {
        inbound_type: InboundType::Http,
        network: NetworkType::Tcp,
        host: "slow.example".to_owned(),
        destination_ip: None,
        destination_port: 443,
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port: 12345,
        process_name: None,
        process_path: None,
        rule_type: "MATCH".to_owned(),
        rule_payload: String::new(),
        outbound: "DIRECT".to_owned(),
    }
}

async fn assert_no_events_for_secs(
    tracker: &ConnectionTracker,
    monitor: &mut LowSpeedMonitor,
    cfg: &ProbeConfig,
    secs: u64,
) {
    for _ in 0..secs {
        tokio::time::advance(Duration::from_secs(1)).await;
        let snap = tracker.sample_once();
        assert!(
            monitor
                .on_sample(&snap, Instant::now(), RoutingMode::Rule, cfg)
                .is_empty()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn deferred_and_baseline_isolate_pre_transfer_bytes_and_phase_jitter() {
    let tracker = ConnectionTracker::new();
    let guard = tracker.register(sample_meta(), None);
    let mut monitor = LowSpeedMonitor::default();
    let cfg = enabled_probe_config(3, 50);

    guard.add_download(4096);
    monitor.register(
        guard.id(),
        sample_registration("slow.example", ProbeProtocol::Tcp),
        guard.counter(),
        &cfg,
        LowSpeedStartMode::Deferred,
    );
    assert!(
        monitor
            .on_sample(&tracker.sample_once(), Instant::now(), RoutingMode::Rule, &cfg)
            .is_empty()
    );

    monitor.begin_transfer(guard.id());
    assert_no_events_for_secs(&tracker, &mut monitor, &cfg, 2).await;

    guard.add_download(1024);
    tokio::time::advance(Duration::from_millis(250)).await;
    assert!(
        monitor
            .on_sample(&tracker.sample_once(), Instant::now(), RoutingMode::Rule, &cfg)
            .is_empty()
    );

    guard.add_download(3072);
    assert_no_events_for_secs(&tracker, &mut monitor, &cfg, 2).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    let events = monitor.on_sample(&tracker.sample_once(), Instant::now(), RoutingMode::Rule, &cfg);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].connection_id, Some(guard.id()));
    assert!(matches!(
        events[0].trigger,
        ProbeTrigger::LowSpeed {
            avg_bytes_per_second: 1024,
            threshold_bytes_per_second,
            window_seconds: 3,
        } if threshold_bytes_per_second == 50 * 1024
    ));
    tracker.shutdown();
}

#[tokio::test(start_paused = true)]
async fn immediate_baseline_and_exact_1024_boundary_finish_cleanly() {
    let tracker = ConnectionTracker::new();
    let guard = tracker.register(sample_meta(), None);
    let mut monitor = LowSpeedMonitor::default();
    let cfg = enabled_probe_config(3, 10);

    guard.add_download(10_000);
    monitor.register(
        guard.id(),
        sample_registration("quic.example", ProbeProtocol::Quic),
        guard.counter(),
        &cfg,
        LowSpeedStartMode::Immediate {
            baseline_bytes: guard.counter().current_download(),
        },
    );

    guard.add_download(1);
    assert_no_events_for_secs(&tracker, &mut monitor, &cfg, 1).await;

    guard.add_download(10 * 1024 * 3);
    assert_no_events_for_secs(&tracker, &mut monitor, &cfg, 6).await;
    tracker.shutdown();
}

#[tokio::test(start_paused = true)]
async fn end_transfer_resets_window_and_closed_or_disabled_clears_entries() {
    let tracker = ConnectionTracker::new();
    let guard = tracker.register(sample_meta(), None);
    let mut monitor = LowSpeedMonitor::default();
    let cfg = enabled_probe_config(3, 50);

    monitor.register(guard.id(), sample_registration("keepalive.example", ProbeProtocol::Tcp), guard.counter(), &cfg, LowSpeedStartMode::Deferred);
    monitor.begin_transfer(guard.id());
    guard.add_download(512);
    assert!(monitor.on_sample(&tracker.sample_once(), Instant::now(), RoutingMode::Rule, &cfg).is_empty());

    monitor.end_transfer(guard.id());
    assert_no_events_for_secs(&tracker, &mut monitor, &cfg, 4).await;

    let conn_id = guard.id();
    drop(guard);
    let snap = tracker.sample_once();
    assert!(snap.closed_connections.iter().any(|c| c.id == conn_id));
    assert!(monitor.on_sample(&snap, Instant::now(), RoutingMode::Rule, &cfg).is_empty());
    assert_eq!(monitor.len(), 0);

    let guard2 = tracker.register(sample_meta(), None);
    monitor.register(guard2.id(), sample_registration("mode.example", ProbeProtocol::Tcp), guard2.counter(), &cfg, LowSpeedStartMode::Immediate { baseline_bytes: 0 });
    assert_eq!(monitor.len(), 1);
    assert!(monitor.on_sample(&tracker.sample_once(), Instant::now(), RoutingMode::Direct, &cfg).is_empty());
    assert_eq!(monitor.len(), 0);
    tracker.shutdown();
}
