use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use tokio::time::Instant;

use super::*;
use crate::probe::config::LowSpeedConfig;

fn enabled_probe_config(window_seconds: u32, direct_kbps: u32) -> ProbeConfig {
    ProbeConfig {
        enabled: true,
        probe_proxy: Some("ProxyA".to_owned()),
        connect_timeout_seconds: 3,
        low_speed: LowSpeedConfig {
            enabled: true,
            window_seconds,
            direct_kb_per_second: direct_kbps,
            proxy_speed_ratio: 3.0,
            min_proxy_kb_per_second: 50.max(direct_kbps),
        },
        skip_list: Vec::new(),
        persist_ip_rules: false,
        subdomain_aggregate_threshold: 5,
        auto_skip_ttl_days: 7,
    }
}

fn sample_registration(target: &str, protocol: ProbeProtocol) -> LowSpeedRegistration {
    LowSpeedRegistration {
        target: ProbeTarget::Domain(target.to_owned()),
        protocol,
        inbound: InboundKind::Http,
        flow_id: None,
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port: 12345,
        destination_port: 443,
        dst_ip: None,
        process_name: None,
        process_path: None,
    }
}

async fn assert_no_events_for_secs(
    monitor: &mut LowSpeedMonitor,
    cfg: &ProbeConfig,
    secs: u64,
) {
    for _ in 0..secs {
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(
            monitor
                .on_sample(Instant::now(), RoutingMode::Rule, cfg)
                .is_empty()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn baseline_isolates_pre_register_bytes_and_phase_jitter() {
    let counter = FlowTrafficCounter::new();
    let mut monitor = LowSpeedMonitor::default();
    let cfg = enabled_probe_config(3, 50);

    counter.add_download(4096);
    monitor.register(
        sample_registration("slow.example", ProbeProtocol::Tcp),
        counter.clone(),
        &cfg,
    );
    assert_no_events_for_secs(&mut monitor, &cfg, 2).await;

    counter.add_download(1024);
    tokio::time::advance(Duration::from_millis(250)).await;
    assert!(
        monitor
            .on_sample(Instant::now(), RoutingMode::Rule, &cfg)
            .is_empty()
    );

    for _ in 0..2 {
        counter.add_download(1024);
        assert_no_events_for_secs(&mut monitor, &cfg, 1).await;
    }
    counter.add_download(1024);
    tokio::time::advance(Duration::from_secs(1)).await;
    let events = monitor.on_sample(Instant::now(), RoutingMode::Rule, &cfg);
    assert_eq!(events.len(), 1);
    assert!(matches!(
        events[0].event.trigger,
        ProbeTrigger::LowSpeed {
            avg_bytes_per_second: 1024,
            threshold_bytes_per_second,
            window_seconds: 3,
        } if threshold_bytes_per_second == 50 * 1024
    ));
    assert_eq!(monitor.len(), 0);
}

#[tokio::test(start_paused = true)]
async fn immediate_baseline_and_exact_1024_boundary_finish_cleanly() {
    let counter = FlowTrafficCounter::new();
    let mut monitor = LowSpeedMonitor::default();
    let cfg = enabled_probe_config(3, 10);

    counter.add_download(10_000);
    monitor.register(
        sample_registration("quic.example", ProbeProtocol::Quic),
        counter.clone(),
        &cfg,
    );

    counter.add_download(1);
    assert_no_events_for_secs(&mut monitor, &cfg, 1).await;

    for _ in 0..3 {
        counter.add_download(10 * 1024);
        assert_no_events_for_secs(&mut monitor, &cfg, 1).await;
    }
    assert_no_events_for_secs(&mut monitor, &cfg, 3).await;
    assert_eq!(monitor.len(), 0);
}

#[tokio::test(start_paused = true)]
async fn keep_alive_idle_after_burst_does_not_trigger_low_speed() {
    let counter = FlowTrafficCounter::new();
    let mut monitor = LowSpeedMonitor::default();
    let cfg = enabled_probe_config(5, 50);

    monitor.register(
        sample_registration("idle.example", ProbeProtocol::Tcp),
        counter.clone(),
        &cfg,
    );
    counter.add_download(300 * 1024);
    assert_no_events_for_secs(&mut monitor, &cfg, 10).await;
    assert_eq!(monitor.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn sustained_low_speed_tolerates_single_zero_tick_but_resets_on_two() {
    let counter = FlowTrafficCounter::new();
    let mut monitor = LowSpeedMonitor::default();
    let cfg = enabled_probe_config(4, 50);

    monitor.register(
        sample_registration("jitter.example", ProbeProtocol::Tcp),
        counter.clone(),
        &cfg,
    );
    counter.add_download(100);
    assert_no_events_for_secs(&mut monitor, &cfg, 1).await;

    // 单个零增量 tick 后恢复持续低速，仍应触发
    counter.add_download(1024);
    assert_no_events_for_secs(&mut monitor, &cfg, 1).await;
    assert_no_events_for_secs(&mut monitor, &cfg, 1).await; // zero tick
    counter.add_download(1024);
    assert_no_events_for_secs(&mut monitor, &cfg, 1).await;
    counter.add_download(1024);
    tokio::time::advance(Duration::from_secs(1)).await;
    let events = monitor.on_sample(Instant::now(), RoutingMode::Rule, &cfg);
    assert_eq!(events.len(), 1);

    // 连续两个零增量 tick 应重置窗口，不触发
    let counter2 = FlowTrafficCounter::new();
    monitor.register(
        sample_registration("two-zero.example", ProbeProtocol::Tcp),
        counter2.clone(),
        &cfg,
    );
    counter2.add_download(100);
    assert_no_events_for_secs(&mut monitor, &cfg, 1).await;
    counter2.add_download(1024);
    assert_no_events_for_secs(&mut monitor, &cfg, 1).await;
    assert_no_events_for_secs(&mut monitor, &cfg, 2).await;
    assert_eq!(monitor.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn closed_counter_or_non_rule_mode_clears_entries() {
    let counter = FlowTrafficCounter::new();
    let mut monitor = LowSpeedMonitor::default();
    let cfg = enabled_probe_config(3, 50);

    monitor.register(
        sample_registration("closed.example", ProbeProtocol::Tcp),
        counter.clone(),
        &cfg,
    );
    assert_eq!(monitor.len(), 1);
    counter.mark_closed();
    assert!(monitor.on_sample(Instant::now(), RoutingMode::Rule, &cfg).is_empty());
    assert_eq!(monitor.len(), 0);

    let counter2 = FlowTrafficCounter::new();
    monitor.register(
        sample_registration("mode.example", ProbeProtocol::Tcp),
        counter2,
        &cfg,
    );
    assert_eq!(monitor.len(), 1);
    assert!(monitor.on_sample(Instant::now(), RoutingMode::Direct, &cfg).is_empty());
    assert_eq!(monitor.len(), 0);
}
