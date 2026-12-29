use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::time::Instant;

use super::*;
use crate::probe::config::LowSpeedConfig;
use crate::routing::TrackPolicy;

fn enabled_cfg(window_seconds: u32, direct_kbps: u32) -> ProbeConfig {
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

fn direct_decision(source: MatchSource, action: RouteAction) -> RouteDecision {
    RouteDecision {
        action,
        source,
        rule_type: "TEST".to_owned(),
        rule_payload: String::new(),
        outbound: "DIRECT".to_owned(),
        resolved_ips: Vec::new(),
        track_policy: TrackPolicy::Tracked,
    }
}

fn temp_probe_path(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vague_core_detector_{tag}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir.join("probe-config.yaml")
}

fn register_tun_low_speed(
    detector: &ProbeDetector,
    host: &str,
    port: u16,
    process_name: Option<&str>,
) -> FlowTrafficCounter {
    let counter = FlowTrafficCounter::new();
    detector.register_low_speed(
        LowSpeedRegistration {
            target: ProbeTarget::Domain(host.to_owned()),
            protocol: ProbeProtocol::Tcp,
            inbound: InboundKind::Tun,
            flow_id: None,
            source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            source_port: port,
            destination_port: 443,
            dst_ip: None,
            process_name: process_name.map(str::to_owned),
            process_path: None,
        },
        counter.clone(),
    );
    counter
}

async fn advance_samples(detector: &ProbeDetector, secs: u64) {
    for _ in 0..secs {
        tokio::time::advance(Duration::from_secs(1)).await;
        detector.sample_once(Instant::now());
    }
}

#[test]
fn eligibility_truth_table_enforces_mode_inbound_action_and_source() {
    let detector = ProbeDetector::new_with_config(enabled_cfg(5, 50));
    for inbound in [InboundKind::Http, InboundKind::Tun] {
        for source in [MatchSource::Rule, MatchSource::Fallback] {
            let decision = direct_decision(source, RouteAction::Direct);
            assert!(detector.is_eligible(RoutingMode::Rule, inbound, &decision));
            assert!(!detector.is_eligible(RoutingMode::Direct, inbound, &decision));
            assert!(!detector.is_eligible(RoutingMode::Global, inbound, &decision));
        }
        for excluded in [
            MatchSource::Mode,
            MatchSource::TunProcessExclusion,
            MatchSource::TunAddressExclusion,
            MatchSource::QuicBlock,
        ] {
            let decision = direct_decision(excluded, RouteAction::Direct);
            assert!(!detector.is_eligible(RoutingMode::Rule, inbound, &decision));
        }
        for non_direct in [
            RouteAction::Proxy("ProxyA".to_owned()),
            RouteAction::Reject,
            RouteAction::RejectDrop,
        ] {
            let decision = direct_decision(MatchSource::Rule, non_direct);
            assert!(!detector.is_eligible(RoutingMode::Rule, inbound, &decision));
        }
    }
    let internal = direct_decision(MatchSource::Rule, RouteAction::Direct);
    assert!(!detector.is_eligible(RoutingMode::Rule, InboundKind::Internal, &internal));
    let disabled = ProbeDetector::new_with_config(ProbeConfig::default());
    assert!(!disabled.is_eligible(RoutingMode::Rule, InboundKind::Tun, &internal));
}

#[test]
fn extracts_and_normalizes_probe_target_and_broadcasts_events() {
    assert_eq!(
        extract_probe_target(&OutboundTarget::Domain {
            host: "  Example.COM. ".to_owned(),
            port: 443,
        }),
        Some(ProbeTarget::Domain("example.com".to_owned()))
    );
    assert_eq!(
        extract_probe_target(&OutboundTarget::Domain {
            host: " . ".to_owned(),
            port: 443,
        }),
        None
    );
    let mapped_v6: IpAddr = "::ffff:192.0.2.10".parse().unwrap();
    assert_eq!(
        extract_probe_target(&OutboundTarget::Ip(SocketAddr::new(mapped_v6, 443))),
        Some(ProbeTarget::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))))
    );

    let detector = ProbeDetector::new_with_config(enabled_cfg(5, 50));
    let mut rx = detector.subscribe();
    let event = ProbeEvent {
        target: ProbeTarget::Domain("example.com".to_owned()),
        protocol: ProbeProtocol::Tcp,
        trigger: ProbeTrigger::TcpConnectFailed,
        inbound: InboundKind::Http,
        flow_id: None,
        destination_port: 443,
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port: 50000,
    };
    detector.emit_event(event.clone());
    assert_eq!(rx.try_recv().unwrap(), event);
}

#[tokio::test(start_paused = true)]
async fn reload_preserves_existing_snapshot_and_rejects_invalid_yaml() {
    let path = temp_probe_path("reload_keep");
    let initial = enabled_cfg(3, 100);
    fs::write(&path, serde_saphyr::to_string(&initial).unwrap()).unwrap();
    let detector = ProbeDetector::new_from_path(&path);
    detector.set_mode_getter(Arc::new(|| RoutingMode::Rule));
    let mut rx = detector.subscribe();

    let counter = register_tun_low_speed(&detector, "a.test", 10001, None);

    fs::write(&path, "enabled: true\nprobe_proxy: \"\"\n").unwrap();
    assert!(detector.reload_from_path(&path).is_err());
    assert!(detector.config().enabled);

    let reloaded = enabled_cfg(6, 10);
    fs::write(&path, serde_saphyr::to_string(&reloaded).unwrap()).unwrap();
    detector.reload_from_path(&path).unwrap();

    counter.add_download(1);
    detector.sample_once(Instant::now());
    for _ in 0..3 {
        counter.add_download(16 * 1024);
        tokio::time::advance(Duration::from_secs(1)).await;
        detector.sample_once(Instant::now());
    }

    let event = rx.try_recv().unwrap();
    assert!(matches!(
        event.trigger,
        ProbeTrigger::LowSpeed {
            threshold_bytes_per_second,
            window_seconds: 3,
            ..
        } if threshold_bytes_per_second == 100 * 1024
    ));
    detector.shutdown_sampler();
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[tokio::test(start_paused = true)]
async fn sample_once_rechecks_live_mode_after_unlock() {
    let detector = ProbeDetector::new_with_config(enabled_cfg(3, 100));
    detector.set_mode_getter(Arc::new(|| RoutingMode::Rule));
    let mut rx = detector.subscribe();
    let counter = register_tun_low_speed(&detector, "b.test", 10002, None);

    counter.add_download(1);
    detector.sample_once(Instant::now());
    advance_samples(&detector, 2).await;

    let calls = std::sync::atomic::AtomicU8::new(0);
    detector.set_mode_getter(Arc::new(move || {
        if calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
            RoutingMode::Rule
        } else {
            RoutingMode::Direct
        }
    }));
    tokio::time::advance(Duration::from_secs(1)).await;
    detector.sample_once(Instant::now());
    assert!(rx.try_recv().is_err());
    detector.shutdown_sampler();
}

#[tokio::test(start_paused = true)]
async fn reload_updates_skip_matcher_and_suppresses_in_flight_skipped_events() {
    let dir = temp_probe_path("skip_reload").parent().unwrap().to_path_buf();
    let cfg_path = dir.join("probe-config.yaml");
    let auto_path = dir.join("skip-probe-auto.yaml");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    fs::write(
        &auto_path,
        format!("targets:\n  - target: auto.example\n    skipped_at: {now}\n"),
    )
    .unwrap();
    fs::write(&cfg_path, serde_saphyr::to_string(&enabled_cfg(3, 100)).unwrap()).unwrap();

    let detector = ProbeDetector::new_from_paths(&cfg_path, &auto_path);
    detector.set_mode_getter(Arc::new(|| RoutingMode::Rule));
    assert!(detector.is_skipped(&ProbeTarget::Domain("auto.example".to_owned())));
    assert!(!detector.is_skipped(&ProbeTarget::Domain("manual.example".to_owned())));

    let mut rx = detector.subscribe();
    let counter = register_tun_low_speed(&detector, "sub.manual.example", 10003, None);
    let proc_counter = register_tun_low_speed(&detector, "proc.example", 10004, Some("curl.exe"));

    let mut updated = enabled_cfg(3, 100);
    updated.probe_proxy = Some("ProxyB".to_owned());
    updated.low_speed.enabled = false;
    updated.auto_skip_ttl_days = 1;
    updated.skip_list = vec![
        "DOMAIN-SUFFIX,manual.example".to_owned(),
        "PROCESS-NAME,curl.exe".to_owned(),
    ];
    fs::write(&cfg_path, serde_saphyr::to_string(&updated).unwrap()).unwrap();
    let outcome = detector.reload_from_path(&cfg_path).unwrap();
    assert_eq!(
        outcome,
        ProbeReloadOutcome {
            probe_proxy_changed: true,
            low_speed_disabled: true,
        }
    );
    assert!(detector.is_skipped(&ProbeTarget::Domain("sub.manual.example".to_owned())));

    // 注入一条 3 天前的自动跳过条目并验证热重载调小 auto_skip_ttl_days 即刻清理并写盘
    let old_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(3 * 86_400);
    let ttl_auto_path = dir.join("ttl-auto.yaml");
    fs::write(
        &ttl_auto_path,
        format!("targets:\n  - target: old.example\n    skipped_at: {old_ts}\n"),
    )
    .unwrap();
    let ttl_detector = ProbeDetector::new_from_paths(&cfg_path, &ttl_auto_path);
    assert!(!ttl_detector.is_skipped(&ProbeTarget::Domain("old.example".to_owned())));

    updated.low_speed.enabled = true;
    fs::write(&cfg_path, serde_saphyr::to_string(&updated).unwrap()).unwrap();
    detector.reload_from_path(&cfg_path).unwrap();

    counter.add_download(1);
    proc_counter.add_download(1);
    detector.sample_once(Instant::now());
    advance_samples(&detector, 4).await;
    assert!(rx.try_recv().is_err());

    detector.shutdown_sampler();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(start_paused = true)]
async fn on_demand_sampler_advances_sample_hook_without_direct_low_speed_entries() {
    let detector = ProbeDetector::new_with_config(enabled_cfg(3, 100));
    let ticks = Arc::new(AtomicU64::new(0));
    let ticks_clone = Arc::clone(&ticks);
    detector.set_sample_hook(Arc::new(move |_sample_at| {
        ticks_clone.fetch_add(1, Ordering::Relaxed) < 2
    }));

    detector.ensure_sampler_running();
    for _ in 0..4 {
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
    }
    assert_eq!(ticks.load(Ordering::Relaxed), 3);
    detector.shutdown_sampler();
}
