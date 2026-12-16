use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;

use super::*;
use crate::tracker::{ConnectionMeta, ConnectionTracker, InboundType, NetworkType};

fn meta_with(inbound: InboundType, host: &str, outbound: &str, rule_type: &str) -> ConnectionMeta {
    ConnectionMeta {
        inbound_type: inbound,
        network: NetworkType::Tcp,
        host: host.to_owned(),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        destination_port: 443,
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port: 50000,
        process_name: None,
        process_path: None,
        rule_type: rule_type.to_owned(),
        rule_payload: String::new(),
        outbound: outbound.to_owned(),
    }
}

#[test]
fn direct_conn_matcher_checks_inbound_outbound_exclusion_and_host() {
    let domain = ProbeTarget::Domain("example.com".to_owned());
    assert!(is_direct_conn_for_target(
        &meta_with(InboundType::Http, "Example.COM.", "DIRECT", "MATCH"),
        &domain
    ));
    assert!(!is_direct_conn_for_target(
        &meta_with(InboundType::Internal, "example.com", "DIRECT", "MATCH"),
        &domain
    ));
    assert!(!is_direct_conn_for_target(
        &meta_with(InboundType::Tun, "example.com", "ProxyA", "MATCH"),
        &domain
    ));
    assert!(!is_direct_conn_for_target(
        &meta_with(InboundType::Tun, "example.com", "DIRECT", "TUN-EXCLUDE-PROC"),
        &domain
    ));

    let ip = ProbeTarget::Ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
    assert!(is_direct_conn_for_target(
        &meta_with(InboundType::Tun, "[::ffff:93.184.216.34]", "DIRECT", "MATCH"),
        &ip
    ));
    assert!(is_direct_conn_for_target(
        &meta_with(InboundType::Tun, "", "DIRECT", "MATCH"),
        &ip
    ));
    assert!(!is_direct_conn_for_target(
        &meta_with(InboundType::Http, "other.example", "DIRECT", "MATCH"),
        &ip
    ));
}

fn begin_deferred(state: &mut CoordinatorState, target: &ProbeTarget) -> ProxyVerifyToken {
    let (tx, _rx) = oneshot::channel();
    state
        .begin_proxy_conn(target, None, None, None, LowSpeedStartMode::Deferred, tx)
        .unwrap()
        .0
}

#[test]
fn first_byte_concurrent_dedup_and_pass_preserve_route() {
    let mut state = CoordinatorState::default();
    let target = ProbeTarget::Domain("firstbyte.test".to_owned());
    let mode = VerifyMode::FirstByte {
        connect_timeout_seconds: 3,
    };

    let init = state.on_probe_event(target.clone(), mode, None).unwrap();
    assert_eq!(init.routes_to_insert, vec![target.clone()]);
    assert!(state.on_probe_event(target.clone(), mode, None).is_none());

    let tok1 = begin_deferred(&mut state, &target);
    let tok2 = begin_deferred(&mut state, &target);
    assert!(state.on_zero_byte_close(&tok1).routes_to_remove.is_empty());
    assert!(state.contains_target(&target));

    let eff = state.on_first_downlink(&tok2);
    assert_eq!(eff.verified, vec![target.clone()]);
    assert_eq!(eff.cancel_timers.len(), 1);
    assert!(state.contains_target(&target));
}

#[test]
fn first_byte_five_failures_trigger_auto_skip_and_cancels_do_not_count() {
    let mut state = CoordinatorState::default();
    let target = ProbeTarget::Domain("five-strikes.test".to_owned());
    let mode = VerifyMode::FirstByte {
        connect_timeout_seconds: 3,
    };

    for attempt in 1..=AUTO_SKIP_FAILURE_THRESHOLD {
        state.on_probe_event(target.clone(), mode, None).unwrap();
        let tok = begin_deferred(&mut state, &target);
        let eff = if attempt % 2 == 0 {
            state.on_first_byte_timeout(&tok)
        } else {
            state.on_zero_byte_close(&tok)
        };
        assert_eq!(eff.routes_to_remove, vec![target.clone()]);
        assert_eq!(
            eff.auto_skip_targets.len(),
            usize::from(attempt == AUTO_SKIP_FAILURE_THRESHOLD)
        );
    }

    state.on_probe_event(target.clone(), mode, None).unwrap();
    let tok = begin_deferred(&mut state, &target);
    assert!(state.on_external_cancel(&tok).routes_to_remove.is_empty());
    assert_eq!(state.clear_verifying().routes_to_remove, vec![target]);
}

fn begin_tracked_deferred(
    state: &mut CoordinatorState,
    tracker: &ConnectionTracker,
    target: &ProbeTarget,
) -> (crate::tracker::ConnectionGuard, ProxyVerifyToken) {
    let meta = meta_with(InboundType::Http, "speed.test", "__vague_probe__", "TEMP-PROBE");
    let guard = tracker.register(meta, None);
    let (tx, _rx) = oneshot::channel();
    let (tok, _) = state
        .begin_proxy_conn(
            target,
            Some(guard.id()),
            Some(777),
            Some(guard.counter()),
            LowSpeedStartMode::Deferred,
            tx,
        )
        .unwrap();
    (guard, tok)
}

#[tokio::test(start_paused = true)]
async fn low_speed_idle_pool_does_not_block_concurrent_rollback() {
    let tracker = ConnectionTracker::new();
    let mut state = CoordinatorState::default();
    let target = ProbeTarget::Domain("speed.test".to_owned());
    let mode = VerifyMode::LowSpeed {
        connect_timeout_seconds: 3,
        window_seconds: 3,
        proxy_threshold_bps: 100 * 1024,
    };
    state.on_probe_event(target.clone(), mode, Some(777)).unwrap();

    let (g1, tok1) = begin_tracked_deferred(&mut state, &tracker, &target);
    state.begin_transfer(g1.id());
    state.on_first_downlink(&tok1);
    g1.add_download(1024);
    assert!(state.on_tracker_sample(&tracker.sample_once(), Instant::now()).verified.is_empty());
    state.end_transfer(g1.id());

    let (_g2, tok2) = begin_tracked_deferred(&mut state, &tracker, &target);
    let rollback = state.on_zero_byte_close(&tok2);
    assert_eq!(rollback.routes_to_remove, vec![target]);
    assert_eq!(rollback.rollback_events[0].1, Some(777));
    assert_eq!(rollback.rollback_events[0].2, ProbeFailureReason::ZeroByteClose);
    tracker.shutdown();
}

#[tokio::test(start_paused = true)]
async fn low_speed_keepalive_reuse_passes_at_exact_1024_boundary() {
    let tracker = ConnectionTracker::new();
    let mut state = CoordinatorState::default();
    let target = ProbeTarget::Domain("speed.test".to_owned());
    let mode = VerifyMode::LowSpeed {
        connect_timeout_seconds: 3,
        window_seconds: 3,
        proxy_threshold_bps: 100 * 1024,
    };
    state.on_probe_event(target.clone(), mode, Some(888)).unwrap();

    let (g3, tok3) = begin_tracked_deferred(&mut state, &tracker, &target);
    state.begin_transfer(g3.id());
    state.on_first_downlink(&tok3);
    state.end_transfer(g3.id());

    state.begin_transfer(g3.id());
    g3.add_download(1);
    assert!(state.on_tracker_sample(&tracker.sample_once(), Instant::now()).verified.is_empty());

    g3.add_download(100 * 1024 * 3);
    for tick in 1..=3 {
        tokio::time::advance(Duration::from_secs(1)).await;
        let eff = state.on_tracker_sample(&tracker.sample_once(), Instant::now());
        assert_eq!(eff.verified.is_empty(), tick < 3);
        if tick == 3 {
            assert_eq!(eff.verified_flows[0].1, Some(777));
        }
    }
    tracker.shutdown();
}
