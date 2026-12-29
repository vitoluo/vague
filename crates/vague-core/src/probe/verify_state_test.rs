use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;

use super::*;

fn begin_conn(state: &mut CoordinatorState, target: &ProbeTarget) -> ProxyVerifyToken {
    let (tx, _rx) = oneshot::channel();
    state
        .begin_proxy_conn(target, None, None, tx, Instant::now())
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
    let now = Instant::now();

    let init = state.on_probe_event(target.clone(), mode, None, now).unwrap();
    assert_eq!(init.routes_to_insert, vec![target.clone()]);
    assert!(init.wake_sampler);
    assert!(state.on_probe_event(target.clone(), mode, None, now).is_none());

    let tok1 = begin_conn(&mut state, &target);
    let tok2 = begin_conn(&mut state, &target);
    assert!(state.on_zero_byte_close(&tok1).routes_to_remove.is_empty());
    assert!(state.contains_target(&target));

    let eff = state.on_first_downlink(&tok2, now);
    assert_eq!(eff.verified_flows.len(), 1);
    assert_eq!(eff.verified_flows[0].0, target);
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
    let now = Instant::now();

    for attempt in 1..=AUTO_SKIP_FAILURE_THRESHOLD {
        state.on_probe_event(target.clone(), mode, None, now).unwrap();
        let tok = begin_conn(&mut state, &target);
        let eff = if attempt % 2 == 0 {
            state.on_first_byte_timeout(&tok)
        } else {
            state.on_zero_byte_close(&tok)
        };
        assert_eq!(eff.routes_to_remove, vec![target.clone()]);
        assert_eq!(
            eff.auto_skip_events.len(),
            usize::from(attempt == AUTO_SKIP_FAILURE_THRESHOLD)
        );
    }

    state.on_probe_event(target.clone(), mode, None, now).unwrap();
    let tok = begin_conn(&mut state, &target);
    assert!(state.on_external_cancel(&tok).routes_to_remove.is_empty());
    assert_eq!(state.clear_verifying().routes_to_remove, vec![target]);
}

#[tokio::test(start_paused = true)]
async fn low_speed_verify_includes_first_byte_and_early_pass() {
    let mut state = CoordinatorState::default();
    let target = ProbeTarget::Domain("early.test".to_owned());
    let mode = VerifyMode::LowSpeed {
        connect_timeout_seconds: 3,
        window_seconds: 3,
        proxy_threshold_bps: 100 * 1024,
    };
    state
        .on_probe_event(target.clone(), mode, Some(888), Instant::now())
        .unwrap();

    let counter = FlowTrafficCounter::new();
    let (tx, _rx) = oneshot::channel();
    let (tok, _, wake) = state
        .begin_proxy_conn(&target, Some(777), Some(counter.clone()), tx, Instant::now())
        .unwrap();
    assert!(wake);

    // 首包字节计入基线，不丢弃
    counter.add_download(100 * 1024 * 3);
    let downlink_eff = state.on_first_downlink(&tok, Instant::now());
    assert!(downlink_eff.wake_sampler);

    tokio::time::advance(Duration::from_secs(1)).await;
    let eff = state.on_sample(Instant::now());
    assert_eq!(eff.verified_flows, vec![(target, Some(777))]);
}

#[tokio::test(start_paused = true)]
async fn short_conn_passes_when_fast_and_ttl_expires_without_failure_count() {
    let mut state = CoordinatorState::default();
    let mode = VerifyMode::LowSpeed {
        connect_timeout_seconds: 3,
        window_seconds: 5,
        proxy_threshold_bps: 50 * 1024,
    };

    let fast = ProbeTarget::Domain("fast-short.test".to_owned());
    state
        .on_probe_event(fast.clone(), mode, Some(10), Instant::now())
        .unwrap();
    let fast_counter = FlowTrafficCounter::new();
    let (tx1, _rx1) = oneshot::channel();
    let (tok1, _, _) = state
        .begin_proxy_conn(&fast, Some(10), Some(fast_counter.clone()), tx1, Instant::now())
        .unwrap();
    state.on_first_downlink(&tok1, Instant::now());
    tokio::time::advance(Duration::from_secs(1)).await;
    fast_counter.add_download(60 * 1024);
    let close_eff = state.on_data_close(&tok1, Instant::now());
    assert_eq!(close_eff.verified_flows, vec![(fast, Some(10))]);

    let slow_short = ProbeTarget::Domain("slow-short.test".to_owned());
    state
        .on_probe_event(slow_short.clone(), mode, Some(20), Instant::now())
        .unwrap();
    let slow_counter = FlowTrafficCounter::new();
    let (tx2, _rx2) = oneshot::channel();
    let (tok2, _, _) = state
        .begin_proxy_conn(&slow_short, Some(20), Some(slow_counter.clone()), tx2, Instant::now())
        .unwrap();
    state.on_first_downlink(&tok2, Instant::now());
    tokio::time::advance(Duration::from_secs(1)).await;
    slow_counter.add_download(1024);
    let slow_close = state.on_data_close(&tok2, Instant::now());
    assert!(slow_close.verified_flows.is_empty());
    assert!(state.has_verifying_entries());

    tokio::time::advance(VERIFYING_TTL).await;
    let ttl_eff = state.on_sample(Instant::now());
    assert_eq!(ttl_eff.routes_to_remove, vec![slow_short.clone()]);
    assert!(ttl_eff.auto_skip_events.is_empty());
    assert!(!state.has_verifying_entries());
    assert!(!state.failure_counts.contains_key(&slow_short));
}

#[tokio::test(start_paused = true)]
async fn circuit_breaker_opens_after_five_dial_failures_and_resets_cleanly() {
    let mut state = CoordinatorState::default();
    let mode = VerifyMode::FirstByte {
        connect_timeout_seconds: 3,
    };

    for idx in 0..CIRCUIT_BREAKER_THRESHOLD {
        let target = ProbeTarget::Domain(format!("dial-{idx}.test"));
        state
            .on_probe_event(target.clone(), mode, None, Instant::now())
            .unwrap();
        let eff = state.on_dial_failed(&target, None, Instant::now());
        assert_eq!(eff.circuit_opened, idx + 1 == CIRCUIT_BREAKER_THRESHOLD);
    }

    let blocked = ProbeTarget::Domain("blocked.test".to_owned());
    assert!(state.on_probe_event(blocked, mode, None, Instant::now()).is_none());

    tokio::time::advance(CIRCUIT_BREAKER_COOLDOWN).await;
    let after = ProbeTarget::Domain("after.test".to_owned());
    assert!(
        state
            .on_probe_event(after.clone(), mode, None, Instant::now())
            .is_some()
    );
    let single_fail = state.on_dial_failed(&after, None, Instant::now());
    assert!(!single_fail.circuit_opened);
}
