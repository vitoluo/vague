use super::*;

fn samples(values: &[f32]) -> VecDeque<f32> {
    values.iter().copied().collect()
}

fn assert_finite_path(path: &str) {
    for value in path
        .split_whitespace()
        .filter_map(|token| token.parse::<f32>().ok())
    {
        assert!(value.is_finite());
        assert!((0.0..=CHART_W.max(CHART_H)).contains(&value));
    }
}

fn assert_safe_polyline(values: &[f32]) {
    let values = samples(values);
    let (area, line) = build_paths(&values, 10.0);
    assert_eq!(line.matches('L').count(), values.len().saturating_sub(1));
    assert!(!line.contains('C'));
    assert!(!area.contains('C'));
    assert!(area.ends_with(" Z"));
    assert_finite_path(&area);
    assert_finite_path(&line);
}

#[test]
fn initial_samples_have_fixed_zero_length() {
    let samples = zero_samples();
    assert_eq!(samples.len(), MAX_POINTS);
    assert!(samples.iter().all(|value| *value == 0.0));
    let (_, line) = build_paths(&samples, 1.0);
    assert_eq!(line.matches('L').count(), MAX_POINTS - 1);
}

#[test]
fn sample_update_keeps_fixed_length() {
    let mut samples = zero_samples();
    push_sample(&mut samples, 42.0);
    assert_eq!(samples.len(), MAX_POINTS);
    assert_eq!(samples.back(), Some(&42.0));
    assert_eq!(samples.front(), Some(&0.0));
}

#[test]
fn polyline_handles_zero_step_peak_and_platform() {
    assert_safe_polyline(&vec![0.0; MAX_POINTS]);

    let mut step = vec![0.0; MAX_POINTS];
    step[MAX_POINTS / 2] = 10.0;
    assert_safe_polyline(&step);

    let mut peak = vec![2.0; MAX_POINTS];
    peak[MAX_POINTS / 2] = 10.0;
    assert_safe_polyline(&peak);

    assert_safe_polyline(&[0.0, 5.0, 5.0, 2.0, 2.0]);
}

#[test]
fn non_finite_samples_do_not_reach_path() {
    assert_safe_polyline(&[f32::NAN, f32::INFINITY, -f32::INFINITY, -1.0]);
    assert_safe_polyline(&[f32::MAX, 0.0, f32::MIN_POSITIVE]);
}

#[test]
fn formats_traffic_summary_and_resets_samples_on_session_change() {
    let mut up = zero_samples();
    let mut down = zero_samples();
    push_sample(&mut up, 1024.0);
    push_sample(&mut down, 2048.0);
    let mut last_snapshot = (1024, 2048, 1024 * 1024, 2 * 1024 * 1024);

    let (_, _, _, _, up_rate, down_rate, up_total, down_total) =
        format_speed_snapshot(&up, &down, last_snapshot);
    assert_eq!(up_rate, "1.0 KB/s");
    assert_eq!(down_rate, "2.0 KB/s");
    assert_eq!(up_total, "1.00 MB");
    assert_eq!(down_total, "2.00 MB");

    reset_samples(&mut up, &mut down, &mut last_snapshot);
    assert!(up.iter().all(|v| *v == 0.0));
    assert!(down.iter().all(|v| *v == 0.0));
    assert_eq!(last_snapshot, (0, 0, 0, 0));
}

#[test]
fn traffic_from_old_config_revision_is_rejected() {
    let _snapshot_lock = crate::clash::core::tests::SNAPSHOT_TEST_LOCK
        .lock()
        .unwrap();
    let fixture = crate::clash::core::ControllerSnapshot::test_fixture(20465, "speed-test-secret");
    crate::clash::core::tests::publish_test_snapshot(&fixture).unwrap();
    let old_state = CoreState {
        running: true,
        generation: fixture.core_generation(),
        config_version: fixture.config_version(),
    };
    crate::event::publish_core_state(
        old_state.running,
        old_state.generation,
        old_state.config_version,
    );
    assert!(accepts_traffic(old_state, old_state));

    crate::clash::core::mark_snapshot_applying(&fixture).unwrap();
    crate::clash::core::advance_config_version(&fixture, fixture.candidate().clone()).unwrap();
    let current = crate::clash::core::get_controller_snapshot()
        .unwrap()
        .unwrap();
    let current_state = CoreState {
        running: true,
        generation: current.core_generation(),
        config_version: current.config_version(),
    };
    assert!(!accepts_traffic(old_state, old_state));
    assert!(accepts_traffic(current_state, current_state));

    crate::clash::core::publish_runtime_snapshot(None).unwrap();
    crate::event::publish_core_state(false, current_state.generation.wrapping_add(1), 0);
}

#[test]
fn speed_session_watermark_drops_stale_snapshots_and_preserves_same_session_after_core_change() {
    let mut state = SpeedSessionState::new(zero_samples());
    let s1 = TrafficSummary {
        upload_rate: 100,
        download_rate: 200,
        total_upload: 1000,
        total_download: 2000,
    };
    let s2 = TrafficSummary {
        upload_rate: 500,
        download_rate: 600,
        total_upload: 5000,
        total_download: 6000,
    };

    assert!(state.on_snapshot(10, s1));
    assert_eq!(state.last_snapshot, (100, 200, 1000, 2000));

    // 会话 10 结束后推进下界水位至 11，并重置采样。
    assert!(state.on_session_ended(10));
    assert_eq!(state.min_helper_session_id, 11);
    assert_eq!(state.last_snapshot, (0, 0, 0, 0));

    // 迟到的旧会话 10 快照必须被丢弃。
    assert!(!state.on_snapshot(10, s1));
    assert_eq!(state.last_snapshot, (0, 0, 0, 0));

    // 新会话 11 正常接收。
    assert!(state.on_snapshot(11, s2));
    assert_eq!(state.last_snapshot, (500, 600, 5000, 6000));

    // 核心生命周期变更清零曲线，但不归零下界水位，且同会话 11 仍可继续接收，旧会话 10 仍被拦截。
    state.on_core_lifecycle_change();
    assert_eq!(state.min_helper_session_id, 11);
    assert!(!state.on_snapshot(10, s1));
    assert!(state.on_snapshot(11, s2));
    assert_eq!(state.last_snapshot, (500, 600, 5000, 6000));
}
