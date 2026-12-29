use super::*;

#[test]
fn initial_samples_have_fixed_zero_length() {
    let samples = zero_samples();
    assert_eq!(samples.len(), MAX_POINTS);
    assert!(samples.iter().all(|value| *value == 0.0));
}

#[test]
fn sample_update_keeps_fixed_length_and_sanitizes_non_finite() {
    let mut samples = zero_samples();
    push_sample(&mut samples, 42.0);
    push_sample(&mut samples, f32::NAN);
    push_sample(&mut samples, f32::INFINITY);
    push_sample(&mut samples, -5.0);
    assert_eq!(samples.len(), MAX_POINTS);
    assert_eq!(samples.back(), Some(&0.0));
    assert_eq!(samples.get(MAX_POINTS - 4), Some(&42.0));
}

#[test]
fn formats_traffic_summary_and_resets_samples() {
    let mut up = zero_samples();
    let mut down = zero_samples();
    push_sample(&mut up, 1024.0);
    push_sample(&mut down, 2048.0);
    let mut last_snapshot = (1024, 2048, 1024 * 1024, 2 * 1024 * 1024);

    let snapshot = build_snapshot(&up, &down, last_snapshot);
    assert_eq!(snapshot.up_rate, "1.0 KB/s");
    assert_eq!(snapshot.down_rate, "2.0 KB/s");
    assert_eq!(snapshot.up_total, "1.00 MB");
    assert_eq!(snapshot.down_total, "2.00 MB");
    assert!((snapshot.peak - 2048.0).abs() < f32::EPSILON);

    reset_samples(&mut up, &mut down, &mut last_snapshot);
    assert!(up.iter().all(|v| *v == 0.0));
    assert!(down.iter().all(|v| *v == 0.0));
    assert_eq!(last_snapshot, (0, 0, 0, 0));
}

#[test]
fn traffic_from_old_config_revision_is_rejected() {
    let _snapshot_lock = crate::clash::core::tests::SNAPSHOT_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fixture = crate::clash::core::ControllerSnapshot::test_fixture(20465, "speed-test-secret");
    assert!(crate::clash::core::tests::publish_test_snapshot(&fixture).is_ok());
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

    assert!(crate::clash::core::mark_snapshot_applying(&fixture).is_ok());
    assert!(
        crate::clash::core::advance_config_version(&fixture, fixture.candidate().clone()).is_ok()
    );
    let current = crate::clash::core::get_controller_snapshot()
        .ok()
        .flatten()
        .unwrap_or_else(|| panic!("应能读取最新快照"));
    let current_state = CoreState {
        running: true,
        generation: current.core_generation(),
        config_version: current.config_version(),
    };
    assert!(!accepts_traffic(old_state, old_state));
    assert!(accepts_traffic(current_state, current_state));

    assert!(crate::clash::core::publish_runtime_snapshot(None).is_ok());
    crate::event::publish_core_state(false, current_state.generation.wrapping_add(1), 0);
}

#[test]
fn speed_session_watermark_drops_stale_snapshots_and_preserves_same_session_after_core_change() {
    let mut state = SpeedSessionState::new();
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

    assert!(state.on_session_ended(10));
    assert_eq!(state.min_helper_session_id, 11);
    assert_eq!(state.last_snapshot, (0, 0, 0, 0));

    assert!(!state.on_snapshot(10, s1));
    assert_eq!(state.last_snapshot, (0, 0, 0, 0));

    assert!(state.on_snapshot(11, s2));
    assert_eq!(state.last_snapshot, (500, 600, 5000, 6000));

    state.on_core_lifecycle_change();
    assert_eq!(state.min_helper_session_id, 11);
    assert!(!state.on_snapshot(10, s1));
    assert!(state.on_snapshot(11, s2));
    assert_eq!(state.last_snapshot, (500, 600, 5000, 6000));
}
