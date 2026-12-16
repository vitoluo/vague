use super::*;

fn apply_dirty_edits(state: &SharedSettingsState) {
    toggle_silent_start(Weak::default(), state.clone(), true);
    change_theme(Weak::default(), state.clone(), 2);
    change_log_level(Weak::default(), state.clone(), 4);
    toggle_block_quic_proxy(Weak::default(), state.clone(), false);
    submit_proxy_port(Weak::default(), state.clone(), "7899".to_string());
    submit_tun_mtu(Weak::default(), state.clone(), "1500".to_string());
    submit_probe_window_seconds(Weak::default(), state.clone(), "12".to_string());
}

fn revert_dirty_edits(state: &SharedSettingsState, committed: &config::Settings) {
    toggle_silent_start(Weak::default(), state.clone(), committed.app.silent_start);
    change_theme(Weak::default(), state.clone(), 0);
    change_log_level(Weak::default(), state.clone(), 0);
    toggle_block_quic_proxy(Weak::default(), state.clone(), true);
    submit_proxy_port(Weak::default(), state.clone(), " 7890 ".to_string());
    submit_tun_mtu(Weak::default(), state.clone(), "9000".to_string());
    submit_probe_window_seconds(Weak::default(), state.clone(), "5".to_string());
}

#[test]
fn two_stage_draft_tracks_dirty_across_all_tabs_and_clears_when_reverted() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_settings_root("dirty_revert");
    config::init_test_state(&root);
    probe_config::init_test_state(&root);

    let state = new_state(root);
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    lock_state(&state).load_draft_from(&committed, &committed_probe);
    assert!(!lock_state(&state).settings_dirty);

    apply_dirty_edits(&state);
    assert!(lock_state(&state).settings_dirty);
    assert_eq!(config::get().settings, committed, "草稿编辑阶段不得写盘");

    {
        let mut view = lock_state(&state);
        assert!(apply_list_to_draft(&mut view, 0, &["10.0.0.0/8".to_string()]));
        assert!(view.recompute_dirty(&committed, &committed_probe));
    }
    assert_eq!(config::get().settings.tun.exclude_address, committed.tun.exclude_address);

    revert_dirty_edits(&state, &committed);
    let mut view = lock_state(&state);
    assert!(apply_list_to_draft(&mut view, 0, &committed.tun.exclude_address));
    assert!(!view.recompute_dirty(&committed, &committed_probe));
    assert!(!view.settings_dirty);
}

#[test]
fn invalid_draft_input_marks_dirty_and_blocks_apply_without_persisting() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_settings_root("invalid_blocks_apply");
    config::init_test_state(&root);
    probe_config::init_test_state(&root);

    let state = new_state(root);
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    lock_state(&state).load_draft_from(&committed, &committed_probe);

    submit_proxy_port(Weak::default(), state.clone(), "".to_string());
    assert!(lock_state(&state).settings_dirty);
    assert!(
        lock_state(&state)
            .validate_for_apply(&committed, &committed_probe, (1, 1))
            .is_err()
    );
    assert_eq!(config::get().settings, committed);

    submit_proxy_port(Weak::default(), state.clone(), "7890".to_string());
    assert!(!lock_state(&state).settings_dirty);
}

#[test]
fn apply_only_block_quic_proxy_triggers_lightweight_sync_only() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_settings_root("only_quic_effect");
    config::init_test_state(&root);
    probe_config::init_test_state(&root);

    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    let mut desired = committed.clone();
    desired.proxy.block_quic_proxy = false;
    let diff = SettingsDiff::compute(&committed, &desired, &committed_probe, &committed_probe, false);
    assert!(diff.block_quic_proxy);
    assert!(!diff.proxy_ingress && !diff.bypass_list && !diff.tun && !diff.clash && !diff.probe);

    let effects = RecordingEffects::default();
    let report = crate::runtime::block(execute_apply_plan(
        diff, desired, committed_probe, root, &effects,
    ));
    assert!(report.errors.is_empty());
    assert_eq!(effects.calls(), vec!["block_quic_proxy:false".to_string()]);
    assert!(!config::get().settings.proxy.block_quic_proxy);
}

fn assert_partial_failure_draft_preserved(
    state: &SharedSettingsState,
    desired: config::Settings,
    core_apply_pending: bool,
    failed: &FailedSegments,
) {
    let latest = config::get().settings;
    let latest_probe = probe_config::get();
    let mut view = lock_state(state);
    view.draft = desired;
    view.core_apply_pending = core_apply_pending;
    view.sync_committed_segments(&latest, &latest_probe, failed);
    assert_eq!(view.draft.app.theme, ThemeMode::Dark);
    assert!(view.draft.app.auto_start, "失败段应保留用户草稿");
    assert!(view.settings_dirty);

    view.core_apply_pending = false;
    view.sync_committed_segments(&latest, &latest_probe, &FailedSegments::default());
    assert!(!view.settings_dirty);
}

#[test]
fn apply_theme_and_partial_failures_preserve_failed_segment_drafts() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_settings_root("theme_and_partial_failure");
    config::init_test_state(&root);
    probe_config::init_test_state(&root);

    let state = new_state(root.clone());
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    lock_state(&state).load_draft_from(&committed, &committed_probe);

    let mut desired = committed.clone();
    desired.app.theme = ThemeMode::Dark;
    desired.app.auto_start = true;
    desired.clash.ipv6 = false;
    let diff = SettingsDiff::compute(&committed, &desired, &committed_probe, &committed_probe, false);
    let effects = RecordingEffects {
        fail_auto_start: true,
        fail_clash: true,
        ..RecordingEffects::default()
    };
    let report = crate::runtime::block(execute_apply_plan(
        diff, desired.clone(), committed_probe, root, &effects,
    ));
    assert_eq!(report.theme_applied, Some(ThemeMode::Dark));
    assert!(report.failed.auto_start);
    assert!(report.core_apply_pending);
    assert_eq!(config::get().settings.app.theme, ThemeMode::Dark);
    assert!(!config::get().settings.app.auto_start, "自启失败不得落盘");
    assert!(!config::get().settings.clash.ipv6);
    assert_partial_failure_draft_preserved(&state, desired, report.core_apply_pending, &report.failed);
}
