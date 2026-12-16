use std::collections::HashMap;

use super::*;
use crate::clash::api::ProxyEntry;

#[test]
fn clear_probe_targets_resets_state_and_advances_token() {
    let state = new_state(PathBuf::new());
    let mut view = lock_state(&state);
    view.probe_targets.push(ProbeTarget {
        name: "ProxyA".to_string(),
        label: "策略组 · ProxyA".to_string(),
    });
    view.probe_targets_revision = Some((1, 2));
    view.probe_targets_loading_revision = Some((1, 2));
    view.probe_targets_token = 5;

    clear_probe_targets(&mut view);

    assert!(view.probe_targets.is_empty());
    assert!(view.probe_targets_revision.is_none());
    assert!(view.probe_targets_loading_revision.is_none());
    assert_eq!(view.probe_targets_token, 6);
}

#[test]
fn connect_timeout_seconds_validates_bounds_and_tracks_dirty() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_settings_root("probe_timeout");
    config::init_test_state(&root);
    probe_config::init_test_state(&root);

    let state = new_state(root);
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    lock_state(&state).load_draft_from(&committed, &committed_probe);

    for bad in ["0", "11", "abc"] {
        probe::submit_probe_connect_timeout_seconds(Weak::default(), state.clone(), bad.into());
        assert!(lock_state(&state).settings_dirty);
        assert!(lock_state(&state).validate_for_apply(&committed, &committed_probe, (1, 1)).is_err());
    }
    for good in ["1", "10"] {
        probe::submit_probe_connect_timeout_seconds(Weak::default(), state.clone(), good.into());
        let (_, probe) = lock_state(&state).validate_for_apply(&committed, &committed_probe, (1, 1)).unwrap();
        assert_eq!(probe.connect_timeout_seconds, good.parse::<u32>().unwrap());
    }
    probe::submit_probe_connect_timeout_seconds(Weak::default(), state.clone(), "3".into());
    assert!(!lock_state(&state).settings_dirty);
}

#[test]
fn hidden_low_speed_draft_falls_back_per_granularity_and_does_not_block_apply() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_settings_root("hidden_low_speed");
    config::init_test_state(&root);
    probe_config::init_test_state(&root);

    let state = new_state(root);
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    lock_state(&state).load_draft_from(&committed, &committed_probe);

    {
        let mut view = lock_state(&state);
        view.probe_draft.low_speed.enabled = false;
        view.text_draft.probe_window_seconds = "1".into();
        view.text_draft.probe_direct_kb_per_second = "600".into();
        view.text_draft.probe_proxy_kb_per_second = "500".into();
        view.text_draft.probe_connect_timeout_seconds = "6".into();
        let (_, resolved_probe) = view.validate_for_apply(&committed, &committed_probe, (1, 1)).unwrap();
        assert_eq!(resolved_probe.connect_timeout_seconds, 6);
        assert_eq!(resolved_probe.low_speed.window_seconds, 5);
        assert_eq!(resolved_probe.low_speed.direct_kb_per_second, 50);
        assert_eq!(resolved_probe.low_speed.proxy_kb_per_second, 500);
    }

    toggle_low_speed_enabled(Weak::default(), state.clone(), true);
    submit_probe_window_seconds(Weak::default(), state.clone(), "8".into());
    submit_probe_threshold(Weak::default(), state.clone(), "600".into(), false);
    submit_probe_threshold(Weak::default(), state.clone(), "500".into(), true);
    toggle_low_speed_enabled(Weak::default(), state.clone(), false);
    let view = lock_state(&state);
    assert_eq!(view.text_draft.probe_window_seconds, "8");
    assert_eq!(view.text_draft.probe_direct_kb_per_second, "50");
    assert_eq!(view.text_draft.probe_proxy_kb_per_second, "500");
}

fn assert_probe_rule_1_and_2(
    state: &SharedSettingsState,
    committed: &config::Settings,
    committed_probe: &probe_config::ProbeConfig,
) {
    let mut view = lock_state(state);
    view.load_draft_from(committed, committed_probe);
    view.draft.clash.ipv6 = !committed.clash.ipv6;
    assert!(view.validate_for_apply(committed, committed_probe, (2, 1)).is_ok());

    view.probe_draft.enabled = true;
    view.probe_draft.probe_proxy = None;
    assert!(view.validate_for_apply(committed, committed_probe, (2, 1)).is_err());
}

fn assert_probe_rule_3_and_4(
    state: &SharedSettingsState,
    committed: &config::Settings,
    committed_probe: &probe_config::ProbeConfig,
) {
    let mut view = lock_state(state);
    view.load_draft_from(committed, committed_probe);
    view.probe_draft.probe_proxy = Some("NodeB".to_string());
    assert!(view.validate_for_apply(committed, committed_probe, (2, 1)).is_err());
    view.probe_targets_revision = Some((2, 1));
    view.probe_targets.push(ProbeTarget { name: "NodeB".into(), label: "节点 · NodeB".into() });
    assert!(view.validate_for_apply(committed, committed_probe, (2, 1)).is_ok());

    view.load_draft_from(committed, committed_probe);
    view.text_draft.probe_connect_timeout_seconds = "5".into();
    view.probe_targets.clear();
    view.probe_targets_revision = None;
    assert!(view.validate_for_apply(committed, committed_probe, (2, 1)).is_ok());
    view.probe_targets_revision = Some((2, 1));
    assert!(view.validate_for_apply(committed, committed_probe, (2, 1)).is_err());
    view.probe_targets.push(ProbeTarget { name: "NodeA".into(), label: "节点 · NodeA".into() });
    assert!(view.validate_for_apply(committed, committed_probe, (2, 1)).is_ok());
}

#[test]
fn validate_probe_target_on_apply_enforces_all_four_rules() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_settings_root("probe_apply_rules");
    config::init_test_state(&root);
    probe_config::init_test_state(&root);
    probe_config::try_update(|cfg| {
        cfg.enabled = true;
        cfg.probe_proxy = Some("NodeA".to_string());
    })
    .unwrap();

    let state = new_state(root);
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    assert_probe_rule_1_and_2(&state, &committed, &committed_probe);
    assert_probe_rule_3_and_4(&state, &committed, &committed_probe);
}

#[test]
fn apply_probe_segment_persists_probe_config_only_and_handles_reload_error() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_settings_root("probe_persist_only");
    config::init_test_state(&root);
    probe_config::init_test_state(&root);

    let app_yaml_before = std::fs::read_to_string(root.join(crate::consts::APP_CONFIG_PATH)).unwrap();
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    let mut desired_probe = committed_probe.clone();
    desired_probe.connect_timeout_seconds = 7;

    let diff = SettingsDiff::compute(&committed, &committed, &committed_probe, &desired_probe, false);
    assert!(diff.probe);
    let effects = RecordingEffects {
        fail_probe_reload: true,
        ..RecordingEffects::default()
    };
    let report = crate::runtime::block(execute_apply_plan(
        diff, committed, desired_probe, root.clone(), &effects,
    ));
    assert!(!report.failed.probe, "写入成功但核心重载失败不应回退或保留 probe 脏标记");
    assert_eq!(report.errors.len(), 1);
    assert!(report.errors[0].contains("探测设置已保存，但核心重载失败"));
    assert_eq!(effects.calls(), vec!["probe_reload".to_string()]);
    assert_eq!(probe_config::get().connect_timeout_seconds, 7);
    assert_eq!(std::fs::read_to_string(root.join(crate::consts::APP_CONFIG_PATH)).unwrap(), app_yaml_before);
}

#[test]
fn sync_probe_disabled_clears_cache_on_uninitialized_and_protects_new_target() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_settings_root("sync_disabled");
    config::init_test_state(&root);
    probe_config::init_test_state(&root);

    let state = new_state(root);
    {
        let mut view = lock_state(&state);
        view.probe_targets.push(ProbeTarget { name: "NodeA".into(), label: "节点 · NodeA".into() });
        view.probe_targets_revision = Some((1, 1));
        view.probe_draft.enabled = true;
        view.probe_draft.probe_proxy = Some("NodeA".into());
        assert!(!view.initialized);
    }
    let mut view = lock_state(&state);
    clear_probe_targets(&mut view);
    assert!(view.probe_targets.is_empty());
    assert!(view.probe_draft.enabled);
    assert_eq!(view.probe_draft.probe_proxy.as_deref(), Some("NodeA"));
    let _ = sync_probe_disabled;
}

#[test]
fn build_probe_targets_lists_only_injected_probe_group_members() {
    let mut proxies = HashMap::new();
    let make = |name: &str, type_: &str, all: Vec<&str>| -> ProxyEntry {
        serde_json::from_value(serde_json::json!({ "name": name, "type": type_, "all": all })).unwrap()
    };
    proxies.insert("GLOBAL".into(), make("GLOBAL", "Selector", vec!["__vague_probe__", "GroupA", "NodeB", "ProviderNode"]));
    proxies.insert("__vague_probe__".into(), make("__vague_probe__", "Selector", vec!["GroupA", "NodeA", "DIRECT", "GLOBAL"]));
    proxies.insert("GroupA".into(), make("GroupA", "Selector", vec!["NodeA"]));
    proxies.insert("NodeA".into(), make("NodeA", "Shadowsocks", vec![]));
    proxies.insert("NodeB".into(), make("NodeB", "Shadowsocks", vec![]));
    proxies.insert("ProviderNode".into(), make("ProviderNode", "Shadowsocks", vec![]));
    proxies.insert("DIRECT".into(), make("DIRECT", "Direct", vec![]));

    assert!(super::probe::build_probe_targets(&proxies, None).is_empty());
    assert!(super::probe::build_probe_targets(&proxies, Some("missing")).is_empty());
    let targets = super::probe::build_probe_targets(&proxies, Some("__vague_probe__"));
    assert_eq!(
        targets.iter().map(|t| (t.name.as_str(), t.label.as_str())).collect::<Vec<_>>(),
        vec![("GroupA", "策略组 · GroupA"), ("NodeA", "节点 · NodeA")]
    );
}

#[test]
fn apply_probe_segment_hot_switches_probe_group_and_isolates_skip_list_changes() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_settings_root("probe_select_hot_switch");
    config::init_test_state(&root);
    probe_config::init_test_state(&root);

    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    let mut skip_only_probe = committed_probe.clone();
    skip_only_probe.skip_list = vec!["DOMAIN-SUFFIX,baidu.com".into(), "IP-CIDR,10.0.0.0/8".into()];
    let skip_diff = SettingsDiff::compute(&committed, &committed, &committed_probe, &skip_only_probe, false);
    assert!(skip_diff.probe && !skip_diff.probe_select_needed);
    let effects = RecordingEffects::default();
    let report = crate::runtime::block(execute_apply_plan(
        skip_diff, committed.clone(), skip_only_probe, root.clone(), &effects,
    ));
    assert!(report.errors.is_empty());
    assert_eq!(effects.calls(), vec!["probe_reload".to_string()]);
    assert_eq!(
        probe_config::get().skip_list,
        vec!["DOMAIN-SUFFIX,baidu.com".to_string(), "IP-CIDR,10.0.0.0/8".to_string()]
    );

    let prev_probe = probe_config::get();
    let mut next_probe = prev_probe.clone();
    next_probe.enabled = true;
    next_probe.probe_proxy = Some("NodeA".to_string());
    let switch_diff = SettingsDiff::compute(&committed, &committed, &prev_probe, &next_probe, false);
    assert!(switch_diff.probe && switch_diff.probe_select_needed);
    let fail_effects = RecordingEffects {
        fail_probe_select: true,
        ..RecordingEffects::default()
    };
    let report = crate::runtime::block(execute_apply_plan(
        switch_diff, committed, next_probe, root, &fail_effects,
    ));
    assert!(!report.failed.probe);
    assert_eq!(fail_effects.calls(), vec!["probe_select:NodeA".to_string(), "probe_reload".to_string()]);
    assert!(report.errors.len() == 1 && report.errors[0].contains("切换探测代理失败"));
}

#[test]
fn apply_synced_probe_proxy_updates_initialized_draft_and_skips_uninitialized_or_applying() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_settings_root("sync_probe_proxy");
    config::init_test_state(&root);
    probe_config::init_test_state(&root);

    let state = new_state(root);
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    assert_eq!(
        probe::apply_synced_probe_proxy(&state, &committed, &committed_probe, "NodeA"),
        None
    );

    {
        let mut view = lock_state(&state);
        view.initialized = true;
        view.load_draft_from(&committed, &committed_probe);
        view.draft.clash.ipv6 = !committed.clash.ipv6;
        view.applying_settings = true;
    }
    assert_eq!(
        probe::apply_synced_probe_proxy(&state, &committed, &committed_probe, "NodeA"),
        None
    );

    lock_state(&state).applying_settings = false;
    let dirty = probe::apply_synced_probe_proxy(&state, &committed, &committed_probe, "NodeB");
    assert_eq!(dirty, Some(true));
    let view = lock_state(&state);
    assert_eq!(view.probe_draft.probe_proxy.as_deref(), Some("NodeB"));
    assert_eq!(view.draft.clash.ipv6, !committed.clash.ipv6);
    assert!(view.settings_dirty);
}
