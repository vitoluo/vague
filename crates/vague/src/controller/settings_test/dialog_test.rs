use super::*;

#[test]
fn computes_only_changed_uwp_entries() {
    let current = vec!["old-a".to_string(), "keep".to_string()];
    let desired = vec!["keep".to_string(), "new-b".to_string()];
    assert_eq!(
        uwp_changes(&current, &desired),
        vec![("old-a".to_string(), false), ("new-b".to_string(), true)]
    );
    assert!(uwp_changes(&current, &current).is_empty());
}

#[test]
fn settings_initialization_runs_only_once() {
    let state = new_state(PathBuf::new());
    let mut view = lock_state(&state);
    assert!(begin_initialization(&mut view));
    assert!(!begin_initialization(&mut view));
    assert!(view.initialized);
}

#[test]
fn derives_uwp_current_state_from_system_flags() {
    let apps = vec![
        crate::desktop::UwpApp {
            name: "关闭".to_string(),
            package_family_name: "disabled_abc".to_string(),
            enabled: false,
        },
        crate::desktop::UwpApp {
            name: "启用".to_string(),
            package_family_name: "enabled_abc".to_string(),
            enabled: true,
        },
    ];
    assert_eq!(enabled_uwp_packages(&apps), vec!["enabled_abc".to_string()]);
}

#[test]
fn releases_dialog_state_and_invalidates_uwp_token() {
    let state = new_state(PathBuf::new());
    let mut view = lock_state(&state);
    view.uwp_apps = vec![crate::desktop::UwpApp {
        name: "应用".to_string(),
        package_family_name: "app_abc".to_string(),
        enabled: true,
    }];
    view.uwp_draft = vec!["app_abc".to_string()];
    view.uwp_query = "应用".to_string();
    view.dialog_list_items = vec!["10.0.0.0/8".to_string()];
    view.uwp_token = 7;

    release_dialog_state(None, &mut view);

    assert!(view.uwp_apps.is_empty());
    assert!(view.uwp_draft.is_empty());
    assert!(view.uwp_query.is_empty());
    assert!(view.dialog_list_items.is_empty());
    assert_eq!(view.uwp_token, 8);
}

#[test]
fn closing_dialog_releases_state_without_window() {
    let state = new_state(PathBuf::new());
    {
        let mut view = lock_state(&state);
        view.uwp_apps = vec![crate::desktop::UwpApp {
            name: "应用".to_string(),
            package_family_name: "app_abc".to_string(),
            enabled: false,
        }];
        view.dialog_list_items = vec!["接口".to_string()];
    }

    close_dialog(Weak::default(), state.clone());

    let view = lock_state(&state);
    assert!(view.uwp_apps.is_empty());
    assert!(view.dialog_list_items.is_empty());
}

#[test]
fn probe_skip_list_dialog_draft_tracks_dirty_and_normalizes_entries() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_settings_root("probe_skip_dialog");
    config::init_test_state(&root);
    probe_config::init_test_state(&root);

    let state = new_state(root);
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    let mut view = lock_state(&state);
    view.load_draft_from(&committed, &committed_probe);
    let normalized = probe_config::normalize_skip_list(&[
        "  domain-suffix,Baidu.COM ".to_string(),
        "DOMAIN-SUFFIX,baidu.com".to_string(),
        "ip-cidr,10.0.0.0/8".to_string(),
    ]);
    assert!(validate_list(3, &normalized).is_ok());
    assert!(apply_list_to_draft(&mut view, 3, &normalized));
    assert!(view.recompute_dirty(&committed, &committed_probe));
    assert_eq!(
        view.probe_draft.skip_list,
        vec![
            "DOMAIN-SUFFIX,baidu.com".to_string(),
            "IP-CIDR,10.0.0.0/8".to_string(),
        ]
    );
    assert!(apply_list_to_draft(&mut view, 3, &[]));
    assert!(view.recompute_dirty(&committed, &committed_probe));
    drop(view);

    reset_list(Weak::default(), state.clone(), 3);
    save_list(Weak::default(), state.clone(), 3);
    let mut view = lock_state(&state);
    assert_eq!(view.probe_draft.skip_list, probe_config::default_skip_list());
    assert!(!view.recompute_dirty(&committed, &committed_probe));
}
