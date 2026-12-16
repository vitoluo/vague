use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::clash::api::ProxyEntry;

use super::super::build_operation_toast;
use super::super::probe::check_probe_target_with;
use super::entry;

fn sample_probe_proxies() -> HashMap<String, ProxyEntry> {
    let mut map = HashMap::new();
    for (name, type_, all) in [
        ("GLOBAL", "Selector", vec!["NodeA".to_string()]),
        ("__vague_probe__", "Selector", vec!["NodeA".to_string()]),
        ("NodeA", "Shadowsocks", Vec::new()),
    ] {
        map.insert(
            name.to_string(),
            ProxyEntry {
                name: name.to_string(),
                type_: type_.to_string(),
                history: Vec::new(),
                now: None,
                all,
                test_url: None,
            },
        );
    }
    map
}

fn setup_probe_test_root() -> (std::path::PathBuf, crate::controller::settings::SharedSettingsState) {
    let root = std::env::temp_dir().join(format!("vague_ctrl_cfg_probe_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("data")).unwrap();

    crate::app::config::init_test_state(&root);
    crate::app::probe_config::init_test_state(&root);
    crate::app::config::try_update(|cfg| {
        let mut e = entry("data/configs/0000000000000001.yaml", 0);
        e.enabled = true;
        cfg.configs = vec![e];
    })
    .unwrap();
    let settings_state = crate::controller::settings::new_state(root.clone());
    (root, settings_state)
}

#[test]
fn check_probe_target_handles_disabled_present_and_error() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let (root, settings_state) = setup_probe_test_root();
    let map = sample_probe_proxies();

    crate::runtime::block(async {
        assert!(!check_probe_target_with(
            &slint::Weak::default(), &settings_state,
            || Box::pin(async { Err("不应请求".into()) }),
            || Box::pin(async { Ok(()) }),
        ).await);

        crate::app::probe_config::try_update(|cfg| {
            cfg.enabled = true;
            cfg.probe_proxy = Some("NodeA".to_string());
        }).unwrap();
        let valid_map = map.clone();
        assert!(!check_probe_target_with(
            &slint::Weak::default(), &settings_state,
            move || Box::pin(async move { Ok((valid_map, Some("__vague_probe__".to_owned()))) }),
            || Box::pin(async { Ok(()) }),
        ).await);
        assert!(crate::app::probe_config::get().enabled);

        assert!(!check_probe_target_with(
            &slint::Weak::default(), &settings_state,
            || Box::pin(async { Err("接口失败".into()) }),
            || Box::pin(async { Ok(()) }),
        ).await);
        assert!(crate::app::probe_config::get().enabled);
    });
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn check_probe_target_handles_race_and_lost_target() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let (root, settings_state) = setup_probe_test_root();

    crate::runtime::block(async {
        crate::app::probe_config::try_update(|cfg| {
            cfg.enabled = true;
            cfg.probe_proxy = Some("NodeA".to_string());
        }).unwrap();
        assert!(!check_probe_target_with(
            &slint::Weak::default(), &settings_state,
            || Box::pin(async {
                crate::app::probe_config::try_update(|cfg| cfg.probe_proxy = Some("NodeNew".to_string())).unwrap();
                Ok((HashMap::new(), Some("__vague_probe__".to_owned())))
            }),
            || Box::pin(async { Ok(()) }),
        ).await);
        assert!(crate::app::probe_config::get().enabled);
        assert_eq!(crate::app::probe_config::get().probe_proxy.as_deref(), Some("NodeNew"));

        let reloaded = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&reloaded);
        assert!(check_probe_target_with(
            &slint::Weak::default(), &settings_state,
            || Box::pin(async { Ok((HashMap::new(), Some("__vague_probe__".to_owned()))) }),
            move || Box::pin(async move { flag.store(true, Ordering::Release); Ok(()) }),
        ).await);
        let after = crate::app::probe_config::get();
        assert!(!after.enabled && after.probe_proxy.is_none() && reloaded.load(Ordering::Acquire));
    });
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn build_operation_toast_maps_all_four_outcomes() {
    assert_eq!(
        build_operation_toast(&Ok("完成".into()), false),
        ("完成".into(), crate::ToastVariant::Success)
    );
    assert_eq!(
        build_operation_toast(&Ok("完成".into()), true),
        (
            "代理探测功能因出站目标丢失已自动关闭".into(),
            crate::ToastVariant::Warning
        )
    );
    assert_eq!(
        build_operation_toast(&Err("失败".into()), false),
        ("失败".into(), crate::ToastVariant::Error)
    );
    assert_eq!(
        build_operation_toast(&Err("失败".into()), true),
        (
            "失败；代理探测功能因出站目标丢失已自动关闭".into(),
            crate::ToastVariant::Error
        )
    );
}
