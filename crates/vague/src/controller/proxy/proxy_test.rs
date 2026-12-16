use super::actions::{RefreshPlan, plan_refresh_request};
use super::probe_sync::{ProbeViewMeta, is_selection_token_current, sync_selected_probe_proxy};
use super::state::{
    LATENCY_SUCCESS, ProxyGroupState, ProxyNodeState, ProxyViewState, build_group_states,
    clear_runtime,
};
use super::ui_sync::sync_groups_model;
use super::new_state;
use crate::clash::api::ProxyEntry;
use crate::consts::DEFAULT_TEST_URL;
use crate::controller::common::ui::sync_vec_model_in_place as sync_vec_model;
use crate::event::{CoreRevision, CoreState};
use crate::{ProxyGroup, ProxyNode};
use slint::{Model, ModelRc, VecModel};
use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;

fn proxy_node(name: &str) -> ProxyNode {
    ProxyNode {
        name: name.into(),
        r#type: "Http".into(),
        latency: 0,
        latency_state: 0,
    }
}

fn proxy_group(name: &str, nodes: Rc<VecModel<ProxyNode>>) -> ProxyGroup {
    ProxyGroup {
        name: name.into(),
        now: "".into(),
        open: false,
        testing: false,
        nodes: ModelRc::from(nodes),
    }
}

fn node_state(name: &str, type_: &str, latency: i32, operation_token: u64) -> ProxyNodeState {
    ProxyNodeState {
        name: name.to_string(),
        type_: type_.to_string(),
        latency,
        latency_state: LATENCY_SUCCESS,
        operation_token,
        result_override: true,
    }
}

#[test]
fn sync_vec_model_updates_rows_without_replacing_model() {
    let model = Rc::new(VecModel::from(vec![1, 2]));
    let model_rc = ModelRc::from(model.clone());

    sync_vec_model(&model, vec![3, 4, 5]);
    assert_eq!(model_rc, ModelRc::from(model.clone()));
    assert_eq!(model.row_count(), 3);
    assert_eq!(model.row_data(0), Some(3));
    assert_eq!(model.row_data(2), Some(5));

    sync_vec_model(&model, vec![6]);
    assert_eq!(model_rc, ModelRc::from(model.clone()));
    assert_eq!(model.row_count(), 1);
    assert_eq!(model.row_data(0), Some(6));
}

#[test]
fn sync_groups_model_reuses_nested_node_model() {
    let old_nodes = Rc::new(VecModel::from(vec![proxy_node("旧节点")]));
    let groups = Rc::new(VecModel::from(vec![proxy_group("组 A", old_nodes.clone())]));
    let new_nodes = Rc::new(VecModel::from(vec![
        proxy_node("新节点 1"),
        proxy_node("新节点 2"),
    ]));

    sync_groups_model(&groups, vec![proxy_group("组 A", new_nodes)]);

    let group = groups.row_data(0).unwrap();
    assert_eq!(group.nodes, ModelRc::from(old_nodes.clone()));
    let nodes = group
        .nodes
        .as_any()
        .downcast_ref::<VecModel<ProxyNode>>()
        .unwrap();
    assert_eq!(nodes.row_count(), 2);
    assert_eq!(
        nodes.row_data(0).unwrap().name,
        slint::SharedString::from("新节点 1")
    );
    assert_eq!(
        nodes.row_data(1).unwrap().name,
        slint::SharedString::from("新节点 2")
    );
}

#[test]
fn builds_stable_groups_and_uses_latest_valid_history() {
    let group: ProxyEntry = serde_json::from_value(serde_json::json!({
        "name": "组 A", "type": "Selector", "all": ["节点 2", "节点 1"],
        "now": "节点 1", "history": [], "test-url": ""
    }))
    .unwrap();
    let node_1: ProxyEntry = serde_json::from_value(serde_json::json!({
        "name": "节点 1", "type": "Shadowsocks", "history": [
            { "time": "2026-08-04T00:00:00Z", "delay": 0 },
            { "time": "2026-08-04T00:01:00Z", "delay": 180 }
        ]
    }))
    .unwrap();
    let node_2: ProxyEntry = serde_json::from_value(serde_json::json!({
        "name": "节点 2", "type": "Http"
    }))
    .unwrap();
    let mut proxies = HashMap::new();
    proxies.insert(group.name.clone(), group);
    proxies.insert(node_1.name.clone(), node_1);
    proxies.insert(node_2.name.clone(), node_2);

    let groups = build_group_states(&proxies, None, false);
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].nodes[0].name, "节点 2");
    assert_eq!(groups[0].nodes[1].latency, 180);
    assert_eq!(groups[0].nodes[1].type_, "Shadowsocks");
    assert_eq!(groups[0].test_url, DEFAULT_TEST_URL);
}

#[test]
fn keeps_global_group_last() {
    let mut proxies = HashMap::new();
    for name in ["GLOBAL", "自动选择", "直连"] {
        proxies.insert(
            name.to_string(),
            serde_json::from_value(serde_json::json!({
                "name": name, "type": "Selector", "all": ["节点"], "now": "节点"
            }))
            .unwrap(),
        );
    }

    let groups = build_group_states(&proxies, None, false);
    assert_eq!(
        groups
            .iter()
            .map(|group| group.name.as_str())
            .collect::<Vec<_>>(),
        vec!["直连", "自动选择", "GLOBAL"]
    );
}

#[test]
fn keeps_other_groups_sorted_without_global() {
    let mut proxies = HashMap::new();
    for name in ["乙", "甲", "丙"] {
        proxies.insert(
            name.to_string(),
            serde_json::from_value(serde_json::json!({
                "name": name, "type": "Selector", "all": ["节点"], "now": "节点"
            }))
            .unwrap(),
        );
    }
    let groups = build_group_states(&proxies, None, false);
    assert_eq!(
        groups
            .iter()
            .map(|group| group.name.as_str())
            .collect::<Vec<_>>(),
        vec!["丙", "乙", "甲"]
    );
}

#[test]
fn clear_runtime_removes_groups_and_invalidates_requests() {
    let state = new_state(PathBuf::new());
    let mut proxies = HashMap::new();
    proxies.insert(
        "组".to_string(),
        serde_json::from_value(serde_json::json!({
            "name": "组", "type": "Selector", "all": ["节点"]
        }))
        .unwrap(),
    );

    let (refresh_token, selection_token) = {
        let mut view = state.lock().unwrap();
        view.merge_proxies(&proxies, None, false);
        view.loaded_probe_visible = true;
        view.loaded_probe_proxy = Some("NodeA".into());
        view.loading = true;
        view.error = "旧错误".to_string();
        (view.refresh_token, view.selection_token)
    };

    clear_runtime(
        &state,
        CoreState {
            running: false,
            generation: 2,
            config_version: 0,
        },
    );

    let view = state.lock().unwrap();
    assert!(view.groups.is_empty());
    assert!(!view.loading);
    assert!(!view.loaded_probe_visible);
    assert_eq!(view.loaded_probe_proxy, None);
    assert!(view.error.is_empty());
    assert_ne!(view.refresh_token, refresh_token);
    assert_ne!(view.selection_token, selection_token);
    assert_eq!(view.refresh_token, view.selection_token);
}

#[test]
fn merge_proxies_preserves_first_duplicate_node_state() {
    let mut state = ProxyViewState::default();
    state.groups.push(ProxyGroupState {
        name: "组".to_string(),
        now: String::new(),
        test_url: DEFAULT_TEST_URL.to_string(),
        open: true,
        testing: false,
        test_token: 0,
        nodes: vec![
            node_state("节点", "旧类型 1", 111, 1),
            node_state("节点", "旧类型 2", 222, 2),
        ],
    });
    let mut proxies = HashMap::new();
    proxies.insert(
        "组".to_string(),
        serde_json::from_value(serde_json::json!({
            "name": "组", "type": "Selector", "all": ["节点"]
        }))
        .unwrap(),
    );
    proxies.insert(
        "节点".to_string(),
        serde_json::from_value(serde_json::json!({
            "name": "节点", "type": "Http"
        }))
        .unwrap(),
    );

    state.merge_proxies(&proxies, None, false);

    let node = &state.groups[0].nodes[0];
    assert_eq!(node.latency, 111);
    assert_eq!(node.operation_token, 1);
    assert_eq!(node.type_, "Http");
}

#[test]
fn toggles_probe_group_visibility_and_always_hides_from_global_members() {
    let mut proxies = HashMap::new();
    for (name, all) in [
        ("GLOBAL", vec!["ProbeProxy", "策略组A", "节点1"]),
        ("ProbeProxy", vec!["策略组A", "节点1"]),
        ("策略组A", vec!["节点1"]),
    ] {
        proxies.insert(
            name.to_string(),
            serde_json::from_value(serde_json::json!({
                "name": name, "type": "Selector", "all": all, "now": all[0],
            }))
            .unwrap(),
        );
    }

    let hidden_groups = build_group_states(&proxies, Some("ProbeProxy"), false);
    assert_eq!(
        hidden_groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(),
        vec!["策略组A", "GLOBAL"]
    );
    let hidden_global = hidden_groups.iter().find(|g| g.name == "GLOBAL").unwrap();
    assert_eq!(
        hidden_global.nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
        vec!["策略组A", "节点1"]
    );

    let shown_groups = build_group_states(&proxies, Some("ProbeProxy"), true);
    assert_eq!(
        shown_groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(),
        vec!["ProbeProxy", "策略组A", "GLOBAL"]
    );
    let probe_group = shown_groups.iter().find(|g| g.name == "ProbeProxy").unwrap();
    assert_eq!(
        probe_group.nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
        vec!["策略组A", "节点1"]
    );
    let shown_global = shown_groups.iter().find(|g| g.name == "GLOBAL").unwrap();
    assert_eq!(
        shown_global.nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
        vec!["策略组A", "节点1"]
    );
}

#[test]
fn refresh_cache_validates_probe_meta_and_blocks_stale_loading_overwrite() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    crate::event::publish_core_state(false, 1, 1);
    let core_state = CoreState {
        running: false,
        generation: 1,
        config_version: 1,
    };
    let rev: CoreRevision = core_state.revision();
    let state = new_state(PathBuf::new());

    {
        let mut view = state.lock().unwrap();
        view.core_state = core_state;
        view.loaded_revision = Some(rev);
        view.loaded_probe_visible = true;
        view.loaded_probe_proxy = Some("NodeA".into());
        view.rendered_revision = Some(view.data_revision);
    }

    let hit_meta = ProbeViewMeta {
        show_probe_group: true,
        probe_proxy: Some("NodeA".into()),
    };
    assert!(matches!(plan_refresh_request(&state, core_state, &hit_meta), RefreshPlan::Skip));
    assert!(!state.lock().unwrap().loading);

    let changed_proxy_meta = ProbeViewMeta {
        show_probe_group: true,
        probe_proxy: Some("NodeB".into()),
    };
    let token = match plan_refresh_request(&state, core_state, &changed_proxy_meta) {
        RefreshPlan::Fetch(t) => t,
        _ => panic!("probe_proxy 变化应触发刷新"),
    };
    assert!(state.lock().unwrap().loading);
    assert!(!is_selection_token_current(&state, token - 1, core_state));
    assert!(is_selection_token_current(&state, token, core_state));

    let stale_state = CoreState {
        running: false,
        generation: 1,
        config_version: 2,
    };
    assert!(matches!(plan_refresh_request(&state, stale_state, &hit_meta), RefreshPlan::Skip));
    crate::event::publish_core_state(false, 0, 0);
}

#[test]
fn sync_selected_probe_proxy_updates_only_probe_proxy_and_respects_stale_token() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    crate::event::publish_core_state(false, 1, 3);
    let core_state = CoreState {
        running: false,
        generation: 1,
        config_version: 3,
    };
    let root = std::env::temp_dir().join(format!("vague_proxy_sync_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("data")).unwrap();
    crate::app::probe_config::init_test_state(&root);
    crate::app::probe_config::try_update(|cfg| {
        cfg.enabled = false;
        cfg.probe_proxy = Some("NodeA".into());
    })
    .unwrap();

    let state = new_state(root.clone());
    {
        let mut view = state.lock().unwrap();
        view.core_state = core_state;
        view.selection_token = 10;
    }
    assert!(!is_selection_token_current(&state, 9, core_state));
    assert!(is_selection_token_current(&state, 10, core_state));

    let ok = crate::runtime::block(sync_selected_probe_proxy("NodeB".into()));
    assert!(ok);
    let updated = crate::app::probe_config::get();
    assert!(!updated.enabled);
    assert_eq!(updated.probe_proxy.as_deref(), Some("NodeB"));
    crate::event::publish_core_state(false, 0, 0);
    let _ = std::fs::remove_dir_all(&root);
}
