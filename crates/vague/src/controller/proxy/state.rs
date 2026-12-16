use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::clash::api::ProxyEntry;
use crate::consts::DEFAULT_TEST_URL;
use crate::event::{CoreRevision, CoreState};

use super::ui_sync::to_slint_group;

pub(super) const LATENCY_UNTESTED: i32 = 0;
pub(super) const LATENCY_TESTING: i32 = 1;
pub(super) const LATENCY_SUCCESS: i32 = 2;
pub(super) const LATENCY_FAILED: i32 = 3;

#[derive(Clone, Debug)]
pub(super) struct ProxyNodeState {
    pub(super) name: String,
    pub(super) type_: String,
    pub(super) latency: i32,
    pub(super) latency_state: i32,
    pub(super) operation_token: u64,
    pub(super) result_override: bool,
}

#[derive(Clone, Debug)]
pub(super) struct ProxyGroupState {
    pub(super) name: String,
    pub(super) now: String,
    pub(super) test_url: String,
    pub(super) open: bool,
    pub(super) testing: bool,
    pub(super) test_token: u64,
    pub(super) nodes: Vec<ProxyNodeState>,
}

#[derive(Debug, Default)]
pub struct ProxyViewState {
    pub(super) root: PathBuf,
    pub(super) groups: Vec<ProxyGroupState>,
    pub(super) loading: bool,
    pub(super) error: String,
    pub(super) core_state: CoreState,
    pub(super) next_token: u64,
    pub(super) refresh_token: u64,
    pub(super) selection_token: u64,
    pub(super) loaded_revision: Option<CoreRevision>,
    pub(super) loaded_probe_visible: bool,
    pub(super) loaded_probe_proxy: Option<String>,
    pub(super) loading_revision: Option<CoreRevision>,
    pub(super) data_revision: u64,
    pub(super) rendered_revision: Option<u64>,
}

pub type SharedProxyState = Arc<Mutex<ProxyViewState>>;

pub fn new_state(root: PathBuf) -> SharedProxyState {
    Arc::new(Mutex::new(ProxyViewState {
        root,
        ..ProxyViewState::default()
    }))
}

/// 清空核心运行期间的代理数据，并使未完成请求失效。
pub fn clear_runtime(state: &SharedProxyState, core_state: CoreState) {
    let mut view = crate::controller::common::ui::lock_unpoisoned(state);
    view.groups.clear();
    view.loading = false;
    view.error.clear();
    view.core_state = core_state;
    let token = next_token(&mut view);
    view.refresh_token = token;
    view.selection_token = token;
    view.loaded_revision = None;
    view.loaded_probe_visible = false;
    view.loaded_probe_proxy = None;
    view.loading_revision = None;
    view.mark_dirty();
}

pub(super) fn next_token(state: &mut ProxyViewState) -> u64 {
    state.next_token = state.next_token.wrapping_add(1).max(1);
    state.next_token
}

fn initial_latency(entry: &ProxyEntry) -> (i32, i32) {
    entry
        .history
        .iter()
        .rev()
        .find(|history| history.delay > 0)
        .map(|history| (history.delay as i32, LATENCY_SUCCESS))
        .unwrap_or((LATENCY_UNTESTED, LATENCY_UNTESTED))
}

fn build_node_state(name: &str, proxies: &HashMap<String, ProxyEntry>) -> ProxyNodeState {
    let (latency, latency_state) = proxies
        .get(name)
        .map(initial_latency)
        .unwrap_or((LATENCY_UNTESTED, LATENCY_UNTESTED));
    ProxyNodeState {
        name: name.to_string(),
        type_: proxies
            .get(name)
            .map(|entry| entry.type_.clone())
            .unwrap_or_else(|| "未知".to_string()),
        latency,
        latency_state,
        operation_token: 0,
        result_override: false,
    }
}

pub(super) fn build_group_states(
    proxies: &HashMap<String, ProxyEntry>,
    probe_group_name: Option<&str>,
    show_probe_group: bool,
) -> Vec<ProxyGroupState> {
    let mut groups: Vec<_> = proxies
        .values()
        .filter(|entry| {
            !entry.all.is_empty()
                && (show_probe_group || probe_group_name.is_none_or(|probe| entry.name != probe))
        })
        .map(|group| ProxyGroupState {
            name: group.name.clone(),
            now: group.now.clone().unwrap_or_default(),
            test_url: group
                .test_url
                .clone()
                .filter(|url| !url.is_empty())
                .unwrap_or_else(|| DEFAULT_TEST_URL.to_string()),
            open: false,
            testing: false,
            test_token: 0,
            nodes: group
                .all
                .iter()
                .filter(|name| probe_group_name.is_none_or(|probe| name.as_str() != probe))
                .map(|name| build_node_state(name, proxies))
                .collect(),
        })
        .collect();
    groups.sort_by(
        |left, right| match (left.name.as_str(), right.name.as_str()) {
            ("GLOBAL", "GLOBAL") => std::cmp::Ordering::Equal,
            ("GLOBAL", _) => std::cmp::Ordering::Greater,
            (_, "GLOBAL") => std::cmp::Ordering::Less,
            _ => left.name.cmp(&right.name),
        },
    );
    groups
}

fn restore_group_ui_state(group: &mut ProxyGroupState, old_group: &ProxyGroupState) {
    group.open = old_group.open;
    group.testing = old_group.testing && !old_group.nodes.is_empty();
    group.test_token = old_group.test_token;

    let mut old_nodes = HashMap::with_capacity(old_group.nodes.len());
    for old_node in &old_group.nodes {
        old_nodes.entry(old_node.name.as_str()).or_insert(old_node);
    }
    for node in &mut group.nodes {
        if let Some(old_node) = old_nodes.get(node.name.as_str())
            && (old_node.result_override || old_node.latency_state == LATENCY_TESTING)
        {
            node.latency = old_node.latency;
            node.latency_state = old_node.latency_state;
            node.operation_token = old_node.operation_token;
            node.result_override = old_node.result_override;
        }
    }
    if group.testing {
        group.testing = group
            .nodes
            .iter()
            .any(|node| node.latency_state == LATENCY_TESTING);
    }
}

impl ProxyViewState {
    pub(super) fn mark_dirty(&mut self) {
        self.data_revision = self.data_revision.wrapping_add(1).max(1);
    }

    pub(super) fn is_refresh_cache_valid(
        &self,
        revision: CoreRevision,
        show_probe_group: bool,
        current_probe_proxy: Option<&str>,
    ) -> bool {
        self.loaded_revision == Some(revision)
            && self.loaded_probe_visible == show_probe_group
            && self.loaded_probe_proxy.as_deref() == current_probe_proxy
    }

    pub(super) fn merge_proxies(
        &mut self,
        proxies: &HashMap<String, ProxyEntry>,
        probe_group_name: Option<&str>,
        show_probe_group: bool,
    ) {
        let old_groups: HashMap<_, _> = self
            .groups
            .drain(..)
            .map(|group| (group.name.clone(), group))
            .collect();

        self.groups = build_group_states(proxies, probe_group_name, show_probe_group)
            .into_iter()
            .map(|mut group| {
                if let Some(old_group) = old_groups.get(&group.name) {
                    restore_group_ui_state(&mut group, old_group);
                }
                group
            })
            .collect();
    }

    pub(super) fn set_loading(&mut self, loading: bool) {
        self.loading = loading;
    }

    pub(super) fn to_slint_groups(&self) -> Vec<crate::ProxyGroup> {
        self.groups.iter().map(to_slint_group).collect()
    }
}
