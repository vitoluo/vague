// 代理页列表刷新与节点切换状态操作（使用单一 list_token 去重）。

use std::collections::HashMap;
use std::path::PathBuf;

use crate::clash::api::{ApiError, ProxyEntry};
use crate::event::CoreState;
use crate::ui::bridge;

use super::probe_sync::ProbeViewMeta;
use super::state::{SharedProxyState, next_token};

pub(super) type ProxyMapResult = Result<(HashMap<String, ProxyEntry>, Option<String>), ApiError>;

#[derive(Clone, Copy)]
pub(super) enum ProxyListOrigin {
    Refresh,
    Selection,
}

pub(super) enum RefreshPlan {
    Skip,
    Fetch(u64),
}

pub(super) fn plan_refresh_request(
    state: &SharedProxyState,
    core_state: CoreState,
    meta: &ProbeViewMeta,
) -> RefreshPlan {
    if !core_state.is_current() {
        return RefreshPlan::Skip;
    }
    let mut view = bridge::lock_unpoisoned(state);
    if view.core_state != core_state {
        view.core_state = core_state;
        view.loaded_revision = None;
        view.loaded_probe_visible = false;
        view.loaded_probe_proxy = None;
        view.loading_revision = None;
    }
    let rev = core_state.revision();
    if view.is_refresh_cache_valid(rev, meta.show_probe_group, meta.probe_proxy.as_deref())
        || view.loading_revision == Some(rev)
    {
        return RefreshPlan::Skip;
    }
    let token = next_token(&mut view);
    view.list_token = token;
    view.loading_revision = Some(rev);
    view.error.clear();
    view.loading = true;
    RefreshPlan::Fetch(token)
}

pub(super) fn finish_list_update(
    state: &SharedProxyState,
    token: u64,
    core_state: CoreState,
    origin: ProxyListOrigin,
    result: ProxyMapResult,
    meta: ProbeViewMeta,
) -> bool {
    let mut view = bridge::lock_unpoisoned(state);
    if view.list_token != token
        || view.loading_revision != Some(core_state.revision())
        || view.core_state != core_state
        || !core_state.is_current()
    {
        return false;
    }
    match result {
        Ok((proxies, probe_group_name)) => {
            view.merge_proxies(&proxies, probe_group_name.as_deref(), meta.show_probe_group);
            view.error.clear();
            view.loaded_revision = Some(core_state.revision());
            view.loaded_probe_visible = meta.show_probe_group;
            view.loaded_probe_proxy = meta.probe_proxy;
        }
        Err(error) => {
            let prefix = match origin {
                ProxyListOrigin::Refresh => "加载代理数据失败",
                ProxyListOrigin::Selection => "选择代理节点失败",
            };
            view.error = format!("{prefix}：{error}");
        }
    }
    view.loading_revision = None;
    view.loading = false;
    true
}

pub(super) fn toggle_group(state: &SharedProxyState, group_index: usize) {
    let mut view = bridge::lock_unpoisoned(state);
    if let Some(group) = view.groups.get_mut(group_index) {
        group.open = !group.open;
    }
}

pub(super) fn prepare_selection_request(
    state: &SharedProxyState,
    group_index: usize,
    node_index: usize,
) -> Option<(String, String, u64, CoreState, PathBuf)> {
    let core_state = *crate::event::subscribe_core_state().borrow();
    if !core_state.running || !core_state.is_current() {
        return None;
    }
    let mut view = bridge::lock_unpoisoned(state);
    if view.core_state != core_state {
        view.core_state = core_state;
        view.loaded_revision = None;
        view.loaded_probe_visible = false;
        view.loaded_probe_proxy = None;
        view.loading_revision = None;
    }
    let group = view.groups.get(group_index)?;
    let node = group.nodes.get(node_index)?;
    let group_name = group.name.clone();
    let node_name = node.name.clone();
    let root = view.root.clone();
    let token = next_token(&mut view);
    view.list_token = token;
    view.error.clear();
    view.loading = true;
    view.loading_revision = Some(core_state.revision());
    Some((group_name, node_name, token, core_state, root))
}
