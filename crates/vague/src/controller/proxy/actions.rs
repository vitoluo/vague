use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use slint::Weak;

use crate::MainWindow;
use crate::clash::api::{self, ApiError, ProxyEntry};
use crate::controller::settings::{self, SharedSettingsState};
use crate::event::CoreState;

use super::probe_sync::{
    ProbeViewMeta, is_selection_token_current, load_probe_view_meta, sync_selected_probe_proxy,
};
use super::state::{SharedProxyState, next_token};
use super::ui_sync::{set_ui_model, set_ui_state, update_group_row};

type ProxyMapResult = Result<(HashMap<String, ProxyEntry>, Option<String>), ApiError>;

#[derive(Clone, Copy)]
enum ProxyListOrigin {
    Refresh,
    Selection,
}

pub(super) enum RefreshPlan {
    Skip,
    SyncUiOnly,
    Fetch(u64),
}

fn finish_proxy_list_update(
    window: &MainWindow,
    state: &SharedProxyState,
    token: u64,
    core_state: CoreState,
    origin: ProxyListOrigin,
    result: ProxyMapResult,
    meta: ProbeViewMeta,
) -> bool {
    let mut view = crate::controller::common::ui::lock_unpoisoned(state);
    let active_token = match origin {
        ProxyListOrigin::Refresh => view.refresh_token,
        ProxyListOrigin::Selection => view.selection_token,
    };
    if active_token != token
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
            view.error = format_error(prefix, &error);
        }
    }
    view.loading_revision = None;
    view.set_loading(false);
    view.mark_dirty();
    set_ui_model(window, &view);
    view.rendered_revision = Some(view.data_revision);
    true
}

fn sync_inactive_refresh_ui(weak: &Weak<MainWindow>, state: SharedProxyState, core_state: CoreState) {
    crate::controller::common::ui::invoke_ui(weak, "代理页 UI 回调失败", move |window| {
        if !core_state.is_current() {
            return;
        }
        let mut view = crate::controller::common::ui::lock_unpoisoned(&state);
        if view.core_state == core_state {
            set_ui_model(&window, &view);
            view.rendered_revision = Some(view.data_revision);
        }
    });
}

pub(super) fn plan_refresh_request(
    state: &SharedProxyState,
    core_state: CoreState,
    meta: &ProbeViewMeta,
) -> RefreshPlan {
    if !core_state.is_current() {
        return RefreshPlan::Skip;
    }
    let mut view = crate::controller::common::ui::lock_unpoisoned(state);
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
        return if view.rendered_revision != Some(view.data_revision) {
            RefreshPlan::SyncUiOnly
        } else {
            RefreshPlan::Skip
        };
    }
    let token = next_token(&mut view);
    view.refresh_token = token;
    view.selection_token = token;
    view.loading_revision = Some(rev);
    view.error.clear();
    view.set_loading(true);
    view.mark_dirty();
    RefreshPlan::Fetch(token)
}

fn sync_cached_ui(weak: &Weak<MainWindow>, state: SharedProxyState, core_state: CoreState) {
    crate::controller::common::ui::invoke_ui(weak, "代理页 UI 回调失败", move |window| {
        if !core_state.is_current() {
            return;
        }
        let mut view = crate::controller::common::ui::lock_unpoisoned(&state);
        if view.core_state == core_state && view.rendered_revision != Some(view.data_revision) {
            set_ui_model(&window, &view);
            view.rendered_revision = Some(view.data_revision);
        }
    });
}

pub fn refresh_async(weak: Weak<MainWindow>, state: SharedProxyState, core_state: CoreState) {
    if !core_state.is_current() {
        return;
    }
    if !core_state.running {
        sync_inactive_refresh_ui(&weak, state, core_state);
        return;
    }
    let root = crate::controller::common::ui::lock_unpoisoned(&state).root.clone();
    crate::runtime::spawn_task(async move {
        let meta = load_probe_view_meta(root).await;
        let token = match plan_refresh_request(&state, core_state, &meta) {
            RefreshPlan::Skip => return,
            RefreshPlan::SyncUiOnly => {
                sync_cached_ui(&weak, state, core_state);
                return;
            }
            RefreshPlan::Fetch(token) => token,
        };
        let loading_state = Arc::clone(&state);
        crate::controller::common::ui::invoke_ui(&weak, "代理页 UI 回调失败", move |window| {
            if !core_state.is_current() {
                return;
            }
            let view = crate::controller::common::ui::lock_unpoisoned(&loading_state);
            if view.refresh_token == token && view.core_state == core_state {
                set_ui_state(&window, &view);
            }
        });
        let result = api::get_proxies().await;
        if let Err(error) = &result {
            crate::log::error(format_args!("加载代理数据失败：{error}"));
        }
        crate::controller::common::ui::invoke_ui(&weak, "代理页 UI 回调失败", move |window| {
            finish_proxy_list_update(
                &window,
                &state,
                token,
                core_state,
                ProxyListOrigin::Refresh,
                result,
                meta,
            );
        });
    });
}

pub fn toggle_group(weak: Weak<MainWindow>, state: SharedProxyState, index: i32) {
    let Some(window) = weak.upgrade() else { return };
    let mut view = crate::controller::common::ui::lock_unpoisoned(&state);
    if let Some(group) = view.groups.get_mut(index.max(0) as usize) {
        group.open = !group.open;
        view.mark_dirty();
    }
    update_group_row(&window, &view, index.max(0) as usize);
    view.rendered_revision = Some(view.data_revision);
}

fn prepare_selection_request(
    weak: &Weak<MainWindow>,
    state: &SharedProxyState,
    group_index: i32,
    node_index: i32,
) -> Option<(String, String, u64, CoreState, PathBuf)> {
    let core_state = *crate::event::subscribe_core_state().borrow();
    if !core_state.running || !core_state.is_current() {
        return None;
    }
    let mut view = crate::controller::common::ui::lock_unpoisoned(state);
    if view.core_state != core_state {
        view.core_state = core_state;
        view.loaded_revision = None;
        view.loaded_probe_visible = false;
        view.loaded_probe_proxy = None;
        view.loading_revision = None;
    }
    let group = view.groups.get(group_index.max(0) as usize)?;
    let node = group.nodes.get(node_index.max(0) as usize)?;
    let group_name = group.name.clone();
    let node_name = node.name.clone();
    let root = view.root.clone();
    let token = next_token(&mut view);
    view.selection_token = token;
    view.refresh_token = token;
    view.error.clear();
    view.set_loading(true);
    view.mark_dirty();
    if let Some(window) = weak.upgrade() {
        set_ui_state(&window, &view);
    }
    view.loading_revision = Some(core_state.revision());
    Some((group_name, node_name, token, core_state, root))
}

pub fn select_node_async(
    weak: Weak<MainWindow>,
    state: SharedProxyState,
    settings_state: SharedSettingsState,
    group_index: i32,
    node_index: i32,
) {
    let Some((group_name, node_name, token, core_state, root)) =
        prepare_selection_request(&weak, &state, group_index, node_index)
    else {
        return;
    };
    crate::runtime::spawn_task(async move {
        let result = match api::select_proxy(&group_name, &node_name).await {
            Ok(()) => api::get_proxies().await,
            Err(error) => Err(error),
        };
        if let Err(error) = &result {
            crate::log::error(format_args!(
                "选择代理节点失败，组={group_name}，节点={node_name}：{error}"
            ));
        }
        let synced_probe_proxy = match &result {
            Ok((_, Some(probe_group_name)))
                if probe_group_name == &group_name
                    && is_selection_token_current(&state, token, core_state)
                    && sync_selected_probe_proxy(node_name.clone()).await =>
            {
                Some(node_name)
            }
            _ => None,
        };
        let meta = load_probe_view_meta(root).await;
        crate::controller::common::ui::invoke_ui(&weak, "代理页 UI 回调失败", move |window| {
            let applied = finish_proxy_list_update(
                &window,
                &state,
                token,
                core_state,
                ProxyListOrigin::Selection,
                result,
                meta,
            );
            if applied && let Some(target) = synced_probe_proxy {
                settings::sync_probe_proxy(&window, &settings_state, &target);
            }
        });
    });
}

fn format_error(prefix: &str, error: &ApiError) -> String {
    format!("{prefix}：{error}")
}
