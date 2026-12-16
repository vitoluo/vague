// 设置页探测设置标签：探测目标异步刷新与草稿编辑。

use std::sync::Arc;

use slint::{ComponentHandle, Model, ModelRc, VecModel, Weak};

use crate::app::{config, probe_config};
use crate::clash::api::{self, ProxyEntry};
use crate::controller::common::ui;
use crate::{MainWindow, SelectItem, SettingsModel, ToastVariant};

use super::validation::{list_summary, parse_probe_value};
use super::{SettingsViewState, SharedSettingsState, lock_state};

#[derive(Debug, Clone)]
pub(crate) struct ProbeTarget {
    pub name: String,
    pub label: String,
}

pub(super) fn clear_probe_targets(view: &mut SettingsViewState) {
    view.probe_targets.clear();
    view.probe_targets_revision = None;
    view.probe_targets_loading_revision = None;
    view.probe_targets_token = view.probe_targets_token.wrapping_add(1).max(1);
}

fn is_non_proxy_target(entry: &ProxyEntry) -> bool {
    matches!(
        entry.type_.to_ascii_lowercase().as_str(),
        "direct" | "reject"
    )
}

pub(crate) fn build_probe_targets(
    proxies: &std::collections::HashMap<String, ProxyEntry>,
    probe_group_name: Option<&str>,
) -> Vec<ProbeTarget> {
    let Some(group_name) = probe_group_name.filter(|name| !name.trim().is_empty()) else {
        return Vec::new();
    };
    let Some(group) = proxies.get(group_name) else {
        return Vec::new();
    };
    let mut seen = std::collections::HashSet::new();
    let mut targets = group
        .all
        .iter()
        .filter_map(|member| {
            if member == group_name
                || member.eq_ignore_ascii_case("GLOBAL")
                || member.eq_ignore_ascii_case("DIRECT")
                || member.eq_ignore_ascii_case("REJECT")
                || !seen.insert(member.as_str())
            {
                return None;
            }
            let entry = proxies.get(member)?;
            if is_non_proxy_target(entry) {
                return None;
            }
            let kind = if entry.all.is_empty() {
                "节点"
            } else {
                "策略组"
            };
            Some(ProbeTarget {
                name: entry.name.clone(),
                label: format!("{kind} · {}", entry.name),
            })
        })
        .collect::<Vec<_>>();
    targets.sort_by(|left, right| left.label.cmp(&right.label));
    targets
}

pub(super) fn render_probe_settings(window: &MainWindow, state: &SettingsViewState) {
    let probe = &state.probe_draft;
    let selected_index = probe
        .probe_proxy
        .as_deref()
        .and_then(|name| {
            state
                .probe_targets
                .iter()
                .position(|target| target.name == name)
        })
        .map(|index| index as i32)
        .unwrap_or(-1);
    let target_show_text = if selected_index < 0 {
        probe
            .probe_proxy
            .as_ref()
            .map(|name| format!("当前不可用：{name}"))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let items = state
        .probe_targets
        .iter()
        .map(|target| SelectItem {
            value: target.name.clone().into(),
            label: target.label.clone().into(),
        })
        .collect::<Vec<_>>();
    let model = window.global::<SettingsModel>();
    sync_probe_target_items(&model, items);
    model.set_probe_target_index(selected_index);
    model.set_probe_target_show_text(target_show_text.into());
    model.set_probe_target_valid(selected_index >= 0);
    model.set_probe_enabled(probe.enabled);
    model.set_probe_connect_timeout_seconds(
        state.text_draft.probe_connect_timeout_seconds.clone().into(),
    );
    model.set_low_speed_enabled(probe.low_speed.enabled);
    model.set_probe_window_seconds(state.text_draft.probe_window_seconds.clone().into());
    model
        .set_probe_direct_kb_per_second(state.text_draft.probe_direct_kb_per_second.clone().into());
    model.set_probe_proxy_kb_per_second(state.text_draft.probe_proxy_kb_per_second.clone().into());
    model.set_probe_skip_list_summary(list_summary(&probe.skip_list).into());
}

fn sync_probe_target_items(model: &SettingsModel, items: Vec<SelectItem>) {
    let current = model.get_probe_target_items();
    if current
        .as_any()
        .downcast_ref::<VecModel<SelectItem>>()
        .is_some()
    {
        ui::sync_vec_model(&current, items);
    } else {
        model.set_probe_target_items(ModelRc::new(VecModel::from(items)));
    }
}

pub(super) fn refresh_probe_targets(
    weak: Weak<MainWindow>,
    state: SharedSettingsState,
    core_state: crate::event::CoreState,
) {
    if !core_state.running || !core_state.is_current() {
        return;
    }
    let revision = core_state.revision();
    let Some(token) = begin_probe_target_load(&state, revision) else {
        return;
    };
    let pending_state = Arc::clone(&state);
    ui::invoke_ui(&weak, "设置页 UI 回调失败", move |window| {
        if core_state.is_current() {
            let view = ui::lock_unpoisoned(&pending_state);
            render_probe_settings(&window, &view);
        }
    });
    spawn_probe_target_fetch(weak, state, core_state, revision, token);
}

fn begin_probe_target_load(
    state: &SharedSettingsState,
    revision: crate::event::CoreRevision,
) -> Option<u64> {
    let mut view = ui::lock_unpoisoned(state);
    if view.probe_targets_revision == Some(revision)
        || view.probe_targets_loading_revision == Some(revision)
    {
        return None;
    }
    view.probe_targets.clear();
    view.probe_targets_revision = None;
    view.probe_targets_loading_revision = Some(revision);
    view.probe_targets_token = view.probe_targets_token.wrapping_add(1).max(1);
    Some(view.probe_targets_token)
}

fn spawn_probe_target_fetch(
    weak: Weak<MainWindow>,
    state: SharedSettingsState,
    core_state: crate::event::CoreState,
    revision: crate::event::CoreRevision,
    token: u64,
) {
    crate::runtime::spawn_task(async move {
        let result = api::get_proxies().await;
        if let Err(error) = &result {
            crate::log::error(format_args!("加载探测代理目标失败：{error}"));
        }
        let proxies = result.ok();
        ui::invoke_ui(&weak, "设置页 UI 回调失败", move |window| {
            apply_probe_target_fetch_result(&window, &state, core_state, revision, token, proxies);
        });
    });
}

fn apply_probe_target_fetch_result(
    window: &MainWindow,
    state: &SharedSettingsState,
    core_state: crate::event::CoreState,
    revision: crate::event::CoreRevision,
    token: u64,
    fetched: Option<(
        std::collections::HashMap<String, ProxyEntry>,
        Option<String>,
    )>,
) {
    let mut view = ui::lock_unpoisoned(state);
    if view.probe_targets_token != token
        || view.probe_targets_loading_revision != Some(revision)
        || !core_state.is_current()
    {
        return;
    }
    view.probe_targets_loading_revision = None;
    if let Some((proxies, probe_group_name)) = fetched {
        view.probe_targets = build_probe_targets(&proxies, probe_group_name.as_deref());
        view.probe_targets_revision = Some(revision);
    }
    render_probe_settings(window, &view);
}

/// 当后台配置变更触发探测自动关闭时，清空目标缓存并在已初始化时同步设置页草稿与视图。
pub(crate) fn sync_probe_disabled(
    window: &MainWindow,
    state: &SharedSettingsState,
    checked_target: Option<&str>,
) {
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    let mut view = lock_state(state);
    clear_probe_targets(&mut view);
    if !view.initialized {
        return;
    }
    if view.probe_draft.probe_proxy.as_deref() == checked_target {
        view.probe_draft.enabled = false;
        view.probe_draft.probe_proxy = None;
    }
    view.recompute_dirty(&committed, &committed_probe);
    super::set_model(window, &view, &committed);
}

/// 纯状态同步：在代理页切换专属探测策略组后更新设置页草稿并重算脏状态。
pub(super) fn apply_synced_probe_proxy(
    state: &SharedSettingsState,
    committed: &config::Settings,
    committed_probe: &probe_config::ProbeConfig,
    target: &str,
) -> Option<bool> {
    let mut view = lock_state(state);
    if !view.initialized || view.applying_settings {
        return None;
    }
    view.probe_draft.probe_proxy = Some(target.to_owned());
    Some(view.recompute_dirty(committed, committed_probe))
}

/// 代理页切换专属探测策略组后同步设置页的探测代理选项与脏状态。
pub(crate) fn sync_probe_proxy(window: &MainWindow, state: &SharedSettingsState, target: &str) {
    let committed = config::get().settings;
    let Some(committed_probe) = probe_config::try_get() else {
        return;
    };
    let Some(dirty) = apply_synced_probe_proxy(state, &committed, &committed_probe, target) else {
        return;
    };
    let view = lock_state(state);
    render_probe_settings(window, &view);
    window.global::<SettingsModel>().set_settings_dirty(dirty);
}

pub(super) fn select_probe_target(weak: Weak<MainWindow>, state: SharedSettingsState, index: i32) {
    if index < 0 {
        return;
    }
    let current_revision = crate::event::subscribe_core_state().borrow().revision();
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    let mut view = lock_state(&state);
    if view.applying_settings || view.operation_busy {
        return;
    }
    if view.probe_targets_revision != Some(current_revision) {
        return;
    }
    let Some(target) = view.probe_targets.get(index as usize).cloned() else {
        return;
    };
    view.probe_draft.probe_proxy = Some(target.name);
    let dirty = view.recompute_dirty(&committed, &committed_probe);
    if let Some(window) = weak.upgrade() {
        render_probe_settings(&window, &view);
        window.global::<SettingsModel>().set_settings_dirty(dirty);
    }
}

pub(super) fn toggle_probe_enabled(
    weak: Weak<MainWindow>,
    state: SharedSettingsState,
    enabled: bool,
) {
    let current_revision = crate::event::subscribe_core_state().borrow().revision();
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    let mut view = lock_state(&state);
    if view.applying_settings || view.operation_busy {
        return;
    }
    if enabled {
        let target_valid = view.probe_draft.probe_proxy.as_deref().is_some_and(|name| {
            view.probe_targets_revision == Some(current_revision)
                && view.probe_targets.iter().any(|target| target.name == name)
        });
        if !target_valid {
            view.probe_draft.enabled = false;
            if let Some(window) = weak.upgrade() {
                window.global::<SettingsModel>().set_probe_enabled(false);
                ui::show_toast(&window, "请先选择可用的探测代理", ToastVariant::Error);
            }
            return;
        }
    }
    view.probe_draft.enabled = enabled;
    let dirty = view.recompute_dirty(&committed, &committed_probe);
    if let Some(window) = weak.upgrade() {
        let model = window.global::<SettingsModel>();
        model.set_probe_enabled(enabled);
        model.set_settings_dirty(dirty);
    }
}

pub(super) fn submit_probe_connect_timeout_seconds(
    weak: Weak<MainWindow>,
    state: SharedSettingsState,
    value: String,
) {
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    let mut view = lock_state(&state);
    if view.applying_settings || view.operation_busy {
        return;
    }
    view.text_draft.probe_connect_timeout_seconds = value;
    let dirty = view.recompute_dirty(&committed, &committed_probe);
    if let Some(window) = weak.upgrade() {
        window.global::<SettingsModel>().set_settings_dirty(dirty);
    }
}

fn reset_invalid_hidden_low_speed_drafts(
    view: &mut SettingsViewState,
    committed_probe: &probe_config::ProbeConfig,
) {
    if !parse_probe_value(&view.text_draft.probe_window_seconds).is_some_and(|value| value >= 3) {
        view.text_draft.probe_window_seconds = committed_probe.low_speed.window_seconds.to_string();
    }
    let valid_pair = parse_probe_value(&view.text_draft.probe_direct_kb_per_second)
        .zip(parse_probe_value(
            &view.text_draft.probe_proxy_kb_per_second,
        ))
        .is_some_and(|(direct, proxy)| direct >= 1 && proxy > direct);
    if !valid_pair {
        view.text_draft.probe_direct_kb_per_second =
            committed_probe.low_speed.direct_kb_per_second.to_string();
        view.text_draft.probe_proxy_kb_per_second =
            committed_probe.low_speed.proxy_kb_per_second.to_string();
    }
}

pub(super) fn toggle_low_speed_enabled(
    weak: Weak<MainWindow>,
    state: SharedSettingsState,
    enabled: bool,
) {
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    let mut view = lock_state(&state);
    if view.applying_settings || view.operation_busy {
        return;
    }
    view.probe_draft.low_speed.enabled = enabled;
    if !enabled {
        reset_invalid_hidden_low_speed_drafts(&mut view, &committed_probe);
    }
    let dirty = view.recompute_dirty(&committed, &committed_probe);
    if let Some(window) = weak.upgrade() {
        render_probe_settings(&window, &view);
        window.global::<SettingsModel>().set_settings_dirty(dirty);
    }
}

pub(super) fn submit_probe_window_seconds(
    weak: Weak<MainWindow>,
    state: SharedSettingsState,
    value: String,
) {
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    let mut view = lock_state(&state);
    if view.applying_settings || view.operation_busy {
        return;
    }
    view.text_draft.probe_window_seconds = value;
    let dirty = view.recompute_dirty(&committed, &committed_probe);
    if let Some(window) = weak.upgrade() {
        window.global::<SettingsModel>().set_settings_dirty(dirty);
    }
}

pub(super) fn submit_probe_threshold(
    weak: Weak<MainWindow>,
    state: SharedSettingsState,
    value: String,
    proxy: bool,
) {
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    let mut view = lock_state(&state);
    if view.applying_settings || view.operation_busy {
        return;
    }
    if proxy {
        view.text_draft.probe_proxy_kb_per_second = value;
    } else {
        view.text_draft.probe_direct_kb_per_second = value;
    }
    let dirty = view.recompute_dirty(&committed, &committed_probe);
    if let Some(window) = weak.upgrade() {
        window.global::<SettingsModel>().set_settings_dirty(dirty);
    }
}
