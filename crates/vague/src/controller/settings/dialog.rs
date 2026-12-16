// 设置页弹窗管理：列表弹窗（保存入草稿）与 Windows UWP 回环弹窗（独立生效）。

use slint::{ComponentHandle, Model, ModelRc, VecModel, Weak};

use crate::app::{config, probe_config};
use crate::controller::common::ui;
use crate::{ListEntry, MainWindow, SettingsModel, ToastVariant, UwpRow};

use super::validation::{default_list, list_summary, normalize_list_items, validate_list};
use super::{SettingsViewState, SharedSettingsState, lock_state, next_token};

pub(super) fn enabled_uwp_packages(apps: &[crate::desktop::UwpApp]) -> Vec<String> {
    apps.iter()
        .filter(|app| app.enabled)
        .map(|app| app.package_family_name.clone())
        .collect()
}

pub(super) fn render_uwp(window: &MainWindow, state: &SettingsViewState) {
    let query = state.uwp_query.to_ascii_lowercase();
    let rows = state
        .uwp_apps
        .iter()
        .filter(|app| {
            query.is_empty()
                || app.name.to_ascii_lowercase().contains(&query)
                || app
                    .package_family_name
                    .to_ascii_lowercase()
                    .contains(&query)
        })
        .map(|app| UwpRow {
            name: app.name.clone().into(),
            package_family_name: app.package_family_name.clone().into(),
            enabled: state.uwp_draft.contains(&app.package_family_name),
        })
        .collect::<Vec<_>>();
    let model = window.global::<SettingsModel>();
    let current = model.get_uwp_apps();
    if current
        .as_any()
        .downcast_ref::<VecModel<UwpRow>>()
        .is_some()
    {
        ui::sync_vec_model(&current, rows);
    } else {
        model.set_uwp_apps(ModelRc::new(VecModel::from(rows)));
    }
}

pub(super) fn render_list_editor(window: &MainWindow, state: &SettingsViewState) {
    let rows = state
        .dialog_list_items
        .iter()
        .map(|value| ListEntry {
            value: value.clone().into(),
        })
        .collect::<Vec<_>>();
    let model = window.global::<SettingsModel>();
    let current = model.get_dialog_list_items();
    if current
        .as_any()
        .downcast_ref::<VecModel<ListEntry>>()
        .is_some()
    {
        ui::sync_vec_model(&current, rows);
    } else {
        model.set_dialog_list_items(ModelRc::new(VecModel::from(rows)));
    }
}

/// 释放对话框临时缓存，并使已关闭 UWP 对话框的异步结果失效。
pub(super) fn release_dialog_state(window: Option<&MainWindow>, state: &mut SettingsViewState) {
    state.uwp_apps = Vec::new();
    state.uwp_draft = Vec::new();
    state.uwp_query = String::new();
    state.dialog_list_items = Vec::new();
    state.uwp_token = state.uwp_token.wrapping_add(1).max(1);

    if let Some(window) = window {
        let model = window.global::<SettingsModel>();
        model.set_uwp_apps(ModelRc::new(VecModel::default()));
        model.set_uwp_search("".into());
        model.set_dialog_list_items(ModelRc::new(VecModel::default()));
        model.set_dialog_list_new_draft("".into());
    }
}

pub fn open_list(weak: Weak<MainWindow>, state: SharedSettingsState, kind: i32) {
    let Some(window) = weak.upgrade() else {
        return;
    };
    let mut view = lock_state(&state);
    if view.applying_settings || view.operation_busy {
        return;
    }
    let values = match kind {
        0 => view.draft.tun.exclude_address.clone(),
        2 => view.draft.proxy.bypass_list.clone(),
        3 => view.probe_draft.skip_list.clone(),
        _ => return,
    };
    view.dialog_list_items = values;
    render_list_editor(&window, &view);
    drop(view);
    let model = window.global::<SettingsModel>();
    model.set_dialog_list_kind(kind);
    model.set_dialog_list_new_draft("".into());
    model.set_dialog_kind(1);
}

pub fn edit_list_item(
    _weak: Weak<MainWindow>,
    state: SharedSettingsState,
    index: i32,
    value: String,
) {
    let mut view = lock_state(&state);
    if let Some(item) = view.dialog_list_items.get_mut(index as usize) {
        *item = value;
    }
}

pub fn add_list_item(weak: Weak<MainWindow>, state: SharedSettingsState, value: String) {
    let value = value.trim();
    if value.is_empty() {
        return;
    }
    let mut view = lock_state(&state);
    view.dialog_list_items.push(value.to_string());
    if let Some(window) = weak.upgrade() {
        render_list_editor(&window, &view);
        window
            .global::<SettingsModel>()
            .set_dialog_list_new_draft("".into());
    }
}

pub fn remove_list_item(weak: Weak<MainWindow>, state: SharedSettingsState, index: i32) {
    let mut view = lock_state(&state);
    let index = index as usize;
    if index >= view.dialog_list_items.len() {
        return;
    }
    view.dialog_list_items.remove(index);
    if let Some(window) = weak.upgrade() {
        render_list_editor(&window, &view);
    }
}

pub fn reset_list(weak: Weak<MainWindow>, state: SharedSettingsState, kind: i32) {
    let Some(values) = default_list(kind) else {
        return;
    };
    let mut view = lock_state(&state);
    view.dialog_list_items = values;
    if let Some(window) = weak.upgrade() {
        render_list_editor(&window, &view);
        window
            .global::<SettingsModel>()
            .set_dialog_list_new_draft("".into());
    }
}

/// 列表弹窗保存：仅归一化与校验后写入临时草稿并重算脏检，不立即落盘或触发外部动作。
pub fn save_list(weak: Weak<MainWindow>, state: SharedSettingsState, kind: i32) {
    let raw = lock_state(&state).dialog_list_items.clone();
    let values = if kind == 3 {
        probe_config::normalize_skip_list(&raw)
    } else {
        normalize_list_items(&raw)
    };
    if let Err(error) = validate_list(kind, &values) {
        crate::log::error(format_args!("列表设置校验失败：{error}"));
        if let Some(window) = weak.upgrade() {
            ui::show_toast(&window, &error, ToastVariant::Error);
        }
        return;
    }
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    let window = weak.upgrade();
    let mut view = lock_state(&state);
    if !apply_list_to_draft(&mut view, kind, &values) {
        return;
    }
    let dirty = view.recompute_dirty(&committed, &committed_probe);
    if let Some(window) = window.as_ref() {
        let model = window.global::<SettingsModel>();
        match kind {
            0 => model.set_tun_exclude_address_summary(list_summary(&values).into()),
            2 => model.set_bypass_list_summary(list_summary(&values).into()),
            3 => model.set_probe_skip_list_summary(list_summary(&values).into()),
            _ => {}
        }
        model.set_settings_dirty(dirty);
        model.set_dialog_kind(0);
    }
    release_dialog_state(window.as_ref(), &mut view);
}

pub(super) fn apply_list_to_draft(
    view: &mut SettingsViewState,
    kind: i32,
    values: &[String],
) -> bool {
    match kind {
        0 => view.draft.tun.exclude_address = values.to_vec(),
        2 => view.draft.proxy.bypass_list = values.to_vec(),
        3 => view.probe_draft.skip_list = values.to_vec(),
        _ => return false,
    }
    true
}

pub fn open_uwp(weak: Weak<MainWindow>, state: SharedSettingsState) {
    let Some(window) = weak.upgrade() else {
        return;
    };
    {
        let mut view = lock_state(&state);
        if view.applying_settings || view.operation_busy {
            return;
        }
        release_dialog_state(Some(&window), &mut view);
    }
    window.global::<SettingsModel>().set_dialog_kind(2);
    load_uwp_async(weak, state);
}

fn load_uwp_async(weak: Weak<MainWindow>, state: SharedSettingsState) {
    if !cfg!(windows) {
        return;
    }
    let token = {
        let mut view = lock_state(&state);
        let token = next_token(&mut view);
        view.uwp_token = token;
        token
    };
    crate::runtime::spawn_blocking(move || {
        let result = crate::desktop::list_uwp_apps();
        if let Err(error) = &result {
            crate::log::error(format_args!("加载 UWP 列表失败：{error}"));
        }
        ui::invoke_ui(&weak, "设置页 UI 回调失败", move |window| {
            let mut view = lock_state(&state);
            if view.uwp_token != token {
                return;
            }
            match result {
                Ok(apps) => {
                    view.uwp_draft = enabled_uwp_packages(&apps);
                    view.uwp_apps = apps;
                    render_uwp(&window, &view);
                }
                Err(error) => ui::show_toast(
                    &window,
                    &format!("加载 UWP 列表失败：{error}"),
                    ToastVariant::Error,
                ),
            }
        });
    });
}

pub fn search_uwp(state: SharedSettingsState, value: String, weak: Weak<MainWindow>) {
    let mut view = lock_state(&state);
    view.uwp_query = value;
    if let Some(window) = weak.upgrade() {
        render_uwp(&window, &view);
    }
}

pub fn toggle_uwp(
    weak: Weak<MainWindow>,
    state: SharedSettingsState,
    package_family_name: String,
    enabled: bool,
) {
    if package_family_name.trim().is_empty() {
        return;
    }
    let Some(window) = weak.upgrade() else {
        return;
    };
    let mut view = lock_state(&state);
    if view.operation_busy
        || !view
            .uwp_apps
            .iter()
            .any(|app| app.package_family_name == package_family_name)
    {
        return;
    }
    if enabled {
        if !view.uwp_draft.contains(&package_family_name) {
            view.uwp_draft.push(package_family_name);
        }
    } else {
        view.uwp_draft.retain(|value| value != &package_family_name);
    }
    render_uwp(&window, &view);
}

pub(super) fn uwp_changes(current: &[String], desired: &[String]) -> Vec<(String, bool)> {
    let mut changes = current
        .iter()
        .filter(|value| !desired.contains(value))
        .cloned()
        .map(|value| (value, false))
        .collect::<Vec<_>>();
    changes.extend(
        desired
            .iter()
            .filter(|value| !current.contains(value))
            .cloned()
            .map(|value| (value, true)),
    );
    changes
}

struct UwpSavePlan {
    current: Vec<String>,
    changes: Vec<(String, bool)>,
    token: u64,
}

/// Windows UWP 回环代理直接操作 AppContainer 系统状态，保持弹窗独立保存生效。
pub fn save_uwp(weak: Weak<MainWindow>, state: SharedSettingsState) {
    let Some(UwpSavePlan {
        current,
        changes,
        token,
    }) = begin_uwp_save(&weak, &state)
    else {
        return;
    };
    if let Some(window) = weak.upgrade() {
        window.global::<SettingsModel>().set_operation_busy(true);
    }
    crate::runtime::spawn_blocking(move || {
        let result = crate::desktop::set_uwp_loopback_batch(&changes);
        if let Err(error) = &result {
            crate::log::error(format_args!("UWP 回环设置失败：{error}"));
        }
        ui::invoke_ui(&weak, "设置页 UI 回调失败", move |window| {
            finish_uwp_save(&window, &state, token, current, result);
        });
    });
}

fn begin_uwp_save(weak: &Weak<MainWindow>, state: &SharedSettingsState) -> Option<UwpSavePlan> {
    let mut view = lock_state(state);
    if view.operation_busy || view.applying_settings {
        return None;
    }
    let current = enabled_uwp_packages(&view.uwp_apps);
    let changes = uwp_changes(&current, &view.uwp_draft);
    if changes.is_empty() {
        let window = weak.upgrade();
        if let Some(window) = window.as_ref() {
            window.global::<SettingsModel>().set_dialog_kind(0);
        }
        release_dialog_state(window.as_ref(), &mut view);
        return None;
    }
    view.operation_busy = true;
    let token = next_token(&mut view);
    view.uwp_token = token;
    Some(UwpSavePlan {
        current,
        changes,
        token,
    })
}

fn finish_uwp_save(
    window: &MainWindow,
    state: &SharedSettingsState,
    token: u64,
    current: Vec<String>,
    result: Result<(), String>,
) {
    let mut view = lock_state(state);
    if view.next_token != token {
        return;
    }
    view.operation_busy = false;
    window.global::<SettingsModel>().set_operation_busy(false);
    match result {
        Ok(()) => {
            window.global::<SettingsModel>().set_dialog_kind(0);
            release_dialog_state(Some(window), &mut view);
            ui::show_toast(window, "UWP 回环设置已更新", ToastVariant::Success);
        }
        Err(error) => {
            view.uwp_draft = current;
            render_uwp(window, &view);
            ui::show_toast(
                window,
                &format!("UWP 回环设置失败：{error}"),
                ToastVariant::Error,
            );
        }
    }
}

pub fn close_dialog(weak: Weak<MainWindow>, state: SharedSettingsState) {
    let window = weak.upgrade();
    let mut view = lock_state(&state);
    if let Some(window) = window.as_ref() {
        let model = window.global::<SettingsModel>();
        if model.get_dialog_kind() == 2 && view.operation_busy {
            view.operation_busy = false;
            model.set_operation_busy(false);
        }
        model.set_dialog_kind(0);
    }
    release_dialog_state(window.as_ref(), &mut view);
}
