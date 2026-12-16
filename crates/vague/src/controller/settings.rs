// 设置页控制器：全量两阶段草稿、脏状态检测与统一「应用设置」入口。

mod apply;
mod dialog;
mod draft;
mod effects;
mod probe;
mod validation;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use slint::{ComponentHandle, Weak};

use crate::app::{config, probe_config};
use crate::controller::common::ui;
use crate::{MainWindow, SettingsModel};

pub use apply::apply_settings;
pub use dialog::{
    add_list_item, close_dialog, edit_list_item, open_list, open_uwp, remove_list_item, reset_list,
    save_list, save_uwp, search_uwp, toggle_uwp,
};
use dialog::{enabled_uwp_packages, render_uwp};
use draft::TextDraft;
use probe::{
    ProbeTarget, clear_probe_targets, refresh_probe_targets, render_probe_settings,
    select_probe_target, submit_probe_connect_timeout_seconds, submit_probe_threshold,
    submit_probe_window_seconds, toggle_low_speed_enabled, toggle_probe_enabled,
};
pub(crate) use probe::{build_probe_targets, sync_probe_disabled, sync_probe_proxy};
use validation::{
    list_summary, log_level_from_index, log_level_index, theme_from_index, theme_index,
};

#[derive(Debug)]
pub struct SettingsViewState {
    root: PathBuf,
    initialized: bool,
    selected_tab: i32,
    draft: config::Settings,
    probe_draft: probe_config::ProbeConfig,
    text_draft: TextDraft,
    settings_dirty: bool,
    applying_settings: bool,
    core_apply_pending: bool,
    operation_busy: bool,
    uwp_apps: Vec<crate::desktop::UwpApp>,
    uwp_draft: Vec<String>,
    uwp_query: String,
    dialog_list_items: Vec<String>,
    probe_targets: Vec<ProbeTarget>,
    probe_targets_revision: Option<crate::event::CoreRevision>,
    probe_targets_loading_revision: Option<crate::event::CoreRevision>,
    probe_targets_token: u64,
    next_token: u64,
    uwp_token: u64,
}

pub type SharedSettingsState = Arc<Mutex<SettingsViewState>>;

pub(crate) fn bind_callbacks(window: &MainWindow, state: SharedSettingsState) {
    let weak = window.as_weak();
    window.global::<SettingsModel>().on_select_tab({
        let weak = weak.clone();
        let state = state.clone();
        move |tab| select_tab(weak.clone(), state.clone(), tab)
    });
    bind_app_and_core_callbacks(window, state.clone());
    bind_proxy_and_tun_callbacks(window, state.clone());
    bind_list_callbacks(window, state.clone());
    bind_uwp_and_apply_callbacks(window, state.clone());
    bind_probe_callbacks(window, state);
}

fn bind_app_and_core_callbacks(window: &MainWindow, state: SharedSettingsState) {
    let weak = window.as_weak();
    let model = window.global::<SettingsModel>();
    model.on_toggle_auto_start({
        let (weak, state) = (weak.clone(), state.clone());
        move |enabled| toggle_auto_start(weak.clone(), state.clone(), enabled)
    });
    model.on_toggle_silent_start({
        let (weak, state) = (weak.clone(), state.clone());
        move |enabled| toggle_silent_start(weak.clone(), state.clone(), enabled)
    });
    model.on_change_theme({
        let (weak, state) = (weak.clone(), state.clone());
        move |index| change_theme(weak.clone(), state.clone(), index)
    });
    model.on_change_log_level({
        let (weak, state) = (weak.clone(), state.clone());
        move |index| change_log_level(weak.clone(), state.clone(), index)
    });
    model.on_toggle_ipv6(move |enabled| toggle_ipv6(weak.clone(), state.clone(), enabled));
}

fn bind_proxy_and_tun_callbacks(window: &MainWindow, state: SharedSettingsState) {
    let weak = window.as_weak();
    let model = window.global::<SettingsModel>();
    model.on_toggle_allow_lan({
        let (weak, state) = (weak.clone(), state.clone());
        move |enabled| toggle_allow_lan(weak.clone(), state.clone(), enabled)
    });
    model.on_toggle_block_quic_proxy({
        let (weak, state) = (weak.clone(), state.clone());
        move |enabled| toggle_block_quic_proxy(weak.clone(), state.clone(), enabled)
    });
    model.on_submit_bind_address({
        let (weak, state) = (weak.clone(), state.clone());
        move |value| submit_bind_address(weak.clone(), state.clone(), value.into())
    });
    model.on_submit_proxy_port({
        let (weak, state) = (weak.clone(), state.clone());
        move |value| submit_proxy_port(weak.clone(), state.clone(), value.into())
    });
    model.on_submit_tun_device({
        let (weak, state) = (weak.clone(), state.clone());
        move |value| submit_tun_device(weak.clone(), state.clone(), value.into())
    });
    model.on_submit_tun_mtu(move |value| submit_tun_mtu(weak.clone(), state.clone(), value.into()));
}

fn bind_list_callbacks(window: &MainWindow, state: SharedSettingsState) {
    let weak = window.as_weak();
    let model = window.global::<SettingsModel>();
    model.on_open_list({
        let (weak, state) = (weak.clone(), state.clone());
        move |kind| open_list(weak.clone(), state.clone(), kind)
    });
    model.on_edit_list_item({
        let (weak, state) = (weak.clone(), state.clone());
        move |index, value| edit_list_item(weak.clone(), state.clone(), index, value.into())
    });
    model.on_add_list_item({
        let (weak, state) = (weak.clone(), state.clone());
        move |value| add_list_item(weak.clone(), state.clone(), value.into())
    });
    model.on_remove_list_item({
        let (weak, state) = (weak.clone(), state.clone());
        move |index| remove_list_item(weak.clone(), state.clone(), index)
    });
    model.on_save_list({
        let (weak, state) = (weak.clone(), state.clone());
        move |kind| save_list(weak.clone(), state.clone(), kind)
    });
    model.on_reset_list(move |kind| reset_list(weak.clone(), state.clone(), kind));
}

fn bind_uwp_and_apply_callbacks(window: &MainWindow, state: SharedSettingsState) {
    let weak = window.as_weak();
    let model = window.global::<SettingsModel>();
    model.on_open_uwp({
        let (weak, state) = (weak.clone(), state.clone());
        move || open_uwp(weak.clone(), state.clone())
    });
    model.on_search_uwp({
        let (weak, state) = (weak.clone(), state.clone());
        move |value| search_uwp(state.clone(), value.into(), weak.clone())
    });
    model.on_toggle_uwp({
        let (weak, state) = (weak.clone(), state.clone());
        move |package, enabled| toggle_uwp(weak.clone(), state.clone(), package.into(), enabled)
    });
    model.on_save_uwp({
        let (weak, state) = (weak.clone(), state.clone());
        move || save_uwp(weak.clone(), state.clone())
    });
    model.on_close_dialog({
        let (weak, state) = (weak.clone(), state.clone());
        move || close_dialog(weak.clone(), state.clone())
    });
    model.on_apply_settings(move || apply_settings(weak.clone(), state.clone()));
}

fn bind_probe_callbacks(window: &MainWindow, state: SharedSettingsState) {
    let weak = window.as_weak();
    let model = window.global::<SettingsModel>();
    model.on_select_probe_target({
        let (weak, state) = (weak.clone(), state.clone());
        move |index| select_probe_target(weak.clone(), state.clone(), index)
    });
    model.on_toggle_probe_enabled({
        let (weak, state) = (weak.clone(), state.clone());
        move |enabled| toggle_probe_enabled(weak.clone(), state.clone(), enabled)
    });
    model.on_submit_probe_connect_timeout_seconds({
        let (weak, state) = (weak.clone(), state.clone());
        move |value| submit_probe_connect_timeout_seconds(weak.clone(), state.clone(), value.into())
    });
    model.on_toggle_low_speed_enabled({
        let (weak, state) = (weak.clone(), state.clone());
        move |enabled| toggle_low_speed_enabled(weak.clone(), state.clone(), enabled)
    });
    model.on_submit_probe_window_seconds({
        let (weak, state) = (weak.clone(), state.clone());
        move |value| submit_probe_window_seconds(weak.clone(), state.clone(), value.into())
    });
    model.on_submit_probe_direct_kb_per_second({
        let (weak, state) = (weak.clone(), state.clone());
        move |value| submit_probe_threshold(weak.clone(), state.clone(), value.into(), false)
    });
    model.on_submit_probe_proxy_kb_per_second(move |value| {
        submit_probe_threshold(weak.clone(), state.clone(), value.into(), true)
    });
}

fn lock_state(state: &SharedSettingsState) -> std::sync::MutexGuard<'_, SettingsViewState> {
    ui::lock_unpoisoned(state)
}

pub fn new_state(root: PathBuf) -> SharedSettingsState {
    let defaults = config::Settings::default();
    let probe_defaults = probe_config::ProbeConfig::default();
    Arc::new(Mutex::new(SettingsViewState {
        root,
        initialized: false,
        selected_tab: 0,
        text_draft: TextDraft::from_settings(&defaults, &probe_defaults),
        draft: defaults,
        probe_draft: probe_defaults,
        settings_dirty: false,
        applying_settings: false,
        core_apply_pending: false,
        operation_busy: false,
        uwp_apps: Vec::new(),
        uwp_draft: Vec::new(),
        uwp_query: String::new(),
        dialog_list_items: Vec::new(),
        probe_targets: Vec::new(),
        probe_targets_revision: None,
        probe_targets_loading_revision: None,
        probe_targets_token: 0,
        next_token: 0,
        uwp_token: 0,
    }))
}

fn next_token(state: &mut SettingsViewState) -> u64 {
    state.next_token = state.next_token.wrapping_add(1).max(1);
    state.next_token
}

fn set_model(window: &MainWindow, state: &SettingsViewState, _committed: &config::Settings) {
    let model = window.global::<SettingsModel>();
    let draft = &state.draft;
    model.set_auto_start(draft.app.auto_start);
    model.set_silent_start(draft.app.silent_start);
    model.set_theme_index(theme_index(draft.app.theme));
    model.set_log_level_index(log_level_index(draft.clash.log_level));
    model.set_ipv6(draft.clash.ipv6);
    model.set_allow_lan(draft.proxy.allow_lan);
    model.set_block_quic_proxy(draft.proxy.block_quic_proxy);
    model.set_bind_address(state.text_draft.bind_address.clone().into());
    model.set_proxy_port(state.text_draft.proxy_port.clone().into());
    model.set_tun_device(state.text_draft.tun_device.clone().into());
    model.set_tun_device_editable(!cfg!(target_os = "macos"));
    model.set_tun_mtu(state.text_draft.tun_mtu.clone().into());
    model.set_tun_exclude_address_summary(list_summary(&draft.tun.exclude_address).into());
    model.set_uwp_supported(cfg!(windows));
    model.set_bypass_list_summary(list_summary(&draft.proxy.bypass_list).into());
    model.set_settings_dirty(state.settings_dirty);
    model.set_applying_settings(state.applying_settings);
    model.set_operation_busy(state.operation_busy);
    render_uwp(window, state);
    render_probe_settings(window, state);
}

fn begin_initialization(view: &mut SettingsViewState) -> bool {
    if view.initialized {
        return false;
    }
    view.initialized = true;
    view.uwp_draft = enabled_uwp_packages(&view.uwp_apps);
    true
}

/// 切换设置页子标签时按需刷新探测目标列表。
pub fn select_tab(weak: Weak<MainWindow>, state: SharedSettingsState, tab: i32) {
    let should_refresh = {
        let mut view = ui::lock_unpoisoned(&state);
        view.selected_tab = tab;
        tab == 4
    };
    if should_refresh {
        let current = *crate::event::subscribe_core_state().borrow();
        if current.running && current.is_current() {
            refresh_probe_targets(weak, state, current);
        } else {
            clear_probe_targets(&mut ui::lock_unpoisoned(&state));
            if let Some(window) = weak.upgrade() {
                let view = ui::lock_unpoisoned(&state);
                render_probe_settings(&window, &view);
            }
        }
    }
}

/// 首次进入设置页时初始化临时草稿并渲染界面，切回时保留未应用的草稿。
pub fn refresh(window: &MainWindow, state: &SharedSettingsState) {
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    let selected_tab = {
        let mut view = ui::lock_unpoisoned(state);
        if begin_initialization(&mut view) {
            view.load_draft_from(&committed, &committed_probe);
            set_model(window, &view, &committed);
        }
        view.selected_tab
    };
    if selected_tab == 4 {
        let current = *crate::event::subscribe_core_state().borrow();
        if current.running && current.is_current() {
            refresh_probe_targets(window.as_weak(), Arc::clone(state), current);
        } else {
            let mut view = ui::lock_unpoisoned(state);
            clear_probe_targets(&mut view);
            render_probe_settings(window, &view);
        }
    }
}

fn update_draft<F>(weak: Weak<MainWindow>, state: SharedSettingsState, update: F)
where
    F: FnOnce(&mut SettingsViewState),
{
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    let mut view = lock_state(&state);
    if view.applying_settings || view.operation_busy {
        return;
    }
    update(&mut view);
    let dirty = view.recompute_dirty(&committed, &committed_probe);
    if let Some(window) = weak.upgrade() {
        window.global::<SettingsModel>().set_settings_dirty(dirty);
    }
}

pub fn toggle_auto_start(weak: Weak<MainWindow>, state: SharedSettingsState, enabled: bool) {
    update_draft(weak, state, |view| view.draft.app.auto_start = enabled);
}

pub fn toggle_silent_start(weak: Weak<MainWindow>, state: SharedSettingsState, enabled: bool) {
    update_draft(weak, state, |view| view.draft.app.silent_start = enabled);
}

pub fn change_theme(weak: Weak<MainWindow>, state: SharedSettingsState, index: i32) {
    let Some(mode) = theme_from_index(index) else {
        return;
    };
    update_draft(weak, state, |view| view.draft.app.theme = mode);
}

pub fn change_log_level(weak: Weak<MainWindow>, state: SharedSettingsState, index: i32) {
    let Some(level) = log_level_from_index(index) else {
        return;
    };
    update_draft(weak, state, |view| view.draft.clash.log_level = level);
}

pub fn toggle_ipv6(weak: Weak<MainWindow>, state: SharedSettingsState, enabled: bool) {
    update_draft(weak, state, |view| view.draft.clash.ipv6 = enabled);
}

pub fn toggle_allow_lan(weak: Weak<MainWindow>, state: SharedSettingsState, enabled: bool) {
    update_draft(weak, state, |view| view.draft.proxy.allow_lan = enabled);
}

pub fn toggle_block_quic_proxy(weak: Weak<MainWindow>, state: SharedSettingsState, enabled: bool) {
    update_draft(weak, state, |view| {
        view.draft.proxy.block_quic_proxy = enabled;
    });
}

pub fn submit_bind_address(weak: Weak<MainWindow>, state: SharedSettingsState, value: String) {
    update_draft(weak, state, |view| view.text_draft.bind_address = value);
}

pub fn submit_proxy_port(weak: Weak<MainWindow>, state: SharedSettingsState, value: String) {
    update_draft(weak, state, |view| view.text_draft.proxy_port = value);
}

pub fn submit_tun_device(weak: Weak<MainWindow>, state: SharedSettingsState, value: String) {
    update_draft(weak, state, |view| view.text_draft.tun_device = value);
}

pub fn submit_tun_mtu(weak: Weak<MainWindow>, state: SharedSettingsState, value: String) {
    update_draft(weak, state, |view| view.text_draft.tun_mtu = value);
}

#[cfg(test)]
#[path = "settings_test/mod.rs"]
mod tests;
