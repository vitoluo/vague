// 设置页模块：3 Tab 表单草稿、校验、分段 diff 生效、UWP 弹窗与探测高级设置。

mod apply;
mod dialog;
mod dns_view;
mod draft;
mod effects;
mod geodata_view;
mod probe;
mod probe_view;
mod tabs_view;
#[cfg(target_os = "windows")]
mod uwp_dialog;
mod validation;
mod view;

use std::sync::{Arc, Mutex, MutexGuard};

use crate::config::{probe as probe_config, proxy_config};
use crate::event::CoreRevision;
use crate::ui::bridge;
use crate::ui::pages::probe_sync::ProbeTarget;

use self::draft::TextDraft;

pub(crate) use probe::sync_event_handler;
pub(crate) use view::SettingsPageView;

/// 设置页共享状态，跨窗口重建保留未保存草稿。
#[derive(Debug)]
pub(crate) struct SettingsViewState {
    pub(crate) active_tab: usize,
    pub(crate) proxy_system_section_open: bool,
    pub(crate) proxy_tun_section_open: bool,
    pub(crate) proxy_dns_section_open: bool,
    pub(crate) proxy_geodata_section_open: bool,
    pub(crate) advanced_probe_open: bool,
    pub(crate) applying_settings: bool,
    pub(crate) operation_busy: bool,
    pub(crate) settings_dirty: bool,
    pub(crate) validation_error: Option<String>,
    pub(crate) proxy_draft: proxy_config::ProxyConfig,
    pub(crate) probe_draft: probe_config::ProbeConfig,
    pub(crate) text_draft: TextDraft,
    pub(crate) probe_targets: Vec<ProbeTarget>,
    pub(crate) probe_targets_revision: Option<CoreRevision>,
    pub(crate) probe_targets_loading_revision: Option<CoreRevision>,
    pub(crate) probe_targets_token: u64,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code, reason = "UWP 回环豁免仅在 Windows 启用"))]
    pub(crate) uwp_apps: Vec<crate::desktop::UwpApp>,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code, reason = "UWP 回环豁免仅在 Windows 启用"))]
    pub(crate) uwp_draft: Vec<String>,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code, reason = "UWP 回环豁免仅在 Windows 启用"))]
    pub(crate) uwp_token: u64,
}

pub(crate) type SharedSettingsState = Arc<Mutex<SettingsViewState>>;

pub(crate) fn new_state_from(
    committed: proxy_config::ProxyConfig,
    committed_probe: probe_config::ProbeConfig,
) -> SharedSettingsState {
    let text_draft = TextDraft::from_settings(&committed, &committed_probe);
    Arc::new(Mutex::new(SettingsViewState {
        active_tab: 0,
        proxy_system_section_open: true,
        proxy_tun_section_open: true,
        proxy_dns_section_open: true,
        proxy_geodata_section_open: true,
        advanced_probe_open: false,
        applying_settings: false,
        operation_busy: false,
        settings_dirty: false,
        validation_error: None,
        proxy_draft: committed,
        probe_draft: committed_probe,
        text_draft,
        probe_targets: Vec::new(),
        probe_targets_revision: None,
        probe_targets_loading_revision: None,
        probe_targets_token: 0,
        uwp_apps: Vec::new(),
        uwp_draft: Vec::new(),
        uwp_token: 0,
    }))
}

pub(crate) fn new_state() -> SharedSettingsState {
    new_state_from(proxy_config::get(), probe_config::get())
}

pub(crate) fn lock_state(state: &SharedSettingsState) -> MutexGuard<'_, SettingsViewState> {
    bridge::lock_unpoisoned(state)
}

#[cfg(test)]
#[path = "settings_test/mod.rs"]
mod tests;
