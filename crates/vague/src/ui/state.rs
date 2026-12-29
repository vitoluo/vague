// 壳层全局共享状态：在主窗口销毁隐藏至托盘期间保持全部运行状态存活。

use std::path::PathBuf;
use std::time::Instant;

use gpui_kit::{AnyWindowHandle, Global};

use super::pages::{config, connections, logs, probe_sync, proxy, rules, settings};
use crate::single_instance::SingleInstanceSlot;

/// 导航页索引（与侧栏菜单顺序一致）。
pub(crate) const PAGE_HOME: usize = 0;
pub(crate) const PAGE_PROXY: usize = 1;
pub(crate) const PAGE_RULES: usize = 2;
pub(crate) const PAGE_CONFIG: usize = 3;
pub(crate) const PAGE_CONNECTIONS: usize = 4;
pub(crate) const PAGE_LOGS: usize = 5;
pub(crate) const PAGE_SETTINGS: usize = 6;

/// 应用级共享状态，挂载于 GPUI `Global`。
pub(crate) struct UiAppState {
    pub(crate) root: PathBuf,
    pub(crate) start: Instant,
    pub(crate) current_page: usize,
    pub(crate) single_instance: Option<SingleInstanceSlot>,
    pub(crate) main_window: Option<AnyWindowHandle>,
    pub(crate) proxy_state: proxy::SharedProxyState,
    pub(crate) rules_state: rules::SharedRulesState,
    pub(crate) config_state: config::SharedConfigState,
    pub(crate) probe_sync_sink: probe_sync::ProbeSyncSink,
    pub(crate) settings_state: settings::SharedSettingsState,
    pub(crate) connections_recorder: connections::ConnectionsRecorder,
    pub(crate) logs_recorder: logs::LogsRecorder,
}

impl Global for UiAppState {}

impl UiAppState {
    pub(crate) fn new(
        root: PathBuf,
        start: Instant,
        single_instance: Option<SingleInstanceSlot>,
        connections_recorder: connections::ConnectionsRecorder,
        logs_recorder: logs::LogsRecorder,
    ) -> Self {
        let proxy_state = proxy::new_state(root.clone());
        let config_state = config::new_state(root.clone());
        let settings_state = settings::new_state();
        let probe_sync_sink = probe_sync::ProbeSyncSink::new();
        probe_sync_sink.set_handler(settings::sync_event_handler(settings_state.clone()));
        Self {
            root,
            start,
            current_page: PAGE_HOME,
            single_instance,
            main_window: None,
            proxy_state,
            rules_state: rules::new_state(),
            config_state,
            probe_sync_sink,
            settings_state,
            connections_recorder,
            logs_recorder,
        }
    }
}
