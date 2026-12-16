// 代理页数据转换、状态合并和后台操作。

mod actions;
mod delay;
mod probe_sync;
mod state;
mod ui_sync;

use slint::ComponentHandle;
use slint::{ModelRc, VecModel};

use crate::MainWindow;
use crate::controller::settings::SharedSettingsState;

pub use actions::{refresh_async, select_node_async, toggle_group};
pub use delay::{test_group_async, test_node_async};
pub use state::{SharedProxyState, clear_runtime, new_state};
pub use ui_sync::sync_ui;

pub(crate) fn bind_callbacks(
    window: &MainWindow,
    state: SharedProxyState,
    settings_state: SharedSettingsState,
) {
    window
        .global::<crate::ProxyModel>()
        .set_groups(ModelRc::new(VecModel::default()));
    let weak = window.as_weak();
    window.global::<crate::ProxyModel>().on_toggle_group({
        let weak = weak.clone();
        let state = state.clone();
        move |index| toggle_group(weak.clone(), state.clone(), index)
    });
    window.global::<crate::ProxyModel>().on_select_node({
        let weak = weak.clone();
        let state = state.clone();
        move |group_index, node_index| {
            select_node_async(
                weak.clone(),
                state.clone(),
                settings_state.clone(),
                group_index,
                node_index,
            )
        }
    });
    window.global::<crate::ProxyModel>().on_test_group({
        let weak = weak.clone();
        let state = state.clone();
        move |index| test_group_async(weak.clone(), state.clone(), index)
    });
    window.global::<crate::ProxyModel>().on_test_node({
        let weak = weak.clone();
        move |group_index, node_index| {
            test_node_async(weak.clone(), state.clone(), group_index, node_index)
        }
    });
}

/// 切入代理页时读取当前核心状态：未运行时清空并同步 UI，运行中修订变化先清理后按需拉取。
pub fn on_enter(window: &MainWindow, state: &SharedProxyState) {
    let core_state = *crate::event::subscribe_core_state().borrow();
    if !core_state.running || !core_state.is_current() {
        clear_runtime(state, core_state);
        sync_ui(window, state);
        return;
    }
    let state_changed =
        crate::controller::common::ui::lock_unpoisoned(state).core_state != core_state;
    if state_changed {
        clear_runtime(state, core_state);
    }
    sync_ui(window, state);
    refresh_async(window.as_weak(), std::sync::Arc::clone(state), core_state);
}

#[cfg(test)]
#[path = "proxy_test.rs"]
mod tests;
