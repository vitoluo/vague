// 配置页面控制器：配置快照、多选启用、拖拽排序、运行时预览与 Slint 回写。

mod actions;
mod persistence;
mod probe;
mod snapshot;

use slint::ComponentHandle;
use slint::{ModelRc, VecModel};

use crate::controller::common::source::{self, SharedSourceListState, SourceListState};
use crate::controller::settings::SharedSettingsState;
use crate::{ConfigModel, MainWindow};

pub use actions::{
    cancel_form, choose_file, delete, edit, open_add, refresh_async, reorder, submit_form,
    toggle_enabled, update, update_all, view_runtime,
};

#[cfg(test)]
use actions::build_operation_toast;
#[cfg(test)]
use persistence::{
    combine_update_all_outcome, delete_entry_outcome_with, delete_entry_with, reorder_with,
    save_entry_with, toggle_enabled_with, update_entry_with,
};
#[cfg(test)]
use snapshot::{
    build_entry, config_rows, display_name, enabled_order_changed, next_sort, remove_and_normalize,
    reorder_snapshot, sorted_entries, toggle_snapshot,
};

#[allow(dead_code)]
pub type ConfigViewState = SourceListState;
pub type SharedConfigState = SharedSourceListState;

const UI_CONTEXT: &str = "配置页 UI 回调失败";

pub(crate) fn bind_callbacks(
    window: &MainWindow,
    state: SharedConfigState,
    settings_state: SharedSettingsState,
) {
    window
        .global::<ConfigModel>()
        .set_configs(ModelRc::new(VecModel::default()));
    bind_item_primary_callbacks(window, state.clone(), settings_state.clone());
    bind_item_action_callbacks(window, state.clone(), settings_state.clone());
    bind_form_callbacks(window, state.clone(), settings_state.clone());
    bind_runtime_callbacks(window, state, settings_state);
}

fn bind_item_primary_callbacks(
    window: &MainWindow,
    state: SharedConfigState,
    settings_state: SharedSettingsState,
) {
    let weak = window.as_weak();
    window.global::<ConfigModel>().on_toggle_enabled({
        let (weak, state, settings_state) = (weak.clone(), state.clone(), settings_state.clone());
        move |path| toggle_enabled(weak.clone(), state.clone(), settings_state.clone(), path.into())
    });
    window.global::<ConfigModel>().on_reorder({
        let (weak, state, settings_state) = (weak.clone(), state.clone(), settings_state.clone());
        move |path, target| {
            reorder(weak.clone(), state.clone(), settings_state.clone(), path.into(), target)
        }
    });
    window.global::<ConfigModel>().on_edit({
        move |path| edit(weak.clone(), state.clone(), path.into())
    });
}

fn bind_item_action_callbacks(
    window: &MainWindow,
    state: SharedConfigState,
    settings_state: SharedSettingsState,
) {
    let weak = window.as_weak();
    window.global::<ConfigModel>().on_update({
        let (weak, state, settings_state) = (weak.clone(), state.clone(), settings_state.clone());
        move |path| update(weak.clone(), state.clone(), settings_state.clone(), path.into())
    });
    window.global::<ConfigModel>().on_delete({
        let (weak, state) = (weak.clone(), state.clone());
        move |path| delete(weak.clone(), state.clone(), settings_state.clone(), path.into())
    });
}

fn bind_form_callbacks(
    window: &MainWindow,
    state: SharedConfigState,
    settings_state: SharedSettingsState,
) {
    let weak = window.as_weak();
    window.global::<ConfigModel>().on_open_add({
        let weak = weak.clone();
        move || open_add(weak.clone())
    });
    window.global::<ConfigModel>().on_choose_file({
        let weak = weak.clone();
        let state = state.clone();
        move || choose_file(weak.clone(), state.clone())
    });
    window.global::<ConfigModel>().on_submit_form({
        let (weak, state) = (weak.clone(), state.clone());
        move |editing_path, name, source_type, source_uri| {
            submit_form(
                weak.clone(),
                state.clone(),
                settings_state.clone(),
                editing_path.into(),
                name.into(),
                source_type.into(),
                source_uri.into(),
            )
        }
    });
    window.global::<ConfigModel>().on_cancel_form({
        move || cancel_form(weak.clone())
    });
}

fn bind_runtime_callbacks(
    window: &MainWindow,
    state: SharedConfigState,
    settings_state: SharedSettingsState,
) {
    let weak = window.as_weak();
    window.global::<ConfigModel>().on_view_runtime({
        let weak = weak.clone();
        let state = state.clone();
        move || view_runtime(weak.clone(), state.clone())
    });
    window.global::<ConfigModel>().on_update_all({
        move || update_all(weak.clone(), state.clone(), settings_state.clone())
    });
}

pub fn new_state(root: std::path::PathBuf) -> SharedConfigState {
    source::new_list_state(root)
}

#[cfg(test)]
#[path = "../config_test/mod.rs"]
mod tests;
