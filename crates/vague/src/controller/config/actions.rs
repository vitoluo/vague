use slint::{ComponentHandle, Weak};

use crate::app::config::{self, SourceType};
use crate::clash::core;
use crate::consts::CONFIGS_DIR;
use crate::controller::common::source::{self, UpdateTarget};
use crate::controller::common::ui;
use crate::controller::settings::SharedSettingsState;
use crate::{ConfigModel, MainWindow, ToastVariant};

use super::persistence::{
    combine_update_all_outcome, delete_entry_outcome, reorder_blocking, save_entry_async,
    toggle_enabled_blocking, update_entry_async,
};
use super::probe;
use super::snapshot::{display_name, set_ui_state, sorted_entries, sync_configs_from_app};
use super::{SharedConfigState, UI_CONTEXT};

/// 从 app.yaml 快照刷新配置卡片，不轮询外部服务。
pub fn refresh_async(weak: Weak<MainWindow>, state: SharedConfigState) {
    let mut view = ui::lock_unpoisoned(&state);
    if view.busy {
        return;
    }
    if view.initialized {
        if let Some(window) = weak.upgrade() {
            set_ui_state(&window, &view);
        }
        return;
    }
    view.initialized = true;
    view.refresh_token = source::next_list_token(&mut view);
    view.loading = false;
    if let Some(window) = weak.upgrade() {
        sync_configs_from_app(&window, &view);
    }
}

fn begin_operation(weak: &Weak<MainWindow>, state: &SharedConfigState) -> Option<u64> {
    let mut view = ui::lock_unpoisoned(state);
    if view.busy {
        return None;
    }
    let token = source::next_list_token(&mut view);
    view.operation_token = token;
    view.refresh_token = token;
    view.loading = false;
    view.busy = true;
    if let Some(window) = weak.upgrade() {
        set_ui_state(&window, &view);
    }
    Some(token)
}

pub(super) fn build_operation_toast(
    result: &Result<String, String>,
    probe_auto_disabled: bool,
) -> (String, ToastVariant) {
    match (result, probe_auto_disabled) {
        (Ok(message), false) => (message.clone(), ToastVariant::Success),
        (Ok(_), true) => (
            "代理探测功能因出站目标丢失已自动关闭".to_string(),
            ToastVariant::Warning,
        ),
        (Err(message), false) => (message.clone(), ToastVariant::Error),
        (Err(message), true) => (
            format!("{message}；代理探测功能因出站目标丢失已自动关闭"),
            ToastVariant::Error,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
async fn check_and_finish_operation(
    weak: Weak<MainWindow>,
    state: SharedConfigState,
    settings_state: SharedSettingsState,
    token: u64,
    result: Result<String, String>,
    close_form: bool,
    refresh_on_err: bool,
    core_changed: bool,
) {
    let probe_auto_disabled = if core_changed {
        probe::check_probe_target(&weak, &settings_state).await
    } else {
        false
    };
    finish_operation_with_refresh(
        weak,
        state,
        token,
        result,
        close_form,
        refresh_on_err,
        probe_auto_disabled,
    );
}

fn finish_operation_with_refresh(
    weak: Weak<MainWindow>,
    state: SharedConfigState,
    token: u64,
    result: Result<String, String>,
    close_form: bool,
    refresh_on_err: bool,
    probe_auto_disabled: bool,
) {
    if let Err(message) = &result {
        crate::log::error(format_args!("{message}"));
    }
    ui::invoke_ui(&weak, UI_CONTEXT, move |window| {
        let mut view = ui::lock_unpoisoned(&state);
        if view.operation_token != token {
            return;
        }
        view.busy = false;
        let success = result.is_ok();
        let (toast_message, toast_variant) = build_operation_toast(&result, probe_auto_disabled);
        if success && close_form {
            window.global::<ConfigModel>().set_form_open(false);
        }
        ui::show_toast(&window, &toast_message, toast_variant);
        if success || refresh_on_err {
            sync_configs_from_app(&window, &view);
        } else {
            set_ui_state(&window, &view);
        }
        if !success && close_form {
            window.global::<ConfigModel>().set_form_open(true);
        }
    });
}

/// 打开添加表单并清空上一条编辑状态。
pub fn open_add(weak: Weak<MainWindow>) {
    let Some(window) = weak.upgrade() else { return };
    let model = window.global::<ConfigModel>();
    model.set_form_editing_path("".into());
    model.set_form_name("".into());
    model.set_form_type_index(1);
    model.set_form_source("".into());
    model.set_form_open(true);
}

/// 将现有配置带入编辑表单，异步操作中的旧结果不会覆盖当前表单。
pub fn edit(weak: Weak<MainWindow>, state: SharedConfigState, path: String) {
    if ui::lock_unpoisoned(&state).busy {
        return;
    }
    let entry = config::configs()
        .into_iter()
        .find(|entry| entry.path == path);
    let Some(entry) = entry else {
        if let Some(window) = weak.upgrade() {
            ui::show_toast(&window, "未找到要编辑的配置", ToastVariant::Error);
        }
        return;
    };
    if let Some(window) = weak.upgrade() {
        let model = window.global::<ConfigModel>();
        model.set_form_editing_path(entry.path.into());
        model.set_form_name(entry.name.into());
        model.set_form_type_index(if entry.source_type == SourceType::Http { 0 } else { 1 });
        model.set_form_source(entry.source_uri.into());
        model.set_form_open(true);
    }
}

/// 取消添加/编辑表单。
pub fn cancel_form(weak: Weak<MainWindow>) {
    if let Some(window) = weak.upgrade() {
        window.global::<ConfigModel>().set_form_open(false);
    }
}

/// 在平台抽象层打开文件选择器，并将返回路径写回表单。
pub fn choose_file(weak: Weak<MainWindow>, state: SharedConfigState) {
    let Some(token) = begin_operation(&weak, &state) else {
        return;
    };
    crate::runtime::spawn_blocking(move || {
        let result = source::pick_yaml_file();
        if let Err(error) = &result {
            crate::log::error(format_args!("选择配置源文件失败：{error}"));
        }
        ui::invoke_ui(&weak, UI_CONTEXT, move |window| {
            let mut view = ui::lock_unpoisoned(&state);
            if view.operation_token != token {
                return;
            }
            view.busy = false;
            match result {
                Ok(Some(path)) => {
                    let model = window.global::<ConfigModel>();
                    model.set_form_type_index(1);
                    model.set_form_source(path.to_string_lossy().to_string().into());
                }
                Ok(None) => {}
                Err(error) => ui::show_toast(&window, &error, ToastVariant::Error),
            }
            set_ui_state(&window, &view);
        });
    });
}

/// 切换单条配置启用状态，不影响其他配置。
pub fn toggle_enabled(
    weak: Weak<MainWindow>,
    state: SharedConfigState,
    settings_state: SharedSettingsState,
    path: String,
) {
    let Some(token) = begin_operation(&weak, &state) else {
        return;
    };
    let root = ui::lock_unpoisoned(&state).root.clone();
    crate::runtime::spawn_task(async move {
        let joined = crate::runtime::spawn_blocking(move || toggle_enabled_blocking(&root, &path))
            .await
            .map_err(|error| format!("切换配置状态任务失败：{error}"));
        let (result, core_changed) = joined.unwrap_or_else(|error| (Err(error), false));
        check_and_finish_operation(
            weak, state, settings_state, token, result, false, false, core_changed,
        )
        .await;
    });
}

/// 按视觉顺序重排配置并规范化 sort；有效变更只联动核心一次。
pub fn reorder(
    weak: Weak<MainWindow>,
    state: SharedConfigState,
    settings_state: SharedSettingsState,
    path: String,
    target: i32,
) {
    let Some(token) = begin_operation(&weak, &state) else {
        return;
    };
    let root = ui::lock_unpoisoned(&state).root.clone();
    crate::runtime::spawn_task(async move {
        let joined = crate::runtime::spawn_blocking(move || reorder_blocking(&root, &path, target))
            .await
            .map_err(|error| format!("重排配置任务失败：{error}"));
        let (result, core_changed) = joined.unwrap_or_else(|error| (Err(error), false));
        check_and_finish_operation(
            weak, state, settings_state, token, result, false, false, core_changed,
        )
        .await;
    });
}

/// 提交添加或编辑表单。
pub fn submit_form(
    weak: Weak<MainWindow>,
    state: SharedConfigState,
    settings_state: SharedSettingsState,
    editing_path: String,
    name: String,
    source_type: String,
    source_uri: String,
) {
    let Some(token) = begin_operation(&weak, &state) else {
        return;
    };
    let root = ui::lock_unpoisoned(&state).root.clone();
    crate::runtime::spawn_task(async move {
        let outcome =
            save_entry_async(&root, &editing_path, &name, &source_type, &source_uri).await;
        let core_changed = outcome.as_ref().copied().unwrap_or(false);
        let result = outcome
            .map(|_| "配置已保存".to_string())
            .map_err(|error| format!("保存配置失败：{error}"));
        check_and_finish_operation(
            weak, state, settings_state, token, result, true, false, core_changed,
        )
        .await;
    });
}

/// 更新单条配置的源内容；读取或校验失败时不触碰旧副本。
pub fn update(
    weak: Weak<MainWindow>,
    state: SharedConfigState,
    settings_state: SharedSettingsState,
    path: String,
) {
    let Some(token) = begin_operation(&weak, &state) else {
        return;
    };
    let root = ui::lock_unpoisoned(&state).root.clone();
    crate::runtime::spawn_task(async move {
        let (outcome, core_changed) = update_entry_async(&root, &path).await;
        let result = outcome
            .map(|()| "配置已更新".to_string())
            .map_err(|error| format!("更新配置失败：{error}"));
        check_and_finish_operation(
            weak, state, settings_state, token, result, false, false, core_changed,
        )
        .await;
    });
}

/// 删除配置及其内部副本，必要时刷新核心。
pub fn delete(
    weak: Weak<MainWindow>,
    state: SharedConfigState,
    settings_state: SharedSettingsState,
    path: String,
) {
    let Some(token) = begin_operation(&weak, &state) else {
        return;
    };
    let root = ui::lock_unpoisoned(&state).root.clone();
    crate::runtime::spawn_task(async move {
        let joined = crate::runtime::spawn_blocking(move || delete_entry_outcome(&root, &path))
            .await
            .map_err(|error| format!("删除配置任务失败：{error}"));
        let (result, refresh_on_err, core_changed) =
            joined.unwrap_or_else(|error| (Err(error), false, false));
        check_and_finish_operation(
            weak, state, settings_state, token, result, false, refresh_on_err, core_changed,
        )
        .await;
    });
}

/// 读取当前内存运行配置并展示只读内容（不做脱敏、不落明文磁盘）。
pub fn view_runtime(weak: Weak<MainWindow>, state: SharedConfigState) {
    let Some(token) = begin_operation(&weak, &state) else {
        return;
    };
    let expected_core_state = *crate::event::subscribe_core_state().borrow();
    crate::runtime::spawn_blocking(move || {
        let (snapshot, result) = match core::get_controller_snapshot() {
            Ok(Some(snapshot)) => (Some(snapshot.clone()), Ok(snapshot.config_yaml().to_owned())),
            Ok(None) => (None, Err("没有可展示的就绪核心内存配置".to_string())),
            Err(error) => (None, Err(format!("读取运行配置失败：{error}"))),
        };
        if let Err(error) = &result {
            crate::log::error(format_args!("{error}"));
        }
        ui::invoke_ui(&weak, UI_CONTEXT, move |window| {
            if !expected_core_state.is_current()
                || snapshot.as_ref().is_some_and(|snapshot| !snapshot.is_current())
            {
                return;
            }
            let mut view = ui::lock_unpoisoned(&state);
            if view.operation_token != token {
                return;
            }
            view.busy = false;
            match result {
                Ok(content) => {
                    let model = window.global::<ConfigModel>();
                    model.set_runtime_config(content.into());
                    model.set_runtime_open(true);
                }
                Err(error) => ui::show_toast(&window, &error, ToastVariant::Error),
            }
            set_ui_state(&window, &view);
        });
    });
}

/// 按视觉顺序受限并发更新全部配置，失败项保留旧副本并汇总错误。
pub fn update_all(
    weak: Weak<MainWindow>,
    state: SharedConfigState,
    settings_state: SharedSettingsState,
) {
    let Some(token) = begin_operation(&weak, &state) else {
        return;
    };
    let root = ui::lock_unpoisoned(&state).root.clone();
    crate::runtime::spawn_task(async move {
        let entries = sorted_entries(&config::configs());
        let mut targets = Vec::with_capacity(entries.len());
        let mut path_failures = Vec::new();
        for entry in entries {
            let name = display_name(&entry);
            match source::safe_internal_path(&root, CONFIGS_DIR, &entry.path) {
                Ok(internal_path) => targets.push(UpdateTarget {
                    display_name: name,
                    source_type: entry.source_type,
                    source_uri: entry.source_uri,
                    internal_path,
                    enabled: entry.enabled,
                }),
                Err(error) => path_failures.push(format!("{name}：{error}")),
            }
        }
        let outcome = source::update_all_targets(root, targets).await;
        let (result, core_changed) = combine_update_all_outcome(outcome, &path_failures);
        check_and_finish_operation(
            weak, state, settings_state, token, result, false, false, core_changed,
        )
        .await;
    });
}
