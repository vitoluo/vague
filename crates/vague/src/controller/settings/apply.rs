// 设置页统一「应用设置」的分段 diff、落盘与运行时生效编排。

use std::path::{Path, PathBuf};

use slint::{ComponentHandle, Weak};

use crate::app::{apply_theme_to_window, config, probe_config};
use crate::controller::common::business::{self, TunSettingsApplyResult};
use crate::controller::common::ui;
use crate::{MainWindow, SettingsModel, ToastVariant};

use super::effects::{LiveSettingsEffects, SettingsEffects};
use super::{SharedSettingsState, lock_state, set_model};

/// 各配置段的变更摘要，决定「应用设置」时触发哪些外部副作用。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct SettingsDiff {
    pub auto_start: bool,
    pub theme: bool,
    pub silent_start: bool,
    pub probe: bool,
    pub probe_select_needed: bool,
    pub block_quic_proxy: bool,
    pub bypass_list: bool,
    pub proxy_ingress: bool,
    pub tun: bool,
    pub clash: bool,
}

impl SettingsDiff {
    pub(super) fn compute(
        committed: &config::Settings,
        desired: &config::Settings,
        committed_probe: &probe_config::ProbeConfig,
        desired_probe: &probe_config::ProbeConfig,
        core_apply_pending: bool,
    ) -> Self {
        Self {
            auto_start: desired.app.auto_start != committed.app.auto_start,
            theme: desired.app.theme != committed.app.theme,
            silent_start: desired.app.silent_start != committed.app.silent_start,
            probe: desired_probe != committed_probe,
            probe_select_needed: desired_probe.probe_proxy.is_some()
                && (desired_probe.probe_proxy != committed_probe.probe_proxy
                    || (desired_probe.enabled && !committed_probe.enabled)),
            block_quic_proxy: desired.proxy.block_quic_proxy != committed.proxy.block_quic_proxy,
            bypass_list: desired.proxy.bypass_list != committed.proxy.bypass_list,
            proxy_ingress: desired.proxy.allow_lan != committed.proxy.allow_lan
                || desired.proxy.bind_address != committed.proxy.bind_address
                || desired.proxy.port != committed.proxy.port,
            tun: desired.tun != committed.tun,
            clash: desired.clash != committed.clash || core_apply_pending,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        !(self.auto_start
            || self.theme
            || self.silent_start
            || self.probe
            || self.block_quic_proxy
            || self.bypass_list
            || self.proxy_ingress
            || self.tun
            || self.clash)
    }
}

/// 标记未成功落盘的段，用于 UI 收敛时保留失败段草稿以便重试。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct FailedSegments {
    pub auto_start: bool,
    pub theme: bool,
    pub silent_start: bool,
    pub probe: bool,
    pub probe_select_needed: bool,
    pub block_quic_proxy: bool,
    pub bypass_list: bool,
    pub proxy_ingress: bool,
    pub tun: bool,
    pub clash: bool,
}

/// 一次「应用设置」执行的完整结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct ApplySettingsReport {
    pub theme_applied: Option<config::ThemeMode>,
    pub core_apply_pending: bool,
    pub failed: FailedSegments,
    pub errors: Vec<String>,
}

async fn persist_update<F>(label: &str, update: F) -> Result<(), String>
where
    F: FnOnce(&mut config::AppConfig) + Send + 'static,
{
    crate::runtime::spawn_blocking(move || config::try_update(update))
        .await
        .map_err(|error| format!("保存{label}任务失败：{error}"))
        .and_then(|result| result)
}

async fn apply_auto_start_segment(
    desired: &config::Settings,
    effects: &dyn SettingsEffects,
    report: &mut ApplySettingsReport,
) {
    let enabled = desired.app.auto_start;
    if let Err(error) = effects.set_auto_start(enabled).await {
        crate::log::error(format_args!("开机自启设置失败：{error}"));
        report.failed.auto_start = true;
        report.errors.push(format!("开机自启设置失败：{error}"));
        return;
    }
    if let Err(error) = persist_update("开机自启", move |cfg| {
        cfg.settings.app.auto_start = enabled;
    })
    .await
    {
        report.failed.auto_start = true;
        report.errors.push(format!("开机自启保存失败：{error}"));
    }
}

async fn apply_plain_segments(
    diff: &SettingsDiff,
    desired: &config::Settings,
    report: &mut ApplySettingsReport,
) {
    let apply_theme = diff.theme;
    let apply_silent = diff.silent_start;
    let theme = desired.app.theme;
    let silent = desired.app.silent_start;

    if let Err(error) = persist_update("基础设置", move |cfg| {
        if apply_theme {
            cfg.settings.app.theme = theme;
        }
        if apply_silent {
            cfg.settings.app.silent_start = silent;
        }
    })
    .await
    {
        report.failed.theme = apply_theme;
        report.failed.silent_start = apply_silent;
        report.errors.push(format!("保存设置失败：{error}"));
    } else if apply_theme {
        report.theme_applied = Some(theme);
    }
}

async fn apply_probe_segment(
    diff: &SettingsDiff,
    desired_probe: &probe_config::ProbeConfig,
    effects: &dyn SettingsEffects,
    report: &mut ApplySettingsReport,
) {
    let next_probe = desired_probe.clone();
    let persist = crate::runtime::spawn_blocking(move || {
        probe_config::try_update(move |cfg| *cfg = next_probe)
    })
    .await
    .map_err(|error| format!("保存探测设置任务失败：{error}"))
    .and_then(|result| result);
    if let Err(error) = persist {
        report.failed.probe = true;
        report.errors.push(format!("探测设置保存失败：{error}"));
        return;
    }
    if diff.probe_select_needed
        && let Some(target) = desired_probe.probe_proxy.as_deref()
        && let Err(error) = effects.select_probe_proxy(target.to_string()).await
    {
        crate::log::error(format_args!("切换探测策略组目标失败：{error}"));
        report
            .errors
            .push(format!("探测设置已保存，但切换探测代理失败：{error}"));
    }
    if let Err(error) = effects.reload_probe_config().await {
        crate::log::error(format_args!("热重载探测设置失败：{error}"));
        report
            .errors
            .push(format!("探测设置已保存，但核心重载失败：{error}"));
    }
}

async fn apply_bypass_segment(
    desired: &config::Settings,
    effects: &dyn SettingsEffects,
    report: &mut ApplySettingsReport,
) {
    let values = desired.proxy.bypass_list.clone();
    let persist_values = values.clone();
    if let Err(error) = persist_update("跳过代理", move |cfg| {
        cfg.settings.proxy.bypass_list = persist_values;
    })
    .await
    {
        report.failed.bypass_list = true;
        report.errors.push(format!("跳过代理保存失败：{error}"));
        return;
    }
    if let Err(error) = effects.set_proxy_bypass(values).await {
        crate::log::error(format_args!("刷新平台跳过代理失败：{error}"));
        report
            .errors
            .push(format!("跳过代理已保存，但平台刷新失败：{error}"));
    }
}

async fn apply_proxy_ingress_segment(
    desired: &config::Settings,
    effects: &dyn SettingsEffects,
    report: &mut ApplySettingsReport,
) {
    let mut next_proxy = config::get().settings.proxy;
    next_proxy.allow_lan = desired.proxy.allow_lan;
    next_proxy.bind_address = desired.proxy.bind_address.clone();
    next_proxy.port = desired.proxy.port;
    if let Err(error) = effects.apply_proxy_settings(next_proxy).await {
        crate::log::error(format_args!("应用代理监听设置失败：{error}"));
        report.failed.proxy_ingress = true;
        report.errors.push(error);
    }
}

async fn apply_tun_segment(
    root: &Path,
    desired: &config::Settings,
    effects: &dyn SettingsEffects,
    report: &mut ApplySettingsReport,
) {
    let tun = desired.tun.clone();
    let persist_tun = tun.clone();
    let persist = crate::runtime::spawn_blocking(move || config::persist_tun_settings(persist_tun))
        .await
        .map_err(|error| format!("保存 TUN 设置任务失败：{error}"))
        .and_then(|result| result);
    if let Err(error) = persist {
        report.failed.tun = true;
        report.errors.push(format!("TUN 设置保存失败：{error}"));
        return;
    }
    match effects.apply_tun_settings(root.to_path_buf(), tun).await {
        Ok(TunSettingsApplyResult::SavedForNextTunStart | TunSettingsApplyResult::Rebuilt) => {}
        Ok(TunSettingsApplyResult::RebuiltWithWarning(warning)) => {
            report.errors.push(format!(
                "TUN 设置已保存并应用；旧网络模块清理警告：{warning}"
            ));
        }
        Err(error) if error == business::TUN_DEVICE_NAME_CONFLICT_MESSAGE => {
            report.errors.push(error);
        }
        Err(error) => {
            crate::log::error(format_args!("TUN 设置已保存，但运行时重建失败：{error}"));
            report
                .errors
                .push(format!("TUN 设置已保存，但重建失败：{error}"));
        }
    }
}

async fn apply_clash_segment(
    root: &Path,
    desired: &config::Settings,
    effects: &dyn SettingsEffects,
    report: &mut ApplySettingsReport,
) {
    let clash = desired.clash.clone();
    if let Err(error) = persist_update("核心设置", move |cfg| {
        cfg.settings.clash = clash;
    })
    .await
    {
        report.failed.clash = true;
        report.errors.push(format!("核心设置保存失败：{error}"));
        return;
    }
    if let Err(error) = effects.on_clash_config_changed(root.to_path_buf()).await {
        crate::log::error(format_args!("应用核心配置失败：{error}"));
        report.core_apply_pending = true;
        report
            .errors
            .push(format!("核心配置已保存，但应用失败：{error}"));
    }
}

/// 按变更段顺序执行落盘与运行时生效；未变更的段绝不触发对应外部副作用。
pub(super) async fn execute_apply_plan(
    diff: SettingsDiff,
    desired: config::Settings,
    desired_probe: probe_config::ProbeConfig,
    root: PathBuf,
    effects: &dyn SettingsEffects,
) -> ApplySettingsReport {
    let mut report = ApplySettingsReport::default();
    if diff.auto_start {
        apply_auto_start_segment(&desired, effects, &mut report).await;
    }
    if diff.theme || diff.silent_start {
        apply_plain_segments(&diff, &desired, &mut report).await;
    }
    if diff.probe {
        apply_probe_segment(&diff, &desired_probe, effects, &mut report).await;
    }
    if diff.block_quic_proxy
        && let Err(error) = effects
            .set_block_quic_proxy(desired.proxy.block_quic_proxy)
            .await
    {
        report.failed.block_quic_proxy = true;
        report
            .errors
            .push(format!("保存 QUIC 代理拦截设置失败：{error}"));
    }
    if diff.bypass_list {
        apply_bypass_segment(&desired, effects, &mut report).await;
    }
    if diff.proxy_ingress {
        apply_proxy_ingress_segment(&desired, effects, &mut report).await;
    }
    if diff.tun {
        apply_tun_segment(&root, &desired, effects, &mut report).await;
    }
    if diff.clash {
        apply_clash_segment(&root, &desired, effects, &mut report).await;
    }
    report
}

type PreparedApplyTask = (
    SettingsDiff,
    config::Settings,
    probe_config::ProbeConfig,
    PathBuf,
);

/// 点击浮动「应用设置」按钮后的统一校验、原子落盘与按段生效入口。
pub fn apply_settings(weak: Weak<MainWindow>, state: SharedSettingsState) {
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    let current_revision = crate::event::subscribe_core_state().borrow().revision();
    let prepared = {
        let mut view = lock_state(&state);
        if view.applying_settings || view.operation_busy || !view.settings_dirty {
            return;
        }
        match view.validate_for_apply(&committed, &committed_probe, current_revision) {
            Ok((desired, desired_probe)) => {
                let diff = SettingsDiff::compute(
                    &committed,
                    &desired,
                    &committed_probe,
                    &desired_probe,
                    view.core_apply_pending,
                );
                if diff.is_empty() {
                    view.load_draft_from(&committed, &committed_probe);
                    Ok(None)
                } else {
                    view.applying_settings = true;
                    Ok(Some((diff, desired, desired_probe, view.root.clone())))
                }
            }
            Err(error) => Err(error),
        }
    };
    finish_or_spawn_apply(weak, state, prepared, committed);
}

fn finish_or_spawn_apply(
    weak: Weak<MainWindow>,
    state: SharedSettingsState,
    prepared: Result<Option<PreparedApplyTask>, String>,
    committed: config::Settings,
) {
    let Some(window) = weak.upgrade() else {
        if matches!(prepared, Ok(Some(_))) {
            lock_state(&state).applying_settings = false;
        }
        return;
    };
    let (diff, desired, desired_probe, root) = match prepared {
        Err(error) => {
            ui::show_toast(&window, &error, ToastVariant::Error);
            return;
        }
        Ok(None) => {
            let view = lock_state(&state);
            set_model(&window, &view, &committed);
            return;
        }
        Ok(Some(task)) => task,
    };
    window.global::<SettingsModel>().set_applying_settings(true);
    crate::runtime::spawn_task(async move {
        let report =
            execute_apply_plan(diff, desired, desired_probe, root, &LiveSettingsEffects).await;
        ui::invoke_ui(&weak, "设置页 UI 回调失败", move |window| {
            finish_apply_on_ui(&window, &state, report);
        });
    });
}

fn finish_apply_on_ui(
    window: &MainWindow,
    state: &SharedSettingsState,
    report: ApplySettingsReport,
) {
    let committed = config::get().settings;
    let committed_probe = probe_config::get();
    let mut view = lock_state(state);
    view.applying_settings = false;
    view.core_apply_pending = report.core_apply_pending;
    view.sync_committed_segments(&committed, &committed_probe, &report.failed);
    set_model(window, &view, &committed);
    drop(view);

    if let Some(theme) = report.theme_applied {
        apply_theme_to_window(window, theme);
    }
    if report.errors.is_empty() {
        ui::show_toast(window, "设置已应用", ToastVariant::Success);
    } else {
        let message = report.errors.join("；");
        ui::show_toast(window, &message, ToastVariant::Error);
    }
}
