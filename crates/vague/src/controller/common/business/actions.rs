use std::path::PathBuf;
use std::sync::atomic::Ordering;

use vague_core::routing::{RoutingMode, RuleSnapshotEntry};

use crate::app::config::{self, TunConfig};
use crate::clash::core;
use crate::event::CoreState;
use crate::helper::{self, ControlSession, IpcError, SetModeOutcome};
use crate::platform;

use super::lifecycle::mark_core_unavailable;
use super::proxy_ops::{clear_system_proxy_platform, proxy_endpoint, proxy_env_command};
use super::reconcile::reconcile_locked;
use super::session::{active_control, active_control_for_session};
use super::types::{
    APP_EXITING, OUTBOUND_MODE, OUTBOUND_MODE_SEQ, OUTBOUND_MODE_TARGET, ProxyModes,
    TUN_DEVICE_NAME_CONFLICT_MESSAGE, Terminal, current_core_state, current_modes,
    is_current_core_state, lifecycle, mode_apply_lock, parse_routing_mode,
    publish_actual_system_proxy, publish_actual_tun, routing_mode_to_str, system_proxy_active,
    system_proxy_toggle_target, tun_proxy_active,
};

/// TUN 设置的运行时应用结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TunSettingsApplyResult {
    SavedForNextTunStart,
    Rebuilt,
    RebuiltWithWarning(String),
}

/// 设置已由设置页校验并持久化；运行中的 TUN 通过网络模块完整快照重建。
pub async fn apply_tun_settings(
    root: PathBuf,
    settings: TunConfig,
) -> Result<TunSettingsApplyResult, String> {
    let mut lifecycle = lifecycle().lock().await;
    if lifecycle.root != root {
        return Err("TUN 设置根目录与应用生命周期根目录不一致".to_string());
    }
    if !config::proxy_status().tun {
        return Ok(TunSettingsApplyResult::SavedForNextTunStart);
    }
    let lease = core::get_controller_snapshot()
        .map_err(|error| format!("读取 Clash 核心快照失败：{error}"))?;
    let Some(lease) = lease else {
        mark_core_unavailable(&mut lifecycle).await;
        return Err("Clash 核心未就绪，已保存 TUN 设置，暂时无法重建运行时".to_string());
    };
    let modes = current_modes();
    let proxy = config::get().settings.proxy;
    let warning = reconcile_locked(&mut lifecycle, Some(&lease), modes, &proxy, &settings).await?;
    if let Some(ref warning) = warning {
        crate::log::error(format_args!("代理退出失败（旧网络模块）：{warning}"));
    }
    crate::log::info(format_args!("代理连接成功（应用 TUN 设置）"));
    Ok(match warning {
        Some(warning) => TunSettingsApplyResult::RebuiltWithWarning(warning),
        None => TunSettingsApplyResult::Rebuilt,
    })
}

/// 切换系统代理（供托盘与主页复用）。
pub fn toggle_system_proxy(on_error: impl FnOnce(String) + Send + 'static) {
    let enabled = system_proxy_toggle_target(config::proxy_status().system);
    crate::runtime::spawn_task(async move {
        if let Err(error) = set_system_proxy_target(enabled).await {
            if enabled {
                crate::log::error(format_args!("代理连接失败（系统代理）：{error}"));
            } else {
                crate::log::error(format_args!("代理退出失败（系统代理）：{error}"));
            }
            on_error(error);
        }
    });
}

async fn set_system_proxy_target(enabled: bool) -> Result<(), String> {
    let result = set_system_proxy_target_inner(enabled).await;
    match &result {
        Ok(warning) => {
            if enabled {
                if let Some(warning) = warning {
                    crate::log::error(format_args!("代理退出失败（旧网络模块）：{warning}"));
                }
                crate::log::info(format_args!("代理连接成功（系统代理）"));
            } else if let Some(warning) = warning {
                crate::log::error(format_args!("代理退出失败（系统代理）：{warning}"));
            } else {
                crate::log::info(format_args!("代理退出成功（系统代理）"));
            }
        }
        Err(_) => {
            // 强制将真实系统代理状态回推给主页与托盘，使乐观切换的开关回弹。
            publish_actual_system_proxy(system_proxy_active());
        }
    }
    result.map(|_| ())
}

async fn set_system_proxy_target_inner(enabled: bool) -> Result<Option<String>, String> {
    let mut lifecycle = lifecycle().lock().await;
    if APP_EXITING.load(Ordering::Acquire) {
        return Err("应用正在退出".to_string());
    }
    if !enabled {
        clear_system_proxy_platform().await?;
        config::update(|cfg| cfg.proxy_status.system = false);
    }
    let modes = ProxyModes {
        system: enabled,
        tun: config::proxy_status().tun,
    };
    let lease = core::get_controller_snapshot().ok().flatten();
    let settings = config::get().settings;
    let warning =
        reconcile_locked(&mut lifecycle, lease.as_ref(), modes, &settings.proxy, &settings.tun)
            .await?;
    if enabled {
        config::update(|cfg| cfg.proxy_status.system = true);
    }
    lifecycle.ordinary_restart_attempts = 0;
    Ok(warning)
}

fn handle_set_tun_result(
    lifecycle: &mut super::types::Lifecycle,
    enabled: bool,
    result: Result<Option<String>, String>,
    on_name_conflict: impl FnOnce(),
) {
    match result {
        Err(error) => {
            if enabled {
                crate::log::error(format_args!("代理连接失败（TUN）：{error}"));
            } else {
                crate::log::error(format_args!("代理退出失败（TUN）：{error}"));
            }
            publish_actual_tun(tun_proxy_active());
            if error == TUN_DEVICE_NAME_CONFLICT_MESSAGE {
                on_name_conflict();
            }
        }
        Ok(warning) => {
            lifecycle.ordinary_restart_attempts = 0;
            config::update(|config| config.proxy_status.tun = enabled);
            if enabled {
                if let Some(warning) = warning {
                    crate::log::error(format_args!("代理退出失败（旧网络模块）：{warning}"));
                }
                crate::log::info(format_args!("代理连接成功（TUN）"));
            } else if let Some(warning) = warning {
                crate::log::error(format_args!("代理退出失败（TUN）：{warning}"));
            } else {
                crate::log::info(format_args!("代理退出成功（TUN）"));
            }
        }
    }
}

/// 设置 TUN 模式；模式变化只替换网络模块，Clash 始终由UI模块保持运行。
pub fn set_tun(root: PathBuf, enabled: bool, on_name_conflict: impl FnOnce() + Send + 'static) {
    crate::runtime::spawn_task(async move {
        let mut lifecycle = lifecycle().lock().await;
        if APP_EXITING.load(Ordering::Acquire) {
            return;
        }
        if lifecycle.root != root {
            if enabled {
                crate::log::error(format_args!("代理连接失败（TUN）：应用生命周期根目录不一致"));
            } else {
                crate::log::error(format_args!("代理退出失败（TUN）：应用生命周期根目录不一致"));
            }
            return;
        }
        let modes = ProxyModes {
            system: config::proxy_status().system,
            tun: enabled,
        };
        let lease = core::get_controller_snapshot().ok().flatten();
        let settings = config::get().settings;
        let result = reconcile_locked(
            &mut lifecycle,
            lease.as_ref(),
            modes,
            &settings.proxy,
            &settings.tun,
        )
        .await;
        handle_set_tun_result(&mut lifecycle, enabled, result, on_name_conflict);
    });
}

/// 切换 TUN 代理（供托盘与主页复用）。
pub fn toggle_tun(root: PathBuf, on_name_conflict: impl FnOnce() + Send + 'static) {
    set_tun(root, !config::proxy_status().tun, on_name_conflict);
}

fn ensure_core_ready(action: &str) -> Option<CoreState> {
    let core_state = current_core_state();
    if !is_current_core_state(core_state) {
        return None;
    }
    match core::is_ready() {
        Ok(true) => Some(core_state),
        Ok(false) => {
            crate::log::error(format_args!("{action}：Clash 核心未运行"));
            None
        }
        Err(error) => {
            crate::log::error(format_args!("{action}：读取核心状态失败：{error}"));
            None
        }
    }
}

/// 通过 IPC 获取核心当前已加载的规则列表（不持 LIFECYCLE 锁）。
pub(crate) async fn get_rules() -> Result<Vec<RuleSnapshotEntry>, String> {
    let control = active_control().ok_or_else(|| "网络模块控制会话尚未就绪".to_string())?;
    control
        .get_rules()
        .await
        .map_err(|error| format!("获取核心规则列表失败：{error}"))
}

/// 通过 IPC 通知核心全量重载 `rule.yaml` 或批量增量重载指定规则集（不持 LIFECYCLE 锁）。
pub(crate) async fn reload_rules(rulesets: Option<Vec<String>>) -> Result<(), String> {
    let control = active_control().ok_or_else(|| "网络模块控制会话尚未就绪".to_string())?;
    control
        .reload_rules(rulesets)
        .await
        .map_err(|error| format!("通知核心重载路由规则失败：{error}"))
}

/// 通过 IPC 通知核心热重载 `probe-config.yaml`；未启动或管道未就绪时静默忽略。
pub(crate) async fn reload_probe_config() -> Result<(), String> {
    let Some(control) = active_control() else {
        return Ok(());
    };
    match control.reload_probe_config().await {
        Ok(())
        | Err(IpcError::PeerDisconnected)
        | Err(IpcError::RemoteError(helper::ErrorCode::PipelineUnavailable)) => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

/// 通过 IPC 关闭指定会话中的单条活跃连接（不持 LIFECYCLE 锁）。
pub(crate) async fn close_connection(expected_session_id: u64, id: u64) -> Result<bool, String> {
    let control = active_control_for_session(expected_session_id)
        .ok_or_else(|| "网络模块会话已切换，已取消关闭旧连接".to_string())?;
    control
        .close_connection(id)
        .await
        .map_err(|error| format!("关闭连接失败：{error}"))
}

/// 通过 IPC 关闭指定会话中的全部活跃连接（不持 LIFECYCLE 锁）。
pub(crate) async fn close_all_connections(expected_session_id: u64) -> Result<usize, String> {
    let control = active_control_for_session(expected_session_id)
        .ok_or_else(|| "网络模块会话已切换，已取消关闭全部连接".to_string())?;
    control
        .close_all_connections()
        .await
        .map_err(|error| format!("关闭全部连接失败：{error}"))
}

/// 切换核心路由模式（按单调序号串行经 IPC 发送 `SetMode`，仅最新请求提交权威状态、广播事件并关连）。
pub fn set_mode(mode: &str) {
    let Some(core_state) = ensure_core_ready("设置出站模式失败") else {
        return;
    };
    let Some(target_mode) = parse_routing_mode(mode) else {
        crate::log::error(format_args!("未知的出站模式：{mode}"));
        return;
    };
    let request_seq = OUTBOUND_MODE_SEQ
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1);
    OUTBOUND_MODE_TARGET.store(target_mode as u8, Ordering::Release);
    let mode_label = mode.to_string();
    crate::runtime::spawn_task(async move {
        let _mode_guard = mode_apply_lock().lock().await;
        if OUTBOUND_MODE_SEQ.load(Ordering::Acquire) != request_seq || !is_current_core_state(core_state) {
            return;
        }
        let Some(control) = active_control() else {
            crate::log::error(format_args!(
                "设置出站模式 {mode_label} 失败：网络模块会话未就绪"
            ));
            return;
        };
        if let Err(error) =
            apply_mode_with_control_seq(&control, target_mode, core_state, request_seq).await
        {
            crate::log::error(format_args!("设置出站模式 {mode_label} 失败：{error}"));
        }
    });
}

#[cfg(all(test, windows))]
pub(super) async fn apply_mode_with_control(
    control: &ControlSession,
    target_mode: RoutingMode,
    core_state: CoreState,
) -> Result<(), String> {
    let request_seq = OUTBOUND_MODE_SEQ
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1);
    OUTBOUND_MODE_TARGET.store(target_mode as u8, Ordering::Release);
    let _mode_guard = mode_apply_lock().lock().await;
    apply_mode_with_control_seq(control, target_mode, core_state, request_seq).await
}

pub(super) async fn apply_mode_with_control_seq(
    control: &ControlSession,
    target_mode: RoutingMode,
    core_state: CoreState,
    request_seq: u64,
) -> Result<(), String> {
    if OUTBOUND_MODE_SEQ.load(Ordering::Acquire) != request_seq {
        return Ok(());
    }
    match control
        .set_mode(target_mode)
        .await
        .map_err(|error| error.to_string())?
    {
        SetModeOutcome::Applied(applied) => {
            if OUTBOUND_MODE_SEQ.load(Ordering::Acquire) != request_seq
                || !is_current_core_state(core_state)
            {
                return Ok(());
            }
            OUTBOUND_MODE.store(applied as u8, Ordering::Release);
            crate::event::publish_outbound_mode(routing_mode_to_str(applied), core_state);
            if let Err(error) = control.close_all_connections().await {
                crate::log::error(format_args!("出站模式变更后关闭全部连接失败：{error}"));
            }
            Ok(())
        }
        SetModeOutcome::Superseded => Ok(()),
    }
}

/// 复制指定终端的代理环境变量命令到剪贴板。
pub fn copy_proxy_env(terminal: Terminal) {
    let Some(core_state) = ensure_core_ready("获取代理环境变量失败") else {
        return;
    };
    crate::runtime::spawn_task(async move {
        let endpoint = match proxy_endpoint(core_state).await {
            Ok(endpoint) => endpoint,
            Err(error) => {
                crate::log::error(format_args!("获取代理环境变量失败：{error}"));
                return;
            }
        };
        if endpoint.ports.http.is_none() {
            crate::log::error(format_args!("没有可用的代理端口，无法复制代理环境变量"));
            return;
        }
        let command = proxy_env_command(terminal, &endpoint.host, endpoint.ports.http);
        if !is_current_core_state(core_state) {
            return;
        }
        match crate::runtime::spawn_blocking(move || platform::set_clipboard_text(&command)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => crate::log::error(format_args!("复制代理环境变量失败：{error}")),
            Err(error) => crate::log::error(format_args!("复制代理环境变量任务失败：{error}")),
        }
    });
}
