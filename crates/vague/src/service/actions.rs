use vague_ipc::client::ControlSession;
use vague_ipc::{ErrorCode, IpcError, RuleSnapshotEntry};
use vague_rule::RoutingMode;

use crate::clash::core;
use crate::config::app_config as config;
use crate::config::proxy_config;
use crate::event::CoreState;
use crate::platform;

use super::proxy_ops::{
    clear_system_proxy_platform, proxy_endpoint_from_settings, proxy_env_command,
};
use super::reconcile::reconcile_locked;
use super::session::{active_control, active_control_for_session};
use super::types::{
    NetworkModuleSessionOperationError, ProxyModes, Terminal, business_runtime,
    current_core_state, is_app_exiting, is_current_core_state, lifecycle,
    publish_actual_system_proxy, publish_actual_tun, set_outbound_mode_cached,
    system_proxy_active, system_proxy_toggle_target, try_controller_snapshot, tun_proxy_active,
};

fn is_transient_reload_error(error: &IpcError) -> bool {
    matches!(
        error,
        IpcError::PeerDisconnected | IpcError::RemoteError(ErrorCode::PipelineUnavailable)
    )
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
    if is_app_exiting() {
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
    let lease = try_controller_snapshot("切换系统代理时读取核心快照失败");
    let proxy_cfg = proxy_config::get();
    let warning = reconcile_locked(&mut lifecycle, lease.as_ref(), modes, &proxy_cfg.proxy).await?;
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
            if error == super::types::TUN_DEVICE_NAME_CONFLICT_MESSAGE {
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
pub fn set_tun(enabled: bool, on_name_conflict: impl FnOnce() + Send + 'static) {
    crate::runtime::spawn_task(async move {
        let mut lifecycle = lifecycle().lock().await;
        if is_app_exiting() {
            return;
        }
        let modes = ProxyModes {
            system: config::proxy_status().system,
            tun: enabled,
        };
        let lease = try_controller_snapshot("切换 TUN 时读取核心快照失败");
        let proxy_cfg = proxy_config::get();
        let result = reconcile_locked(&mut lifecycle, lease.as_ref(), modes, &proxy_cfg.proxy).await;
        handle_set_tun_result(&mut lifecycle, enabled, result, on_name_conflict);
    });
}

/// 切换 TUN 代理（供托盘与主页复用）。
pub fn toggle_tun(on_name_conflict: impl FnOnce() + Send + 'static) {
    set_tun(!config::proxy_status().tun, on_name_conflict);
}

fn ensure_core_ready(action: &str) -> Option<CoreState> {
    let core_state = current_core_state();
    if is_current_core_state(core_state) {
        Some(core_state)
    } else {
        crate::log::error(format_args!("{action}：Clash 核心未就绪"));
        None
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
        | Err(IpcError::PeerDisconnected | IpcError::RemoteError(ErrorCode::PipelineUnavailable)) => {
            Ok(())
        }
        Err(error) => Err(error.to_string()),
    }
}

/// 通过 IPC 通知核心热重载 `data/geodata/`；未启动或管道未就绪时静默忽略。
pub(crate) async fn reload_geodata() -> Result<(), String> {
    let Some(control) = active_control() else {
        return Ok(());
    };
    match control.reload_geodata().await {
        Ok(())
        | Err(IpcError::PeerDisconnected | IpcError::RemoteError(ErrorCode::PipelineUnavailable)) => {
            Ok(())
        }
        Err(error) => Err(error.to_string()),
    }
}

/// 通过 IPC 通知核心热重载 `proxy-config.yaml`；未启动或管道未就绪时静默忽略，其余错误保留精确 `IpcError`。
pub(crate) async fn reload_proxy_config() -> Result<(), IpcError> {
    let Some(control) = active_control() else {
        return Ok(());
    };
    match control.reload_proxy_config().await {
        Ok(()) => Ok(()),
        Err(error) if is_transient_reload_error(&error) => Ok(()),
        Err(error) => Err(error),
    }
}

/// 将 `ReloadProxyConfig` 返回的 `IpcError` 映射为面向用户的精确中文错误文案。
pub(crate) fn format_proxy_reload_error(error: IpcError, target_port: u16) -> String {
    NetworkModuleSessionOperationError::from_ipc_with_port(
        "代理配置已保存，但核心重载失败",
        error,
        target_port,
    )
    .message()
    .to_string()
}

/// 触发受控 Clash 配置重合并与热重载（短持锁克隆 `root` 后立即释放，避免发布快照回调死锁）。
pub(crate) async fn reload_clash_config() -> Result<(), String> {
    let Some(lock) = business_runtime().lifecycle.get() else {
        return Ok(());
    };
    let root = lock.lock().await.root.clone();
    crate::runtime::spawn_blocking(move || {
        core::on_config_changed(&root).map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("重载 Clash 配置任务失败：{error}"))?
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

/// 切换核心路由模式（全部写盘与 `ReloadProxyConfig` 下沉后台任务，按单调序号串行保序）。
pub fn set_mode(mode: &str) {
    let Some(core_state) = ensure_core_ready("设置出站模式失败") else {
        return;
    };
    let Some(target_mode) = RoutingMode::parse_str(mode) else {
        crate::log::error(format_args!("未知的出站模式：{mode}"));
        return;
    };
    let setting = &business_runtime().mode_setting;
    let request_seq = setting.record_target(target_mode);
    let mode_label = mode.to_string();
    crate::runtime::spawn_task(async move {
        let _mode_guard = setting.lock().await;
        if setting.seq() != request_seq || !is_current_core_state(core_state) {
            return;
        }
        let control = active_control();
        if let Err(error) = apply_mode_with_optional_control_seq(
            control.as_deref(),
            target_mode,
            core_state,
            request_seq,
        )
        .await
        {
            crate::log::error(format_args!("设置出站模式 {mode_label} 失败：{error}"));
        }
    });
}

pub(super) async fn apply_mode_with_optional_control_seq(
    control: Option<&ControlSession>,
    target_mode: RoutingMode,
    core_state: CoreState,
    request_seq: u64,
) -> Result<(), String> {
    let setting = &business_runtime().mode_setting;
    let prev_mode = proxy_config::try_get().map_or(RoutingMode::Rule, |c| c.routing_mode);
    crate::runtime::spawn_blocking(move || {
        proxy_config::try_update(|cfg| cfg.routing_mode = target_mode)
    })
    .await
    .map_err(|error| format!("持久化出站模式任务失败：{error}"))??;
    if let Some(control) = control {
        match control.reload_proxy_config().await {
            Ok(()) => {}
            Err(error) if is_transient_reload_error(&error) => {}
            Err(error) => {
                if setting.seq() == request_seq {
                    match crate::runtime::spawn_blocking(move || {
                        proxy_config::try_update(|cfg| cfg.routing_mode = prev_mode)
                    })
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(rollback_err)) => {
                            crate::log::warning(format_args!(
                                "出站模式重载失败后回滚磁盘配置失败：{rollback_err}"
                            ));
                        }
                        Err(join_err) => {
                            crate::log::warning(format_args!(
                                "出站模式重载失败后回滚任务异常结束：{join_err}"
                            ));
                        }
                    }
                    setting.restore_target_if_current(request_seq, prev_mode);
                }
                return Err(error.to_string());
            }
        }
    }
    if setting.seq() != request_seq || !is_current_core_state(core_state) {
        return Ok(());
    }
    set_outbound_mode_cached(target_mode);
    crate::event::publish_outbound_mode(target_mode.as_str(), core_state);
    Ok(())
}

/// 复制指定终端的代理环境变量命令到剪贴板（剪贴板 I/O 保留在阻塞线程池）。
pub fn copy_proxy_env(terminal: Terminal) {
    let Some(_core_state) = ensure_core_ready("获取代理环境变量失败") else {
        return;
    };
    let endpoint = match proxy_endpoint_from_settings(&proxy_config::get().proxy) {
        Ok(endpoint) => endpoint,
        Err(error) => {
            crate::log::error(format_args!("获取代理环境变量失败：{error}"));
            return;
        }
    };
    let command = proxy_env_command(terminal, &endpoint.host, endpoint.ports.http);
    drop(crate::runtime::spawn_blocking(move || {
        if let Err(error) = platform::set_clipboard_text(&command) {
            crate::log::error(format_args!("复制代理环境变量失败：{error}"));
        }
    }));
}
