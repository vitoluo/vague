use crate::clash::core;
use crate::config::proxy_config::ProxySettings;
use vague_ipc::client::ControlSession;
use vague_ipc::{DataPlaneSnapshot, DataPlaneState};

use super::lifecycle::{mark_core_unavailable, notify_core_unavailable};
use super::module_mgr::{
    ensure_network_module, retire_disconnected_network_module,
    retire_disconnected_network_module_quiet, shutdown_current,
};
use super::proxy_ops::{clear_platform_proxy, clear_system_proxy_platform, set_platform_proxy};
use super::recovery::close_elevated_after_unexpected_exit;
use super::session::SessionHandle;
use super::types::{
    Lifecycle, NetworkModuleSessionOperationError, ProxyModes, current_modes, data_plane_snapshot,
    is_app_exiting, publish_actual_system_proxy, publish_actual_tun, system_proxy_active,
    tun_proxy_active,
};

async fn reconcile_without_core(
    lifecycle: &mut Lifecycle,
    modes: ProxyModes,
) -> Result<Option<String>, String> {
    mark_core_unavailable(lifecycle).await;
    let current_is_elevated = lifecycle.current.as_ref().is_some_and(|c| c.elevated);
    if current_is_elevated && !modes.tun {
        let warning = shutdown_current(lifecycle).await?;
        if modes.system {
            return Err("TUN 已停止；Clash 核心未就绪，系统代理入口尚未恢复".to_string());
        }
        return Ok(warning);
    }
    if !modes.system && !modes.tun {
        clear_system_proxy_platform().await?;
        publish_actual_tun(false);
        return Ok(None);
    }
    if modes.tun && !modes.system && current_is_elevated && tun_proxy_active() {
        return Ok(None);
    }
    Err("Clash 核心未就绪，无法应用代理运行模式".to_string())
}

async fn apply_snapshot_with_retry(
    lifecycle: &mut Lifecycle,
    lease: &core::ControllerSnapshot,
    modes: ProxyModes,
    reused_ordinary: bool,
) -> Result<Result<(), NetworkModuleSessionOperationError>, String> {
    let mut snapshot = data_plane_snapshot(lease, modes)?;
    let mut result = {
        let current = lifecycle
            .current
            .as_mut()
            .ok_or_else(|| "网络模块生命周期状态丢失".to_string())?;
        apply_snapshot_and_wait(current, &snapshot).await
    };
    let can_retry = matches!(
        &result,
        Err(NetworkModuleSessionOperationError::CurrentSessionDisconnected)
    ) && reused_ordinary
        && !modes.needs_elevation()
        && !is_app_exiting();
    if can_retry {
        retire_disconnected_network_module_quiet(lifecycle);
        ensure_network_module(lifecycle, false).await?;
        snapshot = data_plane_snapshot(lease, modes)?;
        let current = lifecycle
            .current
            .as_mut()
            .ok_or_else(|| "网络模块生命周期状态丢失".to_string())?;
        result = apply_snapshot_and_wait(current, &snapshot).await;
    }
    Ok(result)
}

async fn handle_apply_error(
    lifecycle: &mut Lifecycle,
    error: NetworkModuleSessionOperationError,
) -> String {
    if matches!(&error, NetworkModuleSessionOperationError::CurrentSessionDisconnected) {
        let reported_error = lifecycle
            .current
            .as_ref()
            .and_then(|current| current.control.as_ref())
            .and_then(SessionHandle::reported_error);
        if lifecycle.current.as_ref().is_some_and(|c| c.elevated) && current_modes().tun {
            close_elevated_after_unexpected_exit(lifecycle, reported_error).await;
            return NetworkModuleSessionOperationError::CurrentSessionDisconnected
                .message()
                .to_string();
        }
        retire_disconnected_network_module_quiet(lifecycle);
    }
    if matches!(&error, NetworkModuleSessionOperationError::DataPlaneFailed(_))
        && !is_app_exiting()
        && let Err(shutdown_err) = shutdown_current(lifecycle).await
    {
        crate::log::error(format_args!(
            "代理退出失败（数据面异常后未能确认网络模块退出）：{shutdown_err}"
        ));
    }
    if !is_app_exiting()
        && system_proxy_active()
        && clear_platform_proxy().await.is_ok()
    {
        publish_actual_system_proxy(false);
    }
    error.message().to_string()
}

async fn handle_stale_lease_after_apply(lifecycle: &mut Lifecycle) -> Result<(), String> {
    let (session_disconnected, reported_error) = match lifecycle.current.as_mut() {
        Some(current) => {
            notify_core_unavailable(current, "代理退出失败（通知网络模块暂停旧输入）").await
        }
        None => (false, None),
    };
    if session_disconnected {
        if lifecycle.current.as_ref().is_some_and(|c| c.elevated) && current_modes().tun {
            close_elevated_after_unexpected_exit(lifecycle, reported_error).await;
        } else {
            retire_disconnected_network_module(lifecycle);
        }
    }
    if !is_app_exiting()
        && system_proxy_active()
        && clear_platform_proxy().await.is_ok()
    {
        publish_actual_system_proxy(false);
    }
    Err("应用网络模块运行快照期间 Clash 核心状态已变化".to_string())
}

async fn apply_system_proxy_after_reconcile(
    modes: ProxyModes,
    proxy: &ProxySettings,
) -> Result<(), String> {
    if modes.system {
        if !system_proxy_active() {
            if let Err(error) = set_platform_proxy(proxy.clone()).await {
                let cleanup = clear_platform_proxy().await;
                if cleanup.is_ok() {
                    publish_actual_system_proxy(false);
                }
                return Err(match cleanup {
                    Ok(()) => error,
                    Err(cleanup) => format!("{error}；清除部分系统代理设置失败：{cleanup}"),
                });
            }
            publish_actual_system_proxy(true);
        }
    } else {
        clear_system_proxy_platform().await?;
    }
    Ok(())
}

pub(super) async fn reconcile_locked(
    lifecycle: &mut Lifecycle,
    lease: Option<&core::ControllerSnapshot>,
    modes: ProxyModes,
    proxy: &ProxySettings,
) -> Result<Option<String>, String> {
    let Some(lease) = lease.filter(|lease| lease.is_current()) else {
        return reconcile_without_core(lifecycle, modes).await;
    };
    let needs_replacement = lifecycle
        .current
        .as_ref()
        .is_some_and(|current| current.elevated != modes.needs_elevation());
    let warning = if needs_replacement {
        clear_system_proxy_platform().await?;
        shutdown_current(lifecycle).await?
    } else {
        None
    };
    let reused_ordinary = lifecycle
        .current
        .as_ref()
        .is_some_and(|current| !current.elevated && current.control.is_some());
    ensure_network_module(lifecycle, modes.needs_elevation()).await?;
    let apply_result = apply_snapshot_with_retry(lifecycle, lease, modes, reused_ordinary).await?;
    if let Err(error) = apply_result {
        return Err(handle_apply_error(lifecycle, error).await);
    }
    if is_app_exiting() {
        return Err("应用正在退出".to_string());
    }
    if !lease.is_current() {
        return handle_stale_lease_after_apply(lifecycle).await.map(|()| None);
    }
    apply_system_proxy_after_reconcile(modes, proxy).await?;
    publish_actual_tun(modes.tun);
    Ok(warning)
}

async fn apply_snapshot_and_wait(
    current: &mut super::types::ManagedNetworkModule,
    snapshot: &DataPlaneSnapshot,
) -> Result<(), NetworkModuleSessionOperationError> {
    let result = {
        let control = current.control.as_ref().ok_or_else(|| {
            NetworkModuleSessionOperationError::Failed("网络模块控制会话尚未认证".to_string())
        })?;
        control.apply_snapshot(snapshot.clone()).await
    };
    if matches!(
        &result,
        Err(
            NetworkModuleSessionOperationError::CurrentSessionDisconnected
            | NetworkModuleSessionOperationError::CancelledByExit,
        )
    ) {
        super::session::clear_active_session(current.id);
        current.control.take();
    }
    result
}

pub(super) fn expected_ready_state(snapshot: &DataPlaneSnapshot) -> DataPlaneState {
    if snapshot.system_proxy_enabled || snapshot.tun_enabled {
        DataPlaneState::Running
    } else {
        DataPlaneState::Stopped
    }
}

pub(super) async fn apply_snapshot_until_ready(
    control: &ControlSession,
    snapshot: &DataPlaneSnapshot,
) -> Result<(), NetworkModuleSessionOperationError> {
    let expected = expected_ready_state(snapshot);
    control.apply_snapshot(snapshot).await.map_err(|error| {
        NetworkModuleSessionOperationError::from_ipc("网络模块拒绝或未能应用完整运行快照", error)
    })?;
    let mut state = control.data_plane_state();
    loop {
        match state {
            s if s == expected => return Ok(()),
            DataPlaneState::Failed => {
                publish_actual_tun(false);
                return Err(wait_data_plane_failure(control).await);
            }
            _ => {}
        }
        state = control.receive_data_plane_state().await.map_err(|error| {
            NetworkModuleSessionOperationError::from_ipc("等待网络模块数据面就绪失败", error)
        })?;
    }
}

async fn wait_data_plane_failure(control: &ControlSession) -> NetworkModuleSessionOperationError {
    loop {
        if let Err(error) = control.receive_data_plane_state().await {
            return NetworkModuleSessionOperationError::from_ipc("网络模块数据面启动失败", error);
        }
    }
}
