use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::app::config::{ProxySettings, TunConfig};
use crate::clash::core;
use crate::helper::{self, ControlSession, DataPlaneSnapshot, DataPlaneState, IpcError, SetBlockQuicProxyOutcome, SetModeOutcome};

use super::lifecycle::{mark_core_unavailable, notify_core_unavailable};
use super::module_mgr::{
    ensure_network_module, retire_disconnected_network_module,
    retire_disconnected_network_module_quiet, shutdown_current,
};
use super::proxy_ops::{clear_platform_proxy, clear_system_proxy_platform, set_platform_proxy};
use super::recovery::close_elevated_after_unexpected_exit;
use super::session::SessionHandle;
use super::types::{
    APP_EXITING, BLOCK_QUIC_PROXY_SEQ, BLOCK_QUIC_PROXY_TARGET, Lifecycle,
    NetworkModuleSessionOperationError, OUTBOUND_MODE, OUTBOUND_MODE_SEQ, OUTBOUND_MODE_TARGET,
    ProxyModes, await_unless_exiting, block_quic_proxy_apply_lock, current_core_state,
    current_modes, data_plane_snapshot, mode_apply_lock, publish_actual_system_proxy,
    publish_actual_tun, routing_mode_from_u8, routing_mode_to_str, system_proxy_active,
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
    proxy: &ProxySettings,
    tun: &TunConfig,
    reused_ordinary: bool,
) -> Result<(u64, u64, Result<(), NetworkModuleSessionOperationError>), String> {
    let mut mode_seq_before = OUTBOUND_MODE_SEQ.load(Ordering::Acquire);
    let mut block_quic_seq_before = BLOCK_QUIC_PROXY_SEQ.load(Ordering::Acquire);
    let mut snapshot = data_plane_snapshot(lease, modes, proxy, tun)?;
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
        && !APP_EXITING.load(Ordering::Acquire);
    if can_retry {
        retire_disconnected_network_module_quiet(lifecycle);
        ensure_network_module(lifecycle, false).await?;
        if APP_EXITING.load(Ordering::Acquire) {
            return Err("应用正在退出".to_string());
        }
        mode_seq_before = OUTBOUND_MODE_SEQ.load(Ordering::Acquire);
        block_quic_seq_before = BLOCK_QUIC_PROXY_SEQ.load(Ordering::Acquire);
        snapshot = data_plane_snapshot(lease, modes, proxy, tun)?;
        let current = lifecycle
            .current
            .as_mut()
            .ok_or_else(|| "网络模块生命周期状态丢失".to_string())?;
        result = apply_snapshot_and_wait(current, &snapshot).await;
    }
    Ok((mode_seq_before, block_quic_seq_before, result))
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
        && !APP_EXITING.load(Ordering::Acquire)
        && let Err(shutdown_err) = shutdown_current(lifecycle).await
    {
        crate::log::error(format_args!(
            "代理退出失败（数据面异常后未能确认网络模块退出）：{shutdown_err}"
        ));
    }
    if !APP_EXITING.load(Ordering::Acquire)
        && system_proxy_active()
        && clear_platform_proxy().await.is_ok()
    {
        publish_actual_system_proxy(false);
    }
    error.message().to_string()
}

async fn replay_mode_if_changed(lifecycle: &Lifecycle, mode_seq_before: u64) {
    if OUTBOUND_MODE_SEQ.load(Ordering::Acquire) == mode_seq_before {
        return;
    }
    let Some(control) = lifecycle
        .current
        .as_ref()
        .and_then(|current| current.control.as_ref())
        .map(|handle| Arc::clone(&handle.control))
    else {
        return;
    };
    let _mode_guard = mode_apply_lock().lock().await;
    let latest_seq = OUTBOUND_MODE_SEQ.load(Ordering::Acquire);
    let latest_mode = routing_mode_from_u8(OUTBOUND_MODE_TARGET.load(Ordering::Acquire));
    match await_unless_exiting(control.set_mode(latest_mode)).await {
        Some(Ok(SetModeOutcome::Applied(applied))) => {
            if OUTBOUND_MODE_SEQ.load(Ordering::Acquire) == latest_seq {
                OUTBOUND_MODE.store(applied as u8, Ordering::Release);
                crate::event::publish_outbound_mode(
                    routing_mode_to_str(applied),
                    current_core_state(),
                );
            }
        }
        Some(Ok(SetModeOutcome::Superseded)) | None => {}
        Some(Err(error)) => {
            crate::log::error(format_args!("快照应用后补发最新出站模式失败：{error}"));
        }
    }
}

async fn replay_block_quic_if_changed(lifecycle: &Lifecycle, block_quic_seq_before: u64) {
    if BLOCK_QUIC_PROXY_SEQ.load(Ordering::Acquire) == block_quic_seq_before {
        return;
    }
    let Some(control) = lifecycle
        .current
        .as_ref()
        .and_then(|current| current.control.as_ref())
        .map(|handle| Arc::clone(&handle.control))
    else {
        return;
    };
    let _guard = block_quic_proxy_apply_lock().lock().await;
    let latest_enabled = BLOCK_QUIC_PROXY_TARGET.load(Ordering::Acquire);
    match await_unless_exiting(control.set_block_quic_proxy(latest_enabled)).await {
        Some(Ok(SetBlockQuicProxyOutcome::Applied(_) | SetBlockQuicProxyOutcome::Superseded))
        | None => {}
        Some(Err(IpcError::RemoteError(helper::ErrorCode::PipelineUnavailable))) => {}
        Some(Err(error)) => {
            crate::log::error(format_args!(
                "快照应用后补发 QUIC 代理拦截策略失败：{error}"
            ));
        }
    }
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
    if !APP_EXITING.load(Ordering::Acquire)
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
    tun: &TunConfig,
) -> Result<Option<String>, String> {
    let Some(lease) = lease.filter(|lease| lease.is_current()) else {
        return reconcile_without_core(lifecycle, modes).await;
    };
    if !lifecycle.root.is_absolute() {
        return Err("应用数据根目录不是绝对路径".to_string());
    }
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
    if APP_EXITING.load(Ordering::Acquire) {
        return Err("应用正在退出".to_string());
    }
    let (mode_seq_before, block_quic_seq_before, apply_result) =
        apply_snapshot_with_retry(lifecycle, lease, modes, proxy, tun, reused_ordinary).await?;
    if let Err(error) = apply_result {
        return Err(handle_apply_error(lifecycle, error).await);
    }
    if APP_EXITING.load(Ordering::Acquire) {
        return Err("应用正在退出".to_string());
    }
    replay_mode_if_changed(lifecycle, mode_seq_before).await;
    replay_block_quic_if_changed(lifecycle, block_quic_seq_before).await;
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
    if APP_EXITING.load(Ordering::Acquire) {
        super::session::clear_active_session(current.id);
        current.control.take();
        return Err(NetworkModuleSessionOperationError::CancelledByExit);
    }
    let result = {
        let control = current.control.as_ref().ok_or_else(|| {
            NetworkModuleSessionOperationError::Failed("网络模块控制会话尚未认证".to_string())
        })?;
        control.apply_snapshot(snapshot.clone()).await
    };
    if matches!(
        &result,
        Err(NetworkModuleSessionOperationError::CurrentSessionDisconnected)
            | Err(NetworkModuleSessionOperationError::CancelledByExit)
    ) {
        super::session::clear_active_session(current.id);
        current.control.take();
    }
    result
}

pub(super) fn expected_ready_state(snapshot: &DataPlaneSnapshot) -> DataPlaneState {
    if snapshot.system_proxy.enabled || snapshot.tun.enabled {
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
    loop {
        match control.data_plane_state() {
            state if state == expected => return Ok(()),
            DataPlaneState::Failed => {
                publish_actual_tun(false);
                return Err(wait_data_plane_failure(control).await);
            }
            _ => {}
        }
        match control.receive_data_plane_state().await.map_err(|error| {
            NetworkModuleSessionOperationError::from_ipc("等待网络模块数据面就绪失败", error)
        })? {
            state if state == expected => return Ok(()),
            DataPlaneState::Failed => {
                publish_actual_tun(false);
                return Err(wait_data_plane_failure(control).await);
            }
            _ => {}
        }
    }
}

async fn wait_data_plane_failure(control: &ControlSession) -> NetworkModuleSessionOperationError {
    loop {
        if let Err(error) = control.receive_data_plane_state().await {
            return NetworkModuleSessionOperationError::from_ipc("网络模块数据面启动失败", error);
        }
    }
}
