use std::process::Child;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::app::config;
use crate::clash::core;
use crate::helper::{self, ShutdownOutcome};

use super::lifecycle::stop_ruleset_refresh;
use super::module_mgr::{retire_child_async, retire_managed_module};
use super::proxy_ops::clear_system_proxy_platform;
use super::reconcile::reconcile_locked;
use super::session::clear_active_session;
use super::types::{
    APP_EXITING, Lifecycle, ManagedNetworkModule, ORDINARY_CHILD_WAIT_TIMEOUT,
    ORDINARY_RESTART_DELAYS, ORDINARY_RESTART_MAX_ATTEMPTS, ORDINARY_STABLE_UPTIME, ProxyModes,
    SYSTEM_PROXY_CLEANUP_PENDING, await_unless_exiting, current_modes, lifecycle,
    publish_actual_system_proxy, publish_actual_tun, system_proxy_active,
};

pub(super) fn should_handle_unexpected_exit(
    app_exiting: bool,
    current_session_id: Option<u64>,
    session_id: u64,
) -> bool {
    !app_exiting && current_session_id == Some(session_id)
}

pub(super) fn should_close_system_proxy_on_elevated_exit(
    modes: ProxyModes,
    system_active: bool,
    cleanup_pending: bool,
) -> bool {
    modes.system || system_active || cleanup_pending
}

pub(super) fn should_restart_ordinary_module(modes: ProxyModes) -> bool {
    !modes.tun
}

pub(super) fn next_ordinary_restart_delay(attempts: u32) -> Option<Duration> {
    if attempts >= ORDINARY_RESTART_MAX_ATTEMPTS {
        None
    } else if attempts == 0 {
        Some(Duration::ZERO)
    } else {
        Some(
            ORDINARY_RESTART_DELAYS
                [(attempts as usize - 1).min(ORDINARY_RESTART_DELAYS.len() - 1)],
        )
    }
}

pub(super) async fn close_elevated_after_unexpected_exit(
    lifecycle: &mut Lifecycle,
    reported_error: Option<helper::ErrorCode>,
) {
    let Some(old) = lifecycle.current.take() else {
        return;
    };
    lifecycle.last_applied_revision = None;
    retire_managed_module(old);
    let modes = current_modes();
    let close_system = should_close_system_proxy_on_elevated_exit(
        modes,
        system_proxy_active(),
        SYSTEM_PROXY_CLEANUP_PENDING.load(Ordering::Acquire),
    );
    let close_system_error = if close_system {
        let result = clear_system_proxy_platform().await.err();
        if result.is_some() {
            publish_actual_system_proxy(false);
        }
        result
    } else {
        None
    };
    publish_actual_tun(false);
    if modes.tun || modes.system {
        config::update(|cfg| {
            cfg.proxy_status.tun = false;
            if modes.system {
                cfg.proxy_status.system = false;
            }
        });
    }
    let suffix = reported_error
        .map(|code| format!("（网络模块错误：{code}）"))
        .unwrap_or_default();
    let closed_scope = if close_system || modes.system {
        "已关闭 TUN 代理和系统代理"
    } else {
        "已关闭 TUN 代理"
    };
    if let Some(error) = close_system_error {
        crate::log::error(format_args!(
            "代理退出失败（高权限网络模块意外退出，{closed_scope}{suffix}；清除系统代理失败：{error}）"
        ));
    } else {
        crate::log::error(format_args!(
            "代理退出失败（高权限网络模块意外退出，{closed_scope}{suffix}）"
        ));
    }
}

async fn wait_child_briefly(child: Option<Child>) {
    let Some(mut child) = child else {
        return;
    };
    let mut waiter = crate::runtime::spawn_blocking(move || {
        let _ = child.wait();
    });
    let waited = await_unless_exiting(tokio::time::timeout(
        ORDINARY_CHILD_WAIT_TIMEOUT,
        &mut waiter,
    ))
    .await;
    if matches!(waited, Some(Err(_))) {
        // 超时未退出时保持阻塞任务在后台回收子进程，不阻塞重启流程。
        drop(waiter);
    }
}

pub(super) async fn on_unexpected_network_module_exit(
    session_id: u64,
    reported_error: Option<helper::ErrorCode>,
) {
    let ordinary = {
        let mut lifecycle = lifecycle().lock().await;
        if !should_handle_unexpected_exit(
            APP_EXITING.load(Ordering::Acquire),
            lifecycle.current.as_ref().map(|current| current.id),
            session_id,
        ) {
            return;
        }
        if lifecycle
            .current
            .as_ref()
            .is_some_and(|current| current.elevated)
        {
            close_elevated_after_unexpected_exit(&mut lifecycle, reported_error).await;
            return;
        }
        let Some(old) = lifecycle.current.take() else {
            return;
        };
        lifecycle.last_applied_revision = None;
        if old.started_at.elapsed() >= ORDINARY_STABLE_UPTIME {
            lifecycle.ordinary_restart_attempts = 0;
        }
        old
    };
    restart_ordinary_after_unexpected_exit(ordinary, reported_error).await;
}

async fn clear_proxy_on_restart_abort() -> Option<String> {
    if let Err(error) = clear_system_proxy_platform().await {
        publish_actual_system_proxy(false);
        return Some(error);
    }
    None
}

async fn prepare_restart_delay() -> Option<Duration> {
    let lifecycle = lifecycle().lock().await;
    if APP_EXITING.load(Ordering::Acquire) || lifecycle.current.is_some() {
        return None;
    }
    if !should_restart_ordinary_module(current_modes()) {
        return None;
    }
    let lease = core::get_controller_snapshot().ok().flatten();
    if lease.filter(|lease| lease.is_current()).is_none() {
        if let Some(error) = clear_proxy_on_restart_abort().await {
            crate::log::error(format_args!("代理退出失败（清除系统代理）：{error}"));
        }
        return None;
    }
    let Some(delay) = next_ordinary_restart_delay(lifecycle.ordinary_restart_attempts) else {
        let clear_suffix = clear_proxy_on_restart_abort()
            .await
            .map(|error| format!("；清除系统代理失败：{error}"))
            .unwrap_or_default();
        crate::log::error(format_args!(
            "代理退出失败（普通权限网络模块连续意外退出已达 {ORDINARY_RESTART_MAX_ATTEMPTS} 次上限，停止自动重启并关闭系统代理{clear_suffix}）"
        ));
        return None;
    };
    Some(delay)
}

enum RestartAttempt {
    Done,
    Retry,
}

async fn attempt_ordinary_restart() -> RestartAttempt {
    let mut lifecycle = lifecycle().lock().await;
    if APP_EXITING.load(Ordering::Acquire) || lifecycle.current.is_some() {
        return RestartAttempt::Done;
    }
    let modes = current_modes();
    if !should_restart_ordinary_module(modes) {
        return RestartAttempt::Done;
    }
    let lease = core::get_controller_snapshot().ok().flatten();
    let Some(lease) = lease.filter(|lease| lease.is_current()) else {
        if let Some(error) = clear_proxy_on_restart_abort().await {
            crate::log::error(format_args!("代理退出失败（清除系统代理）：{error}"));
        }
        return RestartAttempt::Done;
    };
    if lifecycle.ordinary_restart_attempts >= ORDINARY_RESTART_MAX_ATTEMPTS {
        return RestartAttempt::Retry;
    }
    lifecycle.ordinary_restart_attempts += 1;
    let attempt = lifecycle.ordinary_restart_attempts;
    let settings = config::get().settings;
    match reconcile_locked(&mut lifecycle, Some(&lease), modes, &settings.proxy, &settings.tun)
        .await
    {
        Ok(warning) => {
            if let Some(warning) = warning {
                crate::log::error(format_args!("代理退出失败（旧网络模块）：{warning}"));
            }
            lifecycle.last_applied_revision =
                Some((lease.core_generation(), lease.config_version()));
            crate::log::info(format_args!(
                "代理连接成功（普通权限网络模块已自动恢复，第 {attempt} 次）"
            ));
            RestartAttempt::Done
        }
        Err(error) => {
            crate::log::error(format_args!(
                "代理连接失败（自动重启普通权限网络模块第 {attempt}/{ORDINARY_RESTART_MAX_ATTEMPTS} 次）：{error}"
            ));
            RestartAttempt::Retry
        }
    }
}

async fn restart_ordinary_after_unexpected_exit(
    mut old: ManagedNetworkModule,
    reported_error: Option<helper::ErrorCode>,
) {
    clear_active_session(old.id);
    drop(old.control.take());
    let suffix = reported_error
        .map(|code| format!("（网络模块错误：{code}）"))
        .unwrap_or_default();
    if !should_restart_ordinary_module(current_modes()) {
        crate::log::error(format_args!(
            "代理退出失败（普通权限网络模块意外退出{suffix}）"
        ));
        retire_child_async(old.child.take());
        return;
    }
    crate::log::error(format_args!(
        "代理退出失败（普通权限网络模块意外退出{suffix}，准备自动重启）"
    ));
    wait_child_briefly(old.child.take()).await;
    loop {
        let Some(delay) = prepare_restart_delay().await else {
            return;
        };
        if !delay.is_zero()
            && await_unless_exiting(tokio::time::sleep(delay))
                .await
                .is_none()
        {
            return;
        }
        if matches!(attempt_ordinary_restart().await, RestartAttempt::Done) {
            return;
        }
    }
}

pub(super) fn shutdown_outcome_warning(outcome: ShutdownOutcome) -> Option<String> {
    match outcome {
        ShutdownOutcome::Complete {
            reported_error: None,
        } => None,
        ShutdownOutcome::Complete {
            reported_error: Some(error),
        } => Some(format!("旧网络模块收到 Complete，但报告清理错误：{error}")),
        ShutdownOutcome::CurrentSessionDisconnected {
            reported_error: None,
        } => Some("旧网络模块在 Complete 前断开；其资源清理结果未知".to_string()),
        ShutdownOutcome::CurrentSessionDisconnected {
            reported_error: Some(error),
        } => Some(format!(
            "旧网络模块在 Complete 前断开并报告清理错误：{error}"
        )),
    }
}

pub(super) fn stop_lifecycle_on_exit(lifecycle: &mut Lifecycle) {
    stop_ruleset_refresh(lifecycle);
    lifecycle.last_applied_revision = None;
}
