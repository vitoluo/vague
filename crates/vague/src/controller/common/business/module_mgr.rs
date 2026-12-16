use std::process::Child;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use crate::helper::{self, NetworkModuleArgs, ShutdownOutcome};

use super::recovery::shutdown_outcome_warning;
use super::session::{SessionHandle, clear_active_session, register_active_session, unexpected_exit_sender};
use super::types::{
    APP_EXITING, Lifecycle, ManagedNetworkModule, NEXT_SESSION_ID, await_unless_exiting,
    publish_actual_tun,
};

fn init_managed_module_slot(lifecycle: &mut Lifecycle, elevated: bool) -> Result<(), String> {
    if lifecycle.current.is_some() {
        return Ok(());
    }
    if APP_EXITING.load(Ordering::Acquire) {
        return Err("应用正在退出".to_string());
    }
    let args = NetworkModuleArgs::for_client()
        .map_err(|error| format!("创建网络模块控制会话参数失败：{error}"))?
        .with_data_dir(lifecycle.root.join("data"))
        .map_err(|error| format!("设置网络模块数据目录失败：{error}"))?;
    lifecycle.current = Some(ManagedNetworkModule {
        id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed),
        args,
        control: None,
        child: None,
        elevated,
        launch_attempted: false,
        started_at: Instant::now(),
    });
    Ok(())
}

async fn launch_elevated_module(
    lifecycle: &mut Lifecycle,
    args: &NetworkModuleArgs,
) -> Result<(), String> {
    let Some(start_result) = await_unless_exiting(helper::start_elevated_network_module(args)).await
    else {
        lifecycle.current.take();
        return Err("应用正在退出".to_string());
    };
    if let Err(error) = start_result {
        let confirmed_absent = launch_error_confirms_no_network_module(error);
        let message = if confirmed_absent {
            format!("请求系统授权并启动高权限网络模块失败：{error}")
        } else {
            format!(
                "请求系统授权并启动高权限网络模块失败：{error}；无法确认网络模块是否已启动，保留当前会话且不会重复启动"
            )
        };
        if confirmed_absent {
            lifecycle.current.take();
        }
        return Err(message);
    }
    if APP_EXITING.load(Ordering::Acquire) {
        return Err("应用正在退出".to_string());
    }
    Ok(())
}

fn launch_ordinary_module(lifecycle: &mut Lifecycle, args: &NetworkModuleArgs) -> Result<(), String> {
    match helper::start_network_module(args) {
        Ok(child) => {
            lifecycle
                .current
                .as_mut()
                .ok_or_else(|| "网络模块生命周期状态丢失".to_string())?
                .child = Some(child);
            Ok(())
        }
        Err(error) => {
            lifecycle.current.take();
            Err(format!("启动普通权限网络模块失败：{error}"))
        }
    }
}

async fn connect_and_register_module(
    lifecycle: &mut Lifecycle,
    args: &NetworkModuleArgs,
) -> Result<(), String> {
    let Some(connection) = await_unless_exiting(helper::connect(args)).await else {
        return Err("应用正在退出".to_string());
    };
    let control = match connection {
        Ok(control) => control,
        Err(error) => {
            lifecycle.current.take();
            return Err(format!(
                "连接网络模块控制会话失败，已退役未认证会话：{error}"
            ));
        }
    };
    let current = lifecycle
        .current
        .as_mut()
        .ok_or_else(|| "网络模块生命周期状态丢失".to_string())?;
    let session_id = current.id;
    current.started_at = Instant::now();
    let handle = SessionHandle::spawn(control, move |reported_error| {
        clear_active_session(session_id);
        let _ = unexpected_exit_sender().send((session_id, reported_error));
    });
    register_active_session(session_id, Arc::clone(&handle.control));
    current.control = Some(handle);
    Ok(())
}

pub(super) async fn ensure_network_module(
    lifecycle: &mut Lifecycle,
    elevated: bool,
) -> Result<(), String> {
    init_managed_module_slot(lifecycle, elevated)?;
    let launch_args = {
        let current = lifecycle
            .current
            .as_mut()
            .ok_or_else(|| "网络模块生命周期状态丢失".to_string())?;
        if current.elevated != elevated {
            return Err("网络模块权限模式与目标 TUN 状态不一致".to_string());
        }
        if current.launch_attempted {
            None
        } else {
            current.launch_attempted = true;
            Some(current.args.clone())
        }
    };
    if let Some(args) = launch_args {
        if elevated {
            launch_elevated_module(lifecycle, &args).await?;
        } else {
            launch_ordinary_module(lifecycle, &args)?;
        }
    }
    let connection_args = lifecycle
        .current
        .as_ref()
        .filter(|current| current.control.is_none())
        .map(|current| current.args.clone());
    if let Some(args) = connection_args {
        connect_and_register_module(lifecycle, &args).await?;
    }
    if APP_EXITING.load(Ordering::Acquire) {
        return Err("应用正在退出".to_string());
    }
    Ok(())
}

pub(super) fn launch_error_confirms_no_network_module(error: helper::LaunchError) -> bool {
    !matches!(
        error,
        helper::LaunchError::WaitFailed | helper::LaunchError::WorkerFailed
    )
}

async fn connect_pending_module_for_shutdown(
    lifecycle: &mut Lifecycle,
) -> Result<(), String> {
    let connection_args = lifecycle
        .current
        .as_ref()
        .filter(|current| current.control.is_none())
        .map(|current| current.args.clone());
    let Some(args) = connection_args else {
        return Ok(());
    };
    let Some(connection) = await_unless_exiting(helper::connect(&args)).await else {
        return Err("应用正在退出".to_string());
    };
    let control = connection
        .map_err(|error| format!("无法确认当前网络模块会话以发送 Shutdown：{error}"))?;
    lifecycle
        .current
        .as_mut()
        .ok_or_else(|| "网络模块生命周期状态丢失".to_string())?
        .control = Some(SessionHandle::spawn(control, |_| {}));
    Ok(())
}

fn clear_control_on_exit(lifecycle: &mut Lifecycle, current_id: u64) -> Result<ShutdownOutcome, String> {
    clear_active_session(current_id);
    if let Some(current) = lifecycle.current.as_mut() {
        current.control.take();
    }
    Err("应用正在退出".to_string())
}

pub(super) async fn shutdown_current(lifecycle: &mut Lifecycle) -> Result<Option<String>, String> {
    let Some(current_id) = lifecycle.current.as_ref().map(|current| current.id) else {
        return Ok(None);
    };
    connect_pending_module_for_shutdown(lifecycle).await?;
    if APP_EXITING.load(Ordering::Acquire) {
        clear_control_on_exit(lifecycle, current_id)?;
    }
    let shutdown_result = {
        let current = lifecycle
            .current
            .as_mut()
            .ok_or_else(|| "网络模块生命周期状态丢失".to_string())?;
        let control = current
            .control
            .as_ref()
            .ok_or_else(|| "网络模块控制会话尚未认证".to_string())?;
        control.shutdown().await
    };
    let Some(shutdown_result) = shutdown_result else {
        return clear_control_on_exit(lifecycle, current_id).map(|_| None);
    };
    let outcome = shutdown_result
        .map_err(|error| format!("等待网络模块退出确认失败；保留原网络模块会话：{error}"))?;
    let old = lifecycle
        .current
        .take()
        .ok_or_else(|| "网络模块生命周期状态丢失".to_string())?;
    lifecycle.last_applied_revision = None;
    retire_managed_module(old);
    Ok(shutdown_outcome_warning(outcome))
}

pub(super) fn retire_managed_module(mut old: ManagedNetworkModule) {
    clear_active_session(old.id);
    drop(old.control.take());
    if old.elevated {
        publish_actual_tun(false);
    }
    retire_child_async(old.child.take());
}

pub(super) fn retire_child_async(child: Option<Child>) {
    if let Some(mut child) = child {
        drop(crate::runtime::spawn_blocking(move || {
            let _ = child.wait();
        }));
    }
}

pub(super) fn retire_disconnected_network_module_quiet(lifecycle: &mut Lifecycle) -> bool {
    let Some(old) = lifecycle.current.take() else {
        return false;
    };
    lifecycle.last_applied_revision = None;
    retire_managed_module(old);
    true
}

pub(super) fn retire_disconnected_network_module(lifecycle: &mut Lifecycle) {
    if retire_disconnected_network_module_quiet(lifecycle) {
        crate::log::error(format_args!(
            "代理退出失败：网络模块会话意外断开，旧资源清理结果未知"
        ));
    }
}
