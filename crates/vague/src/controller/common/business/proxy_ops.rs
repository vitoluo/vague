use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;

use vague_core::{ProxyListenerConfig, inbound::http_proxy};

use crate::app::config::{self, ProxySettings, TunConfig};
use crate::clash::core;
use crate::event::CoreState;
use crate::helper::{self, ControlSession, IpcError, SetBlockQuicProxyOutcome};
use crate::network::http::set_active_http_proxy_addr;

use super::lifecycle::mark_core_unavailable;
use super::reconcile::reconcile_locked;
use super::recovery::stop_lifecycle_on_exit;
use super::session::{active_control, clear_active_session};
use super::types::{
    APP_EXITING, BLOCK_QUIC_PROXY_SEQ, BLOCK_QUIC_PROXY_TARGET, LIFECYCLE, Lifecycle,
    ProxyEndpoint, ProxyPorts, SYSTEM_PROXY_CLEANUP_PENDING, Terminal, app_exit_signal,
    block_quic_proxy_apply_lock, current_modes, is_current_core_state, lifecycle,
    publish_actual_system_proxy, system_proxy_active, system_proxy_cleanup_needed,
};

/// 生成指定终端设置代理环境变量的命令。
pub fn proxy_env_command(terminal: Terminal, host: &str, http: Option<u16>) -> String {
    let Some(port) = http else {
        return String::new();
    };
    let host = proxy_url_host(host);
    match terminal {
        Terminal::PowerShell => format!(
            "$env:HTTP_PROXY=\"http://{host}:{port}\"\n$env:HTTPS_PROXY=\"http://{host}:{port}\""
        ),
        Terminal::Cmd => {
            format!("set HTTP_PROXY=http://{host}:{port}\nset HTTPS_PROXY=http://{host}:{port}")
        }
        Terminal::Bash => format!(
            "export HTTP_PROXY=http://{host}:{port}\nexport HTTPS_PROXY=http://{host}:{port}"
        ),
    }
}

pub(super) fn proxy_url_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

pub(super) async fn proxy_endpoint(core_state: CoreState) -> Result<ProxyEndpoint, String> {
    if !is_current_core_state(core_state) {
        return Err("Clash 核心会话已变化".to_string());
    }
    proxy_endpoint_from_settings(&config::get().settings.proxy)
}

pub(crate) fn proxy_endpoint_from_settings(
    settings: &ProxySettings,
) -> Result<ProxyEndpoint, String> {
    if settings.port == 0 {
        return Err("代理监听端口必须在 1 到 65535 之间".to_string());
    }
    Ok(ProxyEndpoint {
        host: http_proxy::system_proxy_host(&proxy_listener_config(settings))?,
        ports: ProxyPorts {
            http: Some(settings.port),
        },
    })
}

fn proxy_listener_config(settings: &ProxySettings) -> ProxyListenerConfig {
    ProxyListenerConfig::new(
        settings.allow_lan,
        settings.bind_address.clone(),
        settings.port,
    )
}

pub(super) fn resolve_active_proxy_socket_addr(host: &str, port: u16) -> Option<SocketAddr> {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Some(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    trimmed
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, port))
}

pub(super) async fn set_platform_proxy(settings: ProxySettings) -> Result<(), String> {
    if APP_EXITING.load(Ordering::Acquire) {
        return Err("应用正在退出".to_string());
    }
    let host = http_proxy::system_proxy_host(&proxy_listener_config(&settings))?;
    let proxy_addr = resolve_active_proxy_socket_addr(&host, settings.port);
    // 平台调用失败也可能留下部分设置；直到清除成功前都保留退出重试标记。
    SYSTEM_PROXY_CLEANUP_PENDING.store(true, Ordering::Release);
    crate::runtime::spawn_blocking(move || {
        crate::desktop::set_system_proxy(&host, Some(settings.port), true, &settings.bypass_list)
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("设置系统代理任务失败：{error}"))??;
    if APP_EXITING.load(Ordering::Acquire) {
        let clear_result = clear_platform_proxy().await;
        return Err(match clear_result {
            Ok(()) => "应用正在退出".to_string(),
            Err(error) => format!("应用正在退出；清除系统代理失败：{error}"),
        });
    }
    set_active_http_proxy_addr(proxy_addr);
    Ok(())
}

pub(super) async fn clear_platform_proxy() -> Result<(), String> {
    set_active_http_proxy_addr(None);
    let result = crate::runtime::spawn_blocking(|| {
        crate::desktop::set_system_proxy("", None, false, &[]).map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("清除系统代理任务失败：{error}"))?;
    if result.is_ok() {
        SYSTEM_PROXY_CLEANUP_PENDING.store(false, Ordering::Release);
    }
    result
}

pub(super) async fn clear_system_proxy_platform() -> Result<(), String> {
    if system_proxy_cleanup_needed() {
        clear_platform_proxy().await?;
    }
    publish_actual_system_proxy(false);
    Ok(())
}

/// 清除平台系统代理、停止后台规则集刷新并释放活跃控制会话（异步版本，避免阻塞 UI 事件循环）。
pub(crate) async fn clear_system_proxy_async() -> Result<(), String> {
    APP_EXITING.store(true, Ordering::Release);
    app_exit_signal().send_replace(true);
    let mut had_active = false;
    if let Some(runtime) = LIFECYCLE.get() {
        // 退出信号先取消等待中的会话操作，再取得同一把锁，保证平台代理清理晚于在途设置。
        let mut lifecycle = runtime.lock().await;
        stop_lifecycle_on_exit(&mut lifecycle);
        if let Some(mut old) = lifecycle.current.take() {
            had_active = true;
            clear_active_session(old.id);
            if let Some(control) = old.control.take() {
                control.drop_now().await;
            }
        }
    }
    if system_proxy_cleanup_needed() {
        clear_platform_proxy().await?;
        publish_actual_system_proxy(false);
        had_active = true;
    }
    if had_active {
        crate::log::info(format_args!("代理退出成功（应用退出）"));
    }
    Ok(())
}

/// 清除平台系统代理、停止后台规则集刷新并释放活跃控制会话。
pub fn clear_system_proxy() -> Result<(), String> {
    crate::runtime::block(clear_system_proxy_async())
}

fn proxy_ingress_equal(left: &ProxySettings, right: &ProxySettings) -> bool {
    left.allow_lan == right.allow_lan
        && left.bind_address == right.bind_address
        && left.port == right.port
        && left.bypass_list == right.bypass_list
}

fn apply_proxy_ingress_fields(target: &mut ProxySettings, source: &ProxySettings) {
    target.allow_lan = source.allow_lan;
    target.bind_address = source.bind_address.clone();
    target.port = source.port;
    target.bypass_list = source.bypass_list.clone();
}

/// 独立持久化并热同步 QUIC 代理出站拦截开关，不触碰系统代理、TUN 或核心重启。
pub async fn set_block_quic_proxy(enabled: bool) -> Result<(), String> {
    BLOCK_QUIC_PROXY_TARGET.store(enabled, Ordering::Release);
    let request_seq = BLOCK_QUIC_PROXY_SEQ
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1);

    let _guard = block_quic_proxy_apply_lock().lock().await;
    if BLOCK_QUIC_PROXY_SEQ.load(Ordering::Acquire) != request_seq {
        return Ok(());
    }
    let latest_enabled = BLOCK_QUIC_PROXY_TARGET.load(Ordering::Acquire);
    let persist_result = crate::runtime::spawn_blocking(move || {
        config::try_update(|cfg| cfg.settings.proxy.block_quic_proxy = latest_enabled)
    })
    .await
    .map_err(|error| format!("保存 QUIC 拦截设置任务失败：{error}"))
    .and_then(|result| result);

    if let Err(error) = persist_result {
        if BLOCK_QUIC_PROXY_SEQ.load(Ordering::Acquire) == request_seq {
            let committed = config::get().settings.proxy.block_quic_proxy;
            BLOCK_QUIC_PROXY_TARGET.store(committed, Ordering::Release);
        }
        return Err(error);
    }
    if BLOCK_QUIC_PROXY_SEQ.load(Ordering::Acquire) != request_seq {
        return Ok(());
    }
    if let Some(control) = active_control() {
        sync_block_quic_proxy_with_control(&control, latest_enabled).await;
    }
    Ok(())
}

pub(super) async fn sync_block_quic_proxy_with_control(control: &ControlSession, enabled: bool) {
    match control.set_block_quic_proxy(enabled).await {
        Ok(SetBlockQuicProxyOutcome::Applied(_) | SetBlockQuicProxyOutcome::Superseded) => {}
        Err(IpcError::RemoteError(helper::ErrorCode::PipelineUnavailable))
        | Err(IpcError::PeerDisconnected) => {}
        Err(error) => {
            crate::log::warning(format_args!(
                "热同步 QUIC 拦截策略到网络模块失败（配置已落盘，待会话重建收敛）：{error}"
            ));
        }
    }
}

async fn rollback_failed_proxy_settings(
    lifecycle: &mut Lifecycle,
    old_settings: ProxySettings,
    tun: &TunConfig,
    was_active: bool,
    apply_error: String,
) -> String {
    let rollback_modes = current_modes();
    if !rollback_modes.system {
        if !APP_EXITING.load(Ordering::Acquire) && system_proxy_cleanup_needed() {
            let _ = clear_system_proxy_platform().await;
        }
        return format!("应用代理设置失败：{apply_error}");
    }
    let rollback_lease = core::get_controller_snapshot().ok().flatten();
    let rollback = reconcile_locked(
        lifecycle,
        rollback_lease.as_ref(),
        rollback_modes,
        &old_settings,
        tun,
    )
    .await;
    let rollback_proxy = match rollback {
        Ok(_) if was_active && !system_proxy_active() => set_platform_proxy(old_settings).await,
        Ok(_) if !was_active && system_proxy_active() => clear_system_proxy_platform().await,
        Ok(_) => Ok(()),
        Err(error) => Err(format!("恢复旧运行快照失败：{error}")),
    };
    if rollback_proxy.is_ok() && was_active {
        publish_actual_system_proxy(true);
    }
    let rollback_message = rollback_proxy
        .err()
        .map_or_else(String::new, |error| format!("；回滚失败：{error}"));
    format!("应用代理设置失败：{apply_error}{rollback_message}")
}

/// 立即应用代理入口设置（仅读写 allow_lan/bind_address/port/bypass_list 四字段，保留 block_quic_proxy）；
/// 未开启系统代理时仅持久化配置，开启时失败自动回滚。
pub async fn apply_proxy_settings(settings: ProxySettings) -> Result<(), String> {
    let mut lifecycle = lifecycle().lock().await;
    if APP_EXITING.load(Ordering::Acquire) {
        return Err("应用正在退出".to_string());
    }
    if settings.port == 0 {
        return Err("代理监听端口必须在 1 到 65535 之间".to_string());
    }
    http_proxy::system_proxy_host(&proxy_listener_config(&settings))?;
    let current_settings = config::get().settings;
    let old_settings = current_settings.proxy;
    if proxy_ingress_equal(&old_settings, &settings) {
        return Ok(());
    }
    let modes = current_modes();
    if !modes.system {
        config::try_update(|cfg| apply_proxy_ingress_fields(&mut cfg.settings.proxy, &settings))?;
        return Ok(());
    }
    let lease = core::get_controller_snapshot()
        .map_err(|error| format!("读取 Clash 核心快照失败：{error}"))?;
    let Some(lease) = lease else {
        mark_core_unavailable(&mut lifecycle).await;
        config::try_update(|cfg| apply_proxy_ingress_fields(&mut cfg.settings.proxy, &settings))?;
        return Ok(());
    };
    let mut next_settings = old_settings.clone();
    apply_proxy_ingress_fields(&mut next_settings, &settings);
    let was_active = system_proxy_active();
    if modes.system && was_active {
        clear_system_proxy_platform().await?;
    }
    let warning = match reconcile_locked(
        &mut lifecycle,
        Some(&lease),
        modes,
        &next_settings,
        &current_settings.tun,
    )
    .await
    {
        Ok(warning) => warning,
        Err(error) => {
            return Err(rollback_failed_proxy_settings(
                &mut lifecycle,
                old_settings,
                &current_settings.tun,
                was_active,
                error,
            )
            .await);
        }
    };
    lifecycle.ordinary_restart_attempts = 0;
    config::try_update(|cfg| apply_proxy_ingress_fields(&mut cfg.settings.proxy, &settings))?;
    if let Some(warning) = warning {
        crate::log::error(format_args!("代理退出失败（旧网络模块）：{warning}"));
    }
    crate::log::info(format_args!("代理连接成功（应用代理设置）"));
    Ok(())
}
