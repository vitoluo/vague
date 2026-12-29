use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;

use crate::config::proxy_config::{ProxyListenerConfig, ProxySettings, system_proxy_host};
use crate::network::http::set_active_http_proxy_addr;

use super::recovery::stop_lifecycle_on_exit;
use super::session::clear_active_session;
use super::types::{
    ProxyEndpoint, ProxyPorts, Terminal, app_exit_signal, business_runtime, current_modes,
    is_app_exiting, publish_actual_system_proxy, system_proxy_cleanup_needed,
};

/// 生成指定终端设置代理环境变量的命令。
pub fn proxy_env_command(terminal: Terminal, host: &str, port: u16) -> String {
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

pub(crate) fn proxy_endpoint_from_settings(
    settings: &ProxySettings,
) -> Result<ProxyEndpoint, String> {
    Ok(ProxyEndpoint {
        host: system_proxy_host(&proxy_listener_config(settings))?,
        ports: ProxyPorts {
            http: settings.port,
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
    if is_app_exiting() {
        return Err("应用正在退出".to_string());
    }
    let host = system_proxy_host(&proxy_listener_config(&settings))?;
    let proxy_addr = resolve_active_proxy_socket_addr(&host, settings.port);
    // 平台调用失败也可能留下部分设置；直到清除成功前都保留退出重试标记。
    business_runtime()
        .system_proxy_cleanup_pending
        .store(true, Ordering::Release);
    crate::runtime::spawn_blocking(move || {
        crate::desktop::set_system_proxy(&host, Some(settings.port), true, &settings.bypass_list)
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| format!("设置系统代理任务失败：{error}"))??;
    if is_app_exiting() {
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
        business_runtime()
            .system_proxy_cleanup_pending
            .store(false, Ordering::Release);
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
    app_exit_signal().send_replace(true);
    super::geodata::stop_geodata_refresh();
    let mut had_active = false;
    if let Some(runtime) = business_runtime().lifecycle.get() {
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

/// 若当前系统代理处于启用状态，则将 OS 系统代理端点刷新至最新监听参数。
pub(crate) async fn refresh_system_proxy_if_active(settings: ProxySettings) -> Result<(), String> {
    if !current_modes().system {
        return Ok(());
    }
    set_platform_proxy(settings).await?;
    publish_actual_system_proxy(true);
    Ok(())
}
