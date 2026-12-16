use std::io;

// Linux 网络相关平台辅助。

pub(super) fn proxy_bypass_string(bypass: &[String]) -> String {
    bypass
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.is_empty())
        .collect::<Vec<_>>()
        .join(",")
}

/// 编排 Linux 系统代理写入顺序，仅操作 HTTP/HTTPS、绕过列表与启用开关，不触碰 SOCKS。
pub(super) fn apply_system_proxy(
    enabled: bool,
    set_https: impl FnOnce() -> io::Result<()>,
    set_http: impl FnOnce() -> io::Result<()>,
    set_bypass: impl FnOnce() -> io::Result<()>,
    set_enable: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    // 启用时先写入完整端点与绕过列表再切换手动代理开关，避免中间态或失败后残留开启状态。
    if enabled {
        set_https()?;
        set_http()?;
        set_bypass()?;
    }
    set_enable()
}

/// 编排 Linux 代理绕过列表更新，仅在系统手动代理已启用时写入。
pub(super) fn apply_proxy_bypass(
    get_enable: impl FnOnce() -> io::Result<bool>,
    set_bypass: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if !get_enable()? {
        return Ok(());
    }
    set_bypass()
}

#[cfg(target_os = "linux")]
pub(super) fn set_system_proxy(
    host: &str,
    port: u16,
    enabled: bool,
    bypass: &[String],
) -> io::Result<()> {
    let proxy = sysproxy::Sysproxy {
        enable: enabled,
        host: host.to_owned(),
        port,
        bypass: if enabled {
            proxy_bypass_string(bypass)
        } else {
            String::new()
        },
    };
    apply_system_proxy(
        enabled,
        || proxy.set_https().map_err(map_proxy_error),
        || proxy.set_http().map_err(map_proxy_error),
        || proxy.set_bypass().map_err(map_proxy_error),
        || proxy.set_enable().map_err(map_proxy_error),
    )
}

#[cfg(target_os = "linux")]
pub(super) fn set_proxy_bypass(bypass: &[String]) -> io::Result<()> {
    let proxy = sysproxy::Sysproxy {
        bypass: proxy_bypass_string(bypass),
        ..Default::default()
    };
    apply_proxy_bypass(
        || sysproxy::Sysproxy::get_enable().map_err(map_proxy_error),
        || proxy.set_bypass().map_err(map_proxy_error),
    )
}

#[cfg(target_os = "linux")]
fn map_proxy_error(error: sysproxy::Error) -> io::Error {
    io::Error::other(error.to_string())
}

#[cfg(test)]
#[path = "linux_test.rs"]
mod tests;
