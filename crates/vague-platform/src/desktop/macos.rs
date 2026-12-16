use std::io;

#[cfg(target_os = "macos")]
use system_configuration::{
    core_foundation::{
        base::{CFType, TCFType},
        dictionary::CFDictionary,
        string::CFString,
    },
    dynamic_store::SCDynamicStoreBuilder,
    network_configuration::SCNetworkService,
    preferences::SCPreferences,
};

// macOS 网络相关平台辅助。

const PRIMARY_SERVICE_KEYS: [&str; 2] =
    ["State:/Network/Global/IPv4", "State:/Network/Global/IPv6"];

pub(super) fn proxy_bypass_string(bypass: &[String]) -> String {
    let bypass = bypass
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.is_empty())
        .collect::<Vec<_>>()
        .join(",");
    if bypass.is_empty() {
        "Empty".to_owned()
    } else {
        bypass
    }
}

/// 按 IPv4 优先、IPv6 回退的顺序查找主网络服务标识。
pub(super) fn resolve_primary_service<T>(mut lookup: impl FnMut(&str) -> Option<T>) -> Option<T> {
    PRIMARY_SERVICE_KEYS.iter().find_map(|key| lookup(key))
}

/// 编排 macOS 系统代理写入顺序，仅操作 HTTP/HTTPS 与绕过列表，不触碰 SOCKS。
pub(super) fn apply_system_proxy(
    set_https: impl FnOnce() -> io::Result<()>,
    set_http: impl FnOnce() -> io::Result<()>,
    set_bypass: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    set_https()?;
    set_http()?;
    set_bypass()
}

/// 编排 macOS 代理绕过列表更新，仅在 HTTP 或 HTTPS 系统代理任一启用时写入。
pub(super) fn apply_proxy_bypass(
    http_enabled: impl FnOnce() -> io::Result<bool>,
    https_enabled: impl FnOnce() -> io::Result<bool>,
    set_bypass: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if !(http_enabled()? || https_enabled()?) {
        return Ok(());
    }
    set_bypass()
}

#[cfg(target_os = "macos")]
pub(super) fn set_system_proxy(
    host: &str,
    port: u16,
    enabled: bool,
    bypass: &[String],
) -> io::Result<()> {
    let service_name = active_network_service()?.to_string();
    let proxy = sysproxy::Sysproxy {
        enable: enabled,
        host: host.to_owned(),
        port,
        bypass: proxy_bypass_string(bypass),
    };
    apply_system_proxy(
        || proxy.set_https(&service_name).map_err(map_proxy_error),
        || proxy.set_http(&service_name).map_err(map_proxy_error),
        || proxy.set_bypass(&service_name).map_err(map_proxy_error),
    )
}

#[cfg(target_os = "macos")]
pub(super) fn set_proxy_bypass(bypass: &[String]) -> io::Result<()> {
    let service = active_network_service()?;
    let service_name = service.to_string();
    let proxy = sysproxy::Sysproxy {
        bypass: proxy_bypass_string(bypass),
        ..Default::default()
    };
    apply_proxy_bypass(
        || {
            sysproxy::Sysproxy::get_http(&service, None)
                .map(|item| item.enable)
                .map_err(map_proxy_error)
        },
        || {
            sysproxy::Sysproxy::get_https(&service, None)
                .map(|item| item.enable)
                .map_err(map_proxy_error)
        },
        || proxy.set_bypass(&service_name).map_err(map_proxy_error),
    )
}

#[cfg(target_os = "macos")]
fn active_network_service() -> io::Result<CFString> {
    let store = SCDynamicStoreBuilder::new("vague")
        .build()
        .ok_or_else(|| io::Error::other("无法访问 macOS 动态网络配置"))?;

    let service_uuid = resolve_primary_service(|key| {
        let entry = store.get(CFString::new(key))?;
        let dict = entry.downcast_into::<CFDictionary>()?;
        let primary_key = CFString::from_static_string("PrimaryService");
        let val_ptr = dict.find(primary_key.as_CFTypeRef())?;
        let ptr = *val_ptr;
        if ptr.is_null() {
            return None;
        }
        // SAFETY: ptr 非空且来自当前查得的 CFDictionary 条目，在 dict 存活期间指向有效的 Core Foundation 对象；
        // wrap_under_get_rule 会增加引用计数并由 downcast::<CFString>() 运行时校验类型。
        let cf_type = unsafe { CFType::wrap_under_get_rule(ptr) };
        cf_type
            .downcast::<CFString>()
            .filter(|value| !value.to_string().is_empty())
    })
    .ok_or_else(|| io::Error::other("未找到活跃网络服务"))?;

    let prefs = SCPreferences::default(&CFString::new("vague"));
    let services = SCNetworkService::get_services(&prefs);
    for service in &services {
        if let Some(uuid) = service.id()
            && uuid == service_uuid
            && let Some(interface) = service.network_interface()
            && let Some(name) = interface.display_name()
        {
            return Ok(name);
        }
    }
    Err(io::Error::other("未找到活跃网络服务"))
}

#[cfg(target_os = "macos")]
fn map_proxy_error(error: sysproxy::Error) -> io::Error {
    io::Error::other(error.to_string())
}

#[cfg(test)]
#[path = "macos_test.rs"]
mod tests;
