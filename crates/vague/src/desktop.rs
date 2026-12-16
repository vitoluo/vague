use std::path::PathBuf;

/// 打开平台文件选择器并返回所选 Clash YAML 配置路径。
pub(crate) fn pick_config_file() -> Option<PathBuf> {
    vague_platform::pick_file("选择 Clash 配置文件", "YAML 配置文件", &["yaml", "yml"])
}

/// 弹出系统原生错误提示框。
pub(crate) fn show_error_dialog(title: &str, message: &str) {
    vague_platform::show_error_dialog(title, message);
}

/// 设置应用是否随系统启动。
pub(crate) fn set_auto_start(enabled: bool) -> Result<(), std::io::Error> {
    let executable = std::env::current_exe()?;
    #[cfg(target_os = "windows")]
    let app_name = "vague";
    #[cfg(target_os = "linux")]
    let app_name = "vague";
    #[cfg(target_os = "macos")]
    let app_name = "com.vito.vague";
    vague_platform::set_auto_start(app_name, &executable.to_string_lossy(), enabled)
}

/// 设置系统代理及其旁路地址。
pub(crate) fn set_system_proxy(
    host: &str,
    http_port: Option<u16>,
    enabled: bool,
    bypass: &[String],
) -> Result<(), std::io::Error> {
    let port = system_proxy_port(http_port, enabled)?;
    vague_platform::set_system_proxy(host, port, enabled, bypass)
}

fn system_proxy_port(http_port: Option<u16>, enabled: bool) -> Result<u16, std::io::Error> {
    if enabled {
        http_port.filter(|port| *port != 0).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "没有可用的 HTTP 代理端口")
        })
    } else {
        Ok(http_port.unwrap_or_default())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct UwpApp {
    pub(crate) name: String,
    pub(crate) package_family_name: String,
    pub(crate) enabled: bool,
}

#[cfg(any(windows, test))]
fn sort_uwp_apps(apps: &mut [UwpApp]) {
    apps.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.package_family_name.cmp(&right.package_family_name))
    });
}

#[cfg(windows)]
/// 枚举可配置回环访问的 UWP 应用。
pub(crate) fn list_uwp_apps() -> Result<Vec<UwpApp>, String> {
    let containers =
        vague_platform::uwp::enumerate_app_containers().map_err(|error| error.to_string())?;
    if containers.is_empty() {
        return Ok(Vec::new());
    }
    let enabled = vague_platform::uwp::get_loopback_sids().map_err(|error| error.to_string())?;
    let enabled_sids = enabled
        .iter()
        .map(|entry| entry.sid.as_slice())
        .collect::<Vec<_>>();
    let resolver = vague_platform::uwp::IndirectStringResolver::new();
    Ok(uwp_apps_from_containers(
        containers,
        &enabled_sids,
        |value| resolver.resolve(value),
    ))
}

#[cfg(any(windows, test))]
fn resolve_uwp_display_name(
    display_name: Option<&str>,
    package_full_name: &str,
    package_family_name: &str,
    mut resolve: impl FnMut(&str) -> Option<String>,
) -> String {
    let Some(display_name) = display_name.map(str::trim) else {
        return package_family_name.to_owned();
    };
    if display_name.is_empty() {
        return package_family_name.to_owned();
    }
    let resource = if display_name.starts_with("ms-resource:") {
        if package_full_name.trim().is_empty() {
            return package_family_name.to_owned();
        }
        // SHLoadIndirectString 需要带包全名的间接资源格式。
        format!("@{{{package_full_name}?{display_name}}}")
    } else if display_name.starts_with("@{") {
        display_name.to_owned()
    } else {
        return display_name.to_owned();
    };
    resolve(&resource)
        .as_deref()
        .map(str::trim)
        .filter(|name| {
            !name.is_empty() && !name.starts_with("@{") && !name.starts_with("ms-resource:")
        })
        .map(str::to_owned)
        .unwrap_or_else(|| package_family_name.to_owned())
}

#[cfg(windows)]
fn uwp_apps_from_containers(
    containers: Vec<vague_platform::uwp::AppContainer>,
    enabled_sids: &[&[u8]],
    mut resolve: impl FnMut(&str) -> Option<String>,
) -> Vec<UwpApp> {
    let mut seen_families = std::collections::HashSet::new();
    let mut apps = containers
        .into_iter()
        .filter_map(|app| {
            if !seen_families.insert(app.package_family_name.clone()) {
                return None;
            }
            let name = resolve_uwp_display_name(
                app.display_name.as_deref(),
                &app.package_full_name,
                &app.package_family_name,
                &mut resolve,
            );
            Some(UwpApp {
                name,
                enabled: enabled_sids.contains(&app.sid.as_slice()),
                package_family_name: app.package_family_name,
            })
        })
        .collect::<Vec<_>>();
    sort_uwp_apps(&mut apps);
    apps
}

#[cfg(not(windows))]
/// 非 Windows 平台不提供 UWP 应用列表。
pub(crate) fn list_uwp_apps() -> Result<Vec<UwpApp>, String> {
    Err("当前平台不支持 UWP 设置".to_owned())
}

#[cfg(windows)]
/// 批量更新 UWP 应用的回环访问权限。
pub(crate) fn set_uwp_loopback_batch(changes: &[(String, bool)]) -> Result<(), String> {
    vague_helper::uwp::set_uwp_loopback_batch(changes)
}

#[cfg(not(windows))]
/// 非 Windows 平台不支持更新 UWP 回环访问权限。
pub(crate) fn set_uwp_loopback_batch(_changes: &[(String, bool)]) -> Result<(), String> {
    Err("当前平台不支持 UWP 设置".to_owned())
}

#[cfg(test)]
#[path = "desktop_test.rs"]
mod tests;
