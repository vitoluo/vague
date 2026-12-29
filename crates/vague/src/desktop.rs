use std::path::{Path, PathBuf};

/// 解析与当前可执行文件同目录的兄弟可执行文件路径。
pub(crate) fn sibling_executable_path(name: &str) -> std::io::Result<PathBuf> {
    let current = std::env::current_exe()?;
    resolve_sibling_executable_path(&current, name)
}

/// 解析与当前可执行文件同目录的兄弟可执行文件路径并确认其存在。
pub(crate) fn require_sibling_executable(name: &str) -> std::io::Result<PathBuf> {
    let path = sibling_executable_path(name)?;
    if !path.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("未找到同目录可执行文件：{name}"),
        ));
    }
    Ok(path)
}

pub(crate) fn resolve_sibling_executable_path(current: &Path, name: &str) -> std::io::Result<PathBuf> {
    let dir = current.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "无法解析当前程序所在目录")
    })?;
    Ok(dir.join(name))
}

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
        }).map_or_else(|| package_family_name.to_owned(), str::to_owned)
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
#[cfg_attr(not(target_os = "windows"), allow(dead_code, reason = "UWP 回环豁免仅在 Windows 平台启用"))]
pub(crate) fn list_uwp_apps() -> Result<Vec<UwpApp>, String> {
    Err("当前平台不支持 UWP 设置".to_owned())
}

#[cfg(windows)]
fn encode_uwp_payload_hex(value: &str) -> String {
    value
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(windows)]
pub(crate) fn format_uwp_helper_exit_code(code: Option<i32>) -> String {
    use vague_common::consts::{
        UWP_EXIT_ENUM_FAILED, UWP_EXIT_GET_LOOPBACK_FAILED, UWP_EXIT_PACKAGE_NOT_FOUND,
        UWP_EXIT_PAYLOAD_INVALID, UWP_EXIT_SET_LOOPBACK_FAILED,
    };

    match code {
        Some(c) if c == i32::from(UWP_EXIT_PAYLOAD_INVALID) => "UWP 变更参数无效".to_string(),
        Some(c) if c == i32::from(UWP_EXIT_ENUM_FAILED) => "枚举 UWP 应用容器失败".to_string(),
        Some(c) if c == i32::from(UWP_EXIT_PACKAGE_NOT_FOUND) => {
            "未找到目标 UWP 应用包族名".to_string()
        }
        Some(c) if c == i32::from(UWP_EXIT_GET_LOOPBACK_FAILED) => {
            "读取 UWP 回环豁免配置失败".to_string()
        }
        Some(c) if c == i32::from(UWP_EXIT_SET_LOOPBACK_FAILED) => {
            "写入 UWP 回环豁免配置失败".to_string()
        }
        Some(c) => format!("UWP helper 执行失败（退出码 {c}）"),
        None => "UWP helper 执行失败（未返回退出码）".to_string(),
    }
}

#[cfg(windows)]
/// 批量更新 UWP 应用的回环访问权限。
pub(crate) fn set_uwp_loopback_batch(changes: &[(String, bool)]) -> Result<(), String> {
    use std::ffi::OsString;
    use std::process::{Command, Stdio};

    if changes.is_empty() {
        return Ok(());
    }
    let payload = serde_json::to_string(changes)
        .map_err(|error| format!("序列化 UWP 变更失败：{error}"))?;
    let helper = require_sibling_executable("vague-helper.exe")
        .map_err(|error| format!("定位固定 helper 失败：{error}"))?;
    let args = vec![
        OsString::from("--task"),
        OsString::from("uwp"),
        OsString::from("--payload"),
        OsString::from(encode_uwp_payload_hex(&payload)),
    ];
    if vague_platform::elevation::is_elevated() {
        let status = Command::new(&helper)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|error| format!("执行 UWP helper 失败：{error}"))?;
        if !status.success() {
            return Err(format_uwp_helper_exit_code(status.code()));
        }
        Ok(())
    } else {
        vague_platform::elevation::run_elevated(&helper, &args).map_err(|error| match error {
            vague_platform::elevation::ElevationError::UserCancelled => {
                "用户取消了 UWP 管理员权限请求".to_string()
            }
            vague_platform::elevation::ElevationError::TaskFailed(code) => {
                format_uwp_helper_exit_code(code)
            }
            other => format!("请求 UWP 管理员权限失败：{other}"),
        })
    }
}

#[cfg(not(windows))]
/// 非 Windows 平台不支持更新 UWP 回环访问权限。
#[cfg_attr(not(target_os = "windows"), allow(dead_code, reason = "UWP 回环豁免仅在 Windows 平台启用"))]
pub(crate) fn set_uwp_loopback_batch(_changes: &[(String, bool)]) -> Result<(), String> {
    Err("当前平台不支持 UWP 设置".to_owned())
}

#[cfg(test)]
#[path = "desktop_test.rs"]
mod tests;
