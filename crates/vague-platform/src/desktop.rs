use std::path::PathBuf;

use display_info::DisplayInfo;
use sysinfo::System;

#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(target_os = "windows")]
mod process_guard;
#[cfg(not(target_os = "windows"))]
#[path = "desktop/process_guard_stub.rs"]
mod process_guard;
#[cfg(target_os = "windows")]
mod windows;

pub use process_guard::ProcessJobGuard;

/// 返回当前系统名、版本和架构。
pub fn platform_name() -> String {
    let name = System::name().unwrap_or_else(|| "未知系统".into());
    let version = System::os_version().unwrap_or_else(|| "未知版本".into());
    let arch = System::cpu_arch();
    format!("{name} {version} ({arch})")
}

/// 使用默认系统浏览器打开 URL。
pub fn open_url(url: &str) -> Result<(), std::io::Error> {
    webbrowser::open(url).map(|_| ()).map_err(open_url_error)
}

fn open_url_error(error: std::io::Error) -> std::io::Error {
    let detail = sanitize_error_urls(&error.to_string());
    if detail.is_empty() {
        std::io::Error::new(error.kind(), "打开 URL 失败：系统浏览器调用失败")
    } else {
        std::io::Error::new(error.kind(), format!("打开 URL 失败：{detail}"))
    }
}

fn sanitize_error_urls(text: &str) -> String {
    text.split_whitespace()
        .map(sanitize_url_token)
        .collect::<Vec<_>>()
        .join(" ")
}

fn sanitize_url_token(token: &str) -> String {
    let Some(scheme_pos) = token.find("://") else {
        return token.to_owned();
    };
    let rest_start = scheme_pos + 3;
    let prefix = &token[..rest_start];
    let rest = &token[rest_start..];
    let path_pos = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..path_pos];
    let sanitized_authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let path_and_tail = &rest[path_pos..];
    let path_end = path_and_tail
        .find(['?', '#'])
        .unwrap_or(path_and_tail.len());
    format!("{prefix}{sanitized_authority}{}", &path_and_tail[..path_end])
}

/// 使用原生文件选择器返回用户选中的路径。
pub fn pick_file(title: &str, filter_name: &str, extensions: &[&str]) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title(title)
        .add_filter(filter_name, extensions)
        .pick_file()
}

/// 弹出系统原生错误提示框。
pub fn show_error_dialog(title: &str, description: &str) {
    rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title(title)
        .set_description(description)
        .set_buttons(rfd::MessageButtons::Ok)
        .show();
}

/// 读取系统深色模式状态。
pub fn is_dark_mode() -> Result<bool, std::io::Error> {
    dark_light::detect()
        .map(|mode| matches!(mode, dark_light::Mode::Dark))
        .map_err(|error| std::io::Error::other(error.to_string()))
}

/// 返回主显示器逻辑尺寸。
pub fn primary_screen_size() -> Result<(f32, f32), std::io::Error> {
    let displays = DisplayInfo::all().map_err(|error| std::io::Error::other(error.to_string()))?;
    let info = displays
        .iter()
        .find(|display| display.is_primary)
        .or_else(|| displays.first())
        .ok_or_else(|| std::io::Error::other("未找到可用显示器"))?;
    let scale = if info.scale_factor > 0.0 {
        info.scale_factor
    } else {
        1.0
    };
    Ok((info.width as f32 / scale, info.height as f32 / scale))
}

/// 按调用方传入的应用标识和路径设置当前用户自启动。
pub fn set_auto_start(app_name: &str, app_path: &str, enabled: bool) -> Result<(), std::io::Error> {
    let mut builder = auto_launch::AutoLaunchBuilder::new();
    builder.set_app_name(app_name).set_app_path(app_path);
    #[cfg(target_os = "windows")]
    builder.set_windows_enable_mode(auto_launch::WindowsEnableMode::CurrentUser);
    #[cfg(target_os = "linux")]
    builder.set_linux_launch_mode(auto_launch::LinuxLaunchMode::XdgAutostart);
    #[cfg(target_os = "macos")]
    builder.set_macos_launch_mode(auto_launch::MacOSLaunchMode::LaunchAgent);

    let auto = builder
        .build()
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    if enabled {
        auto.enable()
    } else {
        auto.disable()
    }
    .map_err(|error| std::io::Error::other(error.to_string()))
}

/// 设置系统代理及调用方提供的绕过列表。
pub fn set_system_proxy(
    host: &str,
    port: u16,
    enabled: bool,
    bypass: &[String],
) -> Result<(), std::io::Error> {
    if enabled && port == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "没有可用的 HTTP 代理端口",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        linux::set_system_proxy(host, port, enabled, bypass)
    }
    #[cfg(target_os = "macos")]
    {
        macos::set_system_proxy(host, port, enabled, bypass)
    }
    #[cfg(target_os = "windows")]
    {
        sysproxy::Sysproxy {
            enable: enabled,
            host: host.to_owned(),
            port,
            bypass: windows::proxy_bypass_string(bypass),
        }
        .set_system_proxy()
        .map_err(|error| std::io::Error::other(error.to_string()))
    }
}

/// 更新系统代理绕过列表。
pub fn set_proxy_bypass(bypass: &[String]) -> Result<(), std::io::Error> {
    #[cfg(target_os = "linux")]
    {
        linux::set_proxy_bypass(bypass)
    }
    #[cfg(target_os = "macos")]
    {
        macos::set_proxy_bypass(bypass)
    }
    #[cfg(target_os = "windows")]
    {
        windows::set_proxy_bypass(bypass)
    }
}

/// 写入剪贴板文本。
pub fn set_clipboard_text(text: &str) -> Result<(), std::io::Error> {
    let mut clipboard =
        arboard::Clipboard::new().map_err(|error| std::io::Error::other(error.to_string()))?;
    clipboard
        .set_text(text.to_owned())
        .map_err(|error| std::io::Error::other(error.to_string()))
}

/// 允许其他后台进程将窗口激活至前台（Windows 生效，非 Windows 为空操作）。
pub fn allow_foreground_activation() {
    #[cfg(target_os = "windows")]
    windows::allow_foreground_activation();
}

#[cfg(test)]
#[path = "desktop_test.rs"]
mod tests;
