// 设置页字段解析与合法性校验辅助。

use std::net::IpAddr;

use crate::app::config::{self, LogLevel, ThemeMode, TunConfig};

pub(super) fn theme_index(mode: ThemeMode) -> i32 {
    match mode {
        ThemeMode::System => 0,
        ThemeMode::Light => 1,
        ThemeMode::Dark => 2,
    }
}

pub(super) fn theme_from_index(index: i32) -> Option<ThemeMode> {
    Some(match index {
        0 => ThemeMode::System,
        1 => ThemeMode::Light,
        2 => ThemeMode::Dark,
        _ => return None,
    })
}

pub(super) fn log_level_index(level: LogLevel) -> i32 {
    match level {
        LogLevel::Silent => 0,
        LogLevel::Error => 1,
        LogLevel::Warning => 2,
        LogLevel::Info => 3,
        LogLevel::Debug => 4,
    }
}

pub(super) fn log_level_from_index(index: i32) -> Option<LogLevel> {
    Some(match index {
        0 => LogLevel::Silent,
        1 => LogLevel::Error,
        2 => LogLevel::Warning,
        3 => LogLevel::Info,
        4 => LogLevel::Debug,
        _ => return None,
    })
}

pub(super) fn list_summary(values: &[String]) -> String {
    if values.is_empty() {
        "暂无".to_string()
    } else {
        values.join("、")
    }
}

pub(super) fn is_valid_bind_address(value: &str) -> bool {
    value == "*" || value.parse::<IpAddr>().is_ok()
}

pub(super) fn parse_proxy_port(value: &str) -> Result<u16, String> {
    let number = value
        .trim()
        .parse::<u32>()
        .map_err(|_| "端口必须是 1 到 65535 的整数".to_string())?;
    if !(1..=u16::MAX as u32).contains(&number) {
        return Err("端口必须是 1 到 65535 的整数".to_string());
    }
    Ok(number as u16)
}

pub(super) fn parse_tun_mtu(value: &str) -> Result<u32, String> {
    match value.trim().parse::<u32>() {
        Ok(mtu) if (1280..=u16::MAX as u32).contains(&mtu) => Ok(mtu),
        _ => Err("MTU 必须是 1280 到 65535 之间的整数".to_string()),
    }
}

pub(super) fn parse_probe_value(value: &str) -> Option<u32> {
    value.trim().parse::<u32>().ok()
}

pub(super) fn tun_device_or_default(value: &str) -> String {
    let device = value.trim();
    if device.is_empty() {
        "vague".to_string()
    } else {
        device.to_string()
    }
}

pub(super) fn validate_tun_device(value: &str) -> Result<(), String> {
    let device = value.trim();
    if device.is_empty() {
        return Err("网卡名称不能为空".to_string());
    }
    if device.chars().any(char::is_control) {
        return Err("网卡名称不能包含控制字符".to_string());
    }
    #[cfg(target_os = "linux")]
    if device.len() >= 16 || device.contains('/') {
        return Err("Linux 网卡名称必须少于 16 字节且不能包含 /".to_string());
    }
    #[cfg(target_os = "windows")]
    if device.encode_utf16().count() >= 128
        || device
            .chars()
            .any(|character| "\\/:*?\"<>|".contains(character))
    {
        return Err("Windows 网卡名称超出长度或包含非法字符".to_string());
    }
    Ok(())
}

pub(super) fn validate_tun_settings(settings: &TunConfig) -> Result<(), String> {
    validate_tun_device(&settings.device)?;
    if !(1280..=u16::MAX as u32).contains(&settings.mtu) {
        return Err("MTU 必须是 1280 到 65535 之间的整数".to_string());
    }
    validate_list(0, &settings.exclude_address)
}

pub(super) fn normalize_list_items(items: &[String]) -> Vec<String> {
    let mut values = Vec::with_capacity(items.len());
    for item in items {
        let item = item.trim();
        if !item.is_empty() && !values.iter().any(|current| current == item) {
            values.push(item.to_string());
        }
    }
    values
}

pub(super) fn is_valid_ip_cidr(value: &str) -> bool {
    let mut parts = value.split('/');
    let Some(ip) = parts.next() else {
        return false;
    };
    let Some(prefix) = parts.next() else {
        return false;
    };
    if parts.next().is_some() || ip.is_empty() || prefix.is_empty() {
        return false;
    }
    let Ok(ip) = ip.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match ip {
        IpAddr::V4(_) => prefix <= 32,
        IpAddr::V6(_) => prefix <= 128,
    }
}

fn is_valid_bypass_pattern(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 || value.starts_with('.') || value.ends_with('.') {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || "-_*".contains(character))
    })
}

pub(super) fn is_valid_bypass_entry(value: &str, is_windows: bool) -> bool {
    if value.is_empty()
        || value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return false;
    }
    if matches!(value, "localhost" | "<local>" | "localdomain") {
        return true;
    }
    if value.contains('/') {
        return !is_windows && is_valid_ip_cidr(value);
    }
    if value.parse::<IpAddr>().is_ok() {
        return true;
    }
    is_valid_bypass_pattern(value)
}

pub(super) fn validate_list(kind: i32, values: &[String]) -> Result<(), String> {
    match kind {
        0 => validate_cidr_list(values),
        2 => validate_bypass_list(values),
        3 => crate::app::probe_config::validate_skip_list(values),
        _ => Ok(()),
    }
}

fn validate_cidr_list(values: &[String]) -> Result<(), String> {
    values
        .iter()
        .enumerate()
        .find(|(_, value)| !is_valid_ip_cidr(value))
        .map_or(Ok(()), |(index, value)| {
            Err(format!(
                "排除网段第 {} 项不是有效的 IP CIDR：{}",
                index + 1,
                value
            ))
        })
}

fn validate_bypass_list(values: &[String]) -> Result<(), String> {
    let is_windows = cfg!(target_os = "windows");
    let platform = if is_windows { "Windows" } else { "Linux/macOS" };
    values
        .iter()
        .enumerate()
        .find(|(_, value)| !is_valid_bypass_entry(value, is_windows))
        .map_or(Ok(()), |(index, value)| {
            Err(format!(
                "跳过代理第 {} 项不是有效的 {} bypass 格式：{}",
                index + 1,
                platform,
                value
            ))
        })
}

pub(super) fn default_list(kind: i32) -> Option<Vec<String>> {
    match kind {
        0 => Some(config::default_exclude_address()),
        2 => Some(config::default_proxy_bypass_list()),
        3 => Some(crate::app::probe_config::default_skip_list()),
        _ => None,
    }
}
