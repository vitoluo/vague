// 设置页字段解析与合法性校验（CIDR 校验复用 vague_rule::proxy_config::parse_ip_cidr）。

use std::net::IpAddr;

use crate::config::proxy_config::{self, TunConfig};

/// 将英文逗号分隔的输入文本解析为裁剪后的条目列表（忽略空片段）。
pub(super) fn split_comma_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// 解析并校验默认/防污染 DNS 列表（至少 1 项，每项须为合法 IPv4/IPv6 及可选端口）。
pub(super) fn parse_dns_server_input(label: &str, raw: &str) -> Result<Vec<String>, String> {
    let items = split_comma_list(raw);
    if items.is_empty() {
        return Err(format!("{label}不能为空"));
    }
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let normalized = vague_rule::proxy_config::parse_dns_server_addr(item)
            .map_err(|err| format!("{label}第 {} 项无效：{err}", index + 1))?;
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

/// 解析并校验 `clash ech` 查询地址列表（至少 1 项，仅允许 `https://`、`tls://`、`quic://`）。
pub(super) fn parse_clash_ech_input(raw: &str) -> Result<Vec<String>, String> {
    let items = split_comma_list(raw);
    if items.is_empty() {
        return Err("clash ech 查询不能为空".to_owned());
    }
    let mut out = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let normalized = vague_rule::proxy_config::parse_clash_ech_dns(item)
            .map_err(|err| format!("clash ech 查询第 {} 项无效：{err}", index + 1))?;
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

/// 判断逗号分隔的 DNS 输入文本项数是否超过推荐上限（非阻断提示）。
pub(super) fn dns_server_count_warning(raw: &str) -> bool {
    let items = split_comma_list(raw);
    vague_rule::proxy_config::has_too_many_dns_servers(&items)
}

pub(super) fn parse_proxy_port(value: &str) -> Result<u16, String> {
    let number = value
        .trim()
        .parse::<u16>()
        .map_err(|_| "端口必须是 1 到 65535 的整数".to_string())?;
    proxy_config::validate_proxy_port(number)?;
    Ok(number)
}

pub(super) fn parse_tun_mtu(value: &str) -> Result<u32, String> {
    match value.trim().parse::<u32>() {
        Ok(mtu) if (proxy_config::TUN_MTU_MIN..=proxy_config::TUN_MTU_MAX).contains(&mtu) => {
            Ok(mtu)
        }
        _ => Err(format!(
            "MTU 必须是 {} 到 {} 之间的整数",
            proxy_config::TUN_MTU_MIN,
            proxy_config::TUN_MTU_MAX
        )),
    }
}

pub(super) fn parse_probe_value(value: &str) -> Option<u32> {
    value.trim().parse::<u32>().ok()
}

pub(super) fn parse_probe_ratio(value: &str) -> Option<f64> {
    value
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|ratio| ratio.is_finite())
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
    validate_cidr_list(&settings.exclude_address)
}

pub(super) fn is_valid_ip_cidr(value: &str) -> bool {
    proxy_config::parse_ip_cidr(value).is_some()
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

pub(super) fn validate_cidr_list(values: &[String]) -> Result<(), String> {
    values
        .iter()
        .enumerate()
        .find(|(_, value)| !is_valid_ip_cidr(value))
        .map_or(Ok(()), |(index, value)| {
            Err(format!(
                "排除网段第 {} 项不是有效的 IP CIDR：{value}",
                index + 1
            ))
        })
}

pub(super) fn validate_bypass_list(values: &[String]) -> Result<(), String> {
    let is_windows = cfg!(target_os = "windows");
    let platform = if is_windows { "Windows" } else { "Linux/macOS" };
    values
        .iter()
        .enumerate()
        .find(|(_, value)| !is_valid_bypass_entry(value, is_windows))
        .map_or(Ok(()), |(index, value)| {
            Err(format!(
                "跳过代理第 {} 项不是有效的 {platform} bypass 格式：{value}",
                index + 1
            ))
        })
}
