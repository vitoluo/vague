use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

use crate::routing::parser::{ParsedExpr, parse_classical_rule_line};

/// 设置页「跳过探测」默认规则列表。
pub const DEFAULT_PROBE_SKIP_LIST: &[&str] = &["GEOSITE,cn", "GEOIP,cn"];

/// 返回默认的「跳过探测」规则列表副本。
pub fn default_skip_list() -> Vec<String> {
    DEFAULT_PROBE_SKIP_LIST
        .iter()
        .map(|item| (*item).to_owned())
        .collect()
}

/// 代理探测功能核心配置（与界面层独立持久化至 `probe-config.yaml`）。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProbeConfig {
    pub enabled: bool,
    pub probe_proxy: Option<String>,
    pub connect_timeout_seconds: u32,
    pub low_speed: LowSpeedConfig,
    pub skip_list: Vec<String>,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            probe_proxy: None,
            connect_timeout_seconds: 3,
            low_speed: LowSpeedConfig::default(),
            skip_list: default_skip_list(),
        }
    }
}

/// 低速探测观察窗口与速率阈值配置。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LowSpeedConfig {
    pub enabled: bool,
    pub window_seconds: u32,
    pub direct_kb_per_second: u32,
    pub proxy_kb_per_second: u32,
}

impl Default for LowSpeedConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            window_seconds: 5,
            direct_kb_per_second: 50,
            proxy_kb_per_second: 500,
        }
    }
}

/// 解析并校验单条跳过探测规则（语法与路由规则一致且不含动作段，例如 `DOMAIN-SUFFIX,baidu.com`）。
pub fn parse_skip_rule(raw: &str) -> Result<ParsedExpr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("跳过探测规则不能为空".to_owned());
    }
    if trimmed.chars().any(char::is_control) {
        return Err("跳过探测规则包含非法控制字符".to_owned());
    }
    let Some(expr) = parse_classical_rule_line(trimmed) else {
        return Err(format!("规则格式无效：{trimmed}（示例：DOMAIN-SUFFIX,baidu.com）"));
    };
    if !is_valid_skip_expr(&expr) {
        return Err(format!(
            "规则载荷无效或包含动作段：{trimmed}（示例：DOMAIN-SUFFIX,baidu.com）"
        ));
    }
    Ok(expr)
}

fn is_valid_skip_expr(expr: &ParsedExpr) -> bool {
    match expr {
        ParsedExpr::Domain(v) | ParsedExpr::DomainSuffix(v) => {
            !v.contains(',')
                && !v.chars().any(char::is_whitespace)
                && !v.trim_end_matches('.').is_empty()
        }
        ParsedExpr::DomainKeyword(v) | ParsedExpr::ProcessName(v) => {
            !v.is_empty() && !v.contains(',')
        }
        ParsedExpr::GeoSite(q) => !q.code.contains(',') && !q.code.chars().any(char::is_whitespace),
        ParsedExpr::GeoIp { code, .. } => {
            !code.is_empty() && !code.contains(',') && !code.chars().any(char::is_whitespace)
        }
        ParsedExpr::IpCidr { .. }
        | ParsedExpr::IpCidr6 { .. }
        | ParsedExpr::DomainRegex(_)
        | ParsedExpr::ProcessPath(_) => true,
        ParsedExpr::And(children) | ParsedExpr::Or(children) => {
            !children.is_empty() && children.iter().all(is_valid_skip_expr)
        }
        ParsedExpr::Not(child) => is_valid_skip_expr(child),
        ParsedExpr::RuleSet { .. } | ParsedExpr::MatchAll => false,
    }
}

/// 校验单条跳过探测规则是否合法。
pub fn is_valid_skip_entry(value: &str) -> bool {
    parse_skip_rule(value).is_ok()
}

/// 归一化跳过探测列表：裁剪空白、统一规则类型大写、规范有效域名/IP网段载荷并保序去重。
pub fn normalize_skip_list(items: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        let Some(norm) = normalize_skip_entry(raw) else {
            continue;
        };
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out
}

fn normalize_skip_entry(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let Some((raw_type, rest)) = trimmed.split_once(',') else {
        return Some(trimmed.to_owned());
    };
    let rule_type = raw_type.trim().to_ascii_uppercase();
    let rest_trimmed = rest.trim();
    if parse_skip_rule(trimmed).is_err() {
        return Some(trimmed.to_owned());
    }
    Some(format_normalized_rule(&rule_type, rest_trimmed))
}

fn format_normalized_rule(rule_type: &str, rest: &str) -> String {
    match rule_type {
        "DOMAIN" | "DOMAIN-SUFFIX" => {
            let domain = rest.trim_end_matches('.').to_ascii_lowercase();
            format!("{rule_type},{domain}")
        }
        "IP-CIDR" | "IP-CIDR6" => normalize_ip_cidr_rule(rule_type, rest),
        "GEOIP" => normalize_geoip_rule(rest),
        _ => format!("{rule_type},{rest}"),
    }
}

fn normalize_ip_cidr_rule(rule_type: &str, rest: &str) -> String {
    if let Some((target, opt)) = rest.rsplit_once(',')
        && opt.trim().eq_ignore_ascii_case("no-resolve")
        && let Ok(net) = target.trim().parse::<ipnet::IpNet>()
    {
        return format!("{rule_type},{net},no-resolve");
    }
    match rest.parse::<ipnet::IpNet>() {
        Ok(net) => format!("{rule_type},{net}"),
        Err(_) => format!("{rule_type},{rest}"),
    }
}

fn normalize_geoip_rule(rest: &str) -> String {
    if let Some((code, opt)) = rest.rsplit_once(',')
        && opt.trim().eq_ignore_ascii_case("no-resolve")
    {
        return format!("GEOIP,{},no-resolve", code.trim().to_ascii_lowercase());
    }
    format!("GEOIP,{}", rest.to_ascii_lowercase())
}

/// 归一化探测配置：裁剪 `probe_proxy` 首尾空白并将空串归为 `None`，并归一化 `skip_list`。
pub fn normalize_probe_config(config: &mut ProbeConfig) {
    config.probe_proxy = config
        .probe_proxy
        .take()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    config.skip_list = normalize_skip_list(&config.skip_list);
}

/// 校验探测配置参数合法性。
pub fn validate_probe_config(config: &ProbeConfig) -> anyhow::Result<()> {
    if !(1..=10).contains(&config.connect_timeout_seconds) {
        bail!("连接超时时间必须位于 1 到 10 秒之间");
    }
    if config.low_speed.window_seconds < 3 {
        bail!("低速观察窗口时长不能小于 3 秒");
    }
    if config.low_speed.direct_kb_per_second < 1 {
        bail!("直连低速阈值不能小于 1 KB/s");
    }
    if config.low_speed.proxy_kb_per_second <= config.low_speed.direct_kb_per_second {
        bail!("代理预期速率阈值必须大于直连低速阈值");
    }
    if config.enabled && config.probe_proxy.is_none() {
        bail!("启用代理探测时必须配置有效的探测代理出站");
    }
    for (index, item) in config.skip_list.iter().enumerate() {
        if let Err(err) = parse_skip_rule(item) {
            bail!("跳过探测第 {} 项无效：{err}", index + 1);
        }
    }
    Ok(())
}

/// 从磁盘加载并校验探测配置；文件不存在时返回默认关闭配置。
pub fn load_probe_config(path: &Path) -> anyhow::Result<ProbeConfig> {
    let text = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(ProbeConfig::default());
        }
        Err(error) => {
            return Err(error).with_context(|| format!("读取探测配置失败（{}）", path.display()));
        }
    };
    let mut config: ProbeConfig = serde_saphyr::from_str(&text)
        .with_context(|| format!("解析探测配置 YAML 失败（{}）", path.display()))?;
    normalize_probe_config(&mut config);
    validate_probe_config(&config)?;
    Ok(config)
}

#[cfg(test)]
#[path = "config_test.rs"]
mod tests;
