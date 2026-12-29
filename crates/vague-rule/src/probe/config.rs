use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

use super::{
    format_ip_cidr_rule, format_normalized_domain_or_uppercase, is_valid_domain_payload,
    is_valid_geosite_code,
};
use crate::parser::{ParsedExpr, parse_classical_rule_line};

/// 设置页「跳过探测」默认规则列表。
pub const DEFAULT_PROBE_SKIP_LIST: &[&str] = &["GEOSITE,cn", "GEOIP,cn"];
pub const CONNECT_TIMEOUT_MIN_SECONDS: u32 = 1;
pub const CONNECT_TIMEOUT_MAX_SECONDS: u32 = 10;
pub const LOW_SPEED_WINDOW_MIN_SECONDS: u32 = 3;
pub const LOW_SPEED_DIRECT_KB_MIN: u32 = 1;
pub const LOW_SPEED_RATIO_MIN: f64 = 1.0;
pub const LOW_SPEED_RATIO_MAX: f64 = 20.0;
pub const AUTO_SKIP_TTL_MIN_DAYS: u32 = 1;

/// 返回默认的「跳过探测」规则列表副本。
pub fn default_skip_list() -> Vec<String> {
    DEFAULT_PROBE_SKIP_LIST
        .iter()
        .map(|item| (*item).to_owned())
        .collect()
}

/// 代理探测功能核心配置（与界面层独立持久化至 `probe-config.yaml`）。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProbeConfig {
    pub enabled: bool,
    pub probe_proxy: Option<String>,
    pub connect_timeout_seconds: u32,
    pub low_speed: LowSpeedConfig,
    pub skip_list: Vec<String>,
    pub persist_ip_rules: bool,
    pub subdomain_aggregate_threshold: u32,
    pub auto_skip_ttl_days: u32,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            probe_proxy: None,
            connect_timeout_seconds: 3,
            low_speed: LowSpeedConfig::default(),
            skip_list: default_skip_list(),
            persist_ip_rules: false,
            subdomain_aggregate_threshold: 5,
            auto_skip_ttl_days: 7,
        }
    }
}

/// 低速探测观察窗口与速率阈值配置。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LowSpeedConfig {
    pub enabled: bool,
    pub window_seconds: u32,
    pub direct_kb_per_second: u32,
    pub proxy_speed_ratio: f64,
    pub min_proxy_kb_per_second: u32,
}

impl Default for LowSpeedConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            window_seconds: 5,
            direct_kb_per_second: 50,
            proxy_speed_ratio: 3.0,
            min_proxy_kb_per_second: 50,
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
        ParsedExpr::Domain(v) | ParsedExpr::DomainSuffix(v) => is_valid_domain_payload(v),
        ParsedExpr::DomainKeyword(v) | ParsedExpr::ProcessName(v) => !v.contains(','),
        ParsedExpr::GeoSite(q) => is_valid_geosite_code(&q.code),
        ParsedExpr::GeoIp { code, .. } => {
            !code.contains(',') && !code.chars().any(char::is_whitespace)
        }
        ParsedExpr::IpCidr { .. }
        | ParsedExpr::IpCidr6 { .. }
        | ParsedExpr::DomainRegex(_)
        | ParsedExpr::ProcessPath(_) => true,
        ParsedExpr::And(children) | ParsedExpr::Or(children) => {
            children.iter().all(is_valid_skip_expr)
        }
        ParsedExpr::Not(child) => is_valid_skip_expr(child),
        ParsedExpr::RuleSet { .. } | ParsedExpr::MatchAll => false,
    }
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

/// 单遍归一化并校验跳过探测列表：忽略空白项，按原始序号报错并保序去重。
pub fn normalize_and_validate_skip_list(items: &[String]) -> Result<Vec<String>, String> {
    let mut seen = HashSet::with_capacity(items.len());
    let mut out = Vec::with_capacity(items.len());
    for (index, raw) in items.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let expr = parse_skip_rule(trimmed)
            .map_err(|err| format!("跳过探测第 {} 项无效：{err}", index + 1))?;
        let norm = format_normalized_skip_expr(trimmed, &expr);
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    Ok(out)
}

fn normalize_skip_entry(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let Ok(expr) = parse_skip_rule(trimmed) else {
        return Some(trimmed.to_owned());
    };
    Some(format_normalized_skip_expr(trimmed, &expr))
}

fn format_normalized_skip_expr(trimmed: &str, expr: &ParsedExpr) -> String {
    match expr {
        ParsedExpr::IpCidr { net, no_resolve } => format_ip_cidr_rule("IP-CIDR", *net, *no_resolve),
        ParsedExpr::IpCidr6 { net, no_resolve } => {
            format_ip_cidr_rule("IP-CIDR6", *net, *no_resolve)
        }
        ParsedExpr::GeoIp { code, no_resolve } => {
            if *no_resolve {
                format!("GEOIP,{code},no-resolve")
            } else {
                format!("GEOIP,{code}")
            }
        }
        _ => format_normalized_domain_or_uppercase(trimmed, expr),
    }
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

/// 校验探测配置数值范围与阈值的合法性（不含 `enabled && probe_proxy.is_none()` 与 `skip_list`）。
pub fn validate_probe_limits(config: &ProbeConfig) -> anyhow::Result<()> {
    if !(CONNECT_TIMEOUT_MIN_SECONDS..=CONNECT_TIMEOUT_MAX_SECONDS)
        .contains(&config.connect_timeout_seconds)
    {
        bail!(
            "连接超时时间必须位于 {CONNECT_TIMEOUT_MIN_SECONDS} 到 {CONNECT_TIMEOUT_MAX_SECONDS} 秒之间"
        );
    }
    if config.low_speed.window_seconds < LOW_SPEED_WINDOW_MIN_SECONDS {
        bail!("低速观察窗口时长不能小于 {LOW_SPEED_WINDOW_MIN_SECONDS} 秒");
    }
    if config.low_speed.direct_kb_per_second < LOW_SPEED_DIRECT_KB_MIN {
        bail!("直连低速阈值不能小于 {LOW_SPEED_DIRECT_KB_MIN} KB/s");
    }
    if !config.low_speed.proxy_speed_ratio.is_finite()
        || config.low_speed.proxy_speed_ratio <= LOW_SPEED_RATIO_MIN
        || config.low_speed.proxy_speed_ratio > LOW_SPEED_RATIO_MAX
    {
        bail!("代理加速倍数必须大于 {LOW_SPEED_RATIO_MIN} 且不超过 {LOW_SPEED_RATIO_MAX}");
    }
    if config.low_speed.min_proxy_kb_per_second < config.low_speed.direct_kb_per_second {
        bail!("代理保底速率阈值不能小于直连低速阈值");
    }
    if config.subdomain_aggregate_threshold == 1 {
        bail!("子域名自动聚合阈值仅支持 0（禁用）或大于等于 2");
    }
    if config.auto_skip_ttl_days < AUTO_SKIP_TTL_MIN_DAYS {
        bail!("自动跳过过期天数不能小于 {AUTO_SKIP_TTL_MIN_DAYS} 天");
    }
    Ok(())
}

/// 校验探测配置参数合法性（不含 `skip_list` 逐项解析，供 `load_probe_config` 单遍复用）。
fn validate_probe_config_fields(config: &ProbeConfig) -> anyhow::Result<()> {
    validate_probe_limits(config)?;
    if config.enabled && config.probe_proxy.is_none() {
        bail!("启用代理探测时必须配置有效的探测代理出站");
    }
    Ok(())
}

/// 无分配纯校验跳过探测列表（拒绝空串与空白项）。
pub fn validate_skip_list(items: &[String]) -> anyhow::Result<()> {
    for (index, raw) in items.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("跳过探测第 {} 项不能为空", index + 1);
        }
        parse_skip_rule(trimmed)
            .map_err(|err| anyhow::anyhow!("跳过探测第 {} 项无效：{err}", index + 1))?;
    }
    Ok(())
}

/// 校验探测配置参数合法性（无分配纯校验路径，拒绝空串与空白项）。
pub fn validate_probe_config(config: &ProbeConfig) -> anyhow::Result<()> {
    validate_probe_config_fields(config)?;
    validate_skip_list(&config.skip_list)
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
    config.probe_proxy = config
        .probe_proxy
        .take()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    validate_probe_config_fields(&config)?;
    config.skip_list =
        normalize_and_validate_skip_list(&config.skip_list).map_err(anyhow::Error::msg)?;
    Ok(config)
}
