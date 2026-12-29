use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::bail;
use serde::{Deserialize, Serialize};

use crate::parser::{ParsedExpr, parse_classical_rule_line};
use crate::probe::{
    format_normalized_domain_or_uppercase, is_valid_domain_payload, is_valid_geosite_code,
};

pub const DEFAULT_DNS_SERVER: &str = "119.29.29.29";
pub const DEFAULT_POLLUTED_DNS_SERVER: &str = "1.1.1.1";
pub const DEFAULT_CLASH_ECH_DNS: &str = "tls://dot.pub";
pub const DEFAULT_DNS_PORT: u16 = 53;
pub const DNS_RECOMMENDED_MAX_SERVERS: usize = 2;

const ALLOWED_ECH_SCHEMES: &[&str] = &["https://", "tls://", "quic://"];

pub fn default_dns_servers() -> Vec<String> {
    vec![DEFAULT_DNS_SERVER.to_owned()]
}

pub fn default_polluted_dns_servers() -> Vec<String> {
    vec![DEFAULT_POLLUTED_DNS_SERVER.to_owned()]
}

pub fn default_clash_ech_dns() -> Vec<String> {
    vec![DEFAULT_CLASH_ECH_DNS.to_owned()]
}

pub fn default_direct_domains() -> Vec<String> {
    vec!["GEOSITE,cn".to_owned()]
}

/// DNS 与直连出站双栈地址族优先级。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundPriority {
    #[default]
    PreferIpv4,
    PreferIpv6,
}

/// DNS 分流与上游配置（持久化于 `data/proxy-config.yaml` 的 `dns` 节）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub default_dns: Vec<String>,
    pub polluted_dns: Vec<String>,
    pub clash_ech_dns: Vec<String>,
    pub direct_domains: Vec<String>,
    pub polluted_domains: Vec<String>,
    #[serde(default)]
    pub outbound_priority: OutboundPriority,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            default_dns: default_dns_servers(),
            polluted_dns: default_polluted_dns_servers(),
            clash_ech_dns: default_clash_ech_dns(),
            direct_domains: default_direct_domains(),
            polluted_domains: Vec::new(),
            outbound_priority: OutboundPriority::default(),
        }
    }
}

/// 判断 DNS 服务器数量是否超过推荐上限（仅用于非阻断提示）。
pub fn has_too_many_dns_servers(items: &[String]) -> bool {
    items.len() > DNS_RECOMMENDED_MAX_SERVERS
}

fn parse_port(raw: &str) -> Result<u16, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("端口无效：{raw}"));
    }
    let port = raw
        .parse::<u16>()
        .map_err(|_| format!("端口超出范围：{raw}"))?;
    if port == 0 {
        return Err("端口不能为 0".to_owned());
    }
    Ok(port)
}

fn parse_dns_server_parts(raw: &str) -> Result<(IpAddr, Option<u16>), String> {
    if raw.chars().any(char::is_control) {
        return Err(format!("DNS 服务器地址包含非法控制字符：{raw}"));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("DNS 服务器地址不能为空".to_owned());
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(format!("DNS 服务器地址包含非法空白字符：{trimmed}"));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ip_str, after)) = rest.split_once(']') else {
            return Err(format!("IPv6 地址缺少右方括号：{trimmed}"));
        };
        let ipv6 = ip_str
            .parse::<Ipv6Addr>()
            .map_err(|_| format!("无效的 IPv6 地址：{trimmed}"))?;
        if after.is_empty() {
            return Ok((IpAddr::V6(ipv6), None));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            return Err(format!("IPv6 地址格式无效：{trimmed}"));
        };
        return Ok((IpAddr::V6(ipv6), Some(parse_port(port_str)?)));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok((ip, None));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && let Ok(ipv4) = host.parse::<Ipv4Addr>()
    {
        return Ok((IpAddr::V4(ipv4), Some(parse_port(port_str)?)));
    }
    Err(format!(
        "无效的 DNS 服务器地址：{trimmed}（支持 IPv4、IPv6 及可选端口）"
    ))
}

/// 校验并归一化单个 UDP DNS 服务器地址（IPv4 为 `ip` 或 `ip:port`，IPv6 为 `[ip]` 或 `[ip]:port`）。
pub fn parse_dns_server_addr(raw: &str) -> Result<String, String> {
    let (ip, port) = parse_dns_server_parts(raw)?;
    Ok(match (ip, port) {
        (IpAddr::V4(v4), Some(p)) => format!("{v4}:{p}"),
        (IpAddr::V4(v4), None) => v4.to_string(),
        (IpAddr::V6(v6), Some(p)) => format!("[{v6}]:{p}"),
        (IpAddr::V6(v6), None) => format!("[{v6}]"),
    })
}

/// 将 DNS 服务器地址解析为 `SocketAddr`，缺省端口回退至 `53`。
pub fn parse_dns_server_socket_addr(raw: &str) -> Result<SocketAddr, String> {
    let (ip, port) = parse_dns_server_parts(raw)?;
    Ok(SocketAddr::new(ip, port.unwrap_or(DEFAULT_DNS_PORT)))
}

/// 校验并归一化单条 `clash ech` DNS 地址（仅允许 `https://`、`tls://`、`quic://` 前缀）。
pub fn parse_clash_ech_dns(raw: &str) -> Result<String, String> {
    if raw.chars().any(char::is_control) {
        return Err(format!("clash ech 查询地址包含非法控制字符：{raw}"));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("clash ech 查询地址不能为空".to_owned());
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(format!("clash ech 查询地址包含非法空白字符：{trimmed}"));
    }
    let Some(scheme) = ALLOWED_ECH_SCHEMES
        .iter()
        .find(|prefix| trimmed.starts_with(*prefix))
    else {
        return Err(format!(
            "仅支持 https://、tls:// 或 quic:// 前缀：{trimmed}"
        ));
    };
    let rest = &trimmed[scheme.len()..];
    if rest.is_empty() {
        return Err(format!("clash ech 查询地址缺少主机部分：{trimmed}"));
    }
    Ok(trimmed.to_owned())
}

/// 解析并校验单条 DNS 分流域名规则（仅允许 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`GEOSITE`）。
pub fn parse_dns_domain_rule(raw: &str) -> Result<ParsedExpr, String> {
    if raw.chars().any(char::is_control) {
        return Err("DNS 域名规则包含非法控制字符".to_owned());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("DNS 域名规则不能为空".to_owned());
    }
    let Some(expr) = parse_classical_rule_line(trimmed) else {
        return Err(format!(
            "规则格式无效：{trimmed}（示例：DOMAIN-SUFFIX,example.com）"
        ));
    };
    let valid = match &expr {
        ParsedExpr::Domain(v) | ParsedExpr::DomainSuffix(v) => is_valid_domain_payload(v),
        ParsedExpr::DomainKeyword(v) => !v.contains(','),
        ParsedExpr::DomainRegex(_) => true,
        ParsedExpr::GeoSite(q) => is_valid_geosite_code(&q.code),
        _ => false,
    };
    if !valid {
        return Err(format!(
            "仅支持 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、DOMAIN-REGEX、GEOSITE：{trimmed}"
        ));
    }
    Ok(expr)
}

fn normalize_list_with(items: &[String], map_fn: impl Fn(&str) -> String) -> Vec<String> {
    let mut seen = HashSet::with_capacity(items.len());
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = map_fn(trimmed);
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out
}

/// 归一化 DNS 服务器地址列表（保留无法解析项供 UI 回显错误，保序去重）。
pub fn normalize_dns_server_list(items: &[String]) -> Vec<String> {
    normalize_list_with(items, |trimmed| {
        parse_dns_server_addr(trimmed).unwrap_or_else(|_| trimmed.to_owned())
    })
}

/// 归一化 `clash ech` 查询地址列表（保序去重）。
pub fn normalize_clash_ech_dns_list(items: &[String]) -> Vec<String> {
    normalize_list_with(items, |trimmed| {
        parse_clash_ech_dns(trimmed).unwrap_or_else(|_| trimmed.to_owned())
    })
}

/// 归一化 DNS 域名规则列表：大写规则类型、`DOMAIN`/`DOMAIN-SUFFIX` 小写去尾点并保序去重。
pub fn normalize_dns_domain_list(items: &[String]) -> Vec<String> {
    normalize_list_with(items, |trimmed| match parse_dns_domain_rule(trimmed) {
        Ok(expr) => format_normalized_domain_or_uppercase(trimmed, &expr),
        Err(_) => trimmed.to_owned(),
    })
}

/// 归一化 `DnsConfig` 所有列表字段。
pub fn normalize_dns_config(dns: &mut DnsConfig) {
    dns.default_dns = normalize_dns_server_list(&dns.default_dns);
    dns.polluted_dns = normalize_dns_server_list(&dns.polluted_dns);
    dns.clash_ech_dns = normalize_clash_ech_dns_list(&dns.clash_ech_dns);
    dns.direct_domains = normalize_dns_domain_list(&dns.direct_domains);
    dns.polluted_domains = normalize_dns_domain_list(&dns.polluted_domains);
}

fn validate_non_empty_list(
    label: &str,
    items: &[String],
    validator: impl Fn(&str) -> Result<String, String>,
) -> anyhow::Result<()> {
    if items.is_empty() {
        bail!("{label}不能为空");
    }
    for (index, raw) in items.iter().enumerate() {
        if raw.trim().is_empty() {
            bail!("{label}第 {} 项不能为空", index + 1);
        }
        validator(raw).map_err(|err| anyhow::anyhow!("{label}第 {} 项无效：{err}", index + 1))?;
    }
    Ok(())
}

fn validate_domain_rule_list(label: &str, items: &[String]) -> anyhow::Result<()> {
    for (index, raw) in items.iter().enumerate() {
        if raw.trim().is_empty() {
            bail!("{label}第 {} 项不能为空", index + 1);
        }
        parse_dns_domain_rule(raw)
            .map_err(|err| anyhow::anyhow!("{label}第 {} 项无效：{err}", index + 1))?;
    }
    Ok(())
}

/// 校验 `DnsConfig` 必填项、地址格式与域名规则白名单。
pub fn validate_dns_config(dns: &DnsConfig) -> anyhow::Result<()> {
    validate_non_empty_list("默认 DNS", &dns.default_dns, parse_dns_server_addr)?;
    validate_non_empty_list("防污染 DNS", &dns.polluted_dns, parse_dns_server_addr)?;
    validate_non_empty_list("clash ech 查询", &dns.clash_ech_dns, parse_clash_ech_dns)?;
    validate_domain_rule_list("直连域名列表", &dns.direct_domains)?;
    validate_domain_rule_list("污染域名列表", &dns.polluted_domains)?;
    Ok(())
}
