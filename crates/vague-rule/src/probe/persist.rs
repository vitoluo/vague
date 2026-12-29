use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use super::{format_ip_cidr_rule, format_normalized_domain_rule};
use crate::parser::{ParsedExpr, parse_classical_rule_line_with_warnings};
use crate::ruleset::{parse_yaml_payload_lines_with_warnings, strip_utf8_bom};

/// 默认写入 `data/rule.yaml` 的持久探测规则集名称。
pub const DEFAULT_PROBE_PROVIDER_NAME: &str = "probe_proxy";
/// 相对 `data/ruleset` 指向 `data/ruleset/probe.yaml` 的规则集路径。
pub const PROBE_PROVIDER_REL_PATH: &str = "probe.yaml";

/// 大小写不敏感避让已有 `rule-providers` 键名，生成不冲突的持久探测规则集名称。
pub fn pick_unique_provider_name<'a>(existing: impl IntoIterator<Item = &'a str>) -> String {
    let used: HashSet<String> = existing.into_iter().map(str::to_ascii_lowercase).collect();
    if !used.contains(DEFAULT_PROBE_PROVIDER_NAME) {
        return DEFAULT_PROBE_PROVIDER_NAME.to_owned();
    }
    let mut index = 1_usize;
    loop {
        let candidate = format!("{DEFAULT_PROBE_PROVIDER_NAME}_{index}");
        if !used.contains(&candidate) {
            return candidate;
        }
        index += 1;
    }
}

/// 读取并解析 `data/ruleset/probe.yaml` 中的有效 classical 规则列表；缺失或损坏时静默降级为空列表。
pub fn load_valid_probe_rules(path: &Path) -> Vec<String> {
    load_valid_probe_rules_with_warnings(path, &mut |_| {})
}

/// 读取并解析 `data/ruleset/probe.yaml` 中的有效 classical 规则列表；缺失或损坏时通过 `on_warn` 上报并降级为空列表。
pub fn load_valid_probe_rules_with_warnings(
    path: &Path,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Vec<String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => {
            on_warn(format_args!(
                "读取持久探测规则文件失败（{}）：{error}",
                path.display()
            ));
            return Vec::new();
        }
    };
    let Ok(raw_text) = std::str::from_utf8(&bytes) else {
        on_warn(format_args!(
            "持久探测规则文件不是有效 UTF-8（{}），已按空规则集处理",
            path.display()
        ));
        return Vec::new();
    };
    let lines = match parse_yaml_payload_lines_with_warnings(strip_utf8_bom(raw_text), on_warn) {
        Ok(lines) => lines,
        Err(error) => {
            on_warn(format_args!(
                "解析持久探测规则文件失败（{}），已按空规则集处理：{error}",
                path.display()
            ));
            return Vec::new();
        }
    };
    dedup_valid_probe_lines(lines, on_warn)
}

/// 判断 `data/ruleset/probe.yaml` 是否包含至少一条有效持久探测规则（静默忽略告警）。
pub fn has_valid_probe_rules(path: &Path) -> bool {
    !load_valid_probe_rules(path).is_empty()
}

/// 判断 `data/ruleset/probe.yaml` 是否包含至少一条有效持久探测规则，并通过 `on_warn` 上报告警。
pub fn has_valid_probe_rules_with_warnings(
    path: &Path,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> bool {
    !load_valid_probe_rules_with_warnings(path, on_warn).is_empty()
}

fn dedup_valid_probe_lines(
    lines: Vec<String>,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Vec<String> {
    let mut seen = HashSet::with_capacity(lines.len());
    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        let Some(normalized) = normalize_valid_probe_line(&line, on_warn) else {
            continue;
        };
        if seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }
    out
}

fn normalize_valid_probe_line(
    raw: &str,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Option<String> {
    let expr = parse_classical_rule_line_with_warnings(raw, on_warn)?;
    match expr {
        ParsedExpr::Domain(domain) => normalize_domain_entry("DOMAIN", &domain, raw, on_warn),
        ParsedExpr::DomainSuffix(domain) => {
            normalize_domain_entry("DOMAIN-SUFFIX", &domain, raw, on_warn)
        }
        ParsedExpr::IpCidr { net, no_resolve } => {
            Some(format_ip_cidr_rule("IP-CIDR", net, no_resolve))
        }
        ParsedExpr::IpCidr6 { net, no_resolve } => {
            Some(format_ip_cidr_rule("IP-CIDR6", net, no_resolve))
        }
        _ => Some(raw.trim().to_owned()),
    }
}

fn normalize_domain_entry(
    kind: &str,
    domain: &str,
    raw: &str,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Option<String> {
    match format_normalized_domain_rule(kind, domain) {
        Some(formatted) => Some(formatted),
        None => {
            on_warn(format_args!("持久探测规则域名或语法无效，已跳过：{raw}"));
            None
        }
    }
}
