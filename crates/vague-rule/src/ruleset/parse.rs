use std::{fmt, str};

use anyhow::{Result, anyhow, bail};
use ipnet::IpNet;
use serde::Deserialize;

use super::ParsedRuleSet;
use crate::parser::{RuleSetBehavior, RuleSetFormat, parse_classical_rule_line_with_warnings};

#[derive(Deserialize)]
#[serde(untagged)]
enum RawPayloadField {
    List(Vec<RawPayloadItem>),
    Invalid(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawPayloadItem {
    Text(String),
    Invalid(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
struct RawRuleSetYaml {
    #[serde(default)]
    payload: Option<RawPayloadField>,
}

/// 剥离文本开头的 UTF-8 BOM。
pub fn strip_utf8_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

/// 解析规则集原始字节流（支持 `yaml` / `text` 与 `domain` / `ipcidr` / `classical`）。
pub fn parse_ruleset_bytes(
    bytes: &[u8],
    behavior: RuleSetBehavior,
    format: RuleSetFormat,
) -> Result<ParsedRuleSet> {
    parse_ruleset_bytes_with_warnings(bytes, behavior, format, &mut |_| {})
}

/// 解析规则集原始字节流并通过 `on_warn` 上报跳过的无效条目告警。
pub fn parse_ruleset_bytes_with_warnings(
    bytes: &[u8],
    behavior: RuleSetBehavior,
    format: RuleSetFormat,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Result<ParsedRuleSet> {
    let text = strip_utf8_bom(
        str::from_utf8(bytes).map_err(|_| anyhow!("规则集内容不是有效 UTF-8"))?,
    );

    let lines = match format {
        RuleSetFormat::Yaml => parse_yaml_payload_lines_with_warnings(text, on_warn)?,
        RuleSetFormat::Text => parse_text_lines(text),
    };

    Ok(build_parsed_ruleset(lines, behavior, on_warn))
}

/// 解析 YAML 规则集的 `payload` 字符串列表，跳过非字符串条目并保留有效行。
pub fn parse_yaml_payload_lines(text: &str) -> Result<Vec<String>> {
    parse_yaml_payload_lines_with_warnings(text, &mut |_| {})
}

/// 解析 YAML 规则集的 `payload` 字符串列表并通过 `on_warn` 上报告警。
pub fn parse_yaml_payload_lines_with_warnings(
    text: &str,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Result<Vec<String>> {
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    let root: RawRuleSetYaml =
        serde_saphyr::from_str(text).map_err(|error| anyhow!("解析 YAML 规则集失败：{error}"))?;
    let Some(payload) = root.payload else {
        return Ok(Vec::new());
    };
    let RawPayloadField::List(items) = payload else {
        bail!("YAML 规则集 payload 不是列表");
    };
    let mut lines = Vec::with_capacity(items.len());
    for item in items {
        match item {
            RawPayloadItem::Text(line) => {
                let cleaned = clean_rule_line(&line);
                if !cleaned.is_empty() {
                    lines.push(cleaned);
                }
            }
            RawPayloadItem::Invalid(_) => {
                on_warn(format_args!("YAML 规则集包含非字符串条目，已跳过"));
            }
        }
    }
    Ok(lines)
}

fn parse_text_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cleaned = clean_rule_line(trimmed);
        if !cleaned.is_empty() && !cleaned.starts_with('#') {
            lines.push(cleaned);
        }
    }
    lines
}

fn clean_rule_line(raw: &str) -> String {
    let trimmed = raw.trim();
    let unquoted = if (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
        || (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
    {
        trimmed[1..trimmed.len() - 1].trim()
    } else {
        trimmed
    };
    unquoted.to_owned()
}

fn build_parsed_ruleset(
    lines: Vec<String>,
    behavior: RuleSetBehavior,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> ParsedRuleSet {
    match behavior {
        RuleSetBehavior::Domain => ParsedRuleSet::Domain(lines),
        RuleSetBehavior::IpCidr => {
            let mut nets = Vec::with_capacity(lines.len());
            for line in lines {
                match line.parse::<IpNet>() {
                    Ok(net) => nets.push(net),
                    Err(error) => {
                        on_warn(format_args!(
                            "ipcidr 规则集存在无效网段（{line}），已跳过：{error}"
                        ));
                    }
                }
            }
            ParsedRuleSet::IpCidr(nets)
        }
        RuleSetBehavior::Classical => {
            let mut exprs = Vec::with_capacity(lines.len());
            for line in lines {
                if let Some(expr) = parse_classical_rule_line_with_warnings(&line, on_warn) {
                    exprs.push(expr);
                }
            }
            ParsedRuleSet::Classical(exprs)
        }
    }
}
