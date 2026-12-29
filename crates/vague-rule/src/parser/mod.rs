mod expr;
mod paren;

use std::collections::HashMap;
use std::fmt;

use anyhow::{Result, anyhow};
use ipnet::IpNet;
use serde::Deserialize;

use crate::geosite::GeoSiteQuery;
use expr::{ExprReject, parse_basic_rule, parse_expr_only, parse_logic_rule};
pub use paren::{find_matching_paren, split_top_level_sub_rules};

/// 路由动作：直连、拒绝、静默丢弃或转发至指定策略组/节点。
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum RuleAction {
    Direct,
    Reject,
    RejectDrop,
    Proxy(String),
}

impl RuleAction {
    /// 解析规则动作文本；内置动作大小写不敏感，代理名保持原始大小写。
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.eq_ignore_ascii_case("DIRECT") {
            Some(Self::Direct)
        } else if trimmed.eq_ignore_ascii_case("REJECT") {
            Some(Self::Reject)
        } else if trimmed.eq_ignore_ascii_case("REJECT-DROP") {
            Some(Self::RejectDrop)
        } else {
            Some(Self::Proxy(trimmed.to_owned()))
        }
    }

    /// 返回动作对应的出站名称字符串。
    pub fn as_outbound(&self) -> &str {
        match self {
            Self::Direct => "DIRECT",
            Self::Reject => "REJECT",
            Self::RejectDrop => "REJECT-DROP",
            Self::Proxy(name) => name.as_str(),
        }
    }
}

/// 规则集提供方类型。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleProviderType {
    File,
    Http,
}

/// 解析规则集提供方 `type` 字段值。
pub fn parse_provider_type(raw: &str) -> Option<RuleProviderType> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("file") {
        Some(RuleProviderType::File)
    } else if trimmed.eq_ignore_ascii_case("http") {
        Some(RuleProviderType::Http)
    } else {
        None
    }
}

/// 规则集行为类型。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleSetBehavior {
    Domain,
    IpCidr,
    Classical,
}

/// 解析规则集 `behavior` 字段值。
pub fn parse_provider_behavior(raw: &str) -> Option<RuleSetBehavior> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("domain") {
        Some(RuleSetBehavior::Domain)
    } else if trimmed.eq_ignore_ascii_case("ipcidr") {
        Some(RuleSetBehavior::IpCidr)
    } else if trimmed.eq_ignore_ascii_case("classical") {
        Some(RuleSetBehavior::Classical)
    } else {
        None
    }
}

/// 规则集文件格式。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleSetFormat {
    Yaml,
    Text,
}

/// 解析规则集 `format` 字段值。
pub fn parse_provider_format(raw: &str) -> Option<RuleSetFormat> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("yaml") {
        Some(RuleSetFormat::Yaml)
    } else if trimmed.eq_ignore_ascii_case("text") {
        Some(RuleSetFormat::Text)
    } else {
        None
    }
}

/// 单条顶层规则校验拒因。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuleLineCheck {
    Unsupported,
    MissingProvider(String),
}

/// 从 `rule-providers` 解析出的有效规则集配置。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedRuleProvider {
    pub name: String,
    pub provider_type: RuleProviderType,
    pub behavior: RuleSetBehavior,
    pub format: RuleSetFormat,
    pub path: Option<String>,
    pub url: Option<String>,
    pub interval: u64,
}

/// 规则匹配条件抽象语法树。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ParsedExpr {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(String),
    GeoSite(GeoSiteQuery),
    IpCidr { net: IpNet, no_resolve: bool },
    IpCidr6 { net: IpNet, no_resolve: bool },
    GeoIp { code: String, no_resolve: bool },
    ProcessName(String),
    ProcessPath(String),
    RuleSet { name: String, no_resolve: bool },
    And(Vec<ParsedExpr>),
    Or(Vec<ParsedExpr>),
    Not(Box<ParsedExpr>),
    MatchAll,
}

/// 一条已解析的顶层路由规则。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedRule {
    pub rule_type: String,
    pub payload: String,
    pub action: RuleAction,
    pub expr: ParsedExpr,
}

/// `data/rule.yaml` 的完整解析结果。
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ParsedRuleConfig {
    pub providers: HashMap<String, ParsedRuleProvider>,
    pub rules: Vec<ParsedRule>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawYamlField<T> {
    Valid(T),
    Invalid(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawRuleItem {
    Text(String),
    Invalid(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawProviderField {
    Text(String),
    Number(u64),
    Invalid(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
struct RawProviderMap {
    #[serde(rename = "type", default)]
    provider_type: Option<RawProviderField>,
    #[serde(default)]
    behavior: Option<RawProviderField>,
    #[serde(default)]
    format: Option<RawProviderField>,
    #[serde(default)]
    path: Option<RawProviderField>,
    #[serde(default)]
    url: Option<RawProviderField>,
    #[serde(default)]
    interval: Option<RawProviderField>,
}

#[derive(Deserialize)]
struct RawRuleRoot {
    #[serde(default)]
    rules: Option<RawYamlField<Vec<RawRuleItem>>>,
    #[serde(rename = "rule-providers", default)]
    rule_providers: Option<RawYamlField<HashMap<String, RawYamlField<RawProviderMap>>>>,
}

/// 解析 `data/rule.yaml` 原文，跳过不支持或语法无效的规则并静默忽略告警。
pub fn parse_rule_yaml(yaml: &str) -> Result<ParsedRuleConfig> {
    parse_rule_yaml_with_warnings(yaml, &mut |_| {})
}

/// 解析 `data/rule.yaml` 原文，跳过不支持或语法无效的规则并通过 `on_warn` 上报告警。
pub fn parse_rule_yaml_with_warnings(
    yaml: &str,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Result<ParsedRuleConfig> {
    if yaml.trim().is_empty() {
        return Err(anyhow!("rule.yaml 内容为空"));
    }
    let parsed_root: RawYamlField<RawRuleRoot> =
        serde_saphyr::from_str(yaml).map_err(|error| anyhow!("解析 rule.yaml 失败：{error}"))?;
    let RawYamlField::Valid(root) = parsed_root else {
        return Err(anyhow!("rule.yaml 顶层结构必须是映射"));
    };

    let providers = parse_providers_map(root.rule_providers, on_warn);
    let rules = parse_rules_array(root.rules, &providers, on_warn);
    Ok(ParsedRuleConfig { providers, rules })
}

/// 解析 classical 规则集中的单行子规则（无动作、禁止嵌套 `RULE-SET` 与 `MATCH`/`FINAL`）。
pub fn parse_classical_rule_line(line: &str) -> Option<ParsedExpr> {
    parse_classical_rule_line_with_warnings(line, &mut |_| {})
}

/// 解析 classical 规则集中的单行子规则并通过 `on_warn` 上报告警。
pub fn parse_classical_rule_line_with_warnings(
    line: &str,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Option<ParsedExpr> {
    parse_expr_only(line, 0, None, false, on_warn)
        .ok()
        .map(|(expr, _, _)| expr)
}

/// 校验单条顶层规则并返回其动作；失败时返回结构化拒因。
pub fn parse_top_level_rule_action(
    line: &str,
    has_provider: &dyn Fn(&str) -> bool,
) -> Result<RuleAction, RuleLineCheck> {
    match parse_top_level_rule_inner(line, has_provider, &mut |_| {}) {
        Ok(rule) => Ok(rule.action),
        Err(ExprReject::MissingProvider(name)) => Err(RuleLineCheck::MissingProvider(name)),
        Err(ExprReject::Unsupported) => Err(RuleLineCheck::Unsupported),
    }
}

fn parse_providers_map(
    raw: Option<RawYamlField<HashMap<String, RawYamlField<RawProviderMap>>>>,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> HashMap<String, ParsedRuleProvider> {
    let mut out = HashMap::new();
    let Some(raw) = raw else {
        return out;
    };
    let RawYamlField::Valid(map) = raw else {
        on_warn(format_args!("rule-providers 不是映射结构，已忽略"));
        return out;
    };

    for (name, value) in map {
        let RawYamlField::Valid(provider_map) = value else {
            on_warn(format_args!("规则集 {name} 配置不是映射，已跳过"));
            continue;
        };
        if let Some(provider) = parse_single_provider(&name, &provider_map, on_warn) {
            out.insert(name, provider);
        }
    }
    out
}

/// 跨 crate 传入的 `rule-providers` 原始标量字段集合。
#[derive(Clone, Copy, Debug, Default)]
pub struct RawProviderFields<'a> {
    pub provider_type: Option<&'a str>,
    pub behavior: Option<&'a str>,
    pub format: Option<&'a str>,
    pub path: Option<&'a str>,
    pub url: Option<&'a str>,
    pub interval: Option<u64>,
}

/// 校验并构建单个 `rule-providers` 条目，供跨 crate（如 `rule_extract`）复用。
pub fn parse_single_provider_fields(
    name: &str,
    fields: RawProviderFields<'_>,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Option<ParsedRuleProvider> {
    let Some(provider_type) = fields.provider_type.and_then(parse_provider_type) else {
        on_warn(format_args!("规则集 {name} 的 type 不受支持，已跳过"));
        return None;
    };
    let Some(behavior) = fields.behavior.and_then(parse_provider_behavior) else {
        on_warn(format_args!("规则集 {name} 的 behavior 不受支持，已跳过"));
        return None;
    };
    let format = match fields.format {
        None => RuleSetFormat::Yaml,
        Some(fmt) => match parse_provider_format(fmt) {
            Some(kind) => kind,
            None => {
                on_warn(format_args!(
                    "规则集 {name} 的 format 不受支持（{}），已跳过",
                    fmt.trim()
                ));
                return None;
            }
        },
    };
    let path = fields
        .path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let url = fields
        .url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if provider_type == RuleProviderType::File && path.is_none() {
        on_warn(format_args!("本地规则集 {name} 缺少 path，已跳过"));
        return None;
    }
    if provider_type == RuleProviderType::Http && url.is_none() {
        on_warn(format_args!("远程规则集 {name} 缺少 url，已跳过"));
        return None;
    }

    Some(ParsedRuleProvider {
        name: name.to_owned(),
        provider_type,
        behavior,
        format,
        path,
        url,
        interval: fields.interval.unwrap_or(0),
    })
}

fn parse_single_provider(
    name: &str,
    map: &RawProviderMap,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Option<ParsedRuleProvider> {
    let provider_type = match map.provider_type.as_ref() {
        Some(RawProviderField::Text(t)) => Some(t.as_str()),
        _ => None,
    };
    let behavior = match map.behavior.as_ref() {
        Some(RawProviderField::Text(b)) => Some(b.as_str()),
        _ => None,
    };
    let format = match map.format.as_ref() {
        None => None,
        Some(RawProviderField::Text(fmt)) => Some(fmt.as_str()),
        Some(_) => {
            on_warn(format_args!("规则集 {name} 的 format 字段格式无效，已跳过"));
            return None;
        }
    };
    let path = match map.path.as_ref() {
        None => None,
        Some(RawProviderField::Text(s)) => Some(s.as_str()),
        Some(_) => {
            on_warn(format_args!("规则集 {name} 的 path 字段格式无效，已跳过"));
            return None;
        }
    };
    let url = match map.url.as_ref() {
        None => None,
        Some(RawProviderField::Text(s)) => Some(s.as_str()),
        Some(_) => {
            on_warn(format_args!("规则集 {name} 的 url 字段格式无效，已跳过"));
            return None;
        }
    };
    let interval = match map.interval.as_ref() {
        None => None,
        Some(RawProviderField::Number(num)) => Some(*num),
        Some(_) => {
            on_warn(format_args!("规则集 {name} 的 interval 格式无效，按 0 处理"));
            None
        }
    };

    parse_single_provider_fields(
        name,
        RawProviderFields {
            provider_type,
            behavior,
            format,
            path,
            url,
            interval,
        },
        on_warn,
    )
}

fn parse_rules_array(
    raw: Option<RawYamlField<Vec<RawRuleItem>>>,
    providers: &HashMap<String, ParsedRuleProvider>,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Vec<ParsedRule> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    let RawYamlField::Valid(items) = raw else {
        on_warn(format_args!("rule.yaml 中的 rules 不是列表，已按空规则处理"));
        return Vec::new();
    };

    let mut parsed = Vec::with_capacity(items.len());
    for item in items {
        let RawRuleItem::Text(text) = item else {
            on_warn(format_args!("已跳过非字符串规则项"));
            continue;
        };
        if let Some(rule) = parse_top_level_rule(&text, providers, on_warn) {
            parsed.push(rule);
        }
    }
    parsed
}

fn parse_top_level_rule(
    line: &str,
    providers: &HashMap<String, ParsedRuleProvider>,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Option<ParsedRule> {
    parse_top_level_rule_inner(line, &|name| providers.contains_key(name), on_warn).ok()
}

fn parse_top_level_rule_inner(
    line: &str,
    has_provider: &dyn Fn(&str) -> bool,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> std::result::Result<ParsedRule, ExprReject> {
    let trimmed = line.trim();
    let Some((raw_type, rest)) = trimmed.split_once(',') else {
        on_warn(format_args!("规则语法无效，已跳过：{line}"));
        return Err(ExprReject::Unsupported);
    };
    let rule_type = raw_type.trim().to_ascii_uppercase();
    match rule_type.as_str() {
        "MATCH" | "FINAL" => {
            let Some(action) = RuleAction::parse(rest) else {
                on_warn(format_args!("默认规则缺少有效动作，已跳过：{line}"));
                return Err(ExprReject::Unsupported);
            };
            Ok(ParsedRule {
                rule_type,
                payload: String::new(),
                action,
                expr: ParsedExpr::MatchAll,
            })
        }
        "AND" | "OR" | "NOT" => {
            let (expr, payload, action) =
                parse_logic_rule(&rule_type, rest, 0, Some(has_provider), true, on_warn)?;
            let action = action.ok_or(ExprReject::Unsupported)?;
            Ok(ParsedRule {
                rule_type,
                payload,
                action,
                expr,
            })
        }
        _ => {
            let (expr, payload, action) =
                parse_basic_rule(&rule_type, rest, Some(has_provider), true, true, on_warn)?;
            let action = action.ok_or(ExprReject::Unsupported)?;
            Ok(ParsedRule {
                rule_type,
                payload,
                action,
                expr,
            })
        }
    }
}

#[cfg(test)]
#[path = "parser_test.rs"]
mod tests;
