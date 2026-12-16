use std::collections::HashMap;

use anyhow::{Result, anyhow};
use ipnet::IpNet;
use regex::Regex;
use serde::Deserialize;

use super::geodata::{GeoSiteAttrFilter, GeoSiteQuery};

const MAX_LOGIC_DEPTH: usize = 16;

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

/// 规则集行为类型。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleSetBehavior {
    Domain,
    IpCidr,
    Classical,
}

/// 规则集文件格式。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleSetFormat {
    Yaml,
    Text,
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

/// 解析 `data/rule.yaml` 原文，跳过不支持或语法无效的规则并记录 warning。
pub fn parse_rule_yaml(yaml: &str) -> Result<ParsedRuleConfig> {
    if yaml.trim().is_empty() {
        return Err(anyhow!("rule.yaml 内容为空"));
    }
    let parsed_root: RawYamlField<RawRuleRoot> =
        serde_saphyr::from_str(yaml).map_err(|error| anyhow!("解析 rule.yaml 失败：{error}"))?;
    let RawYamlField::Valid(root) = parsed_root else {
        return Err(anyhow!("rule.yaml 顶层结构必须是映射"));
    };

    let providers = parse_providers_map(root.rule_providers);
    let rules = parse_rules_array(root.rules, &providers);
    Ok(ParsedRuleConfig { providers, rules })
}

/// 解析 classical 规则集中的单行子规则（无动作、禁止嵌套 `RULE-SET` 与 `MATCH`/`FINAL`）。
pub(crate) fn parse_classical_rule_line(line: &str) -> Option<ParsedExpr> {
    parse_expr_only(line, 0, None, false).map(|(expr, _, _)| expr)
}

fn parse_providers_map(
    raw: Option<RawYamlField<HashMap<String, RawYamlField<RawProviderMap>>>>,
) -> HashMap<String, ParsedRuleProvider> {
    let mut out = HashMap::new();
    let Some(raw) = raw else {
        return out;
    };
    let RawYamlField::Valid(map) = raw else {
        crate::log::warning(format_args!("rule-providers 不是映射结构，已忽略"));
        return out;
    };

    for (name, value) in map {
        let RawYamlField::Valid(provider_map) = value else {
            crate::log::warning(format_args!("规则集 {name} 配置不是映射，已跳过"));
            continue;
        };
        if let Some(provider) = parse_single_provider(&name, &provider_map) {
            out.insert(name, provider);
        }
    }
    out
}

fn parse_single_provider(name: &str, map: &RawProviderMap) -> Option<ParsedRuleProvider> {
    let provider_type = match map.provider_type.as_ref() {
        Some(RawProviderField::Text(t)) if t.trim().eq_ignore_ascii_case("file") => {
            RuleProviderType::File
        }
        Some(RawProviderField::Text(t)) if t.trim().eq_ignore_ascii_case("http") => {
            RuleProviderType::Http
        }
        _ => {
            crate::log::warning(format_args!("规则集 {name} 的 type 不受支持，已跳过"));
            return None;
        }
    };

    let behavior = match map.behavior.as_ref() {
        Some(RawProviderField::Text(b)) if b.trim().eq_ignore_ascii_case("domain") => {
            RuleSetBehavior::Domain
        }
        Some(RawProviderField::Text(b)) if b.trim().eq_ignore_ascii_case("ipcidr") => {
            RuleSetBehavior::IpCidr
        }
        Some(RawProviderField::Text(b)) if b.trim().eq_ignore_ascii_case("classical") => {
            RuleSetBehavior::Classical
        }
        _ => {
            crate::log::warning(format_args!("规则集 {name} 的 behavior 不受支持，已跳过"));
            return None;
        }
    };

    let format = match map.format.as_ref() {
        None => RuleSetFormat::Yaml,
        Some(RawProviderField::Text(fmt)) => {
            let trimmed = fmt.trim();
            if trimmed.eq_ignore_ascii_case("yaml") {
                RuleSetFormat::Yaml
            } else if trimmed.eq_ignore_ascii_case("text") {
                RuleSetFormat::Text
            } else {
                crate::log::warning(format_args!(
                    "规则集 {name} 的 format 不受支持（{trimmed}），已跳过"
                ));
                return None;
            }
        }
        Some(_) => {
            crate::log::warning(format_args!("规则集 {name} 的 format 字段格式无效，已跳过"));
            return None;
        }
    };

    let path = match map.path.as_ref() {
        None => None,
        Some(RawProviderField::Text(s)) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Some(_) => {
            crate::log::warning(format_args!("规则集 {name} 的 path 字段格式无效，已跳过"));
            return None;
        }
    };

    let url = match map.url.as_ref() {
        None => None,
        Some(RawProviderField::Text(s)) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Some(_) => {
            crate::log::warning(format_args!("规则集 {name} 的 url 字段格式无效，已跳过"));
            return None;
        }
    };

    if provider_type == RuleProviderType::File && path.is_none() {
        crate::log::warning(format_args!("本地规则集 {name} 缺少 path，已跳过"));
        return None;
    }
    if provider_type == RuleProviderType::Http && url.is_none() {
        crate::log::warning(format_args!("远程规则集 {name} 缺少 url，已跳过"));
        return None;
    }

    let interval = match map.interval.as_ref() {
        None => 0,
        Some(RawProviderField::Number(num)) => *num,
        Some(_) => {
            crate::log::warning(format_args!(
                "规则集 {name} 的 interval 格式无效，按 0 处理"
            ));
            0
        }
    };

    Some(ParsedRuleProvider {
        name: name.to_owned(),
        provider_type,
        behavior,
        format,
        path,
        url,
        interval,
    })
}

fn parse_rules_array(
    raw: Option<RawYamlField<Vec<RawRuleItem>>>,
    providers: &HashMap<String, ParsedRuleProvider>,
) -> Vec<ParsedRule> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    let RawYamlField::Valid(items) = raw else {
        crate::log::warning(format_args!(
            "rule.yaml 中的 rules 不是列表，已按空规则处理"
        ));
        return Vec::new();
    };

    let mut parsed = Vec::with_capacity(items.len());
    for item in items {
        let RawRuleItem::Text(text) = item else {
            crate::log::warning(format_args!("已跳过非字符串规则项"));
            continue;
        };
        if let Some(rule) = parse_top_level_rule(&text, providers) {
            parsed.push(rule);
        }
    }
    parsed
}

fn parse_top_level_rule(
    line: &str,
    providers: &HashMap<String, ParsedRuleProvider>,
) -> Option<ParsedRule> {
    let trimmed = line.trim();
    let Some((raw_type, rest)) = trimmed.split_once(',') else {
        crate::log::warning(format_args!("规则语法无效，已跳过：{line}"));
        return None;
    };
    let rule_type = raw_type.trim().to_ascii_uppercase();
    match rule_type.as_str() {
        "MATCH" | "FINAL" => {
            let Some(action) = RuleAction::parse(rest) else {
                crate::log::warning(format_args!("默认规则缺少有效动作，已跳过：{line}"));
                return None;
            };
            Some(ParsedRule {
                rule_type,
                payload: String::new(),
                action,
                expr: ParsedExpr::MatchAll,
            })
        }
        "AND" | "OR" | "NOT" => {
            let (expr, payload, action) =
                parse_logic_rule(&rule_type, rest, 0, Some(providers), true)?;
            let action = action?;
            Some(ParsedRule {
                rule_type,
                payload,
                action,
                expr,
            })
        }
        _ => {
            let (expr, payload, action) =
                parse_basic_rule(&rule_type, rest, Some(providers), true, true)?;
            let action = action?;
            Some(ParsedRule {
                rule_type,
                payload,
                action,
                expr,
            })
        }
    }
}

fn parse_expr_only(
    line: &str,
    depth: usize,
    providers: Option<&HashMap<String, ParsedRuleProvider>>,
    allow_rule_set: bool,
) -> Option<(ParsedExpr, String, Option<RuleAction>)> {
    if depth >= MAX_LOGIC_DEPTH {
        crate::log::warning(format_args!(
            "逻辑规则嵌套超过 {MAX_LOGIC_DEPTH} 层限制，已跳过：{line}"
        ));
        return None;
    }
    let trimmed = line.trim();
    let Some((raw_type, rest)) = trimmed.split_once(',') else {
        crate::log::warning(format_args!("子规则语法无效，已跳过：{line}"));
        return None;
    };
    let rule_type = raw_type.trim().to_ascii_uppercase();
    match rule_type.as_str() {
        "MATCH" | "FINAL" => {
            crate::log::warning(format_args!("子规则不允许使用 MATCH/FINAL，已跳过：{line}"));
            None
        }
        "AND" | "OR" | "NOT" => parse_logic_rule(&rule_type, rest, depth, providers, false),
        _ => parse_basic_rule(&rule_type, rest, providers, allow_rule_set, false),
    }
}

fn parse_logic_rule(
    rule_type: &str,
    rest: &str,
    depth: usize,
    providers: Option<&HashMap<String, ParsedRuleProvider>>,
    has_action: bool,
) -> Option<(ParsedExpr, String, Option<RuleAction>)> {
    if depth >= MAX_LOGIC_DEPTH {
        crate::log::warning(format_args!(
            "逻辑规则嵌套超过 {MAX_LOGIC_DEPTH} 层限制，已跳过：{rule_type},{rest}"
        ));
        return None;
    }
    let rest = rest.trim();
    if !rest.starts_with('(') {
        crate::log::warning(format_args!(
            "逻辑规则缺少左括号，已跳过：{rule_type},{rest}"
        ));
        return None;
    }
    let Some(close_idx) = find_matching_paren(rest) else {
        crate::log::warning(format_args!(
            "逻辑规则括号未闭合，已跳过：{rule_type},{rest}"
        ));
        return None;
    };
    let inner = &rest[1..close_idx];
    let payload = rest[..=close_idx].to_owned();
    let trailing = rest[close_idx + 1..].trim();

    let action = if has_action {
        let Some(raw_action) = trailing.strip_prefix(',') else {
            crate::log::warning(format_args!("逻辑规则缺少动作，已跳过：{rule_type},{rest}"));
            return None;
        };
        let Some(action) = RuleAction::parse(raw_action) else {
            crate::log::warning(format_args!("逻辑规则动作为空，已跳过：{rule_type},{rest}"));
            return None;
        };
        Some(action)
    } else {
        if !trailing.is_empty() {
            crate::log::warning(format_args!(
                "逻辑子规则包含多余尾部内容，已跳过：{rule_type},{rest}"
            ));
            return None;
        }
        None
    };

    let Some(raw_subs) = split_top_level_sub_rules(inner) else {
        crate::log::warning(format_args!(
            "逻辑规则子项括号不匹配，已跳过：{rule_type},{rest}"
        ));
        return None;
    };

    let count_ok = match rule_type {
        "NOT" => raw_subs.len() == 1,
        "AND" | "OR" => !raw_subs.is_empty(),
        _ => false,
    };
    if !count_ok {
        crate::log::warning(format_args!(
            "逻辑规则 {rule_type} 子规则数量不合法，已跳过：{rule_type},{rest}"
        ));
        return None;
    }

    let allow_rule_set = providers.is_some();
    let mut children = Vec::with_capacity(raw_subs.len());
    for sub in raw_subs {
        if !sub.starts_with('(') || !sub.ends_with(')') {
            crate::log::warning(format_args!("逻辑子规则必须由括号包裹，已跳过：{sub}"));
            return None;
        }
        if find_matching_paren(sub) != Some(sub.len() - 1) {
            crate::log::warning(format_args!("逻辑子规则括号不配对，已跳过：{sub}"));
            return None;
        }
        let inner_sub = &sub[1..sub.len() - 1];
        let (child, _, _) = parse_expr_only(inner_sub, depth + 1, providers, allow_rule_set)?;
        children.push(child);
    }

    let expr = match rule_type {
        "AND" => ParsedExpr::And(children),
        "OR" => ParsedExpr::Or(children),
        "NOT" => ParsedExpr::Not(Box::new(children.into_iter().next()?)),
        _ => return None,
    };

    Some((expr, payload, action))
}

fn parse_basic_rule(
    rule_type: &str,
    rest: &str,
    providers: Option<&HashMap<String, ParsedRuleProvider>>,
    allow_rule_set: bool,
    has_action: bool,
) -> Option<(ParsedExpr, String, Option<RuleAction>)> {
    let supports_no_resolve = matches!(rule_type, "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "RULE-SET");

    let (target, action, no_resolve) = if has_action {
        split_basic_top_level(rest, supports_no_resolve)?
    } else {
        let (target, no_resolve) = split_basic_sub_rule(rest, supports_no_resolve);
        (target, None, no_resolve)
    };

    if has_action && action.is_none() {
        return None;
    }

    let target = target.trim();
    if target.is_empty() {
        crate::log::warning(format_args!("规则 {rule_type} 参数为空，已跳过"));
        return None;
    }

    let expr = match rule_type {
        "DOMAIN" => ParsedExpr::Domain(target.to_owned()),
        "DOMAIN-SUFFIX" => ParsedExpr::DomainSuffix(target.to_owned()),
        "DOMAIN-KEYWORD" => ParsedExpr::DomainKeyword(target.to_owned()),
        "DOMAIN-REGEX" => {
            if let Err(error) = Regex::new(target) {
                crate::log::warning(format_args!(
                    "DOMAIN-REGEX 正则编译失败（{target}），已跳过：{error}"
                ));
                return None;
            }
            ParsedExpr::DomainRegex(target.to_owned())
        }
        "GEOSITE" => {
            let Some(query) = parse_geosite_query(target) else {
                crate::log::warning(format_args!("GEOSITE 参数无效（{target}），已跳过"));
                return None;
            };
            ParsedExpr::GeoSite(query)
        }
        "IP-CIDR" => {
            let Ok(net) = target.parse::<IpNet>() else {
                crate::log::warning(format_args!("IP-CIDR 地址无效（{target}），已跳过"));
                return None;
            };
            ParsedExpr::IpCidr { net, no_resolve }
        }
        "IP-CIDR6" => {
            let Ok(net) = target.parse::<IpNet>() else {
                crate::log::warning(format_args!("IP-CIDR6 地址无效（{target}），已跳过"));
                return None;
            };
            if !matches!(net, IpNet::V6(_)) {
                crate::log::warning(format_args!(
                    "IP-CIDR6 必须为 IPv6 网段（{target}），已跳过"
                ));
                return None;
            }
            ParsedExpr::IpCidr6 { net, no_resolve }
        }
        "GEOIP" => ParsedExpr::GeoIp {
            code: target.to_ascii_lowercase(),
            no_resolve,
        },
        "PROCESS-NAME" => ParsedExpr::ProcessName(target.to_owned()),
        "PROCESS-PATH" => {
            if !is_valid_process_path(target) {
                crate::log::warning(format_args!("PROCESS-PATH 路径无效（{target}），已跳过"));
                return None;
            }
            ParsedExpr::ProcessPath(target.to_owned())
        }
        "RULE-SET" => {
            if !allow_rule_set {
                crate::log::warning(format_args!(
                    "classical 规则集禁止嵌套 RULE-SET（{target}），已跳过"
                ));
                return None;
            }
            if let Some(providers) = providers
                && !providers.contains_key(target)
            {
                crate::log::warning(format_args!(
                    "规则引用了未保留或无效的规则集 {target}，已跳过"
                ));
                return None;
            }
            ParsedExpr::RuleSet {
                name: target.to_owned(),
                no_resolve,
            }
        }
        other => {
            crate::log::warning(format_args!("不支持的规则类型 {other}，已跳过：{rest}"));
            return None;
        }
    };

    Some((expr, target.to_owned(), action))
}

fn split_basic_top_level(
    rest: &str,
    supports_no_resolve: bool,
) -> Option<(&str, Option<RuleAction>, bool)> {
    let Some((before_last, last)) = rest.rsplit_once(',') else {
        crate::log::warning(format_args!("规则缺少动作段，已跳过：{rest}"));
        return None;
    };

    if supports_no_resolve && last.trim().eq_ignore_ascii_case("no-resolve") {
        let Some((target, raw_action)) = before_last.rsplit_once(',') else {
            crate::log::warning(format_args!("规则缺少动作段，已跳过：{rest}"));
            return None;
        };
        let Some(action) = RuleAction::parse(raw_action) else {
            crate::log::warning(format_args!("规则动作为空，已跳过：{rest}"));
            return None;
        };
        return Some((target, Some(action), true));
    }

    let Some(action) = RuleAction::parse(last) else {
        crate::log::warning(format_args!("规则动作为空，已跳过：{rest}"));
        return None;
    };

    if supports_no_resolve
        && let Some((target, maybe_opt)) = before_last.rsplit_once(',')
        && maybe_opt.trim().eq_ignore_ascii_case("no-resolve")
    {
        return Some((target, Some(action), true));
    }

    Some((before_last, Some(action), false))
}

fn split_basic_sub_rule(rest: &str, supports_no_resolve: bool) -> (&str, bool) {
    if supports_no_resolve
        && let Some((target, maybe_opt)) = rest.rsplit_once(',')
        && maybe_opt.trim().eq_ignore_ascii_case("no-resolve")
    {
        return (target, true);
    }
    (rest, false)
}

fn parse_geosite_query(target: &str) -> Option<GeoSiteQuery> {
    let mut parts = target.split('@');
    let code = parts.next()?.trim();
    if code.is_empty() {
        return None;
    }

    let mut attrs = Vec::new();
    for raw_attr in parts {
        let trimmed = raw_attr.trim();
        if trimmed.is_empty() {
            return None;
        }
        let (negated, name) = if let Some(rest) = trimmed.strip_prefix('!') {
            (true, rest.trim())
        } else {
            (false, trimmed)
        };
        if name.is_empty() {
            return None;
        }
        attrs.push(GeoSiteAttrFilter {
            name: name.to_ascii_lowercase(),
            negated,
        });
    }

    Some(GeoSiteQuery::new(code, attrs))
}

fn is_valid_process_path(raw: &str) -> bool {
    if raw.is_empty() || raw.ends_with('/') || raw.ends_with('\\') {
        return false;
    }

    let normalized = raw.replace('\\', "/");
    if let Some(prefix) = normalized.get(..8)
        && prefix.eq_ignore_ascii_case("//?/UNC/")
    {
        return is_valid_unc_tail(normalized.get(8..).unwrap_or_default());
    }
    if let Some(prefix) = normalized.get(..4)
        && prefix.eq_ignore_ascii_case("//?/")
    {
        let inner = normalized.get(4..).unwrap_or_default();
        return split_windows_drive_tail(inner).is_some_and(has_valid_executable_tail);
    }
    if let Some(unc_tail) = normalized.strip_prefix("//") {
        return is_valid_unc_tail(unc_tail);
    }
    if let Some(drive_tail) = split_windows_drive_tail(&normalized) {
        return has_valid_executable_tail(drive_tail);
    }
    if let Some(unix_tail) = normalized.strip_prefix('/') {
        return has_valid_executable_tail(unix_tail);
    }
    false
}

fn split_windows_drive_tail(path: &str) -> Option<&str> {
    let bytes = path.as_bytes();
    if bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && bytes.get(2) == Some(&b'/')
    {
        path.get(3..)
    } else {
        None
    }
}

fn is_valid_unc_tail(tail: &str) -> bool {
    let mut parts = tail.split('/').filter(|part| !part.is_empty());
    let Some(server) = parts.next() else {
        return false;
    };
    let Some(share) = parts.next() else {
        return false;
    };
    if matches!(server, "." | "..") || matches!(share, "." | "..") {
        return false;
    }
    let rest = parts.collect::<Vec<_>>().join("/");
    has_valid_executable_tail(&rest)
}

fn has_valid_executable_tail(tail: &str) -> bool {
    let Some(last_raw) = tail.split('/').rfind(|part| !part.is_empty()) else {
        return false;
    };
    if matches!(last_raw, "." | "..") {
        return false;
    }
    let mut stack = Vec::new();
    for part in tail.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return false;
                }
            }
            value => stack.push(value),
        }
    }
    !stack.is_empty()
}

/// 逻辑规则结构扫描状态机，用于在 `DOMAIN-REGEX` 内部正确跳过转义与字符类中的括号和逗号。
#[derive(Default)]
struct LogicParenScanner {
    depth: usize,
    regex_entry_depth: Option<usize>,
    escaped: bool,
    char_class_depth: usize,
    class_start: bool,
    after_caret: bool,
}

enum ScanStep {
    Continue,
    SplitComma,
    Invalid,
}

impl LogicParenScanner {
    fn step(&mut self, text: &str, idx: usize, ch: char) -> ScanStep {
        if self.regex_entry_depth.is_some() {
            return self.step_regex(ch);
        }
        match ch {
            '(' => {
                self.depth += 1;
                let after = text.get(idx + ch.len_utf8()..).unwrap_or_default();
                if starts_with_domain_regex_rule(after) {
                    self.regex_entry_depth = Some(self.depth);
                }
                ScanStep::Continue
            }
            ')' => {
                let Some(next_depth) = self.depth.checked_sub(1) else {
                    return ScanStep::Invalid;
                };
                self.depth = next_depth;
                ScanStep::Continue
            }
            ',' if self.depth == 0 => ScanStep::SplitComma,
            _ => ScanStep::Continue,
        }
    }

    fn step_regex(&mut self, ch: char) -> ScanStep {
        if self.escaped {
            self.escaped = false;
            self.class_start = false;
            self.after_caret = false;
            return ScanStep::Continue;
        }

        if self.char_class_depth > 0 {
            match ch {
                '\\' => {
                    self.escaped = true;
                    self.class_start = false;
                    self.after_caret = false;
                }
                '^' if self.class_start => {
                    self.class_start = false;
                    self.after_caret = true;
                }
                ']' => {
                    if self.class_start || self.after_caret {
                        self.class_start = false;
                        self.after_caret = false;
                    } else {
                        self.char_class_depth -= 1;
                        self.class_start = false;
                        self.after_caret = false;
                    }
                }
                '[' => {
                    self.char_class_depth += 1;
                    self.class_start = true;
                    self.after_caret = false;
                }
                _ => {
                    self.class_start = false;
                    self.after_caret = false;
                }
            }
            return ScanStep::Continue;
        }

        match ch {
            '\\' => {
                self.escaped = true;
            }
            '[' => {
                self.char_class_depth = 1;
                self.class_start = true;
                self.after_caret = false;
            }
            '(' => {
                self.depth += 1;
            }
            ')' => {
                let Some(next_depth) = self.depth.checked_sub(1) else {
                    return ScanStep::Invalid;
                };
                self.depth = next_depth;
                if let Some(entry_depth) = self.regex_entry_depth
                    && self.depth < entry_depth
                {
                    self.regex_entry_depth = None;
                }
            }
            _ => {}
        }
        ScanStep::Continue
    }

    fn is_balanced(&self) -> bool {
        self.depth == 0
            && self.char_class_depth == 0
            && !self.escaped
            && self.regex_entry_depth.is_none()
    }
}

fn starts_with_domain_regex_rule(after_open_paren: &str) -> bool {
    let trimmed = after_open_paren.trim_start();
    let Some(prefix) = trimmed.get(..12) else {
        return false;
    };
    prefix.eq_ignore_ascii_case("DOMAIN-REGEX")
        && trimmed
            .get(12..)
            .is_some_and(|rest| rest.trim_start().starts_with(','))
}

/// 查找逻辑规则参数体起始左括号对应的右括号字节索引（跳过 `DOMAIN-REGEX` 内的字符类与转义）。
pub fn find_matching_paren(text: &str) -> Option<usize> {
    let mut scanner = LogicParenScanner::default();
    for (idx, ch) in text.char_indices() {
        match scanner.step(text, idx, ch) {
            ScanStep::Invalid => return None,
            ScanStep::Continue | ScanStep::SplitComma => {
                if scanner.depth == 0 && ch == ')' && scanner.is_balanced() {
                    return Some(idx);
                }
            }
        }
    }
    None
}

/// 按顶层逗号拆分逻辑规则内部子规则列表（跳过嵌套括号与 `DOMAIN-REGEX` 内部逗号）。
pub fn split_top_level_sub_rules(inner: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut scanner = LogicParenScanner::default();
    let mut start = 0_usize;
    for (idx, ch) in inner.char_indices() {
        match scanner.step(inner, idx, ch) {
            ScanStep::Invalid => return None,
            ScanStep::SplitComma => {
                parts.push(inner[start..idx].trim());
                start = idx + 1;
            }
            ScanStep::Continue => {}
        }
    }
    if !scanner.is_balanced() {
        return None;
    }
    parts.push(inner[start..].trim());
    Some(parts)
}

#[cfg(test)]
#[path = "parser_test.rs"]
mod tests;
