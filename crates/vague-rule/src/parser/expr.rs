use std::fmt;

use ipnet::IpNet;
use regex::Regex;

use super::paren::{find_matching_paren, split_top_level_sub_rules};
use super::{ParsedExpr, RuleAction};
use crate::geosite::{GeoSiteAttrFilter, GeoSiteQuery};

const MAX_LOGIC_DEPTH: usize = 16;

pub(super) enum ExprReject {
    Unsupported,
    MissingProvider(String),
}

pub(super) fn parse_expr_only(
    line: &str,
    depth: usize,
    has_provider: Option<&dyn Fn(&str) -> bool>,
    allow_rule_set: bool,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Result<(ParsedExpr, String, Option<RuleAction>), ExprReject> {
    if depth >= MAX_LOGIC_DEPTH {
        on_warn(format_args!(
            "逻辑规则嵌套超过 {MAX_LOGIC_DEPTH} 层限制，已跳过：{line}"
        ));
        return Err(ExprReject::Unsupported);
    }
    let trimmed = line.trim();
    let Some((raw_type, rest)) = trimmed.split_once(',') else {
        on_warn(format_args!("子规则语法无效，已跳过：{line}"));
        return Err(ExprReject::Unsupported);
    };
    let rule_type = raw_type.trim().to_ascii_uppercase();
    match rule_type.as_str() {
        "MATCH" | "FINAL" => {
            on_warn(format_args!("子规则不允许使用 MATCH/FINAL，已跳过：{line}"));
            Err(ExprReject::Unsupported)
        }
        "AND" | "OR" | "NOT" => {
            parse_logic_rule(&rule_type, rest, depth, has_provider, false, on_warn)
        }
        _ => parse_basic_rule(&rule_type, rest, has_provider, allow_rule_set, false, on_warn),
    }
}

pub(super) fn parse_logic_rule(
    rule_type: &str,
    rest: &str,
    depth: usize,
    has_provider: Option<&dyn Fn(&str) -> bool>,
    has_action: bool,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Result<(ParsedExpr, String, Option<RuleAction>), ExprReject> {
    let rest = rest.trim();
    if !rest.starts_with('(') {
        on_warn(format_args!("逻辑规则缺少左括号，已跳过：{rule_type},{rest}"));
        return Err(ExprReject::Unsupported);
    }
    let Some(close_idx) = find_matching_paren(rest) else {
        on_warn(format_args!("逻辑规则括号未闭合，已跳过：{rule_type},{rest}"));
        return Err(ExprReject::Unsupported);
    };
    let inner = &rest[1..close_idx];
    let payload = rest[..=close_idx].to_owned();
    let trailing = rest[close_idx + 1..].trim();

    let action = if has_action {
        let Some(raw_action) = trailing.strip_prefix(',') else {
            on_warn(format_args!("逻辑规则缺少动作，已跳过：{rule_type},{rest}"));
            return Err(ExprReject::Unsupported);
        };
        let Some(action) = RuleAction::parse(raw_action) else {
            on_warn(format_args!("逻辑规则动作为空，已跳过：{rule_type},{rest}"));
            return Err(ExprReject::Unsupported);
        };
        Some(action)
    } else {
        if !trailing.is_empty() {
            on_warn(format_args!(
                "逻辑子规则包含多余尾部内容，已跳过：{rule_type},{rest}"
            ));
            return Err(ExprReject::Unsupported);
        }
        None
    };

    let Some(raw_subs) = split_top_level_sub_rules(inner) else {
        on_warn(format_args!(
            "逻辑规则子项括号不匹配，已跳过：{rule_type},{rest}"
        ));
        return Err(ExprReject::Unsupported);
    };

    let count_ok = if rule_type == "NOT" {
        raw_subs.len() == 1
    } else {
        !raw_subs.is_empty()
    };
    if !count_ok {
        on_warn(format_args!(
            "逻辑规则 {rule_type} 子规则数量不合法，已跳过：{rule_type},{rest}"
        ));
        return Err(ExprReject::Unsupported);
    }

    let allow_rule_set = has_provider.is_some();
    let mut children = Vec::with_capacity(raw_subs.len());
    for sub in raw_subs {
        if !sub.starts_with('(') || !sub.ends_with(')') {
            on_warn(format_args!("逻辑子规则必须由括号包裹，已跳过：{sub}"));
            return Err(ExprReject::Unsupported);
        }
        if find_matching_paren(sub) != Some(sub.len() - 1) {
            on_warn(format_args!("逻辑子规则括号不配对，已跳过：{sub}"));
            return Err(ExprReject::Unsupported);
        }
        let inner_sub = &sub[1..sub.len() - 1];
        let (child, _, _) =
            parse_expr_only(inner_sub, depth + 1, has_provider, allow_rule_set, on_warn)?;
        children.push(child);
    }

    let expr = match rule_type {
        "AND" => ParsedExpr::And(children),
        "OR" => ParsedExpr::Or(children),
        _ => ParsedExpr::Not(Box::new(
            children.into_iter().next().ok_or(ExprReject::Unsupported)?,
        )),
    };

    Ok((expr, payload, action))
}

pub(super) fn parse_basic_rule(
    rule_type: &str,
    rest: &str,
    has_provider: Option<&dyn Fn(&str) -> bool>,
    allow_rule_set: bool,
    has_action: bool,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Result<(ParsedExpr, String, Option<RuleAction>), ExprReject> {
    let supports_no_resolve = matches!(rule_type, "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "RULE-SET");

    let (target, action, no_resolve) = if has_action {
        let (target, action, no_resolve) =
            split_basic_top_level(rest, supports_no_resolve, on_warn)
                .ok_or(ExprReject::Unsupported)?;
        (target, Some(action), no_resolve)
    } else {
        let (target, no_resolve) = split_basic_sub_rule(rest, supports_no_resolve);
        (target, None, no_resolve)
    };

    let target = target.trim();
    if target.is_empty() {
        on_warn(format_args!("规则 {rule_type} 参数为空，已跳过"));
        return Err(ExprReject::Unsupported);
    }

    let expr = match rule_type {
        "DOMAIN" => ParsedExpr::Domain(target.to_owned()),
        "DOMAIN-SUFFIX" => ParsedExpr::DomainSuffix(target.to_owned()),
        "DOMAIN-KEYWORD" => ParsedExpr::DomainKeyword(target.to_owned()),
        "DOMAIN-REGEX" => {
            if let Err(error) = Regex::new(target) {
                on_warn(format_args!(
                    "DOMAIN-REGEX 正则编译失败（{target}），已跳过：{error}"
                ));
                return Err(ExprReject::Unsupported);
            }
            ParsedExpr::DomainRegex(target.to_owned())
        }
        "GEOSITE" => {
            let Some(query) = parse_geosite_query(target) else {
                on_warn(format_args!("GEOSITE 参数无效（{target}），已跳过"));
                return Err(ExprReject::Unsupported);
            };
            ParsedExpr::GeoSite(query)
        }
        "IP-CIDR" => {
            let Ok(net) = target.parse::<IpNet>() else {
                on_warn(format_args!("IP-CIDR 地址无效（{target}），已跳过"));
                return Err(ExprReject::Unsupported);
            };
            ParsedExpr::IpCidr { net, no_resolve }
        }
        "IP-CIDR6" => {
            let Ok(net) = target.parse::<IpNet>() else {
                on_warn(format_args!("IP-CIDR6 地址无效（{target}），已跳过"));
                return Err(ExprReject::Unsupported);
            };
            // 与 Clash 对齐：IP-CIDR6 仅作为 IP-CIDR 别名，同样接受 IPv4/IPv6 网段。
            ParsedExpr::IpCidr6 { net, no_resolve }
        }
        "GEOIP" => ParsedExpr::GeoIp {
            code: target.to_ascii_lowercase(),
            no_resolve,
        },
        "PROCESS-NAME" => ParsedExpr::ProcessName(target.to_owned()),
        "PROCESS-PATH" => {
            if target.ends_with('/') || target.ends_with('\\') {
                on_warn(format_args!("PROCESS-PATH 路径无效（{target}），已跳过"));
                return Err(ExprReject::Unsupported);
            }
            ParsedExpr::ProcessPath(target.to_owned())
        }
        "RULE-SET" => {
            if !allow_rule_set {
                on_warn(format_args!(
                    "classical 规则集禁止嵌套 RULE-SET（{target}），已跳过"
                ));
                return Err(ExprReject::Unsupported);
            }
            if let Some(exists) = has_provider
                && !exists(target)
            {
                on_warn(format_args!("规则引用了未保留或无效的规则集 {target}，已跳过"));
                return Err(ExprReject::MissingProvider(target.to_owned()));
            }
            ParsedExpr::RuleSet {
                name: target.to_owned(),
                no_resolve,
            }
        }
        other => {
            on_warn(format_args!("不支持的规则类型 {other}，已跳过：{rest}"));
            return Err(ExprReject::Unsupported);
        }
    };

    Ok((expr, target.to_owned(), action))
}

fn split_basic_top_level<'a>(
    rest: &'a str,
    supports_no_resolve: bool,
    on_warn: &mut dyn FnMut(fmt::Arguments<'_>),
) -> Option<(&'a str, RuleAction, bool)> {
    let Some((before_last, last)) = rest.rsplit_once(',') else {
        on_warn(format_args!("规则缺少动作段，已跳过：{rest}"));
        return None;
    };

    if supports_no_resolve && last.trim().eq_ignore_ascii_case("no-resolve") {
        let Some((target, raw_action)) = before_last.rsplit_once(',') else {
            on_warn(format_args!("规则缺少动作段，已跳过：{rest}"));
            return None;
        };
        let Some(action) = RuleAction::parse(raw_action) else {
            on_warn(format_args!("规则动作为空，已跳过：{rest}"));
            return None;
        };
        return Some((target, action, true));
    }

    let Some(action) = RuleAction::parse(last) else {
        on_warn(format_args!("规则动作为空，已跳过：{rest}"));
        return None;
    };

    if supports_no_resolve
        && let Some((target, maybe_opt)) = before_last.rsplit_once(',')
        && maybe_opt.trim().eq_ignore_ascii_case("no-resolve")
    {
        return Some((target, action, true));
    }

    Some((before_last, action, false))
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

    Some(GeoSiteQuery {
        code: code.to_ascii_lowercase(),
        attrs,
    })
}
