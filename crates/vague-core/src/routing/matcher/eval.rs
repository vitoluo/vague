use std::{future::Future, pin::Pin};

use unicase::UniCase;

use super::super::process_exclusion::normalize_path;
use super::EvalContext;
use super::compile::{CompiledExpr, EvalOutcome};
use super::domain_trie::normalize_domain_str;

/// 异步求值规则表达式，支持逻辑规则短路与按需真实 DNS 解析（仅明确命中返回 `true`）。
pub fn eval_expr<'a, 'b>(
    expr: &'a CompiledExpr,
    ctx: &'a mut EvalContext<'b>,
) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
    Box::pin(async move {
        eval_expr_outcome_with_options(expr, ctx, false)
            .await
            .is_matched()
    })
}

/// 异步求值规则表达式，返回包含进程信息不可用状态的三值结果。
pub fn eval_expr_outcome<'a, 'b>(
    expr: &'a CompiledExpr,
    ctx: &'a mut EvalContext<'b>,
) -> Pin<Box<dyn Future<Output = EvalOutcome> + Send + 'a>> {
    eval_expr_outcome_with_options(expr, ctx, false)
}

/// 异步求值规则表达式，支持由外层规则覆盖 `no-resolve` 行为并传播进程信息不可用状态。
pub(crate) fn eval_expr_outcome_with_options<'a, 'b>(
    expr: &'a CompiledExpr,
    ctx: &'a mut EvalContext<'b>,
    force_no_resolve: bool,
) -> Pin<Box<dyn Future<Output = EvalOutcome> + Send + 'a>> {
    Box::pin(async move {
        match expr {
            CompiledExpr::MatchAll => EvalOutcome::Matched,
            CompiledExpr::Domain(trie) | CompiledExpr::DomainSuffix(trie) => {
                if ctx.input.domain.is_some_and(|domain| trie.matches(domain)) {
                    EvalOutcome::Matched
                } else {
                    EvalOutcome::NoMatch
                }
            }
            CompiledExpr::DomainKeyword(keyword) => {
                if ctx.input.domain.is_some_and(|domain| {
                    normalize_domain_str(domain)
                        .to_ascii_lowercase()
                        .contains(keyword)
                }) {
                    EvalOutcome::Matched
                } else {
                    EvalOutcome::NoMatch
                }
            }
            CompiledExpr::DomainRegex(regex) => {
                if ctx.input.domain.is_some_and(|domain| {
                    regex.is_match(&normalize_domain_str(domain).to_ascii_lowercase())
                }) {
                    EvalOutcome::Matched
                } else {
                    EvalOutcome::NoMatch
                }
            }
            CompiledExpr::GeoSite { matcher, .. } => {
                if ctx
                    .input
                    .domain
                    .is_some_and(|domain| matcher.matches(domain))
                {
                    EvalOutcome::Matched
                } else {
                    EvalOutcome::NoMatch
                }
            }
            CompiledExpr::IpCidr { net, no_resolve } => {
                if ctx.input.dst_ip.is_none() && (*no_resolve || force_no_resolve) {
                    return EvalOutcome::NoMatch;
                }
                // 与 Clash 对齐：IP-CIDR/IP-CIDR6 等价，统一交由解析器按当前 IPv6 能力与优先级解析。
                let ips = ctx.resolve_ips_for_ip_rule(None).await;
                if ips.iter().any(|ip| net.contains(ip)) {
                    EvalOutcome::Matched
                } else {
                    EvalOutcome::NoMatch
                }
            }
            CompiledExpr::GeoIp {
                matcher,
                no_resolve,
                ..
            } => {
                if ctx.input.dst_ip.is_none() && (*no_resolve || force_no_resolve) {
                    return EvalOutcome::NoMatch;
                }
                let ips = ctx.resolve_ips_for_ip_rule(None).await;
                if ips.iter().any(|ip| matcher.matches(*ip)) {
                    EvalOutcome::Matched
                } else {
                    EvalOutcome::NoMatch
                }
            }
            CompiledExpr::ProcessName(expected) => {
                match ctx.input.process_name.filter(|s| !s.is_empty()) {
                    Some(actual) if UniCase::new(actual) == *expected => EvalOutcome::Matched,
                    Some(_) => EvalOutcome::NoMatch,
                    None => EvalOutcome::Unavailable,
                }
            }
            CompiledExpr::ProcessPath(expected) => {
                match ctx.input.process_path.filter(|s| !s.is_empty()) {
                    Some(actual) if UniCase::new(normalize_path(actual)) == *expected => {
                        EvalOutcome::Matched
                    }
                    Some(_) => EvalOutcome::NoMatch,
                    None => EvalOutcome::Unavailable,
                }
            }
            CompiledExpr::RuleSet {
                ruleset,
                no_resolve,
                ..
            } => ruleset.matches(ctx, *no_resolve || force_no_resolve).await,
            CompiledExpr::And(children) => {
                let mut has_unavailable = false;
                for child in children {
                    match eval_expr_outcome_with_options(child, ctx, force_no_resolve).await {
                        EvalOutcome::Matched => {}
                        EvalOutcome::NoMatch => return EvalOutcome::NoMatch,
                        EvalOutcome::Unavailable => has_unavailable = true,
                    }
                }
                if has_unavailable {
                    EvalOutcome::Unavailable
                } else {
                    EvalOutcome::Matched
                }
            }
            CompiledExpr::Or(children) => {
                let mut has_unavailable = false;
                for child in children {
                    match eval_expr_outcome_with_options(child, ctx, force_no_resolve).await {
                        EvalOutcome::Matched => return EvalOutcome::Matched,
                        EvalOutcome::NoMatch => {}
                        EvalOutcome::Unavailable => has_unavailable = true,
                    }
                }
                if has_unavailable {
                    EvalOutcome::Unavailable
                } else {
                    EvalOutcome::NoMatch
                }
            }
            CompiledExpr::Not(child) => {
                match eval_expr_outcome_with_options(child, ctx, force_no_resolve).await {
                    EvalOutcome::Matched => EvalOutcome::NoMatch,
                    EvalOutcome::NoMatch => EvalOutcome::Matched,
                    EvalOutcome::Unavailable => EvalOutcome::Unavailable,
                }
            }
        }
    })
}
