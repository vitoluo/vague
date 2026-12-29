use std::{
    collections::{HashMap, HashSet},
    future::Future,
    path::Path,
    pin::Pin,
};

use anyhow::Result;

pub use vague_rule::ruleset::{
    ParsedRuleSet, normalize_lexical_path, resolve_provider_path, strip_utf8_bom,
};

use super::{
    geodata::{GeoDataStore, GeoSiteQuery},
    matcher::{
        CompiledExpr, DomainTrie, EvalContext, EvalOutcome, IpRangeSet, IpRangeSetBuilder,
        collect_expr_refs, compile_expr_opt, eval_expr_outcome_with_options,
    },
    parser::{ParsedRuleProvider, RuleSetBehavior, RuleSetFormat},
};

/// 解析规则集原始字节流（支持 `yaml` / `text` 与 `domain` / `ipcidr` / `classical`）并记录 warning。
pub fn parse_ruleset_bytes(
    bytes: &[u8],
    behavior: RuleSetBehavior,
    format: RuleSetFormat,
) -> Result<ParsedRuleSet> {
    vague_rule::ruleset::parse_ruleset_bytes_with_warnings(
        bytes,
        behavior,
        format,
        &mut crate::log::warning,
    )
}

/// 收集 classical 规则集内引用的 `GEOSITE` 与 `GEOIP`。
pub fn collect_ruleset_refs(
    parsed: &ParsedRuleSet,
    geosites: &mut Vec<GeoSiteQuery>,
    geoips: &mut Vec<String>,
) {
    if let ParsedRuleSet::Classical(exprs) = parsed {
        let mut ignored_rulesets = HashSet::new();
        for expr in exprs {
            collect_expr_refs(expr, geosites, geoips, &mut ignored_rulesets);
        }
    }
}

/// 编译规则集，供路由匹配快速执行。
pub fn compile_ruleset(parsed: &ParsedRuleSet, geodata: Option<&GeoDataStore>) -> CompiledRuleSet {
    match parsed {
        ParsedRuleSet::Domain(patterns) => {
            let mut trie = DomainTrie::new();
            for pattern in patterns {
                trie.insert_pattern(pattern);
            }
            CompiledRuleSet::Domain(trie)
        }
        ParsedRuleSet::IpCidr(nets) => {
            let mut builder = IpRangeSetBuilder::new();
            for net in nets {
                builder.insert_net(*net);
            }
            CompiledRuleSet::IpCidr(builder.finish())
        }
        ParsedRuleSet::Classical(exprs) => {
            let empty_rulesets = HashMap::new();
            let compiled = exprs
                .iter()
                .filter_map(|expr| compile_expr_opt(expr, geodata, &empty_rulesets))
                .collect();
            CompiledRuleSet::Classical(compiled)
        }
    }
}

/// 编译后的可执行规则集。
#[derive(Clone)]
pub enum CompiledRuleSet {
    Domain(DomainTrie),
    IpCidr(IpRangeSet),
    Classical(Vec<CompiledExpr>),
}

impl CompiledRuleSet {
    /// 创建空规则集。
    pub fn empty() -> Self {
        Self::Domain(DomainTrie::new())
    }

    /// 返回规则集有效条目数量。
    pub fn len(&self) -> usize {
        match self {
            Self::Domain(trie) => trie.len(),
            Self::IpCidr(ranges) => ranges.len(),
            Self::Classical(rules) => rules.len(),
        }
    }

    /// 判断规则集是否为空。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 异步匹配规则集，支持由外层 `RULE-SET` 的 `no-resolve` 覆盖内部 IP 规则并传播不可用状态。
    pub fn matches<'a, 'b>(
        &'a self,
        ctx: &'a mut EvalContext<'b>,
        force_no_resolve: bool,
    ) -> Pin<Box<dyn Future<Output = EvalOutcome> + Send + 'a>> {
        Box::pin(async move {
            match self {
                Self::Domain(trie) => {
                    if ctx.input.domain.is_some_and(|domain| trie.matches(domain)) {
                        EvalOutcome::Matched
                    } else {
                        EvalOutcome::NoMatch
                    }
                }
                Self::IpCidr(ranges) => {
                    if ctx.input.dst_ip.is_none() && force_no_resolve {
                        return EvalOutcome::NoMatch;
                    }
                    // 与 IP-CIDR/IP-CIDR6 对齐：不按规则集内网段地址族限制解析。
                    let ips = ctx.resolve_ips_for_ip_rule(None).await;
                    if ips.iter().any(|ip| ranges.contains(*ip)) {
                        EvalOutcome::Matched
                    } else {
                        EvalOutcome::NoMatch
                    }
                }
                Self::Classical(rules) => {
                    let mut has_unavailable = false;
                    for rule in rules {
                        match eval_expr_outcome_with_options(rule, ctx, force_no_resolve).await {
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
            }
        })
    }
}

/// 从本地缓存文件读取并解析规则集，缺失或失败时返回带上下文的错误（不发起网络请求或写入）。
pub(crate) fn read_local_ruleset(
    ruleset_dir: &Path,
    config: &ParsedRuleProvider,
) -> Result<ParsedRuleSet> {
    vague_rule::ruleset::read_local_ruleset_with_warnings(
        ruleset_dir,
        config,
        &mut crate::log::warning,
    )
}

/// 优先从本地缓存文件读取并解析规则集，不发起任何网络请求或写盘。
pub fn load_local_ruleset(
    ruleset_dir: &Path,
    config: &ParsedRuleProvider,
) -> Option<ParsedRuleSet> {
    vague_rule::ruleset::load_local_ruleset_with_warnings(
        ruleset_dir,
        config,
        &mut crate::log::warning,
    )
}

#[cfg(test)]
#[path = "ruleset_test.rs"]
mod tests;
