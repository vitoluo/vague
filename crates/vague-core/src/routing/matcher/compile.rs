use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use ipnet::IpNet;
use regex::Regex;
use unicase::UniCase;

use super::super::{
    geodata::{GeoDataStore, GeoSiteQuery},
    parser::{ParsedExpr, ParsedRule, RuleAction},
    process_exclusion::normalize_path,
    ruleset::CompiledRuleSet,
};
use super::domain_trie::DomainTrie;
use super::geodata_match::{GeoIpMatcher, GeoSiteMatcher};

/// 规则条件求值结果，区分命中、未命中与所需进程信息不可用。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvalOutcome {
    Matched,
    NoMatch,
    Unavailable,
}

impl EvalOutcome {
    /// 仅明确命中时返回 `true`。
    pub fn is_matched(self) -> bool {
        self == Self::Matched
    }
}

/// 编译后的可执行规则条件节点。
#[derive(Clone)]
pub enum CompiledExpr {
    Domain(DomainTrie),
    DomainSuffix(DomainTrie),
    DomainKeyword(String),
    DomainRegex(Regex),
    GeoSite {
        query: GeoSiteQuery,
        matcher: Arc<GeoSiteMatcher>,
    },
    IpCidr {
        net: IpNet,
        no_resolve: bool,
    },
    GeoIp {
        code: String,
        matcher: Arc<GeoIpMatcher>,
        no_resolve: bool,
    },
    ProcessName(UniCase<String>),
    ProcessPath(UniCase<String>),
    RuleSet {
        name: String,
        ruleset: Arc<CompiledRuleSet>,
        no_resolve: bool,
    },
    And(Vec<CompiledExpr>),
    Or(Vec<CompiledExpr>),
    Not(Box<CompiledExpr>),
    MatchAll,
}

/// 编译后的顶层路由规则。
#[derive(Clone)]
pub struct CompiledRule {
    pub rule_type: String,
    pub payload: String,
    pub action: RuleAction,
    pub expr: CompiledExpr,
    pub snapshot_size: i64,
}

/// 将 `ParsedExpr` 编译为可高效求值的 `CompiledExpr`。
pub fn compile_expr(
    expr: &ParsedExpr,
    geodata: &GeoDataStore,
    rulesets: &HashMap<String, Arc<CompiledRuleSet>>,
) -> Option<CompiledExpr> {
    compile_expr_opt(expr, Some(geodata), rulesets)
}

pub(crate) fn compile_expr_opt(
    expr: &ParsedExpr,
    geodata: Option<&GeoDataStore>,
    rulesets: &HashMap<String, Arc<CompiledRuleSet>>,
) -> Option<CompiledExpr> {
    match expr {
        ParsedExpr::Domain(value) => {
            let mut trie = DomainTrie::new();
            trie.insert_exact(value);
            Some(CompiledExpr::Domain(trie))
        }
        ParsedExpr::DomainSuffix(value) => {
            let mut trie = DomainTrie::new();
            trie.insert_suffix(value);
            Some(CompiledExpr::DomainSuffix(trie))
        }
        ParsedExpr::DomainKeyword(value) => Some(CompiledExpr::DomainKeyword(
            value.trim().to_ascii_lowercase(),
        )),
        ParsedExpr::DomainRegex(pattern) => match Regex::new(pattern) {
            Ok(regex) => Some(CompiledExpr::DomainRegex(regex)),
            Err(error) => {
                crate::log::warning(format_args!(
                    "编译 DOMAIN-REGEX 失败（{pattern}），已跳过：{error}"
                ));
                None
            }
        },
        ParsedExpr::GeoSite(query) => Some(CompiledExpr::GeoSite {
            query: query.clone(),
            matcher: geodata.map_or_else(
                || Arc::new(GeoSiteMatcher::empty()),
                |store| store.get_geosite(query),
            ),
        }),
        ParsedExpr::IpCidr { net, no_resolve } | ParsedExpr::IpCidr6 { net, no_resolve } => {
            Some(CompiledExpr::IpCidr {
                net: *net,
                no_resolve: *no_resolve,
            })
        }
        ParsedExpr::GeoIp { code, no_resolve } => Some(CompiledExpr::GeoIp {
            code: code.clone(),
            matcher: geodata.map_or_else(
                || Arc::new(GeoIpMatcher::empty()),
                |store| store.get_geoip(code),
            ),
            no_resolve: *no_resolve,
        }),
        ParsedExpr::ProcessName(name) => {
            Some(CompiledExpr::ProcessName(UniCase::new(name.clone())))
        }
        ParsedExpr::ProcessPath(path) => Some(CompiledExpr::ProcessPath(UniCase::new(
            normalize_path(path),
        ))),
        ParsedExpr::RuleSet { name, no_resolve } => {
            let ruleset = rulesets
                .get(name)
                .map_or_else(|| Arc::new(CompiledRuleSet::empty()), Arc::clone);
            Some(CompiledExpr::RuleSet {
                name: name.clone(),
                ruleset,
                no_resolve: *no_resolve,
            })
        }
        ParsedExpr::And(children) => {
            let mut compiled = Vec::with_capacity(children.len());
            for child in children {
                compiled.push(compile_expr_opt(child, geodata, rulesets)?);
            }
            Some(CompiledExpr::And(compiled))
        }
        ParsedExpr::Or(children) => {
            let mut compiled = Vec::with_capacity(children.len());
            for child in children {
                compiled.push(compile_expr_opt(child, geodata, rulesets)?);
            }
            Some(CompiledExpr::Or(compiled))
        }
        ParsedExpr::Not(child) => {
            let compiled = compile_expr_opt(child, geodata, rulesets)?;
            Some(CompiledExpr::Not(Box::new(compiled)))
        }
        ParsedExpr::MatchAll => Some(CompiledExpr::MatchAll),
    }
}

/// 计算单条顶层规则用于规则列表快照展示的 `size`。
pub fn compute_rule_snapshot_size(expr: &CompiledExpr) -> i64 {
    match expr {
        CompiledExpr::RuleSet { ruleset, .. } => ruleset.len() as i64,
        CompiledExpr::GeoSite { matcher, .. } => matcher.len() as i64,
        CompiledExpr::GeoIp { matcher, .. } => matcher.len() as i64,
        _ => -1,
    }
}

/// 从编译规则中编译顶层规则并计算快照条目数。
pub fn compile_rule(
    rule: &ParsedRule,
    geodata: &GeoDataStore,
    rulesets: &HashMap<String, Arc<CompiledRuleSet>>,
) -> Option<CompiledRule> {
    let expr = compile_expr(&rule.expr, geodata, rulesets)?;
    let snapshot_size = compute_rule_snapshot_size(&expr);
    Some(CompiledRule {
        rule_type: rule.rule_type.clone(),
        payload: rule.payload.clone(),
        action: rule.action.clone(),
        expr,
        snapshot_size,
    })
}

/// 按地理数据库变更与已更新规则集增量重绑表达式，未受影响时返回 `None`。
pub(crate) fn rebind_geodata_in_expr(
    expr: &CompiledExpr,
    geodata: Option<&GeoDataStore>,
    geosite_changed: bool,
    geoip_changed: bool,
    updated_rulesets: &HashMap<String, Arc<CompiledRuleSet>>,
) -> Option<CompiledExpr> {
    match expr {
        CompiledExpr::GeoSite { query, .. } if geosite_changed => {
            geodata.map(|store| CompiledExpr::GeoSite {
                query: query.clone(),
                matcher: store.get_geosite(query),
            })
        }
        CompiledExpr::GeoIp {
            code, no_resolve, ..
        } if geoip_changed => geodata.map(|store| CompiledExpr::GeoIp {
            code: code.clone(),
            matcher: store.get_geoip(code),
            no_resolve: *no_resolve,
        }),
        CompiledExpr::RuleSet {
            name, no_resolve, ..
        } => updated_rulesets
            .get(name)
            .map(|new_ruleset| CompiledExpr::RuleSet {
                name: name.clone(),
                ruleset: Arc::clone(new_ruleset),
                no_resolve: *no_resolve,
            }),
        CompiledExpr::And(children) => rebind_geodata_children(
            children,
            geodata,
            geosite_changed,
            geoip_changed,
            updated_rulesets,
        )
        .map(CompiledExpr::And),
        CompiledExpr::Or(children) => rebind_geodata_children(
            children,
            geodata,
            geosite_changed,
            geoip_changed,
            updated_rulesets,
        )
        .map(CompiledExpr::Or),
        CompiledExpr::Not(child) => rebind_geodata_in_expr(
            child,
            geodata,
            geosite_changed,
            geoip_changed,
            updated_rulesets,
        )
        .map(|updated| CompiledExpr::Not(Box::new(updated))),
        _ => None,
    }
}

fn rebind_geodata_children(
    children: &[CompiledExpr],
    geodata: Option<&GeoDataStore>,
    geosite_changed: bool,
    geoip_changed: bool,
    updated_rulesets: &HashMap<String, Arc<CompiledRuleSet>>,
) -> Option<Vec<CompiledExpr>> {
    let mut updated: Option<Vec<CompiledExpr>> = None;
    for (idx, child) in children.iter().enumerate() {
        if let Some(rebound) = rebind_geodata_in_expr(
            child,
            geodata,
            geosite_changed,
            geoip_changed,
            updated_rulesets,
        ) {
            let vec = updated.get_or_insert_with(|| children.get(..idx).unwrap_or(children).to_vec());
            vec.push(rebound);
        } else if let Some(vec) = updated.as_mut() {
            vec.push(child.clone());
        }
    }
    updated
}

/// 从规则表达式提取引用的 `GEOSITE` 查询、`GEOIP` 分组代码与 `RULE-SET` 名称。
pub fn collect_expr_refs(
    expr: &ParsedExpr,
    geosites: &mut Vec<GeoSiteQuery>,
    geoips: &mut Vec<String>,
    rulesets: &mut HashSet<String>,
) {
    match expr {
        ParsedExpr::GeoSite(query) => geosites.push(query.clone()),
        ParsedExpr::GeoIp { code, .. } => geoips.push(code.clone()),
        ParsedExpr::RuleSet { name, .. } => {
            rulesets.insert(name.clone());
        }
        ParsedExpr::And(children) | ParsedExpr::Or(children) => {
            for child in children {
                collect_expr_refs(child, geosites, geoips, rulesets);
            }
        }
        ParsedExpr::Not(child) => {
            collect_expr_refs(child, geosites, geoips, rulesets);
        }
        _ => {}
    }
}
