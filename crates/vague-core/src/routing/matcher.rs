use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
};

use ipnet::IpNet;
use regex::{Regex, RegexSet};
use unicase::UniCase;

use super::{
    geodata::{GeoDataStore, GeoSiteDomainKind, GeoSiteQuery, RawGeoSiteDomain},
    parser::{ParsedExpr, ParsedRule, RuleAction},
    process_exclusion::normalize_path,
    resolver::{DomainResolver, IpFamily},
    ruleset::CompiledRuleSet,
};

/// 路由求值请求的最小只读视图。
#[derive(Clone, Debug)]
pub struct MatchInput<'a> {
    pub domain: Option<&'a str>,
    pub dst_ip: Option<IpAddr>,
    pub ip_family_hint: Option<IpFamily>,
    pub process_name: Option<&'a str>,
    pub process_path: Option<&'a str>,
}

/// 单次路由求值上下文，缓存本轮已解析域名结果并收集最终 `resolved_ips`。
pub struct EvalContext<'a> {
    pub(crate) input: &'a MatchInput<'a>,
    resolver: Option<&'a dyn DomainResolver>,
    dns_cache: HashMap<Option<IpFamily>, Vec<IpAddr>>,
    resolved_ips: Vec<IpAddr>,
}

impl<'a> EvalContext<'a> {
    /// 创建单次路由求值上下文。
    pub fn new(input: &'a MatchInput<'a>, resolver: Option<&'a dyn DomainResolver>) -> Self {
        Self {
            input,
            resolver,
            dns_cache: HashMap::new(),
            resolved_ips: Vec::new(),
        }
    }

    /// 消费上下文并返回本轮触发真实 DNS 解析得到的 IP 列表。
    pub fn into_resolved_ips(self) -> Vec<IpAddr> {
        self.resolved_ips
    }

    /// 克隆当前上下文已记录的真实 DNS 解析结果。
    pub(crate) fn resolved_ips(&self) -> Vec<IpAddr> {
        self.resolved_ips.clone()
    }

    /// 获取用于 IP 匹配的真实地址列表（优先使用请求已知目标 IP，否则按需解析域名）。
    pub async fn resolve_ips_for_ip_rule(
        &mut self,
        required_family: Option<IpFamily>,
    ) -> &[IpAddr] {
        if let Some(ip) = self.input.dst_ip.as_ref() {
            let matches_family = !matches!(
                (required_family, ip),
                (Some(IpFamily::V4), IpAddr::V6(_)) | (Some(IpFamily::V6), IpAddr::V4(_))
            );
            return if matches_family {
                std::slice::from_ref(ip)
            } else {
                &[]
            };
        }

        let Some(domain) = self.input.domain else {
            return &[];
        };

        let effective_hint = match (required_family, self.input.ip_family_hint) {
            (Some(IpFamily::V4), Some(IpFamily::V6)) | (Some(IpFamily::V6), Some(IpFamily::V4)) => {
                return &[];
            }
            (Some(req), _) => Some(req),
            (None, hint) => hint,
        };

        if !self.dns_cache.contains_key(&effective_hint) {
            if effective_hint.is_some()
                && let Some(dual) = self.dns_cache.get(&None)
            {
                let filtered = filter_ips_by_family(dual, effective_hint);
                self.dns_cache.insert(effective_hint, filtered);
            } else if let Some(resolver) = self.resolver {
                match resolver.resolve(domain, effective_hint).await {
                    Ok(ips) => {
                        for ip in &ips {
                            if !self.resolved_ips.contains(ip) {
                                self.resolved_ips.push(*ip);
                            }
                        }
                        self.dns_cache.insert(effective_hint, ips);
                    }
                    Err(error) => {
                        crate::log::debug(format_args!(
                            "路由规则域名解析失败 flow_id={} domain={domain}：{error}",
                            crate::flow_log::flow_id_label(None),
                        ));
                        self.dns_cache.insert(effective_hint, Vec::new());
                    }
                }
            } else {
                self.dns_cache.insert(effective_hint, Vec::new());
            }
        }

        self.dns_cache
            .get(&effective_hint)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

fn filter_ips_by_family(ips: &[IpAddr], family: Option<IpFamily>) -> Vec<IpAddr> {
    ips.iter()
        .copied()
        .filter(|ip| {
            matches!(
                (family, ip),
                (Some(IpFamily::V4), IpAddr::V4(_))
                    | (Some(IpFamily::V6), IpAddr::V6(_))
                    | (None, _)
            )
        })
        .collect()
}

#[derive(Clone, Debug, Default)]
struct DomainTrieNode {
    exact: bool,
    subtree: bool,
    strict_children: bool,
    wildcard_child: Option<Box<DomainTrieNode>>,
    children: HashMap<String, DomainTrieNode>,
}

/// 反转标签域名字典树，支持精确、后缀、`+.`、`.`、`*.` 与中段单级通配符匹配。
#[derive(Clone, Debug, Default)]
pub struct DomainTrie {
    root: DomainTrieNode,
    entry_count: usize,
}

impl DomainTrie {
    /// 创建空域名字典树。
    pub fn new() -> Self {
        Self::default()
    }

    /// 返回字典树已插入的有效规则条目数。
    pub fn len(&self) -> usize {
        self.entry_count
    }

    /// 返回字典树是否为空。
    pub fn is_empty(&self) -> bool {
        self.entry_count == 0
    }

    /// 插入精确匹配域名（`DOMAIN`）。
    pub fn insert_exact(&mut self, domain: &str) {
        let Some(labels) = split_reversed_labels(domain) else {
            return;
        };
        let mut node = &mut self.root;
        for label in labels {
            node = node.children.entry(label).or_default();
        }
        node.exact = true;
        self.entry_count += 1;
    }

    /// 插入后缀匹配域名（`DOMAIN-SUFFIX`，匹配自身及所有子域）。
    pub fn insert_suffix(&mut self, domain: &str) {
        let trimmed = normalize_domain_str(domain);
        if trimmed.is_empty() {
            return;
        }
        let Some(labels) = split_reversed_labels(trimmed) else {
            return;
        };
        let mut node = &mut self.root;
        for label in labels {
            node = node.children.entry(label).or_default();
        }
        node.exact = true;
        node.subtree = true;
        self.entry_count += 1;
    }

    /// 插入 Clash `domain` 规则集模式串（支持精确、`+.domain`、`.domain`、`*.domain` 与中段 `*`）。
    pub fn insert_pattern(&mut self, pattern: &str) {
        let norm = normalize_domain_str(pattern);
        if norm.is_empty() {
            return;
        }
        if norm == "+" || norm == "+." || norm == "." {
            self.root.subtree = true;
            self.entry_count += 1;
            return;
        }
        if let Some(rest) = norm.strip_prefix("+.") {
            self.insert_suffix(rest);
            return;
        }
        if let Some(rest) = norm.strip_prefix('.') {
            let Some(labels) = split_reversed_labels(rest) else {
                return;
            };
            let mut node = &mut self.root;
            for label in labels {
                node = node.children.entry(label).or_default();
            }
            node.strict_children = true;
            self.entry_count += 1;
            return;
        }

        let Some(labels) = split_reversed_labels(norm) else {
            return;
        };
        let mut node = &mut self.root;
        for label in labels {
            if label == "*" {
                node = node
                    .wildcard_child
                    .get_or_insert_with(|| Box::new(DomainTrieNode::default()));
            } else {
                node = node.children.entry(label).or_default();
            }
        }
        node.exact = true;
        self.entry_count += 1;
    }

    /// 判断目标域名是否命中。
    pub fn matches(&self, domain: &str) -> bool {
        let Some(labels) = split_reversed_labels(domain) else {
            return false;
        };
        matches_trie_node(&self.root, &labels)
    }
}

fn matches_trie_node(node: &DomainTrieNode, rev_labels: &[String]) -> bool {
    if node.subtree {
        return true;
    }
    if rev_labels.is_empty() {
        return node.exact;
    }
    if node.strict_children {
        return true;
    }
    if let Some(child) = node.children.get(&rev_labels[0])
        && matches_trie_node(child, &rev_labels[1..])
    {
        return true;
    }
    if let Some(wildcard) = &node.wildcard_child
        && matches_trie_node(wildcard, &rev_labels[1..])
    {
        return true;
    }
    false
}

fn normalize_domain_str(domain: &str) -> &str {
    domain.trim().trim_end_matches('.')
}

fn split_reversed_labels(domain: &str) -> Option<Vec<String>> {
    let norm = normalize_domain_str(domain);
    if norm.is_empty() {
        return None;
    }
    let mut labels: Vec<String> = norm
        .split('.')
        .filter(|part| !part.is_empty())
        .map(|part| part.to_ascii_lowercase())
        .collect();
    if labels.is_empty() {
        return None;
    }
    labels.reverse();
    Some(labels)
}

/// 排序合并后的非重叠 IPv4/IPv6 闭区间集合，支持 `O(log N)` 二分查找。
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IpRangeSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    entry_count: usize,
}

impl IpRangeSet {
    /// 判断给定 IP 是否落入任意区间。
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(addr) => {
                let target = u32::from(addr);
                let idx = self.v4.partition_point(|&(start, _)| start <= target);
                idx > 0 && self.v4[idx - 1].1 >= target
            }
            IpAddr::V6(addr) => {
                let target = u128::from(addr);
                let idx = self.v6.partition_point(|&(start, _)| start <= target);
                idx > 0 && self.v6[idx - 1].1 >= target
            }
        }
    }

    /// 返回当前集合是否同时包含 IPv4 与/或 IPv6 区间时的单族提示。
    pub fn family_hint(&self) -> Option<IpFamily> {
        match (!self.v4.is_empty(), !self.v6.is_empty()) {
            (true, false) => Some(IpFamily::V4),
            (false, true) => Some(IpFamily::V6),
            _ => None,
        }
    }

    /// 返回构建时纳入的原始 CIDR 条目数。
    pub fn len(&self) -> usize {
        self.entry_count
    }

    /// 返回集合是否为空。
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
}

/// `IpRangeSet` 增量构建器，负责区间归并与去重。
#[derive(Default)]
pub struct IpRangeSetBuilder {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    entry_count: usize,
}

impl IpRangeSetBuilder {
    /// 创建空构建器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 插入一条 `IpNet` 网段。
    pub fn insert_net(&mut self, net: IpNet) {
        match net {
            IpNet::V4(v4) => {
                self.v4
                    .push((u32::from(v4.network()), u32::from(v4.broadcast())));
            }
            IpNet::V6(v6) => {
                self.v6
                    .push((u128::from(v6.network()), u128::from(v6.broadcast())));
            }
        }
        self.entry_count += 1;
    }

    /// 完成排序与区间合并，返回不可变 `IpRangeSet`。
    pub fn finish(mut self) -> IpRangeSet {
        merge_u32_ranges(&mut self.v4);
        merge_u128_ranges(&mut self.v6);
        IpRangeSet {
            v4: self.v4,
            v6: self.v6,
            entry_count: self.entry_count,
        }
    }
}

fn merge_u32_ranges(ranges: &mut Vec<(u32, u32)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable_by_key(|&(start, end)| (start, end));
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges.drain(..) {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((start, end));
    }
    *ranges = merged;
}

fn merge_u128_ranges(ranges: &mut Vec<(u128, u128)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable_by_key(|&(start, end)| (start, end));
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges.drain(..) {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(end);
            continue;
        }
        merged.push((start, end));
    }
    *ranges = merged;
}

/// 编译后的 Geosite 匹配器，结合字典树、子串表与 `RegexSet`。
#[derive(Debug)]
pub struct GeoSiteMatcher {
    trie: DomainTrie,
    plains: Vec<String>,
    regexes: Option<RegexSet>,
    entry_count: usize,
}

impl GeoSiteMatcher {
    /// 创建空 Geosite 匹配器。
    pub fn empty() -> Self {
        Self {
            trie: DomainTrie::new(),
            plains: Vec::new(),
            regexes: None,
            entry_count: 0,
        }
    }

    /// 从原始 Geosite 域名列表编译匹配器。
    pub(crate) fn from_domains(domains: &[&RawGeoSiteDomain]) -> Self {
        let mut trie = DomainTrie::new();
        let mut plains = Vec::new();
        let mut regex_patterns = Vec::new();
        let mut entry_count = 0_usize;

        for domain in domains {
            match domain.kind {
                GeoSiteDomainKind::Full => {
                    trie.insert_exact(&domain.value);
                    entry_count += 1;
                }
                GeoSiteDomainKind::Domain => {
                    trie.insert_suffix(&domain.value);
                    entry_count += 1;
                }
                GeoSiteDomainKind::Plain => {
                    let lower = domain.value.trim().to_ascii_lowercase();
                    if !lower.is_empty() {
                        plains.push(lower);
                        entry_count += 1;
                    }
                }
                GeoSiteDomainKind::Regex => {
                    if !domain.value.is_empty() {
                        regex_patterns.push(domain.value.clone());
                    }
                }
            }
        }

        let regexes = compile_regex_set(&regex_patterns, &mut entry_count);
        Self {
            trie,
            plains,
            regexes,
            entry_count,
        }
    }

    /// 判断域名是否命中 Geosite 规则。
    pub fn matches(&self, domain: &str) -> bool {
        let norm = normalize_domain_str(domain).to_ascii_lowercase();
        if norm.is_empty() {
            return false;
        }
        if self.trie.matches(&norm) {
            return true;
        }
        if self.plains.iter().any(|sub| norm.contains(sub)) {
            return true;
        }
        self.regexes.as_ref().is_some_and(|set| set.is_match(&norm))
    }

    /// 返回包含的有效规则条目数。
    pub fn len(&self) -> usize {
        self.entry_count
    }

    /// 返回匹配器是否为空。
    pub fn is_empty(&self) -> bool {
        self.entry_count == 0
    }
}

fn compile_regex_set(patterns: &[String], entry_count: &mut usize) -> Option<RegexSet> {
    if patterns.is_empty() {
        return None;
    }
    if let Ok(set) = RegexSet::new(patterns) {
        *entry_count += patterns.len();
        return Some(set);
    }

    let mut valid = Vec::with_capacity(patterns.len());
    for pattern in patterns {
        match Regex::new(pattern) {
            Ok(_) => valid.push(pattern.clone()),
            Err(error) => {
                crate::log::warning(format_args!(
                    "geosite 正则编译失败（{pattern}），已跳过：{error}"
                ));
            }
        }
    }
    if valid.is_empty() {
        return None;
    }
    match RegexSet::new(&valid) {
        Ok(set) => {
            *entry_count += valid.len();
            Some(set)
        }
        Err(error) => {
            crate::log::warning(format_args!("编译 geosite RegexSet 失败：{error}"));
            None
        }
    }
}

/// 编译后的 GeoIP 匹配器。
#[derive(Clone, Debug)]
pub struct GeoIpMatcher {
    ranges: IpRangeSet,
    inverse: bool,
    entry_count: usize,
}

impl GeoIpMatcher {
    /// 创建空 GeoIP 匹配器。
    pub fn empty() -> Self {
        Self {
            ranges: IpRangeSet::default(),
            inverse: false,
            entry_count: 0,
        }
    }

    /// 使用归并后的区间集合构造 GeoIP 匹配器。
    pub fn new(ranges: IpRangeSet, inverse: bool, entry_count: usize) -> Self {
        Self {
            ranges,
            inverse,
            entry_count,
        }
    }

    /// 判断 IP 地址是否命中。
    pub fn matches(&self, ip: IpAddr) -> bool {
        let hit = self.ranges.contains(ip);
        if self.inverse { !hit } else { hit }
    }

    /// 返回条目数。
    pub fn len(&self) -> usize {
        self.entry_count
    }

    /// 返回是否为空。
    pub fn is_empty(&self) -> bool {
        self.entry_count == 0
    }
}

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
            matcher: geodata.get_geosite(query),
        }),
        ParsedExpr::IpCidr { net, no_resolve } | ParsedExpr::IpCidr6 { net, no_resolve } => {
            Some(CompiledExpr::IpCidr {
                net: *net,
                no_resolve: *no_resolve,
            })
        }
        ParsedExpr::GeoIp { code, no_resolve } => Some(CompiledExpr::GeoIp {
            code: code.clone(),
            matcher: geodata.get_geoip(code),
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
                .map(Arc::clone)
                .unwrap_or_else(|| Arc::new(CompiledRuleSet::empty()));
            Some(CompiledExpr::RuleSet {
                name: name.clone(),
                ruleset,
                no_resolve: *no_resolve,
            })
        }
        ParsedExpr::And(children) => {
            let mut compiled = Vec::with_capacity(children.len());
            for child in children {
                compiled.push(compile_expr(child, geodata, rulesets)?);
            }
            Some(CompiledExpr::And(compiled))
        }
        ParsedExpr::Or(children) => {
            let mut compiled = Vec::with_capacity(children.len());
            for child in children {
                compiled.push(compile_expr(child, geodata, rulesets)?);
            }
            Some(CompiledExpr::Or(compiled))
        }
        ParsedExpr::Not(child) => {
            let compiled = compile_expr(child, geodata, rulesets)?;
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

/// 若表达式引用了已更新规则集中的任意一项，则返回替换新规则集后的表达式副本；未引用时返回 `None`。
pub(crate) fn rebind_rulesets_in_expr(
    expr: &CompiledExpr,
    updated: &HashMap<String, Arc<CompiledRuleSet>>,
) -> Option<CompiledExpr> {
    match expr {
        CompiledExpr::RuleSet {
            name, no_resolve, ..
        } => updated.get(name).map(|new_ruleset| CompiledExpr::RuleSet {
            name: name.clone(),
            ruleset: Arc::clone(new_ruleset),
            no_resolve: *no_resolve,
        }),
        CompiledExpr::And(children) => rebind_children(children, updated).map(CompiledExpr::And),
        CompiledExpr::Or(children) => rebind_children(children, updated).map(CompiledExpr::Or),
        CompiledExpr::Not(child) => rebind_rulesets_in_expr(child, updated)
            .map(|rebound| CompiledExpr::Not(Box::new(rebound))),
        _ => None,
    }
}

fn rebind_children(
    children: &[CompiledExpr],
    updated_rulesets: &HashMap<String, Arc<CompiledRuleSet>>,
) -> Option<Vec<CompiledExpr>> {
    let mut updated: Option<Vec<CompiledExpr>> = None;
    for (idx, child) in children.iter().enumerate() {
        if let Some(rebound) = rebind_rulesets_in_expr(child, updated_rulesets) {
            let vec = updated.get_or_insert_with(|| children[..idx].to_vec());
            vec.push(rebound);
        } else if let Some(vec) = updated.as_mut() {
            vec.push(child.clone());
        }
    }
    updated
}

/// 按地理数据库变更与已更新规则集增量重绑表达式，未受影响时返回 `None`。
pub(crate) fn rebind_geodata_in_expr(
    expr: &CompiledExpr,
    geodata: &GeoDataStore,
    geosite_changed: bool,
    geoip_changed: bool,
    updated_rulesets: &HashMap<String, Arc<CompiledRuleSet>>,
) -> Option<CompiledExpr> {
    match expr {
        CompiledExpr::GeoSite { query, .. } if geosite_changed => Some(CompiledExpr::GeoSite {
            query: query.clone(),
            matcher: geodata.get_geosite(query),
        }),
        CompiledExpr::GeoIp {
            code, no_resolve, ..
        } if geoip_changed => Some(CompiledExpr::GeoIp {
            code: code.clone(),
            matcher: geodata.get_geoip(code),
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
    geodata: &GeoDataStore,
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
            let vec = updated.get_or_insert_with(|| children[..idx].to_vec());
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
                let required_family = match net {
                    IpNet::V4(_) => Some(IpFamily::V4),
                    IpNet::V6(_) => Some(IpFamily::V6),
                };
                let ips = ctx.resolve_ips_for_ip_rule(required_family).await;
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

#[cfg(test)]
#[path = "matcher_test.rs"]
mod tests;
