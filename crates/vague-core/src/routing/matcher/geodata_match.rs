use std::net::IpAddr;

use regex::{Regex, RegexSet};

use super::super::geodata::{GeoSiteDomainKind, RawGeoSiteDomain};
use super::domain_trie::{DomainTrie, normalize_domain_str};
use super::ip_range::IpRangeSet;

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
