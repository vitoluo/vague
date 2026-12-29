use std::{collections::HashMap, net::IpAddr};

use super::resolver::{DomainResolver, IpFamily};

mod compile;
mod domain_trie;
mod eval;
mod geodata_match;
mod ip_range;

pub use compile::{
    CompiledExpr, CompiledRule, EvalOutcome, collect_expr_refs, compile_expr, compile_rule,
    compute_rule_snapshot_size,
};
pub(crate) use compile::{compile_expr_opt, rebind_geodata_in_expr};
pub use domain_trie::DomainTrie;
pub use eval::{eval_expr, eval_expr_outcome};
pub(crate) use eval::eval_expr_outcome_with_options;
pub use geodata_match::{GeoIpMatcher, GeoSiteMatcher};
pub use ip_range::{IpRangeSet, IpRangeSetBuilder};

#[cfg(test)]
use super::{geodata::GeoDataStore, parser::ParsedExpr};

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
            .map_or(&[], Vec::as_slice)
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

#[cfg(test)]
#[path = "../matcher_test.rs"]
mod tests;
