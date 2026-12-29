use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

#[cfg(test)]
use std::path::Path;

use anyhow::{Result, bail};
use dnsbox::{Message as WireMessage, rdata::RData};
use vague_rule::proxy_config::{DnsConfig, parse_dns_domain_rule, parse_dns_server_socket_addr};

use super::{
    response::normalize_qname,
    upstream::{DnsBackend, ensure_request_opt, exchange_udp, race_group},
};
use crate::routing::{
    ActiveRouteTable,
    geodata::{GeoDataStore, GeoSiteQuery},
    matcher::{
        CompiledExpr, EvalContext, GeoIpMatcher, MatchInput, collect_expr_refs, compile_expr_opt,
        eval_expr_outcome_with_options,
    },
    parser::ParsedExpr,
};

/// DNS 分流路由选择结果。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DnsGroup {
    Default,
    Polluted,
    Race,
}

/// DNS 域名分流匹配器（复用路由引擎表达式编译与同步求值，与 `probe` 模块解耦）。
#[derive(Clone, Default)]
pub(crate) struct DnsDomainMatcher {
    rules: Vec<CompiledExpr>,
}

impl DnsDomainMatcher {
    fn compile(parsed: &[ParsedExpr], geodata: Option<&GeoDataStore>) -> Self {
        let empty_rulesets = HashMap::new();
        let rules = parsed
            .iter()
            .filter_map(|expr| compile_expr_opt(expr, geodata, &empty_rulesets))
            .collect();
        Self { rules }
    }

    pub(crate) fn matches(&self, domain: &str) -> bool {
        if self.rules.is_empty() {
            return false;
        }
        let bare = domain.trim_end_matches('.');
        let input = MatchInput {
            domain: Some(bare),
            dst_ip: None,
            ip_family_hint: None,
            process_name: None,
            process_path: None,
        };
        let mut ctx = EvalContext::new(&input, None);
        self.rules
            .iter()
            .any(|expr| eval_expr_sync(expr, &mut ctx))
    }
}

fn eval_expr_sync(expr: &CompiledExpr, ctx: &mut EvalContext<'_>) -> bool {
    let mut fut = pin!(eval_expr_outcome_with_options(expr, ctx, true));
    let mut task_ctx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut task_ctx) {
        Poll::Ready(outcome) => outcome.is_matched(),
        Poll::Pending => false,
    }
}

/// 不可变 DNS 分流运行态快照（经 `ArcSwap` 原子切换）。
#[doc(hidden)]
pub struct DnsSplitState {
    pub(crate) default_servers: Vec<SocketAddr>,
    pub(crate) polluted_servers: Vec<SocketAddr>,
    pub(crate) direct_matcher: DnsDomainMatcher,
    pub(crate) polluted_matcher: DnsDomainMatcher,
    pub(crate) cn_geoip: Option<Arc<GeoIpMatcher>>,
}

impl DnsSplitState {
    /// 单上游退化状态（供单元测试与无分流默认构造使用）。
    pub(crate) fn single_server(server: SocketAddr) -> Self {
        Self {
            default_servers: vec![server],
            polluted_servers: Vec::new(),
            direct_matcher: DnsDomainMatcher::default(),
            polluted_matcher: DnsDomainMatcher::default(),
            cn_geoip: None,
        }
    }

    /// 从 `DnsConfig` 提取分流规则引用的 `GEOSITE` 查询列表。
    pub(crate) fn collect_geosite_queries(config: &DnsConfig) -> Vec<GeoSiteQuery> {
        let mut geosites = Vec::new();
        let mut ignored_geoips = Vec::new();
        let mut ignored_rulesets = HashSet::new();
        for raw in config
            .direct_domains
            .iter()
            .chain(config.polluted_domains.iter())
        {
            if let Ok(expr) = parse_dns_domain_rule(raw) {
                collect_expr_refs(&expr, &mut geosites, &mut ignored_geoips, &mut ignored_rulesets);
            }
        }
        geosites
    }

    /// 复用已加载的共享 `GeoDataStore` 构建 DNS 分流运行态快照（不独立读盘）。
    pub(crate) fn from_config_with_geodata(
        config: &DnsConfig,
        geodata: &GeoDataStore,
    ) -> Result<Self> {
        let default_servers = parse_server_list("默认 DNS", &config.default_dns)?;
        if default_servers.is_empty() {
            bail!("默认 DNS 不能为空");
        }
        let polluted_servers = parse_server_list("防污染 DNS", &config.polluted_dns)?;
        let direct_parsed = parse_domain_rules("直连域名列表", &config.direct_domains)?;
        let polluted_parsed = parse_domain_rules("污染域名列表", &config.polluted_domains)?;

        let cn_matcher = geodata.get_geoip("cn");
        let cn_geoip = if cn_matcher.is_empty() {
            crate::log::warning(format_args!(
                "DNS 分流共享 geoip.dat 中未找到有效 cn 分组，将降级使用默认 DNS"
            ));
            None
        } else {
            Some(cn_matcher)
        };
        Ok(Self {
            default_servers,
            polluted_servers,
            direct_matcher: DnsDomainMatcher::compile(&direct_parsed, Some(geodata)),
            polluted_matcher: DnsDomainMatcher::compile(&polluted_parsed, Some(geodata)),
            cn_geoip,
        })
    }

    /// 供单元测试使用的独立文件路径构造辅助。
    #[cfg(test)]
    pub(crate) fn from_config(
        config: &DnsConfig,
        geosite_path: &Path,
        geoip_path: &Path,
    ) -> Result<Self> {
        let mut geodata = GeoDataStore::new(geosite_path.to_path_buf(), geoip_path.to_path_buf());
        let geosites = Self::collect_geosite_queries(config);
        geodata.ensure_geosites(&geosites);
        geodata.ensure_geoips(&["cn".to_owned()]);
        Self::from_config_with_geodata(config, &geodata)
    }

    /// 决定查询应路由至默认组、防污染组或双组竞速（优先级：污染列表 > 直连列表）。
    pub(crate) fn select_group(&self, domain: &str, qtype: u16) -> DnsGroup {
        if self.polluted_matcher.matches(domain) {
            return if self.polluted_servers.is_empty() {
                DnsGroup::Default
            } else {
                DnsGroup::Polluted
            };
        }
        if self.direct_matcher.matches(domain) {
            return DnsGroup::Default;
        }
        if matches!(qtype, 1 | 28) && !self.polluted_servers.is_empty() {
            DnsGroup::Race
        } else {
            DnsGroup::Default
        }
    }
}

fn parse_server_list(label: &str, raw_items: &[String]) -> Result<Vec<SocketAddr>> {
    let mut out = Vec::with_capacity(raw_items.len());
    for raw in raw_items {
        let addr = parse_dns_server_socket_addr(raw)
            .map_err(|err| anyhow::anyhow!("{label}地址无效：{err}"))?;
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    Ok(out)
}

fn parse_domain_rules(label: &str, raw_items: &[String]) -> Result<Vec<ParsedExpr>> {
    let mut out = Vec::with_capacity(raw_items.len());
    for raw in raw_items {
        let expr = parse_dns_domain_rule(raw)
            .map_err(|err| anyhow::anyhow!("{label}规则无效：{err}"))?;
        out.push(expr);
    }
    Ok(out)
}

fn extract_answer_ips(wire: &[u8]) -> Result<Vec<IpAddr>> {
    let message = WireMessage::parse_validated(wire)?;
    let mut ips = Vec::new();
    for record in message.answers() {
        let record = record?;
        match record.data()? {
            RData::A(a) => ips.push(IpAddr::V4(a.addr)),
            RData::Aaaa(aaaa) => ips.push(IpAddr::V6(aaaa.addr)),
            _ => {}
        }
    }
    Ok(ips)
}

/// 按 `GEOIP,cn` 规则仲裁双组并发查询结果。
pub(crate) fn choose_race_winner(
    default_res: Result<(SocketAddr, Vec<u8>)>,
    polluted_res: Result<(SocketAddr, Vec<u8>)>,
    cn_geoip: Option<&GeoIpMatcher>,
) -> Result<(SocketAddr, Vec<u8>)> {
    match (default_res, polluted_res) {
        (Ok(default_val), Err(_)) => Ok(default_val),
        (Err(_), Ok(polluted_val)) => Ok(polluted_val),
        (Err(default_err), Err(_)) => Err(default_err),
        (Ok(default_val), Ok(polluted_val)) => {
            let Some(cn) = cn_geoip else {
                crate::log::warning(format_args!(
                    "DNS 分流缺少 GEOIP,cn 匹配器，已降级采用默认 DNS 响应"
                ));
                return Ok(default_val);
            };
            let default_ips = match extract_answer_ips(&default_val.1) {
                Ok(ips) => ips,
                Err(error) => {
                    crate::log::warning(format_args!(
                        "DNS 分流解析默认上游响应失败，改用防污染响应：{error}"
                    ));
                    return Ok(polluted_val);
                }
            };
            let polluted_ips = match extract_answer_ips(&polluted_val.1) {
                Ok(ips) => ips,
                Err(error) => {
                    crate::log::warning(format_args!(
                        "DNS 分流解析防污染上游响应失败，改用默认响应：{error}"
                    ));
                    return Ok(default_val);
                }
            };
            if default_ips.is_empty() && !polluted_ips.is_empty() {
                return Ok(polluted_val);
            }
            if polluted_ips.is_empty() {
                return Ok(default_val);
            }
            // 仲裁前按默认侧仅计 CN IP、防污染侧仅计非 CN IP 判定。
            if default_ips.iter().any(|ip| cn.matches(*ip)) {
                return Ok(default_val);
            }
            if polluted_ips.iter().any(|ip| !cn.matches(*ip)) {
                return Ok(polluted_val);
            }
            Ok(default_val)
        }
    }
}

pub(crate) fn first_question_from_message(
    request: &WireMessage<'_>,
) -> Result<Option<(String, u16)>> {
    match request.questions().next().transpose()? {
        Some(question) => {
            let qname = normalize_qname(&question.name().to_string())?;
            Ok(Some((qname, question.qtype().get())))
        }
        None => Ok(None),
    }
}

fn filter_upstream_servers(
    label: &str,
    servers: &[SocketAddr],
    ipv6_outbound_available: bool,
) -> Result<Vec<SocketAddr>> {
    if ipv6_outbound_available {
        return Ok(servers.to_vec());
    }
    let filtered: Vec<SocketAddr> = servers
        .iter()
        .copied()
        .filter(|addr| !addr.is_ipv6())
        .collect();
    if filtered.is_empty() && !servers.is_empty() {
        crate::log::warning(format_args!(
            "DNS 上游组无可用 IPv4 地址，已跳过全部 IPv6 上游 group={label}"
        ));
        bail!("{label}无可用 IPv4 上游地址（当前无 IPv6 出站）");
    }
    Ok(filtered)
}

pub(crate) async fn execute_split_query(
    backend: &Arc<dyn DnsBackend>,
    split: &DnsSplitState,
    qname: &str,
    qtype: u16,
    deadline: tokio::time::Instant,
    ipv6_outbound_available: bool,
) -> Result<(SocketAddr, Vec<u8>)> {
    match split.select_group(qname, qtype) {
        DnsGroup::Default => {
            let servers =
                filter_upstream_servers("默认 DNS", &split.default_servers, ipv6_outbound_available)?;
            race_group(&servers, |server| {
                backend.query_server(server, qname.to_owned(), qtype, false, deadline)
            })
            .await
        }
        DnsGroup::Polluted => {
            let servers = filter_upstream_servers(
                "防污染 DNS",
                &split.polluted_servers,
                ipv6_outbound_available,
            )?;
            race_group(&servers, |server| {
                backend.query_server(server, qname.to_owned(), qtype, true, deadline)
            })
            .await
        }
        DnsGroup::Race => {
            let default_servers =
                filter_upstream_servers("默认 DNS", &split.default_servers, ipv6_outbound_available);
            let polluted_servers = filter_upstream_servers(
                "防污染 DNS",
                &split.polluted_servers,
                ipv6_outbound_available,
            );
            let default_fut = async {
                let servers = default_servers?;
                race_group(&servers, |server| {
                    backend.query_server(server, qname.to_owned(), qtype, false, deadline)
                })
                .await
            };
            let polluted_fut = async {
                let servers = polluted_servers?;
                race_group(&servers, |server| {
                    backend.query_server(server, qname.to_owned(), qtype, true, deadline)
                })
                .await
            };
            let (default_res, polluted_res) = tokio::join!(default_fut, polluted_fut);
            choose_race_winner(default_res, polluted_res, split.cn_geoip.as_deref())
        }
    }
}

/// 透传/非 `A`/`AAAA` 原始 DNS 报文分流发送（TSIG 跳过 OPT 改写时自动降级 `require_edns`）。
pub(crate) async fn dispatch_wire_split(
    active_routes: &ActiveRouteTable,
    split: &DnsSplitState,
    request_wire: Vec<u8>,
    question: Option<(String, u16)>,
    deadline: tokio::time::Instant,
    ipv6_outbound_available: bool,
) -> Result<(SocketAddr, Vec<u8>)> {
    let route_table = active_routes.load();
    let group = match question {
        Some((qname, qtype)) => split.select_group(&qname, qtype),
        None => DnsGroup::Default,
    };
    let (label, raw_servers, wants_edns) = match group {
        DnsGroup::Polluted => ("防污染 DNS", split.polluted_servers.as_slice(), true),
        DnsGroup::Default | DnsGroup::Race => ("默认 DNS", split.default_servers.as_slice(), false),
    };
    let servers = filter_upstream_servers(label, raw_servers, ipv6_outbound_available)?;
    let (outbound_wire, require_edns) = if wants_edns {
        let (wire, has_opt) = ensure_request_opt(&request_wire)?;
        (Arc::new(wire), has_opt)
    } else {
        (Arc::new(request_wire), false)
    };
    race_group(&servers, |server| {
        let route_table = route_table.clone();
        let outbound_wire = Arc::clone(&outbound_wire);
        Box::pin(async move {
            let wire =
                exchange_udp(route_table, server, &outbound_wire, deadline, require_edns).await?;
            Ok((server, wire))
        })
    })
    .await
}

#[cfg(test)]
#[path = "split_test.rs"]
mod tests;
