use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Result, anyhow, bail};
use arc_swap::ArcSwap;
use dnsbox::{Class as WireClass, Message as WireMessage};
use tokio::time::Instant;

use super::{
    FakeIpManager,
    cache::{self, CacheKey, DnsCache},
    query_log::{DnsResponseSource, ResponseLogMeta, log_mode_outcome, log_wire_outcome},
    response::{self, normalize_qname},
    split::{DnsSplitState, dispatch_wire_split, execute_split_query, first_question_from_message},
    upstream::{DNS_REQUEST_TIMEOUT, DnsBackend, FIXED_DNS, RoutedDnsBackend},
};
#[cfg(test)]
use super::{
    query_log::format_dns_result_log,
    upstream::{QueryFuture, exchange_prebound_udp},
};
use crate::{
    flow_log::{current_flow_id, scope_flow_id},
    routing::{
        ActiveRouteTable, FlowProtocol, InboundKind, IpRuntimeState, RouteAction, RouteRequest,
        RouteTable, RoutingEngine,
    },
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsResponse {
    pub wire: Vec<u8>,
    source: DnsResponseSource,
    latency: Duration,
    // Fake-IP查询保留真实答案，供响应日志查看。
    raw_wire: Option<Vec<u8>>,
    log_meta: Option<ResponseLogMeta>,
}

impl DnsResponse {
    pub(super) fn log_wire(&self) -> &[u8] {
        self.raw_wire.as_deref().unwrap_or(&self.wire)
    }

    pub(super) fn log_meta(&self) -> Option<&ResponseLogMeta> {
        self.log_meta.as_ref()
    }

    pub(super) fn source(&self) -> DnsResponseSource {
        self.source
    }

    pub(super) fn latency(&self) -> Duration {
        self.latency
    }
}

pub struct DnsResolver {
    backend: Arc<dyn DnsBackend>,
    fake_ips: Arc<FakeIpManager>,
    active_routes: ActiveRouteTable,
    cache: Arc<DnsCache>,
    split_state: Arc<ArcSwap<DnsSplitState>>,
    ip_runtime: Arc<IpRuntimeState>,
}

impl DnsResolver {
    pub fn new(fake_ips: Arc<FakeIpManager>) -> Self {
        Self::with_active_route_table(fake_ips, ActiveRouteTable::new(), Arc::new(DnsCache::new()))
    }

    /// 配置已初始化的原始路由表；固定DNS上游只经该表创建的socket出站。
    pub fn with_route_table(fake_ips: Arc<FakeIpManager>, route_table: Arc<RouteTable>) -> Self {
        Self::with_active_route_table(
            fake_ips,
            ActiveRouteTable::with_table(route_table),
            Arc::new(DnsCache::new()),
        )
    }

    /// 配置动态原始路由表；随 TUN 启停无锁切换物理出接口绑定与系统直连。
    pub fn with_active_routes(
        fake_ips: Arc<FakeIpManager>,
        active_routes: ActiveRouteTable,
    ) -> Self {
        Self::with_active_route_table(fake_ips, active_routes, Arc::new(DnsCache::new()))
    }

    /// 配置动态原始路由表并共享 DNS 缓存；随 TUN 启停无锁切换物理出接口绑定与系统直连。
    pub(crate) fn with_active_route_table(
        fake_ips: Arc<FakeIpManager>,
        active_routes: ActiveRouteTable,
        cache: Arc<DnsCache>,
    ) -> Self {
        Self::with_active_routes_and_server(fake_ips, active_routes, cache, FIXED_DNS)
    }

    /// 配置动态原始路由表、共享 DNS 缓存与 IPv6 运行态。
    pub(crate) fn with_active_route_table_and_runtime(
        fake_ips: Arc<FakeIpManager>,
        active_routes: ActiveRouteTable,
        cache: Arc<DnsCache>,
        ip_runtime: Arc<IpRuntimeState>,
    ) -> Self {
        Self::with_active_routes_and_server(fake_ips, active_routes, cache, FIXED_DNS)
            .with_ip_runtime(ip_runtime)
    }

    fn with_active_routes_and_server(
        fake_ips: Arc<FakeIpManager>,
        active_routes: ActiveRouteTable,
        cache: Arc<DnsCache>,
        server: SocketAddr,
    ) -> Self {
        Self {
            backend: Arc::new(RoutedDnsBackend {
                active_routes: active_routes.clone(),
                server,
            }),
            fake_ips,
            active_routes,
            cache,
            split_state: Arc::new(ArcSwap::from_pointee(DnsSplitState::single_server(server))),
            ip_runtime: Arc::new(IpRuntimeState::default()),
        }
    }

    pub(crate) fn with_ip_runtime(mut self, ip_runtime: Arc<IpRuntimeState>) -> Self {
        self.ip_runtime = ip_runtime;
        self
    }

    pub(crate) fn fake_ips(&self) -> &Arc<FakeIpManager> {
        &self.fake_ips
    }

    pub(crate) fn ip_runtime(&self) -> &Arc<IpRuntimeState> {
        &self.ip_runtime
    }

    #[cfg(test)]
    pub(crate) fn with_server_for_test(fake_ips: Arc<FakeIpManager>, server: SocketAddr) -> Self {
        Self::with_active_routes_and_server(
            fake_ips,
            ActiveRouteTable::new(),
            Arc::new(DnsCache::new()),
            server,
        )
    }

    /// 原子替换 DNS 分流状态并清空缓存（先更新 split_state，再锁内清缓存并递增 epoch）。
    pub(crate) fn replace_split_state(&self, next: DnsSplitState) {
        self.split_state.store(Arc::new(next));
        self.cache.clear();
    }

    #[cfg(test)]
    pub(crate) fn split_state(&self) -> Arc<DnsSplitState> {
        self.split_state.load_full()
    }

    pub async fn query(&self, qname: &str, qtype: u16) -> Result<DnsResponse> {
        self.query_mode(qname, qtype, true).await
    }

    /// 返回真实DNS结果并复用普通查询缓存，不生成Fake-IP。
    pub async fn query_real(&self, qname: &str, qtype: u16) -> Result<DnsResponse> {
        self.query_mode(qname, qtype, false).await
    }

    /// 返回所属流的真实DNS结果，不生成Fake-IP。
    pub async fn query_real_for_flow(
        &self,
        qname: &str,
        qtype: u16,
        flow_id: u64,
    ) -> Result<DnsResponse> {
        scope_flow_id(flow_id, self.query_real(qname, qtype)).await
    }

    /// A/AAAA查询使用Fake-IP；代理或拦截域名的HTTPS/SVCB本地返回NODATA，直连域名透传上游。
    pub async fn query_wire(&self, request_wire: &[u8]) -> Result<DnsResponse> {
        self.query_wire_default(request_wire, true, None, None).await
    }

    /// 按路由策略判定直连 SVCB/HTTPS 透传并处理 TUN DNS 查询。
    pub async fn query_wire_with_routing(
        &self,
        request_wire: &[u8],
        routing: Option<&RoutingEngine>,
    ) -> Result<DnsResponse> {
        self.query_wire_default(request_wire, true, None, routing)
            .await
    }

    /// 处理TUN上的DNS查询并返回真实记录，不生成Fake-IP。
    pub async fn query_wire_real(&self, request_wire: &[u8]) -> Result<DnsResponse> {
        self.query_wire_default(request_wire, false, None, None)
            .await
    }

    /// 处理所属流的DNS查询；DNS事务不单独建立连接追踪。
    pub async fn query_wire_for_flow(
        &self,
        request_wire: &[u8],
        flow_id: u64,
    ) -> Result<DnsResponse> {
        self.query_wire_default(request_wire, true, Some(flow_id), None)
            .await
    }

    /// 处理所属流的DNS查询，并依据路由表直连预判决定 SVCB/HTTPS 是否透传上游。
    pub async fn query_wire_for_flow_with_routing(
        &self,
        request_wire: &[u8],
        flow_id: u64,
        routing: Option<&RoutingEngine>,
    ) -> Result<DnsResponse> {
        self.query_wire_default(request_wire, true, Some(flow_id), routing)
            .await
    }

    /// 处理所属流的真实DNS查询，不生成Fake-IP。
    pub async fn query_wire_real_for_flow(
        &self,
        request_wire: &[u8],
        flow_id: u64,
    ) -> Result<DnsResponse> {
        self.query_wire_default(request_wire, false, Some(flow_id), None)
            .await
    }

    async fn query_wire_default(
        &self,
        request_wire: &[u8],
        fake_ip: bool,
        flow_id: Option<u64>,
        routing: Option<&RoutingEngine>,
    ) -> Result<DnsResponse> {
        let active_routes = self.active_routes.clone();
        let split = self.split_state.load_full();
        let ipv6_outbound_available = self.ip_runtime.ipv6_outbound_available();
        self.query_wire_with_question(
            request_wire,
            fake_ip,
            false,
            move |request_wire, question, deadline| {
                Box::pin(async move {
                    dispatch_wire_split(
                        &active_routes,
                        &split,
                        request_wire,
                        question,
                        deadline,
                        ipv6_outbound_available,
                    )
                    .await
                })
            },
            flow_id,
            routing,
        )
        .await
    }

    #[cfg(test)]
    async fn query_wire_with<F>(
        &self,
        request_wire: &[u8],
        fake_ip: bool,
        make_fixed: F,
        flow_id: Option<u64>,
        routing: Option<&RoutingEngine>,
    ) -> Result<DnsResponse>
    where
        F: FnOnce(Vec<u8>, Instant) -> QueryFuture,
    {
        self.query_wire_with_question(
            request_wire,
            fake_ip,
            true,
            move |wire, _question, deadline| make_fixed(wire, deadline),
            flow_id,
            routing,
        )
        .await
    }

    async fn query_wire_with_question<F>(
        &self,
        request_wire: &[u8],
        fake_ip: bool,
        validate_response: bool,
        make_fixed: F,
        flow_id: Option<u64>,
        routing: Option<&RoutingEngine>,
    ) -> Result<DnsResponse>
    where
        F: FnOnce(Vec<u8>, Option<(String, u16)>, Instant) -> super::upstream::QueryFuture,
    {
        let flow_id = flow_id.or_else(current_flow_id);
        let started = Instant::now();
        let parsed_request = WireMessage::parse_validated(request_wire);
        let result = match &parsed_request {
            Ok(request) => {
                let fut = self.query_wire_with_inner(
                    request_wire,
                    request,
                    fake_ip,
                    validate_response,
                    make_fixed,
                    routing,
                );
                match flow_id {
                    Some(id) => scope_flow_id(id, fut).await,
                    None => fut.await,
                }
            }
            Err(error) => Err(anyhow!("{error}")),
        };
        log_wire_outcome(
            flow_id,
            parsed_request.as_ref().ok(),
            started.elapsed(),
            &result,
        );
        result
    }

    async fn query_wire_with_inner<F>(
        &self,
        request_wire: &[u8],
        request: &WireMessage<'_>,
        fake_ip: bool,
        validate_response: bool,
        make_fixed: F,
        routing: Option<&RoutingEngine>,
    ) -> Result<DnsResponse>
    where
        F: FnOnce(Vec<u8>, Option<(String, u16)>, Instant) -> super::upstream::QueryFuture,
    {
        if request.flags().qr() {
            bail!("DNS请求报文已设置响应标志");
        }

        if has_query_type(request, &[64, 65])? {
            let passthrough = !fake_ip || is_direct_svcb_https(request, routing).await?;
            if !passthrough {
                let started = Instant::now();
                return Ok(DnsResponse {
                    wire: response::local_nodata_for_request(request)?,
                    source: DnsResponseSource::Local,
                    latency: started.elapsed(),
                    raw_wire: None,
                    log_meta: None,
                });
            }
            if let Some((qname, qtype)) = simple_question(request, &[64, 65])? {
                return self
                    .query_mode_with(&qname, qtype, false, Some(request))
                    .await;
            }
        } else if has_query_type(request, &[1, 28])? {
            if let Some((qname, qtype)) = simple_question(request, &[1, 28])? {
                return self
                    .query_mode_with(&qname, qtype, fake_ip, Some(request))
                    .await;
            }
            if fake_ip {
                bail!("当前DNS请求格式不支持Fake-IP处理");
            }
        }

        let question = first_question_from_message(request)?;
        let request_wire = request_wire.to_vec();
        let deadline = Instant::now() + DNS_REQUEST_TIMEOUT;
        let started = Instant::now();
        let (winner_server, wire) = make_fixed(request_wire.clone(), question, deadline).await?;
        if validate_response {
            response::validate_wire_response(&wire, &request_wire, true)?;
        }
        Ok(DnsResponse {
            wire,
            source: DnsResponseSource::Upstream(winner_server),
            latency: started.elapsed(),
            raw_wire: None,
            log_meta: None,
        })
    }

    async fn query_mode(&self, qname: &str, qtype: u16, fake_ip: bool) -> Result<DnsResponse> {
        self.query_mode_with(qname, qtype, fake_ip, None).await
    }

    async fn query_mode_with(
        &self,
        qname: &str,
        qtype: u16,
        fake_ip: bool,
        client_request: Option<&WireMessage<'_>>,
    ) -> Result<DnsResponse> {
        let started = Instant::now();
        let result = self
            .query_mode_with_inner(qname, qtype, fake_ip, client_request, started)
            .await;
        if client_request.is_none() {
            log_mode_outcome(current_flow_id(), qname, qtype, started.elapsed(), &result);
        }
        result
    }

    async fn query_mode_with_inner(
        &self,
        qname: &str,
        qtype: u16,
        fake_ip: bool,
        client_request: Option<&WireMessage<'_>>,
        started: Instant,
    ) -> Result<DnsResponse> {
        let qname = normalize_qname(qname)?;
        let key = CacheKey {
            qname: qname.clone(),
            qtype,
        };

        if fake_ip && matches!(qtype, 64 | 65) {
            let wire = response::local_nodata(&qname, qtype)?;
            return Ok(DnsResponse {
                wire,
                source: DnsResponseSource::Local,
                latency: started.elapsed(),
                raw_wire: None,
                log_meta: None,
            });
        }

        // 先读取缓存代次再加载分流快照，确保重载后不会出现新 epoch 配旧快照的回填竞态。
        let cache_epoch = self.cache.epoch();
        let split = self.split_state.load_full();

        let keep_raw = fake_ip && client_request.is_some();
        if let Some((wire, age)) = self.cache.get(&key, Instant::now()) {
            let (output, log_meta) = if !fake_ip && age.is_zero() && client_request.is_none() {
                (wire.clone(), None)
            } else {
                let message = WireMessage::parse_validated(&wire)?;
                let meta = ResponseLogMeta::from_message(&message);
                let out = response::build_response_from_message(
                    &message,
                    &qname,
                    qtype,
                    age,
                    fake_ip.then_some(&self.fake_ips),
                    client_request,
                )?;
                (out, meta)
            };
            return Ok(DnsResponse {
                wire: output,
                source: DnsResponseSource::Cache,
                latency: started.elapsed(),
                raw_wire: keep_raw.then_some(wire),
                log_meta,
            });
        }

        let deadline = Instant::now() + DNS_REQUEST_TIMEOUT;
        let (winner_server, wire) = execute_split_query(
            &self.backend,
            &split,
            &qname,
            qtype,
            deadline,
            self.ip_runtime.ipv6_outbound_available(),
        )
        .await?;
        let cached_at = Instant::now();
        let message = WireMessage::parse_validated(&wire)?;
        let ttl = cache::response_ttl_from_message(&message);
        let log_meta = ResponseLogMeta::from_message(&message);
        let output = if !fake_ip && client_request.is_none() {
            wire.clone()
        } else {
            response::build_response_from_message(
                &message,
                &qname,
                qtype,
                Duration::ZERO,
                fake_ip.then_some(&self.fake_ips),
                client_request,
            )?
        };
        let raw_wire = if let Some(ttl) = ttl {
            let raw = keep_raw.then(|| wire.clone());
            self.cache
                .insert_if_epoch(cache_epoch, key, wire, cached_at, ttl);
            raw
        } else {
            keep_raw.then_some(wire)
        };
        Ok(DnsResponse {
            wire: output,
            source: DnsResponseSource::Upstream(winner_server),
            latency: started.elapsed(),
            raw_wire,
            log_meta,
        })
    }
}

fn simple_question(
    request: &WireMessage<'_>,
    allowed_qtypes: &[u16],
) -> Result<Option<(String, u16)>> {
    let header = request.header();
    let flags = request.flags();
    let is_simple = flags.opcode() == dnsbox::Opcode::QUERY
        && flags.rd()
        && !flags.aa()
        && !flags.tc()
        && !flags.ra()
        && !flags.z()
        && header.qdcount == 1
        && header.ancount == 0
        && header.nscount == 0
        && supports_edns0_request(request)?;
    if !is_simple {
        return Ok(None);
    }
    let question = request
        .questions()
        .next()
        .transpose()?
        .ok_or_else(|| anyhow!("DNS请求缺少问题记录"))?;
    let qtype = question.qtype().get();
    if question.qclass() != WireClass::IN || !allowed_qtypes.contains(&qtype) {
        return Ok(None);
    }
    Ok(Some((
        normalize_qname(&question.name().to_string())?,
        qtype,
    )))
}

async fn is_direct_svcb_https(
    request: &WireMessage<'_>,
    routing: Option<&RoutingEngine>,
) -> Result<bool> {
    let Some(routing) = routing else {
        return Ok(false);
    };
    if request.header().qdcount != 1 {
        return Ok(false);
    }
    let Some(question) = request.questions().next().transpose()? else {
        return Ok(false);
    };
    if question.qclass() != WireClass::IN || !matches!(question.qtype().get(), 64 | 65) {
        return Ok(false);
    }
    let normalized = normalize_qname(&question.name().to_string())?;
    let domain = normalized.strip_suffix('.').unwrap_or(&normalized);
    if domain.is_empty() || domain == "." {
        return Ok(false);
    }
    let decision = routing
        .route(&RouteRequest {
            inbound: InboundKind::Tun,
            protocol: FlowProtocol::Tcp,
            domain: Some(domain.to_owned()),
            dst_ip: None,
            dst_port: 0,
            ip_family_hint: None,
            process_name: None,
            process_path: None,
            udp_payload: None,
        })
        .await;
    Ok(decision.action == RouteAction::Direct)
}

fn has_query_type(request: &WireMessage<'_>, types: &[u16]) -> Result<bool> {
    for question in request.questions() {
        if types.contains(&question?.qtype().get()) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn supports_edns0_request(request: &WireMessage<'_>) -> Result<bool> {
    let header = request.header();
    match header.arcount {
        0 => Ok(request.edns()?.is_none()),
        1 => Ok(request.edns()?.is_some_and(|edns| edns.version() == 0)),
        _ => Ok(false),
    }
}

#[cfg(test)]
#[path = "query_log_test.rs"]
mod log_tests;

#[cfg(test)]
#[path = "query_test.rs"]
pub(crate) mod tests;
