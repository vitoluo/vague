use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow, bail};
use dnsbox::{Class as WireClass, Message as WireMessage};
use tokio::time::{Instant, timeout_at};

use super::{
    FakeIpManager,
    cache::{self, CacheKey, DnsCache},
    query_log::{DnsResponseSource, log_mode_outcome, log_wire_outcome},
    response::{self, normalize_qname},
    upstream::{DNS_REQUEST_TIMEOUT, DnsBackend, FIXED_DNS, QueryFuture, RoutedDnsBackend, exchange_udp},
};
#[cfg(test)]
use super::{
    query_log::format_dns_result_log,
    upstream::exchange_prebound_udp,
};
use crate::{
    flow_log::{current_flow_id, scope_flow_id},
    routing::{
        ActiveRouteTable, FlowProtocol, InboundKind, RouteAction, RouteRequest, RouteTable,
        RoutingEngine,
    },
    tun_flow::TunSessionId,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsResponse {
    pub wire: Vec<u8>,
    source: DnsResponseSource,
    latency: Duration,
    // Fake-IP查询保留真实答案，供响应日志查看。
    raw_wire: Option<Vec<u8>>,
}

impl DnsResponse {
    pub(super) fn log_wire(&self) -> &[u8] {
        self.raw_wire.as_deref().unwrap_or(&self.wire)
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
    server: SocketAddr,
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
            server,
        }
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

    pub async fn query(&self, qname: &str, qtype: u16) -> Result<DnsResponse> {
        self.query_mode(qname, qtype, true).await
    }

    /// 返回真实DNS结果并复用普通查询缓存，不生成Fake-IP。
    pub async fn query_real(&self, qname: &str, qtype: u16) -> Result<DnsResponse> {
        self.query_mode(qname, qtype, false).await
    }

    /// 返回所属TUN流的真实DNS结果，不生成Fake-IP。
    pub async fn query_real_for_session(
        &self,
        qname: &str,
        qtype: u16,
        session: TunSessionId,
    ) -> Result<DnsResponse> {
        scope_flow_id(session.get(), self.query_real(qname, qtype)).await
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

    /// 处理所属TUN流的DNS查询；DNS事务不单独建立会话。
    pub async fn query_wire_for_session(
        &self,
        request_wire: &[u8],
        session: TunSessionId,
    ) -> Result<DnsResponse> {
        self.query_wire_default(request_wire, true, Some(session), None)
            .await
    }

    /// 处理所属TUN流的DNS查询，并依据路由表直连预判决定 SVCB/HTTPS 是否透传上游。
    pub async fn query_wire_for_session_with_routing(
        &self,
        request_wire: &[u8],
        session: TunSessionId,
        routing: Option<&RoutingEngine>,
    ) -> Result<DnsResponse> {
        self.query_wire_default(request_wire, true, Some(session), routing)
            .await
    }

    /// 处理所属TUN流的真实DNS查询，不生成Fake-IP。
    pub async fn query_wire_real_for_session(
        &self,
        request_wire: &[u8],
        session: TunSessionId,
    ) -> Result<DnsResponse> {
        self.query_wire_default(request_wire, false, Some(session), None)
            .await
    }

    async fn query_wire_default(
        &self,
        request_wire: &[u8],
        fake_ip: bool,
        session: Option<TunSessionId>,
        routing: Option<&RoutingEngine>,
    ) -> Result<DnsResponse> {
        let route_table = self.active_routes.load();
        let server = self.server;
        self.query_wire_with(
            request_wire,
            fake_ip,
            move |request_wire, deadline| {
                Box::pin(
                    async move { exchange_udp(route_table, server, &request_wire, deadline).await },
                )
            },
            session,
            routing,
        )
        .await
    }

    async fn query_wire_with<F>(
        &self,
        request_wire: &[u8],
        fake_ip: bool,
        make_fixed: F,
        session: Option<TunSessionId>,
        routing: Option<&RoutingEngine>,
    ) -> Result<DnsResponse>
    where
        F: FnOnce(Vec<u8>, Instant) -> QueryFuture,
    {
        let flow_id = session.map(TunSessionId::get).or_else(current_flow_id);
        let started = Instant::now();
        let fut = self.query_wire_with_inner(request_wire, fake_ip, make_fixed, routing);
        let result = match flow_id {
            Some(id) => scope_flow_id(id, fut).await,
            None => fut.await,
        };
        log_wire_outcome(flow_id, session, request_wire, started.elapsed(), &result);
        result
    }

    async fn query_wire_with_inner<F>(
        &self,
        request_wire: &[u8],
        fake_ip: bool,
        make_fixed: F,
        routing: Option<&RoutingEngine>,
    ) -> Result<DnsResponse>
    where
        F: FnOnce(Vec<u8>, Instant) -> QueryFuture,
    {
        let request = WireMessage::parse_validated(request_wire)?;
        if request.flags().qr() {
            bail!("DNS请求报文已设置响应标志");
        }

        if has_query_type(&request, &[64, 65])? {
            let passthrough = !fake_ip || is_direct_svcb_https(&request, routing).await?;
            if !passthrough {
                let started = Instant::now();
                return Ok(DnsResponse {
                    wire: response::local_nodata_for_request(request_wire)?,
                    source: DnsResponseSource::Local,
                    latency: started.elapsed(),
                    raw_wire: None,
                });
            }
            if let Some((qname, qtype)) = simple_question(&request, &[64, 65])? {
                return self
                    .query_mode_with(&qname, qtype, false, Some(&request))
                    .await;
            }
        } else if has_query_type(&request, &[1, 28])? {
            if let Some((qname, qtype)) = simple_question(&request, &[1, 28])? {
                return self
                    .query_mode_with(&qname, qtype, fake_ip, Some(&request))
                    .await;
            }
            if fake_ip {
                bail!("当前DNS请求格式不支持Fake-IP处理");
            }
        }

        for question in request.questions() {
            let _ = question?;
        }

        let request_wire = request_wire.to_vec();
        let deadline = Instant::now() + DNS_REQUEST_TIMEOUT;
        let fixed = make_fixed(request_wire.clone(), deadline);
        let started = Instant::now();
        let wire = timeout_at(deadline, fixed).await.context("DNS查询超时")??;
        response::validate_wire_response(&wire, &request_wire, true)?;
        Ok(DnsResponse {
            wire,
            source: DnsResponseSource::Upstream(self.server),
            latency: started.elapsed(),
            raw_wire: None,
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
            });
        }

        let keep_raw = fake_ip && client_request.is_some();
        if let Some((wire, age)) = self.cache.get(&key, Instant::now()) {
            let output = response::build_response(
                &wire,
                &qname,
                qtype,
                age,
                fake_ip.then_some(&self.fake_ips),
                client_request,
            )?;
            return Ok(DnsResponse {
                wire: output,
                source: DnsResponseSource::Cache,
                latency: started.elapsed(),
                raw_wire: keep_raw.then_some(wire),
            });
        }

        let deadline = Instant::now() + DNS_REQUEST_TIMEOUT;
        let wire = timeout_at(deadline, self.fixed_dns_future(&qname, qtype, deadline))
            .await
            .context("DNS查询超时")??;
        let cached_at = Instant::now();
        let ttl = cache::response_ttl(&wire);
        let output = response::build_response(
            &wire,
            &qname,
            qtype,
            Duration::ZERO,
            fake_ip.then_some(&self.fake_ips),
            client_request,
        )?;
        let raw_wire = if let Some(ttl) = ttl {
            let raw = keep_raw.then(|| wire.clone());
            self.cache.insert(key, wire, cached_at, ttl);
            raw
        } else {
            keep_raw.then_some(wire)
        };
        Ok(DnsResponse {
            wire: output,
            source: DnsResponseSource::Upstream(self.server),
            latency: started.elapsed(),
            raw_wire,
        })
    }

    fn fixed_dns_future(&self, qname: &str, qtype: u16, deadline: Instant) -> QueryFuture {
        self.backend.query(qname.to_owned(), qtype, deadline)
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
