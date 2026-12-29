use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::{sync::mpsc, time::Instant};

use crate::TunSessionContext;
use crate::outbound::OutboundTarget;
use crate::pipeline::CorePipeline;
use crate::routing::process_exclusion::FlowEndpoints;
use crate::routing::process_lookup::ProcessInfo;
use crate::routing::{
    InboundKind, IpFamily, MatchSource, RouteAction, RouteDecision, RouteRequest,
};
use crate::tracker::{ConnectionMeta, InboundType, NetworkType};
use crate::tun::{
    TcpStack, TunCoreFlowControl, UdpFlowObserver, UdpStack, run_tun_flows_with_core_control,
    run_tun_flows_with_core_control_and_icmp,
};

pub(crate) const TUN_FLOW_BUDGET: Duration = Duration::from_secs(10);

/// TUN 流统一策略决策结果，供 `flow_tcp` 与 `flow_udp` 复用。
#[derive(Clone, Debug)]
pub struct TunFlowDecision {
    pub original: FlowEndpoints,
    pub target: OutboundTarget,
    pub fake_ip: Option<IpAddr>,
    pub process: Option<ProcessInfo>,
    pub decision: RouteDecision,
    pub deadline: Instant,
}

impl TunFlowDecision {
    /// 是否命中 TUN 排除（用于区分直连 real DNS 与普通规则 DIRECT 的 Fake-IP 接管）。
    pub fn is_excluded_dns(&self) -> bool {
        matches!(
            self.decision.source,
            MatchSource::TunProcessExclusion | MatchSource::TunAddressExclusion
        )
    }

    pub fn action(&self) -> &RouteAction {
        &self.decision.action
    }

    pub fn ip_family_hint(&self) -> Option<IpFamily> {
        // Fake-IP 域名目标的入站地址族仅反映客户端查询类型，不应锁死出站地址族。
        if self.fake_ip.is_some() {
            return None;
        }
        Some(if self.original.destination.is_ipv4() {
            IpFamily::V4
        } else {
            IpFamily::V6
        })
    }

    pub fn fake_domain(&self) -> Option<&str> {
        self.fake_ip?;
        match &self.target {
            OutboundTarget::Domain { host, .. } => Some(host.as_str()),
            OutboundTarget::Ip(_) => None,
        }
    }

    /// 构造供 `ConnectionTracker` 登记的连接元数据。
    pub fn connection_meta(&self, network: NetworkType) -> ConnectionMeta {
        let (host, fallback_ip) = match &self.target {
            OutboundTarget::Domain { host, .. } => (host.clone(), None),
            OutboundTarget::Ip(addr) => (addr.ip().to_string(), Some(addr.ip())),
        };
        let destination_ip = self.decision.resolved_ips.first().copied().or(fallback_ip);

        ConnectionMeta {
            inbound_type: InboundType::Tun,
            network,
            host,
            destination_ip,
            destination_port: self.original.destination.port(),
            source_ip: self.original.source.ip(),
            source_port: self.original.source.port(),
            process_name: self.process.as_ref().map(|info| info.name.clone()),
            process_path: self.process.as_ref().and_then(|info| info.path.clone()),
            rule_type: self.decision.rule_type.clone(),
            rule_payload: self.decision.rule_payload.clone(),
            outbound: self.decision.outbound.clone(),
        }
    }
}

/// 统一执行 TUN 流目标归一（Fake-IP 反查）、进程查询、预筛过滤与策略路由。
pub async fn resolve_tun_flow(
    pipeline: &CorePipeline,
    endpoints: FlowEndpoints,
) -> io::Result<TunFlowDecision> {
    resolve_tun_flow_with_deadline(pipeline, endpoints, None, Instant::now() + TUN_FLOW_BUDGET)
        .await
}

/// 携带原始 UDP 负载执行 TUN UDP 流路由决策，交由路由层完成协议策略判定。
pub async fn resolve_tun_udp_flow(
    pipeline: &CorePipeline,
    endpoints: FlowEndpoints,
    udp_payload: &[u8],
) -> io::Result<TunFlowDecision> {
    resolve_tun_flow_with_deadline(
        pipeline,
        endpoints,
        Some(udp_payload),
        Instant::now() + TUN_FLOW_BUDGET,
    )
    .await
}

pub(crate) async fn resolve_tun_flow_with_deadline(
    pipeline: &CorePipeline,
    endpoints: FlowEndpoints,
    udp_payload: Option<&[u8]>,
    deadline: Instant,
) -> io::Result<TunFlowDecision> {
    let endpoints = endpoints.canonicalized();
    if endpoints.source.is_ipv4() != endpoints.destination.is_ipv4() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "原始流源和目标地址族不一致",
        ));
    }

    let destination = endpoints.destination;
    let (domain, target, fake_ip, dst_ip) =
        if pipeline.fake_ips().contains_allocatable(destination.ip()) {
        let host = pipeline
            .fake_ips()
            .get_domain(destination.ip())
            .map_err(|_| {
                crate::log::error(format_args!(
                    "Fake-IP映射不存在 flow_id={} ip={}",
                    crate::flow_log::flow_id_label(None),
                    destination.ip(),
                ));
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("Fake-IP映射不存在：{}", destination.ip()),
                )
            })?;
        (
            Some(host.clone()),
            OutboundTarget::Domain {
                host,
                port: destination.port(),
            },
            Some(destination.ip()),
            None,
        )
    } else {
        (
            None,
            OutboundTarget::Ip(destination),
            None,
            Some(destination.ip()),
        )
    };

    let process = pipeline.lookup_process(endpoints).await;
    // Fake-IP 域名目标不按入站地址族限定路由解析，保持与 Clash IP-CIDR/IP-CIDR6 及出站优先级一致。
    let family_hint = if fake_ip.is_some() {
        None
    } else {
        Some(if destination.is_ipv4() {
            IpFamily::V4
        } else {
            IpFamily::V6
        })
    };
    let request = RouteRequest {
        inbound: InboundKind::Tun,
        protocol: endpoints.protocol,
        domain,
        dst_ip,
        dst_port: destination.port(),
        ip_family_hint: family_hint,
        process_name: process.as_ref().map(|info| info.name.clone()),
        process_path: process.as_ref().and_then(|info| info.path.clone()),
        udp_payload,
    };
    let decision = pipeline.routing().route(&request).await;

    Ok(TunFlowDecision {
        original: endpoints,
        target,
        fake_ip,
        process,
        decision,
        deadline,
    })
}

/// 启动 TUN 入站，复用共享 `CorePipeline` 并保持 `CoreUnavailable` 同步停流控制语义。
pub async fn run_tun_inbound(
    tcp_stack: TcpStack,
    udp_stack: UdpStack,
    pipeline: CorePipeline,
    session: TunSessionContext,
    core_control: TunCoreFlowControl,
    udp_observer: Option<Arc<dyn UdpFlowObserver>>,
) -> io::Result<()> {
    run_tun_flows_with_core_control(
        tcp_stack,
        udp_stack,
        pipeline,
        session,
        core_control,
        udp_observer,
    )
    .await
}

/// 启动 TUN 入站，并接收入向 ICMP 端口清理与出向 ICMP 反向注入通道。
#[expect(
    clippy::too_many_arguments,
    reason = "TUN 入口决策装配需显式接收五元组、域名、fake-ip、进程与路由上下文"
)]
pub async fn run_tun_inbound_with_icmp(
    tcp_stack: TcpStack,
    udp_stack: UdpStack,
    pipeline: CorePipeline,
    session: TunSessionContext,
    core_control: TunCoreFlowControl,
    udp_observer: Option<Arc<dyn UdpFlowObserver>>,
    icmp_unreachable: Option<mpsc::Receiver<std::net::SocketAddr>>,
    icmp_inject: Option<mpsc::Sender<Vec<u8>>>,
) -> io::Result<()> {
    run_tun_flows_with_core_control_and_icmp(
        tcp_stack,
        udp_stack,
        pipeline,
        session,
        core_control,
        udp_observer,
        icmp_unreachable,
        icmp_inject,
    )
    .await
}

#[cfg(test)]
#[path = "tun_test.rs"]
mod tests;
