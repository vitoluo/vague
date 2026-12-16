use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use futures_util::future::BoxFuture;
use tokio::{
    sync::{mpsc, oneshot, watch},
    time::{Instant, timeout_at},
};
use vague_platform::socket_process::LocalUdpEndpoints;

use super::udp::{UdpReceiver, UdpSender};
use crate::{
    TunSessionContext, TunSessionId,
    inbound::tun::{TunFlowDecision, resolve_tun_flow_with_deadline},
    outbound::{OutboundError, OutboundUdpSession},
    pipeline::CorePipeline,
    probe::{ProbeDetector, TempProbeCoordinator},
    routing::process_exclusion::FlowEndpoints,
    routing::{IpFamily, RouteAction, RoutingMode},
    tracker::{CloseCallback, ConnectionGuard, NetworkType},
};

mod forward;
mod logical;
mod quic_probe;
mod reject;

pub(crate) const MAX_UDP_FLOWS_PER_SOURCE: usize = 128;
pub(crate) const MAX_UDP_FLOWS_TOTAL: usize = 4096;
pub(crate) const UDP_IDLE_TIMEOUT_BIDIRECTIONAL: Duration = Duration::from_secs(60);
pub(crate) const UDP_IDLE_TIMEOUT_PROBE: Duration = Duration::from_secs(30);
pub(crate) const UDP_DOWNLINK_ONLY_TIMEOUT: Duration = Duration::from_secs(15);

type SendFuture<'a> = Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

#[derive(Clone, Copy, Debug)]
struct UdpLimits {
    per_source: usize,
    total: usize,
}

impl Default for UdpLimits {
    fn default() -> Self {
        Self {
            per_source: MAX_UDP_FLOWS_PER_SOURCE,
            total: MAX_UDP_FLOWS_TOTAL,
        }
    }
}

/// UDP 流转外发逻辑通道时依赖的外部能力抽象，便于单元测试注入可控桩件。
trait UdpFlowOperations: Send + Sync {
    fn resolve<'a>(
        &'a self,
        endpoints: FlowEndpoints,
        udp_payload: &'a [u8],
        deadline: Instant,
    ) -> BoxFuture<'a, io::Result<TunFlowDecision>>;

    fn open_udp<'a>(
        &'a self,
        action: &'a RouteAction,
    ) -> BoxFuture<'a, Result<OutboundUdpSession, OutboundError>>;

    fn direct_interface_index(&self, decision: &TunFlowDecision) -> u32;

    fn proxy_endpoint(&self) -> io::Result<SocketAddr>;

    fn check_fake_mapping(&self, fake_ip: IpAddr, domain: &str) -> io::Result<()>;

    fn resolve_fake_ips<'a>(
        &'a self,
        domain: &'a str,
        ipv4: bool,
        deadline: Instant,
        session_id: TunSessionId,
    ) -> BoxFuture<'a, Vec<IpAddr>>;

    fn dns_query_wire<'a>(
        &'a self,
        wire: &'a [u8],
        session_id: TunSessionId,
        real: bool,
    ) -> BoxFuture<'a, io::Result<Vec<u8>>>;

    fn register_connection(
        &self,
        decision: &TunFlowDecision,
        close_cb: Option<CloseCallback>,
    ) -> ConnectionGuard;

    fn list_local_udp_endpoints(&self) -> BoxFuture<'_, io::Result<LocalUdpEndpoints>> {
        Box::pin(async {
            tokio::task::spawn_blocking(crate::platform::socket_process::list_local_udp_endpoints)
                .await
                .map_err(|error| io::Error::other(format!("本地 UDP 端点巡检任务失败：{error}")))?
        })
    }

    fn routing_mode(&self) -> RoutingMode {
        RoutingMode::Direct
    }

    fn probe_detector(&self) -> Option<Arc<ProbeDetector>> {
        None
    }

    fn temp_probe(&self) -> Option<Arc<TempProbeCoordinator>> {
        None
    }
}

struct ProductionUdpFlowOperations {
    pipeline: CorePipeline,
}

impl UdpFlowOperations for ProductionUdpFlowOperations {
    fn resolve<'a>(
        &'a self,
        endpoints: FlowEndpoints,
        udp_payload: &'a [u8],
        deadline: Instant,
    ) -> BoxFuture<'a, io::Result<TunFlowDecision>> {
        Box::pin(async move {
            resolve_tun_flow_with_deadline(&self.pipeline, endpoints, Some(udp_payload), deadline)
                .await
        })
    }

    fn open_udp<'a>(
        &'a self,
        action: &'a RouteAction,
    ) -> BoxFuture<'a, Result<OutboundUdpSession, OutboundError>> {
        Box::pin(self.pipeline.open_udp(action))
    }

    fn direct_interface_index(&self, decision: &TunFlowDecision) -> u32 {
        let Some(table) = self.pipeline.active_routes().load() else {
            return 0;
        };
        let lookup_ip = decision
            .decision
            .resolved_ips
            .first()
            .copied()
            .unwrap_or(decision.original.destination.ip());
        table.select_interface(lookup_ip).unwrap_or(0)
    }

    fn proxy_endpoint(&self) -> io::Result<SocketAddr> {
        self.pipeline
            .ss_outbound()
            .filter(|outbound| !outbound.is_stopped())
            .map(|outbound| outbound.config().endpoint())
            .ok_or_else(core_unavailable_error)
    }

    fn check_fake_mapping(&self, fake_ip: IpAddr, domain: &str) -> io::Result<()> {
        let current = match self.pipeline.fake_ips().get_domain(fake_ip) {
            Ok(domain) => domain,
            Err(error) => {
                crate::log::error(format_args!(
                    "TUN Fake-IP映射读取失败 flow_id={} fake_ip={}：{error}",
                    crate::flow_log::flow_id_label(None),
                    fake_ip,
                ));
                return Err(mapping_error());
            }
        };
        if current != domain {
            crate::log::error(format_args!(
                "TUN Fake-IP映射不匹配 flow_id={} fake_ip={} expected={} actual={}",
                crate::flow_log::flow_id_label(None),
                fake_ip,
                domain,
                current,
            ));
            return Err(mapping_error());
        }
        Ok(())
    }

    fn resolve_fake_ips<'a>(
        &'a self,
        domain: &'a str,
        ipv4: bool,
        deadline: Instant,
        session_id: TunSessionId,
    ) -> BoxFuture<'a, Vec<IpAddr>> {
        let family = if ipv4 { IpFamily::V4 } else { IpFamily::V6 };
        let flow_id = session_id.get();
        Box::pin(crate::flow_log::scope_flow_id(flow_id, async move {
            match timeout_at(deadline, self.pipeline.domain_resolver().resolve(domain, Some(family))).await {
                Ok(Ok(ips)) => ips,
                Ok(Err(error)) => {
                    crate::log::error(format_args!(
                        "读取Fake-IP本地候选来源失败 flow_id={flow_id} domain={domain}：{error}",
                    ));
                    Vec::new()
                }
                Err(_) => {
                    crate::log::warning(format_args!(
                        "读取Fake-IP本地候选来源超时 flow_id={flow_id} domain={domain}",
                    ));
                    Vec::new()
                }
            }
        }))
    }

    fn dns_query_wire<'a>(
        &'a self,
        wire: &'a [u8],
        session_id: TunSessionId,
        real: bool,
    ) -> BoxFuture<'a, io::Result<Vec<u8>>> {
        Box::pin(async move {
            let response = if real {
                self.pipeline.dns().query_wire_real_for_session(wire, session_id).await
            } else {
                self.pipeline
                    .dns()
                    .query_wire_for_session_with_routing(wire, session_id, Some(self.pipeline.routing()))
                    .await
            }
            .map_err(io::Error::other)?;
            Ok(response.wire)
        })
    }

    fn register_connection(
        &self,
        decision: &TunFlowDecision,
        close_cb: Option<CloseCallback>,
    ) -> ConnectionGuard {
        let meta = decision.connection_meta(NetworkType::Udp);
        self.pipeline.tracker().register(meta, close_cb)
    }

    fn routing_mode(&self) -> RoutingMode {
        self.pipeline.routing().mode()
    }

    fn probe_detector(&self) -> Option<Arc<ProbeDetector>> {
        Some(self.pipeline.probe_arc())
    }

    fn temp_probe(&self) -> Option<Arc<TempProbeCoordinator>> {
        Some(self.pipeline.temp_probe_arc())
    }
}

trait UdpFlowSender: Send + Sync {
    fn send_to<'a>(
        &'a self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &'a [u8],
    ) -> SendFuture<'a>;
}

impl UdpFlowSender for UdpSender {
    fn send_to<'a>(
        &'a self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &'a [u8],
    ) -> SendFuture<'a> {
        Box::pin(UdpSender::send_to(self, source, destination, payload))
    }
}

/// 传输层物理关联的出站复用键：直连按地址族与出口索引区分，代理按策略目标与端点区分。
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum UdpOutboundKey {
    Direct {
        ipv4: bool,
        interface_index: u32,
    },
    Proxy {
        target_name: String,
        endpoint: SocketAddr,
    },
}

/// 追踪层逻辑流的目标键：真实 IP 或已反查的 Fake-IP 域名目标。
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum LogicalTargetKey {
    Ip(SocketAddr),
    FakeDomain {
        fake_ip: IpAddr,
        domain: String,
        port: u16,
    },
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct PhysicalKey {
    source: SocketAddr,
    outbound: UdpOutboundKey,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct LogicalKey {
    source: SocketAddr,
    target: LogicalTargetKey,
    outbound: UdpOutboundKey,
}

/// 单个 TUN UDP 报文经过的路径。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpFlowPath {
    Direct,
    Dns,
    Proxy,
    Rejected,
    Dropped,
}

/// UDP 报文记录的流向。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpFlowDirection {
    ToOutbound,
    ToDns,
    ToClient,
}

/// 物理关联的用途，用于关闭记录。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpAssociationKind {
    DirectReal,
    DirectFakeIp,
    ProxyReal,
    ProxyFakeIp,
}

/// UDP 关联或逻辑流的关闭原因。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpCloseReason {
    Stopped,
    Idle,
    PortUnreachable,
    MappingChanged,
    SocketError,
    Evicted,
    ClosedByTracker,
}

/// UDP 流量元数据事件，供诊断或测试观测。
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum UdpFlowEvent {
    Packet {
        session: TunSessionId,
        decision: TunFlowDecision,
        outbound: Option<UdpOutboundKey>,
        path: UdpFlowPath,
        direction: UdpFlowDirection,
        bytes: usize,
    },
    Returned {
        session: TunSessionId,
        client: SocketAddr,
        actual_source: SocketAddr,
        visible_source: SocketAddr,
        outbound: UdpOutboundKey,
        association: UdpAssociationKind,
        bytes: usize,
    },
    Closed {
        session: TunSessionId,
        source: SocketAddr,
        outbound: UdpOutboundKey,
        association: UdpAssociationKind,
        reason: UdpCloseReason,
        summary: UdpAssociationSummary,
    },
}

/// 物理关联关闭时的累计双向字节汇总。
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UdpAssociationSummary {
    pub outbound_bytes: u64,
    pub inbound_bytes: u64,
}

/// 向上层提供 TUN UDP 流路径、数据方向及物理关联关闭事件。
pub trait UdpFlowObserver: Send + Sync {
    fn observe(&self, event: UdpFlowEvent);
}

/// 将 netstack UDP 数据报按统一策略分发至直连、DNS 或多用户 SS 代理双层关联。
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_udp_forwarder(
    receiver: UdpReceiver,
    sender: UdpSender,
    pipeline: CorePipeline,
    ss_revisions: watch::Receiver<u64>,
    session: TunSessionContext,
    observer: Option<Arc<dyn UdpFlowObserver>>,
    icmp_unreachable: Option<mpsc::Receiver<SocketAddr>>,
    icmp_inject: Option<mpsc::Sender<Vec<u8>>>,
    started: oneshot::Sender<()>,
) -> io::Result<()> {
    let operations: Arc<dyn UdpFlowOperations> = Arc::new(ProductionUdpFlowOperations { pipeline });
    forward::run_udp_forwarder_with(
        receiver,
        Arc::new(sender),
        operations,
        ss_revisions,
        session,
        observer,
        icmp_unreachable,
        icmp_inject,
        UdpLimits::default(),
        started,
    )
    .await
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn timeout_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, message)
}

fn cancelled_error() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "TUN会话已停止")
}

fn closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "UDP关联已关闭")
}

fn core_unavailable_error() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "代理核心不可用")
}

fn mapping_error() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "Fake-IP映射已变化或不存在")
}

#[cfg(test)]
mod test_support;

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
