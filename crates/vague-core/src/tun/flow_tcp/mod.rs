use std::{io, net::IpAddr, sync::Arc};

use futures_util::future::BoxFuture;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::watch,
    time::Instant,
};

use crate::{
    dns::{DnsResolver, DnsTcpSession, TcpDnsClassifier},
    inbound::tun::{TUN_FLOW_BUDGET, TunFlowDecision, resolve_tun_flow_with_deadline},
    outbound::{OutboundError, OutboundTarget, OutboundTcpStream, RejectOutbound, RejectOutcome},
    pipeline::{CorePipeline, ManagedTcpStream},
    probe::{LowSpeedStartMode, TempProbeCoordinator},
    routing::process_exclusion::FlowEndpoints,
    routing::process_lookup::ProcessInfo,
    routing::{IpFamily, RouteAction},
    tracker::NetworkType,
    tun_flow::{TunSessionContext, TunSessionId},
};

use super::TcpStream;

mod direct;
#[path = "io.rs"]
mod tcp_io;
mod proxy;

use self::tcp_io::CountedIo;

const EARLY_SERVER_READ_SIZE: usize = 8192;

trait TcpFlowStream: AsyncRead + AsyncWrite + Unpin + Send + Sync {
    fn source(&self) -> std::net::SocketAddr;
    fn destination(&self) -> std::net::SocketAddr;
}

impl TcpFlowStream for TcpStream {
    fn source(&self) -> std::net::SocketAddr {
        TcpStream::source(self)
    }

    fn destination(&self) -> std::net::SocketAddr {
        TcpStream::destination(self)
    }
}

type CountedClient = CountedIo<Box<dyn TcpFlowStream>>;

/// 将外部依赖收敛在私有入口，确保单元测试与生产执行相同的策略与出站分支。
trait TcpFlowOperations: Sync {
    fn resolve<'a>(
        &'a self,
        original: FlowEndpoints,
        deadline: Instant,
    ) -> BoxFuture<'a, io::Result<TunFlowDecision>>;

    fn connect_tcp<'a>(
        &'a self,
        action: &'a RouteAction,
        target: OutboundTarget,
        resolved_ips: &'a [IpAddr],
        family_hint: Option<IpFamily>,
        deadline: Instant,
        cancel: &'a mut watch::Receiver<bool>,
    ) -> BoxFuture<'a, Result<OutboundTcpStream, OutboundError>>;

    fn connect_managed_tcp<'a>(
        &'a self,
        flow: &'a TunFlowDecision,
        cancel: &'a mut watch::Receiver<bool>,
    ) -> BoxFuture<'a, Result<ManagedTcpStream, OutboundError>>;

    fn attach_tcp_tracking(
        &self,
        stream: OutboundTcpStream,
        flow: &TunFlowDecision,
    ) -> ManagedTcpStream;

    fn temp_probe(&self) -> Option<Arc<TempProbeCoordinator>> {
        None
    }

    fn attach_verified_tcp(
        &self,
        stream: OutboundTcpStream,
        flow: &TunFlowDecision,
        _has_early_downlink: bool,
    ) -> ManagedTcpStream {
        self.attach_tcp_tracking(stream, flow)
    }

    fn reject_tcp<'a>(
        &'a self,
        action: &'a RouteAction,
        client: &'a mut CountedClient,
    ) -> BoxFuture<'a, io::Result<RejectOutcome>>;

    fn serve_dns<'a>(
        &'a self,
        dns: DnsTcpSession,
        client: &'a mut CountedClient,
    ) -> BoxFuture<'a, io::Result<()>>;

    fn serve_real_dns<'a>(
        &'a self,
        dns: DnsTcpSession,
        client: &'a mut CountedClient,
    ) -> BoxFuture<'a, io::Result<()>> {
        self.serve_dns(dns, client)
    }
}

struct ProductionTcpFlowOperations<'a> {
    pipeline: &'a CorePipeline,
    resolver: &'a DnsResolver,
    session_id: TunSessionId,
}

impl TcpFlowOperations for ProductionTcpFlowOperations<'_> {
    fn resolve<'a>(
        &'a self,
        original: FlowEndpoints,
        deadline: Instant,
    ) -> BoxFuture<'a, io::Result<TunFlowDecision>> {
        Box::pin(resolve_tun_flow_with_deadline(self.pipeline, original, None, deadline))
    }

    fn connect_tcp<'a>(
        &'a self,
        action: &'a RouteAction,
        target: OutboundTarget,
        resolved_ips: &'a [IpAddr],
        family_hint: Option<IpFamily>,
        deadline: Instant,
        cancel: &'a mut watch::Receiver<bool>,
    ) -> BoxFuture<'a, Result<OutboundTcpStream, OutboundError>> {
        Box::pin(self.pipeline.connect_tcp(
            action,
            target,
            resolved_ips,
            family_hint,
            deadline,
            cancel,
        ))
    }

    fn connect_managed_tcp<'a>(
        &'a self,
        flow: &'a TunFlowDecision,
        cancel: &'a mut watch::Receiver<bool>,
    ) -> BoxFuture<'a, Result<ManagedTcpStream, OutboundError>> {
        let meta = flow.connection_meta(NetworkType::Tcp);
        Box::pin(self.pipeline.connect_managed_tcp(
            &flow.decision,
            flow.target.clone(),
            flow.ip_family_hint(),
            meta,
            flow.deadline,
            cancel,
        ))
    }

    fn attach_tcp_tracking(
        &self,
        stream: OutboundTcpStream,
        flow: &TunFlowDecision,
    ) -> ManagedTcpStream {
        self.pipeline.attach_tcp_tracking(
            stream,
            flow.decision.track_policy,
            flow.connection_meta(NetworkType::Tcp),
        )
    }

    fn temp_probe(&self) -> Option<Arc<TempProbeCoordinator>> {
        Some(self.pipeline.temp_probe_arc())
    }

    fn attach_verified_tcp(
        &self,
        stream: OutboundTcpStream,
        flow: &TunFlowDecision,
        has_early_downlink: bool,
    ) -> ManagedTcpStream {
        self.pipeline.attach_verified_tcp(
            stream,
            &flow.decision,
            &flow.target,
            flow.connection_meta(NetworkType::Tcp),
            LowSpeedStartMode::Immediate { baseline_bytes: 0 },
            has_early_downlink,
        )
    }

    fn reject_tcp<'a>(
        &'a self,
        action: &'a RouteAction,
        client: &'a mut CountedClient,
    ) -> BoxFuture<'a, io::Result<RejectOutcome>> {
        Box::pin(RejectOutbound.reject_tcp(action, client))
    }

    fn serve_dns<'a>(
        &'a self,
        dns: DnsTcpSession,
        client: &'a mut CountedClient,
    ) -> BoxFuture<'a, io::Result<()>> {
        let resolver = self.resolver;
        let session_id = self.session_id;
        let routing = self.pipeline.routing();
        Box::pin(async move {
            dns.serve_for_session_with_routing(client, resolver, session_id, Some(routing))
                .await
                .map_err(io::Error::other)
        })
    }

    fn serve_real_dns<'a>(
        &'a self,
        dns: DnsTcpSession,
        client: &'a mut CountedClient,
    ) -> BoxFuture<'a, io::Result<()>> {
        let resolver = self.resolver;
        let session_id = self.session_id;
        Box::pin(async move {
            dns.serve_real_for_session(client, resolver, session_id)
                .await
                .map_err(io::Error::other)
        })
    }
}

/// 单个 TUN TCP 流最终走向的路径。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpFlowPath {
    Direct,
    Dns,
    SsProxy,
    Rejected,
    Unknown,
}

/// 单个 TUN TCP 流结束原因。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpCloseReason {
    Completed,
    DnsCompleted,
    Rejected,
    SessionStopped,
    ClassificationFailed,
    PolicyFailed,
    PreparationFailed,
    IoError,
}

/// 单个 TUN TCP 流的策略及转发结果。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TcpFlowReport {
    pub session_id: TunSessionId,
    pub original: FlowEndpoints,
    pub effective_target: Option<OutboundTarget>,
    pub process: Option<ProcessInfo>,
    pub excluded_dns: bool,
    pub path: TcpFlowPath,
    pub close_reason: TcpCloseReason,
    pub bytes_from_client: u64,
    pub bytes_to_client: u64,
    pub error_kind: Option<io::ErrorKind>,
}

impl TcpFlowReport {
    fn new(session_id: TunSessionId, original: FlowEndpoints) -> Self {
        Self {
            session_id,
            original,
            effective_target: None,
            process: None,
            excluded_dns: false,
            path: TcpFlowPath::Unknown,
            close_reason: TcpCloseReason::Completed,
            bytes_from_client: 0,
            bytes_to_client: 0,
            error_kind: None,
        }
    }

    fn record_client_bytes(&mut self, client: &CountedClient) {
        self.bytes_from_client = client.read_bytes;
        self.bytes_to_client = client.written_bytes;
    }

    fn record_error(&mut self, reason: TcpCloseReason, error: io::Error) {
        self.close_reason = reason;
        self.error_kind = Some(error.kind());
    }
}

/// 处理一条已由 netstack 接受的 TCP 流，统一经 `CorePipeline` 路由与出站。
pub async fn forward_tcp(
    stream: TcpStream,
    session: TunSessionContext,
    pipeline: &CorePipeline,
) -> TcpFlowReport {
    let session = session.new_flow();
    let flow_id = session.id().get();
    crate::flow_log::scope_flow_id(
        flow_id,
        forward_tcp_with_pipeline(stream, session, pipeline),
    )
    .await
}

pub(crate) async fn forward_tcp_with_pipeline(
    stream: TcpStream,
    session: TunSessionContext,
    pipeline: &CorePipeline,
) -> TcpFlowReport {
    let session_id = session.id();
    let resolver = pipeline.dns();
    let operations = ProductionTcpFlowOperations {
        pipeline,
        resolver,
        session_id,
    };
    crate::flow_log::scope_flow_id(
        session_id.get(),
        forward_tcp_with(Box::new(stream), session, &operations),
    )
    .await
}

async fn forward_tcp_with(
    stream: Box<dyn TcpFlowStream>,
    mut session: TunSessionContext,
    operations: &dyn TcpFlowOperations,
) -> TcpFlowReport {
    let original = FlowEndpoints::from_tcp(stream.source(), stream.destination()).canonicalized();
    let mut report = TcpFlowReport::new(session.id(), original);
    let mut client = CountedIo::new(stream);
    let Some(flow) = resolve_tun_flow(operations, original, &mut session, &mut report).await else {
        return report;
    };
    match flow.action() {
        RouteAction::Reject | RouteAction::RejectDrop => {
            handle_reject_tcp(operations, &flow, &mut client, &mut session, &mut report).await;
        }
        RouteAction::Direct => {
            direct::handle_direct_tcp(operations, &flow, &mut client, &mut session, &mut report).await;
        }
        RouteAction::Proxy(_) => {
            proxy::handle_proxy_tcp(operations, &flow, &mut client, &mut session, &mut report).await;
        }
    }
    report
}

async fn resolve_tun_flow(
    operations: &dyn TcpFlowOperations,
    original: FlowEndpoints,
    session: &mut TunSessionContext,
    report: &mut TcpFlowReport,
) -> Option<TunFlowDecision> {
    if session.is_stopping() {
        report.close_reason = TcpCloseReason::SessionStopped;
        return None;
    }
    let deadline = Instant::now() + TUN_FLOW_BUDGET;
    let flow = tokio::select! {
        biased;
        _ = session.stopped() => {
            report.close_reason = TcpCloseReason::SessionStopped;
            return None;
        }
        result = operations.resolve(original, deadline) => match result {
            Ok(flow) => flow,
            Err(error) => {
                crate::log::error(format_args!(
                    "TUN TCP策略解析失败 flow_id={} source={} destination={}：{error}",
                    session.id(), original.source, original.destination,
                ));
                report.record_error(TcpCloseReason::PolicyFailed, error);
                return None;
            }
        }
    };
    record_decision(report, &flow);
    if let (Some(fake_ip), OutboundTarget::Domain { host, port }) = (flow.fake_ip, &flow.target) {
        crate::flow_log::log_fake_ip_restore(session.id().get(), "TCP", fake_ip, host, *port);
    }
    crate::flow_log::log_route_hit(
        session.id().get(),
        "TUN",
        "TCP",
        flow.original.source,
        &crate::flow_log::format_outbound_target(&flow.target),
        &flow.decision,
    );
    Some(flow)
}

async fn handle_reject_tcp(
    operations: &dyn TcpFlowOperations,
    flow: &TunFlowDecision,
    client: &mut CountedClient,
    session: &mut TunSessionContext,
    report: &mut TcpFlowReport,
) {
    report.path = TcpFlowPath::Rejected;
    let reject_result = tokio::select! {
        biased;
        _ = session.stopped() => {
            report.close_reason = TcpCloseReason::SessionStopped;
            report.record_client_bytes(client);
            return;
        }
        result = operations.reject_tcp(flow.action(), client) => result,
    };
    report.record_client_bytes(client);
    match reject_result {
        Ok(_) => report.close_reason = TcpCloseReason::Rejected,
        Err(error) if error.kind() == io::ErrorKind::Interrupted && session.is_stopping() => {
            report.close_reason = TcpCloseReason::SessionStopped;
        }
        Err(error) => report.record_error(TcpCloseReason::IoError, error),
    }
}

async fn serve_dns_session(
    operations: &dyn TcpFlowOperations,
    classifier: TcpDnsClassifier,
    client: &mut CountedClient,
    session: &mut TunSessionContext,
    report: &mut TcpFlowReport,
    real_dns: bool,
) {
    report.path = TcpFlowPath::Dns;
    let Some(dns_session) = classifier.into_dns_session() else {
        report.record_client_bytes(client);
        report.record_error(
            TcpCloseReason::ClassificationFailed,
            io::Error::new(io::ErrorKind::InvalidData, "DNS分类器未保留首帧"),
        );
        return;
    };
    let served = tokio::select! {
        biased;
        _ = session.stopped() => None,
        result = if real_dns {
            operations.serve_real_dns(dns_session, client)
        } else {
            operations.serve_dns(dns_session, client)
        } => Some(result),
    };
    report.record_client_bytes(client);
    match served {
        None => report.close_reason = TcpCloseReason::SessionStopped,
        Some(Ok(())) => report.close_reason = TcpCloseReason::DnsCompleted,
        Some(Err(error)) if error.kind() == io::ErrorKind::Interrupted && session.is_stopping() => {
            report.close_reason = TcpCloseReason::SessionStopped;
        }
        Some(Err(error)) => {
            crate::flow_log::log_io_error(
                Some(session.id().get()),
                "TUN TCP DNS转发",
                &report.original.destination.to_string(),
                &error,
                session.is_stopping(),
            );
            report.record_error(TcpCloseReason::IoError, error);
        }
    }
}

fn record_decision(report: &mut TcpFlowReport, flow: &TunFlowDecision) {
    report.process = flow.process.clone();
    report.excluded_dns = flow.is_excluded_dns();
    report.effective_target = Some(flow.target.clone());
}

#[cfg(test)]
mod test_support;

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
