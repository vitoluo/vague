use std::{
    net::IpAddr,
    sync::{Arc, Mutex, Weak, atomic::Ordering},
    time::Duration,
};

use tokio::{sync::oneshot, time::Instant};

use super::forward::{PreparedUdpForward, dispatch_datagram};
use super::logical::{LogicalUdpFlow, UdpFlows};
use super::{LogicalKey, UdpFlowOperations, UdpFlowPath, lock};
use crate::{
    TunSessionContext,
    inbound::tun::TunFlowDecision,
    outbound::OutboundError,
    pipeline::{REPLAY_MIN_BUDGET, is_dial_probe_failure},
    probe::{
        LowSpeedRegistration, ProbeEvent, ProbeProtocol, ProbeTarget, ProbeTrigger,
        ProxyVerifyToken, extract_probe_target,
    },
    routing::{InboundKind, MatchSource, RouteAction, RoutingMode, protocol},
    tracker::NetworkType,
};

#[derive(Clone)]
pub(super) struct QuicProbeContext {
    pub(super) flow_id: Option<u64>,
    pub(super) target: ProbeTarget,
    pub(super) destination_port: u16,
    pub(super) source_ip: IpAddr,
    pub(super) source_port: u16,
    pub(super) dst_ip: Option<IpAddr>,
    pub(super) process_name: Option<String>,
    pub(super) process_path: Option<String>,
}

impl QuicProbeContext {
    pub(super) fn match_input(&self) -> crate::routing::matcher::MatchInput<'_> {
        let (domain, dst_ip) = match &self.target {
            ProbeTarget::Domain(d) => (Some(d.as_str()), self.dst_ip),
            ProbeTarget::Ip(ip) => (None, Some(*ip)),
        };
        crate::routing::matcher::MatchInput {
            domain,
            dst_ip,
            ip_family_hint: None,
            process_name: self.process_name.as_deref(),
            process_path: self.process_path.as_deref(),
        }
    }
}

#[derive(Default)]
pub(super) struct QuicProbeState {
    pub(super) context: Option<QuicProbeContext>,
    pub(super) in_flight_initials: u32,
    pub(super) initial_sent: bool,
    pub(super) timeout_started: bool,
    pub(super) low_speed_registered: bool,
    pub(super) timeout_cancel: Option<oneshot::Sender<()>>,
    pub(super) proxy_verify_token: Option<ProxyVerifyToken>,
    pub(super) proxy_in_flight_initials: u32,
    pub(super) proxy_initial_sent: bool,
    pub(super) cached_initial: Option<(TunFlowDecision, Vec<u8>)>,
}

pub(super) struct QuicReplayContext {
    pub(super) logical_key: LogicalKey,
    pub(super) flows: Weak<Mutex<UdpFlows>>,
    pub(super) session: TunSessionContext,
}

pub(super) enum ProxyQuicCommit {
    Closed,
    Pending,
    AlreadyInbound,
}

pub(super) enum QuicPostSendAction {
    None,
    RegisterLowSpeed(QuicProbeContext),
    SpawnTimeout(QuicProbeContext, oneshot::Receiver<()>),
}

impl PreparedUdpForward {
    pub(super) fn begin_quic_probe_send(&self, decision: &TunFlowDecision, payload: &[u8]) -> bool {
        if self.path != UdpFlowPath::Direct || !protocol::is_quic_initial(payload) {
            return false;
        }
        let Some(detector) = self.operations.probe_detector() else {
            return false;
        };
        if !detector.is_eligible(self.operations.routing_mode(), InboundKind::Tun, &decision.decision) {
            return false;
        }
        let Some(target) = extract_probe_target(&decision.target) else {
            return false;
        };
        let meta = decision.connection_meta(NetworkType::Udp);
        let input = crate::probe::detector::build_match_input(
            &target,
            meta.destination_ip,
            meta.process_name.as_deref(),
            meta.process_path.as_deref(),
        );
        let flow_id = crate::flow_log::current_flow_id();
        if detector.is_skipped_input(&target, &input) {
            crate::flow_log::log_probe_skip(flow_id, "TUN", "UDP", &target);
            return false;
        }
        self.logical.mark_quic_initial_in_flight(
            QuicProbeContext {
                flow_id,
                target,
                destination_port: decision.target.port(),
                source_ip: decision.original.source.ip(),
                source_port: decision.original.source.port(),
                dst_ip: meta.destination_ip,
                process_name: meta.process_name,
                process_path: meta.process_path,
            },
            Some((decision.clone(), payload.to_vec())),
        );
        true
    }

    pub(super) fn finish_quic_probe_send(&self, marked_in_flight: bool) {
        match self.logical.complete_quic_probe_send(marked_in_flight) {
            QuicPostSendAction::None => {}
            QuicPostSendAction::RegisterLowSpeed(ctx) => {
                register_quic_low_speed(&self.logical, self.operations.as_ref(), ctx);
            }
            QuicPostSendAction::SpawnTimeout(ctx, cancel_rx) => {
                spawn_quic_timeout(
                    Arc::clone(&self.logical),
                    Arc::clone(&self.operations),
                    ctx,
                    cancel_rx,
                    Some(QuicReplayContext {
                        logical_key: self.logical_key.clone(),
                        flows: self.flows_weak.clone(),
                        session: self.session.clone(),
                    }),
                );
            }
        }
    }

    pub(super) fn begin_proxy_quic_verify(&self, decision: &TunFlowDecision, payload: &[u8]) -> bool {
        if self.path != UdpFlowPath::Proxy
            || decision.decision.source != MatchSource::TempProbe
            || !protocol::is_quic_initial(payload)
            || self.operations.temp_probe().is_none()
            || extract_probe_target(&decision.target).is_none()
        {
            return false;
        }
        self.logical.mark_proxy_quic_in_flight()
    }

    pub(super) fn rollback_proxy_quic_send(
        &self,
        decision: &TunFlowDecision,
        marked: bool,
        err: Option<&OutboundError>,
    ) {
        if !marked || !self.logical.rollback_proxy_quic_in_flight() || self.physical.is_stopped() {
            return;
        }
        if let Some(err) = err
            && !is_dial_probe_failure(err, false)
        {
            return;
        }
        if let Some(probe_target) = extract_probe_target(&decision.target)
            && let Some(temp_probe) = self.operations.temp_probe()
        {
            temp_probe.on_dial_failed(&probe_target);
        }
    }

    pub(super) fn finish_proxy_quic_verify(&self, decision: &TunFlowDecision, marked: bool) {
        if !marked || !self.logical.reserve_proxy_quic_registration() {
            return;
        }
        let (Some(temp_probe), Some(probe_target)) = (
            self.operations.temp_probe(),
            extract_probe_target(&decision.target),
        ) else {
            return;
        };
        let Some(token) = temp_probe.begin_proxy_conn(
            &probe_target,
            Some(self.logical.flow_counter.clone()),
        ) else {
            return;
        };
        match self.logical.commit_proxy_quic_token(token.clone()) {
            ProxyQuicCommit::Closed => temp_probe.on_external_cancel(&token),
            ProxyQuicCommit::Pending => {}
            ProxyQuicCommit::AlreadyInbound => {
                if !self.logical.proxy_first_downlink_reported.swap(true, Ordering::AcqRel) {
                    temp_probe.on_first_downlink(&token);
                }
            }
        }
    }
}

pub(super) fn register_quic_low_speed(
    logical: &LogicalUdpFlow,
    operations: &dyn UdpFlowOperations,
    ctx: QuicProbeContext,
) {
    let Some(detector) = operations.probe_detector() else {
        return;
    };
    detector.register_low_speed(
        LowSpeedRegistration {
            flow_id: ctx.flow_id,
            target: ctx.target,
            protocol: ProbeProtocol::Quic,
            inbound: InboundKind::Tun,
            source_ip: ctx.source_ip,
            source_port: ctx.source_port,
            destination_port: ctx.destination_port,
            dst_ip: ctx.dst_ip,
            process_name: ctx.process_name,
            process_path: ctx.process_path,
        },
        logical.flow_counter.clone(),
    );
}

pub(super) fn spawn_quic_timeout(
    logical: Arc<LogicalUdpFlow>,
    operations: Arc<dyn UdpFlowOperations>,
    ctx: QuicProbeContext,
    cancel_rx: oneshot::Receiver<()>,
    replay_ctx: Option<QuicReplayContext>,
) {
    let Some(detector) = operations.probe_detector() else {
        let _ = logical.take_cached_initial();
        return;
    };
    let timeout = Duration::from_secs(u64::from(detector.config().connect_timeout_seconds));
    let deadline = Instant::now() + timeout;
    let flow_id = ctx.flow_id.or_else(crate::flow_log::current_flow_id);
    let task = async move {
        tokio::select! {
            biased;
            _ = cancel_rx => {
                let _ = logical.take_cached_initial();
                return;
            }
            _ = tokio::time::sleep_until(deadline) => {}
        }
        if logical.closed.load(Ordering::Acquire)
            || logical.has_inbound.load(Ordering::Acquire)
            || operations.routing_mode() != RoutingMode::Rule
            || !detector.config().enabled
            || detector.is_skipped_input(&ctx.target, &ctx.match_input())
        {
            let _ = logical.take_cached_initial();
            return;
        }
        // 在 emit_event 之前先取出缓存，防止同步 close_direct_hook -> close_quic_probe 提前清空。
        let cached = logical.take_cached_initial();
        detector.emit_event(ProbeEvent {
            flow_id,
            target: ctx.target.clone(),
            protocol: ProbeProtocol::Quic,
            trigger: ProbeTrigger::QuicInitialTimeout,
            inbound: InboundKind::Tun,
            destination_port: ctx.destination_port,
            source_ip: ctx.source_ip,
            source_port: ctx.source_port,
        });
        let (Some((original_decision, payload)), Some(replay_ctx)) = (cached, replay_ctx) else {
            return;
        };
        replay_quic_initial_via_temp_probe(
            &operations,
            &ctx.target,
            flow_id.unwrap_or(0),
            original_decision,
            payload,
            replay_ctx,
        )
        .await;
    };
    if let Some(fid) = flow_id {
        tokio::spawn(crate::flow_log::scope_flow_id(fid, task));
    } else {
        tokio::spawn(task);
    }
}

async fn replay_quic_initial_via_temp_probe(
    operations: &Arc<dyn UdpFlowOperations>,
    target: &ProbeTarget,
    flow_id: u64,
    original_decision: TunFlowDecision,
    payload: Vec<u8>,
    replay_ctx: QuicReplayContext,
) {
    if replay_ctx.session.is_stopping() {
        return;
    }
    let Some(temp_probe) = operations.temp_probe() else {
        return;
    };
    if !temp_probe.has_temp_route(target) {
        return;
    }
    let Some(probe_group) = temp_probe.effective_probe_group() else {
        return;
    };
    let Some(flows_arc) = replay_ctx.flows.upgrade() else {
        return;
    };
    let cleanup = lock(&flows_arc).close_by_logical_key(&replay_ctx.logical_key);
    cleanup.finish();

    let mut proxy_decision = original_decision;
    proxy_decision.decision.action = RouteAction::Proxy(probe_group.clone());
    proxy_decision.decision.source = MatchSource::TempProbe;
    proxy_decision.decision.rule_type = "TEMP-PROBE".to_owned();
    proxy_decision.decision.rule_payload.clear();
    proxy_decision.decision.outbound = probe_group;
    proxy_decision.deadline = Instant::now() + REPLAY_MIN_BUDGET;

    if let Err(err) = dispatch_datagram(
        &flows_arc,
        operations.as_ref(),
        &replay_ctx.session,
        flow_id,
        &proxy_decision,
        UdpFlowPath::Proxy,
        &payload,
    )
    .await
    {
        crate::flow_log::log_io_error(
            Some(flow_id),
            "QUIC Initial超时重放",
            &target.to_string(),
            &err,
            replay_ctx.session.is_stopping(),
        );
    }
}

pub(super) fn report_proxy_quic_open_failure(
    operations: &dyn UdpFlowOperations,
    session: &TunSessionContext,
    decision: &TunFlowDecision,
    path: UdpFlowPath,
    payload: &[u8],
    err: Option<&OutboundError>,
) {
    if path != UdpFlowPath::Proxy
        || decision.decision.source != MatchSource::TempProbe
        || !protocol::is_quic_initial(payload)
        || session.is_stopping()
    {
        return;
    }
    if let Some(err) = err
        && !is_dial_probe_failure(err, false)
    {
        return;
    }
    if let Some(probe_target) = extract_probe_target(&decision.target)
        && let Some(temp_probe) = operations.temp_probe()
    {
        temp_probe.on_dial_failed(&probe_target);
    }
}

pub(super) fn report_proxy_quic_first_downlink(
    logical: &LogicalUdpFlow,
    operations: &dyn UdpFlowOperations,
) {
    // 热路径先做无锁快判，已关闭或已上报后不再进入 quic_probe 锁。
    if logical.closed.load(Ordering::Acquire)
        || logical.proxy_first_downlink_reported.load(Ordering::Acquire)
    {
        return;
    }
    let token = {
        let state = lock(&logical.quic_probe);
        if logical.closed.load(Ordering::Acquire) {
            return;
        }
        state.proxy_verify_token.clone()
    };
    let Some(token) = token else {
        return;
    };
    if !logical.proxy_first_downlink_reported.swap(true, Ordering::AcqRel)
        && let Some(temp_probe) = operations.temp_probe()
    {
        temp_probe.on_first_downlink(&token);
    }
}

pub(super) fn maybe_register_quic_low_speed_on_recv(
    logical: &LogicalUdpFlow,
    operations: &dyn UdpFlowOperations,
) {
    let ctx = {
        let mut state = lock(&logical.quic_probe);
        if logical.closed.load(Ordering::Acquire)
            || state.low_speed_registered
            || (!state.initial_sent && state.in_flight_initials == 0)
        {
            return;
        }
        let Some(ctx) = state.context.clone() else {
            return;
        };
        state.low_speed_registered = true;
        ctx
    };
    register_quic_low_speed(logical, operations, ctx);
}

#[cfg(test)]
#[path = "quic_probe_test.rs"]
mod tests;
