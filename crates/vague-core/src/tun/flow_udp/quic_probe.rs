use std::{
    net::IpAddr,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use tokio::{sync::oneshot, time::Instant};

use super::forward::PreparedUdpForward;
use super::logical::LogicalUdpFlow;
use super::{UdpFlowOperations, UdpFlowPath, lock};
use crate::{
    TunSessionContext,
    inbound::tun::TunFlowDecision,
    outbound::OutboundError,
    pipeline::is_dial_probe_failure,
    probe::{
        LowSpeedRegistration, LowSpeedStartMode, ProbeEvent, ProbeProtocol, ProbeTarget,
        ProbeTrigger, ProxyVerifyToken, extract_probe_target,
    },
    routing::{InboundKind, MatchSource, RoutingMode, protocol},
    tracker::{InboundType, NetworkType, TrafficCounter},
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
    pub(super) has_inbound: bool,
    pub(super) closed: bool,
    pub(super) timeout_cancel: Option<oneshot::Sender<()>>,
    pub(super) proxy_verify_token: Option<ProxyVerifyToken>,
    pub(super) proxy_in_flight_initials: u32,
    pub(super) proxy_initial_sent: bool,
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
        let input = crate::probe::detector::match_input_from_meta(&target, &meta);
        let flow_id = crate::flow_log::current_flow_id();
        if detector.is_skipped_input(&target, &input) {
            crate::flow_log::log_probe_skip(flow_id, "TUN", "UDP", &target);
            return false;
        }
        self.logical.mark_quic_initial_in_flight(QuicProbeContext {
            flow_id,
            target,
            destination_port: decision.target.port(),
            source_ip: decision.original.source.ip(),
            source_port: decision.original.source.port(),
            dst_ip: meta.destination_ip,
            process_name: meta.process_name,
            process_path: meta.process_path,
        });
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
        let baseline_bytes = self
            .logical
            .counter
            .as_ref()
            .map_or(0, TrafficCounter::current_download);
        let Some(token) = temp_probe.begin_proxy_conn(
            &probe_target,
            self.logical.tracker_id,
            self.logical.counter.clone(),
            LowSpeedStartMode::Immediate { baseline_bytes },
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
    let (Some(detector), Some(conn_id), Some(counter)) = (
        operations.probe_detector(),
        logical.tracker_id,
        logical.counter.as_ref(),
    ) else {
        return;
    };
    detector.register_low_speed(
        conn_id,
        LowSpeedRegistration {
            flow_id: ctx.flow_id,
            target: ctx.target,
            protocol: ProbeProtocol::Quic,
            inbound: InboundType::Tun,
            source_ip: ctx.source_ip,
            source_port: ctx.source_port,
            destination_port: ctx.destination_port,
        },
        counter.clone(),
        LowSpeedStartMode::Immediate {
            baseline_bytes: counter.current_download(),
        },
    );
}

pub(super) fn spawn_quic_timeout(
    logical: Arc<LogicalUdpFlow>,
    operations: Arc<dyn UdpFlowOperations>,
    ctx: QuicProbeContext,
    cancel_rx: oneshot::Receiver<()>,
) {
    let Some(detector) = operations.probe_detector() else {
        return;
    };
    let timeout = Duration::from_secs(u64::from(detector.config().connect_timeout_seconds));
    let deadline = Instant::now() + timeout;
    let flow_id = ctx.flow_id.or_else(crate::flow_log::current_flow_id);
    let task = async move {
        tokio::select! {
            biased;
            _ = cancel_rx => return,
            _ = tokio::time::sleep_until(deadline) => {}
        }
        if logical.closed.load(Ordering::Acquire)
            || logical.has_inbound.load(Ordering::Acquire)
            || operations.routing_mode() != RoutingMode::Rule
            || !detector.config().enabled
            || detector.is_skipped_input(&ctx.target, &ctx.match_input())
        {
            return;
        }
        detector.emit_event(ProbeEvent {
            flow_id,
            target: ctx.target,
            protocol: ProbeProtocol::Quic,
            trigger: ProbeTrigger::QuicInitialTimeout,
            inbound: InboundType::Tun,
            connection_id: logical.tracker_id,
            destination_port: ctx.destination_port,
            source_ip: ctx.source_ip,
            source_port: ctx.source_port,
        });
    };
    if let Some(fid) = flow_id {
        tokio::spawn(crate::flow_log::scope_flow_id(fid, task));
    } else {
        tokio::spawn(task);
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
    let token = {
        let state = lock(&logical.quic_probe);
        if state.closed {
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
        if state.closed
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
