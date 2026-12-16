use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{mpsc, oneshot, watch},
    task::{Id, JoinSet},
    time::{Instant, MissedTickBehavior, interval_at, timeout_at},
};

use super::super::udp::{UdpDatagram, UdpReceiver};
use super::logical::{
    DeferredCleanup, LogicalUdpFlow, PhysicalAssociation, UdpFlows,
};
use super::quic_probe::{
    maybe_register_quic_low_speed_on_recv, report_proxy_quic_first_downlink,
    report_proxy_quic_open_failure,
};
use super::reject::{
    IcmpRateLimiter, RejectLogRateLimiter, classify_udp_path, handle_rejected_udp_packet,
    receiver_error, recv_icmp_unreachable,
};
use super::{
    LogicalKey, LogicalTargetKey, PhysicalKey, UdpCloseReason, UdpFlowDirection, UdpFlowEvent,
    UdpFlowObserver, UdpFlowOperations, UdpFlowPath, UdpFlowSender, UdpLimits, UdpOutboundKey,
    cancelled_error, closed_error, lock, timeout_error,
};
use crate::{
    TunSessionContext, TunSessionId,
    inbound::tun::{TUN_FLOW_BUDGET, TunFlowDecision},
    outbound::{OutboundDatagram, OutboundTarget, OutboundUdpSession},
    routing::{RouteAction, process_exclusion::{FlowEndpoints, FlowProtocol}},
};

const UDP_IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
pub(super) const UDP_LIVENESS_GRACE: Duration = Duration::from_secs(2);

struct ForwarderLoopState {
    flows: Arc<Mutex<UdpFlows>>,
    operations: Arc<dyn UdpFlowOperations>,
    sender: Arc<dyn UdpFlowSender>,
    observer: Option<Arc<dyn UdpFlowObserver>>,
    icmp_inject: Option<mpsc::Sender<Vec<u8>>>,
    icmp_rate_limiter: Arc<Mutex<IcmpRateLimiter>>,
    reject_log_limiter: Arc<Mutex<RejectLogRateLimiter>>,
    forward_tasks: JoinSet<()>,
    task_sessions: HashMap<Id, Arc<AtomicU64>>,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_udp_forwarder_with(
    mut receiver: UdpReceiver,
    sender: Arc<dyn UdpFlowSender>,
    operations: Arc<dyn UdpFlowOperations>,
    mut ss_revisions: watch::Receiver<u64>,
    mut session: TunSessionContext,
    observer: Option<Arc<dyn UdpFlowObserver>>,
    mut icmp_unreachable: Option<mpsc::Receiver<SocketAddr>>,
    icmp_inject: Option<mpsc::Sender<Vec<u8>>>,
    limits: UdpLimits,
    started: oneshot::Sender<()>,
) -> io::Result<()> {
    let flows = Arc::new(Mutex::new(UdpFlows::new(
        Arc::clone(&sender),
        Arc::clone(&operations),
        session.clone(),
        observer.clone(),
        limits,
    )));
    let mut state = ForwarderLoopState {
        flows: Arc::clone(&flows),
        operations,
        sender,
        observer,
        icmp_inject,
        icmp_rate_limiter: Arc::new(Mutex::new(IcmpRateLimiter::new())),
        reject_log_limiter: Arc::new(Mutex::new(RejectLogRateLimiter::new())),
        forward_tasks: JoinSet::new(),
        task_sessions: HashMap::new(),
    };
    let mut idle_sweep = interval_at(Instant::now() + UDP_IDLE_SWEEP_INTERVAL, UDP_IDLE_SWEEP_INTERVAL);
    idle_sweep.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let _ = started.send(());
    let mut ss_revisions_open = true;
    let result = loop {
        drain_finished_tasks(&mut state.forward_tasks, &mut state.task_sessions, &session);
        tokio::select! {
            biased;
            _ = session.stopped() => break Ok(()),
            changed = ss_revisions.changed(), if ss_revisions_open => {
                handle_ss_revision_event(changed.is_err(), &mut ss_revisions_open, &mut ss_revisions, &state.flows).await;
            }
            icmp = recv_icmp_unreachable(&mut icmp_unreachable), if icmp_unreachable.is_some() => {
                handle_icmp_event(icmp, &mut icmp_unreachable, &state.flows).await;
            }
            _ = idle_sweep.tick() => {
                if !sweep_idle_and_liveness(&state.flows, state.operations.as_ref(), &mut session).await {
                    break Ok(());
                }
            }
            datagram = receiver.recv_from() => match datagram {
                Ok(datagram) => state.spawn_datagram_task(datagram, &session),
                Err(error) => break Err(receiver_error(error)),
            },
        }
    };
    state.forward_tasks.abort_all();
    let cleanup = lock(&flows).stop();
    cleanup.finish().await;
    result
}

fn drain_finished_tasks(
    forward_tasks: &mut JoinSet<()>,
    task_sessions: &mut HashMap<Id, Arc<AtomicU64>>,
    session: &TunSessionContext,
) {
    while let Some(joined) = forward_tasks.try_join_next_with_id() {
        match joined {
            Ok((task_id, _)) => {
                task_sessions.remove(&task_id);
            }
            Err(error) => {
                let flow_session = task_sessions
                    .remove(&error.id())
                    .map(|s| s.load(Ordering::Relaxed))
                    .unwrap_or_else(|| session.id().get());
                if !error.is_cancelled() {
                    crate::log::error(format_args!(
                        "TUN UDP数据报处理任务异常结束 flow_id={flow_session}：{error}",
                    ));
                }
            }
        }
    }
}

async fn handle_ss_revision_event(
    closed: bool,
    open: &mut bool,
    ss_revisions: &mut watch::Receiver<u64>,
    flows: &Arc<Mutex<UdpFlows>>,
) {
    if closed {
        *open = false;
        return;
    }
    let _ = *ss_revisions.borrow_and_update();
    let cleanup = lock(flows).invalidate_proxy_associations();
    cleanup.finish().await;
}

async fn handle_icmp_event(
    icmp: Option<SocketAddr>,
    channel: &mut Option<mpsc::Receiver<SocketAddr>>,
    flows: &Arc<Mutex<UdpFlows>>,
) {
    match icmp {
        Some(endpoint) => {
            let cleanup = lock(flows).close_by_source_endpoint(endpoint);
            cleanup.finish().await;
        }
        None => *channel = None,
    }
}

async fn sweep_idle_and_liveness(
    flows: &Arc<Mutex<UdpFlows>>,
    operations: &dyn UdpFlowOperations,
    session: &mut TunSessionContext,
) -> bool {
    let sweep_now = Instant::now();
    let cleanup = lock(flows).reap_idle_at(sweep_now);
    cleanup.finish().await;
    if !lock(flows).has_liveness_candidate(sweep_now, UDP_LIVENESS_GRACE) {
        return true;
    }
    let endpoints_result = tokio::select! {
        biased;
        _ = session.stopped() => return false,
        res = operations.list_local_udp_endpoints() => res,
    };
    if let Ok(endpoints) = endpoints_result {
        let cleanup = lock(flows).reap_missing_local_sockets(&endpoints, Instant::now(), UDP_LIVENESS_GRACE);
        cleanup.finish().await;
    }
    true
}

impl ForwarderLoopState {
    fn spawn_datagram_task(&mut self, datagram: UdpDatagram, session: &TunSessionContext) {
        let (payload, source, destination) = datagram.into_parts();
        let flows = Arc::clone(&self.flows);
        let ops = Arc::clone(&self.operations);
        let mut stopped = session.new_flow();
        let packet_session = stopped.id();
        let task_session = Arc::new(AtomicU64::new(packet_session.get()));
        let sender = Arc::clone(&self.sender);
        let observer = self.observer.clone();
        let icmp_inject = self.icmp_inject.clone();
        let icmp_limiter = Arc::clone(&self.icmp_rate_limiter);
        let log_limiter = Arc::clone(&self.reject_log_limiter);

        let task_id = self.forward_tasks.spawn(crate::flow_log::scope_flow_id(
            packet_session.get(),
            async move {
                process_datagram_task(
                    flows, ops, sender, observer, icmp_inject, icmp_limiter, log_limiter,
                    &mut stopped, packet_session, source, destination, payload,
                )
                .await;
            },
        ));
        self.task_sessions.insert(task_id.id(), task_session);
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_datagram_task(
    flows: Arc<Mutex<UdpFlows>>,
    ops: Arc<dyn UdpFlowOperations>,
    sender: Arc<dyn UdpFlowSender>,
    observer: Option<Arc<dyn UdpFlowObserver>>,
    icmp_inject: Option<mpsc::Sender<Vec<u8>>>,
    icmp_limiter: Arc<Mutex<IcmpRateLimiter>>,
    log_limiter: Arc<Mutex<RejectLogRateLimiter>>,
    stopped: &mut TunSessionContext,
    packet_session: TunSessionId,
    source: SocketAddr,
    destination: SocketAddr,
    payload: Vec<u8>,
) {
    let endpoints = FlowEndpoints { protocol: FlowProtocol::Udp, source, destination };
    let deadline = Instant::now() + TUN_FLOW_BUDGET;
    let decision = tokio::select! {
        biased;
        _ = stopped.stopped() => return,
        res = ops.resolve(endpoints, &payload, deadline) => match res {
            Ok(d) => d,
            Err(error) => {
                crate::log::error(format_args!(
                    "TUN UDP策略解析失败 flow_id={} source={} destination={}：{error}",
                    packet_session.get(), source, destination,
                ));
                return;
            }
        }
    };
    let path = classify_udp_path(&decision, decision.original.destination, &payload);
    match path {
        UdpFlowPath::Rejected | UdpFlowPath::Dropped => handle_rejected_udp_packet(
            decision, path, &payload, packet_session, icmp_inject.as_ref(),
            icmp_limiter.as_ref(), log_limiter.as_ref(), observer.as_deref(),
        ),
        UdpFlowPath::Dns => run_udp_dns_task(
            ops.as_ref(), sender.as_ref(), observer.as_deref(), stopped,
            packet_session, &decision, &payload, source, destination,
        ).await,
        UdpFlowPath::Direct | UdpFlowPath::Proxy => {
            if let Err(error) = dispatch_datagram(&flows, ops.as_ref(), stopped, &decision, path, &payload).await {
                let target = crate::flow_log::format_outbound_target(&decision.target);
                crate::flow_log::log_io_error(
                    Some(packet_session.get()),
                    "TUN UDP转发",
                    &target,
                    &error,
                    stopped.is_stopping(),
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_dns_task(
    ops: &dyn UdpFlowOperations,
    sender: &dyn UdpFlowSender,
    observer: Option<&dyn UdpFlowObserver>,
    stopped: &mut TunSessionContext,
    packet_session: TunSessionId,
    decision: &TunFlowDecision,
    payload: &[u8],
    source: SocketAddr,
    destination: SocketAddr,
) {
    let response = tokio::select! {
        biased;
        _ = stopped.stopped() => return,
        res = forward_dns_packet(ops, sender, observer, packet_session, decision, payload, source, destination) => res,
    };
    if let Err(error) = response {
        crate::flow_log::log_io_error(
            Some(packet_session.get()),
            "TUN UDP DNS处理",
            &destination.to_string(),
            &error,
            stopped.is_stopping(),
        );
    }
}

pub(super) async fn dispatch_datagram(
    flows: &Arc<Mutex<UdpFlows>>,
    operations: &dyn UdpFlowOperations,
    session: &TunSessionContext,
    decision: &TunFlowDecision,
    path: UdpFlowPath,
    payload: &[u8],
) -> io::Result<()> {
    let (physical_key, logical_key) = build_keys(operations, decision, path)?;
    if let Some(fake_ip) = decision.fake_ip
        && let Some(domain) = decision.fake_domain()
    {
        operations.check_fake_mapping(fake_ip, domain)?;
    }
    let now = Instant::now();
    let flow_id = session.id();
    let prepared_session = open_physical_if_needed(flows, operations, session, decision, path, payload, &physical_key, now).await?;
    let resolved_candidates = resolve_fake_candidates(flows, operations, flow_id, decision, &logical_key, now).await;
    let (prepared, cleanup) = lock(flows).prepare_forward(
        flows, decision, path, physical_key, logical_key, prepared_session, resolved_candidates, now,
    )?;
    // 先在锁外清理淘汰/失活的连接守卫与物理关联，防止锁顺序反转死锁。
    cleanup.finish().await;
    if prepared.is_new_logical {
        if let Some(fake_ip) = decision.fake_ip
            && let crate::outbound::OutboundTarget::Domain { host, port } = &decision.target
        {
            crate::flow_log::log_fake_ip_restore(flow_id.get(), "UDP", fake_ip, host, *port);
        }
        let target = crate::flow_log::format_outbound_target(&decision.target);
        crate::flow_log::log_route_hit(
            flow_id.get(),
            "TUN",
            "UDP",
            decision.original.source,
            &target,
            &decision.decision,
        );
    }
    prepared.send(operations, decision, payload).await
}

#[allow(clippy::too_many_arguments)]
async fn open_physical_if_needed(
    flows: &Arc<Mutex<UdpFlows>>,
    operations: &dyn UdpFlowOperations,
    session: &TunSessionContext,
    decision: &TunFlowDecision,
    path: UdpFlowPath,
    payload: &[u8],
    physical_key: &PhysicalKey,
    now: Instant,
) -> io::Result<Option<OutboundUdpSession>> {
    if lock(flows).has_active_physical(physical_key, now) {
        return Ok(None);
    }
    match timeout_at(decision.deadline, operations.open_udp(decision.action())).await {
        Ok(Ok(opened)) => Ok(Some(opened)),
        Ok(Err(err)) => {
            report_proxy_quic_open_failure(operations, session, decision, path, payload, Some(&err));
            Err(err.into_io_error())
        }
        Err(_) => {
            report_proxy_quic_open_failure(operations, session, decision, path, payload, None);
            Err(timeout_error("UDP出站关联准备超时"))
        }
    }
}

async fn resolve_fake_candidates(
    flows: &Arc<Mutex<UdpFlows>>,
    operations: &dyn UdpFlowOperations,
    session_id: TunSessionId,
    decision: &TunFlowDecision,
    logical_key: &LogicalKey,
    now: Instant,
) -> Vec<IpAddr> {
    if decision.fake_ip.is_none() || !decision.decision.resolved_ips.is_empty() {
        return decision.decision.resolved_ips.clone();
    }
    let Some(domain) = decision.fake_domain() else {
        return Vec::new();
    };
    if lock(flows).has_active_logical(logical_key, now) {
        return Vec::new();
    }
    operations
        .resolve_fake_ips(domain, decision.original.destination.is_ipv4(), decision.deadline, session_id)
        .await
}

pub(super) fn build_keys(
    operations: &dyn UdpFlowOperations,
    decision: &TunFlowDecision,
    path: UdpFlowPath,
) -> io::Result<(PhysicalKey, LogicalKey)> {
    let source = decision.original.source;
    let outbound = match path {
        UdpFlowPath::Direct => UdpOutboundKey::Direct {
            ipv4: decision.original.destination.is_ipv4(),
            interface_index: operations.direct_interface_index(decision),
        },
        UdpFlowPath::Proxy => {
            let RouteAction::Proxy(target_name) = decision.action() else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "代理路径缺少目标策略名"));
            };
            UdpOutboundKey::Proxy {
                target_name: target_name.clone(),
                endpoint: operations.proxy_endpoint()?,
            }
        }
        UdpFlowPath::Dns | UdpFlowPath::Rejected | UdpFlowPath::Dropped => {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "DNS或拒绝流量不建立UDP传输关联"));
        }
    };
    let target = match (decision.fake_ip, &decision.target) {
        (Some(fake_ip), OutboundTarget::Domain { host, port }) => {
            LogicalTargetKey::FakeDomain { fake_ip, domain: host.clone(), port: *port }
        }
        _ => LogicalTargetKey::Ip(decision.original.destination),
    };
    Ok((
        PhysicalKey { source, outbound: outbound.clone() },
        LogicalKey { source, target, outbound },
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn forward_dns_packet(
    operations: &dyn UdpFlowOperations,
    sender: &dyn UdpFlowSender,
    observer: Option<&dyn UdpFlowObserver>,
    session_id: TunSessionId,
    decision: &TunFlowDecision,
    payload: &[u8],
    source: SocketAddr,
    destination: SocketAddr,
) -> io::Result<()> {
    let response_wire = operations.dns_query_wire(payload, session_id, decision.is_excluded_dns()).await?;
    sender.send_to(destination, source, &response_wire).await?;
    if let Some(observer) = observer {
        for (dir, bytes) in [
            (UdpFlowDirection::ToDns, payload.len()),
            (UdpFlowDirection::ToClient, response_wire.len()),
        ] {
            observer.observe(UdpFlowEvent::Packet {
                session: session_id, decision: decision.clone(), outbound: None,
                path: UdpFlowPath::Dns, direction: dir, bytes,
            });
        }
    }
    Ok(())
}

pub(super) struct PreparedUdpForward {
    pub(super) path: UdpFlowPath,
    pub(super) logical: Arc<LogicalUdpFlow>,
    pub(super) is_new_logical: bool,
    pub(super) physical: Arc<PhysicalAssociation>,
    pub(super) operations: Arc<dyn UdpFlowOperations>,
    pub(super) resolved_candidates: Vec<IpAddr>,
    pub(super) observer: Option<Arc<dyn UdpFlowObserver>>,
}

impl PreparedUdpForward {
    async fn send(
        self,
        operations: &dyn UdpFlowOperations,
        decision: &TunFlowDecision,
        payload: &[u8],
    ) -> io::Result<()> {
        if self.logical.closed.load(Ordering::Acquire) || self.physical.is_stopped() {
            return Err(closed_error());
        }
        if let Some(fake_ip) = decision.fake_ip
            && let Some(domain) = decision.fake_domain()
        {
            operations.check_fake_mapping(fake_ip, domain)?;
        }
        let marked_in_flight = self.begin_quic_probe_send(decision, payload);
        let marked_proxy_verify = self.begin_proxy_quic_verify(decision, payload);
        let ips_for_send = if self.resolved_candidates.is_empty() {
            &decision.decision.resolved_ips
        } else {
            &self.resolved_candidates
        };
        let send_res = self
            .physical
            .session
            .send(decision.target.clone(), ips_for_send, decision.ip_family_hint(), payload)
            .await;
        match send_res {
            Ok(sent) if sent == payload.len() => {
                self.record_uplink_success(decision, payload.len(), marked_in_flight, marked_proxy_verify);
                Ok(())
            }
            Ok(_) => {
                if marked_in_flight { self.logical.rollback_quic_initial_in_flight(); }
                self.rollback_proxy_quic_send(decision, marked_proxy_verify, None);
                Err(io::Error::new(io::ErrorKind::WriteZero, "UDP数据报发送长度不完整"))
            }
            Err(error) => {
                if marked_in_flight { self.logical.rollback_quic_initial_in_flight(); }
                self.rollback_proxy_quic_send(decision, marked_proxy_verify, Some(&error));
                Err(error.into_io_error())
            }
        }
    }

    fn record_uplink_success(
        &self,
        decision: &TunFlowDecision,
        len: usize,
        marked_in_flight: bool,
        marked_proxy_verify: bool,
    ) {
        self.logical.touch_uplink(Instant::now());
        if let Some(counter) = &self.logical.counter {
            counter.add_upload(len as u64);
        }
        self.physical.outbound_bytes.fetch_add(len as u64, Ordering::Relaxed);
        self.finish_quic_probe_send(marked_in_flight);
        self.finish_proxy_quic_verify(decision, marked_proxy_verify);
        // 直连 UDP 采用延迟绑定，首次发送成功后再唤醒接收循环读取回包。
        self.physical.mark_recv_ready();
        if let Some(observer) = &self.observer {
            observer.observe(UdpFlowEvent::Packet {
                session: self.physical.session_id,
                decision: decision.clone(),
                outbound: Some(self.physical.key.outbound.clone()),
                path: self.path,
                direction: UdpFlowDirection::ToOutbound,
                bytes: len,
            });
        }
    }
}

pub(super) async fn receive_loop(
    assoc: Arc<PhysicalAssociation>,
    flows: Weak<Mutex<UdpFlows>>,
    sender: Arc<dyn UdpFlowSender>,
    operations: Arc<dyn UdpFlowOperations>,
    mut session: TunSessionContext,
    observer: Option<Arc<dyn UdpFlowObserver>>,
) {
    if !wait_assoc_recv_ready(&assoc, &mut session).await {
        return;
    }
    let result = receive_loop_body(&assoc, &flows, &sender, &operations, &mut session, observer.as_deref()).await;
    finish_receive_loop(assoc, flows, result, observer).await;
}

async fn wait_assoc_recv_ready(assoc: &PhysicalAssociation, session: &mut TunSessionContext) -> bool {
    let mut stopped_rx = assoc.subscribe_stopped();
    let mut ready_rx = assoc.subscribe_recv_ready();
    while !*ready_rx.borrow() {
        if *stopped_rx.borrow() {
            return false;
        }
        tokio::select! {
            biased;
            _ = session.stopped() => return false,
            _ = stopped_rx.changed() => return false,
            changed = ready_rx.changed() => {
                if changed.is_err() {
                    return false;
                }
            }
        }
    }
    true
}

async fn receive_loop_body(
    assoc: &PhysicalAssociation,
    flows: &Weak<Mutex<UdpFlows>>,
    sender: &Arc<dyn UdpFlowSender>,
    operations: &Arc<dyn UdpFlowOperations>,
    session: &mut TunSessionContext,
    observer: Option<&dyn UdpFlowObserver>,
) -> io::Result<()> {
    let mut stopped_rx = assoc.subscribe_stopped();
    loop {
        if *stopped_rx.borrow() {
            return Err(closed_error());
        }
        let datagram: OutboundDatagram = tokio::select! {
            biased;
            _ = session.stopped() => return Err(cancelled_error()),
            _ = stopped_rx.changed() => return Err(closed_error()),
            received = assoc.session.recv() => match received {
                Ok(datagram) => datagram,
                Err(error) => return Err(error.into_io_error()),
            },
        };
        handle_inbound_datagram(assoc, flows, sender, operations, observer, datagram).await?;
    }
}

async fn handle_inbound_datagram(
    assoc: &PhysicalAssociation,
    flows: &Weak<Mutex<UdpFlows>>,
    sender: &Arc<dyn UdpFlowSender>,
    operations: &Arc<dyn UdpFlowOperations>,
    observer: Option<&dyn UdpFlowObserver>,
    datagram: OutboundDatagram,
) -> io::Result<()> {
    let Some((visible_source, fake_ip, logical_key)) = assoc.match_return(&datagram.source) else {
        return Ok(());
    };
    if let LogicalTargetKey::FakeDomain { domain, .. } = &logical_key.target
        && let Some(ip) = fake_ip
        && operations.check_fake_mapping(ip, domain).is_err()
    {
        return Ok(());
    }
    let Some(flows_arc) = flows.upgrade() else {
        return Err(closed_error());
    };
    let Some(logical) = lock(&flows_arc).lookup_active_logical(&logical_key, Instant::now()) else {
        return Ok(());
    };
    logical.cancel_quic_timeout_on_inbound();
    let payload_len = datagram.payload.len();
    sender.send_to(visible_source, assoc.key.source, &datagram.payload).await?;
    maybe_register_quic_low_speed_on_recv(&logical, operations.as_ref());
    if !logical.proxy_first_downlink_reported.load(Ordering::Acquire) {
        report_proxy_quic_first_downlink(&logical, operations.as_ref());
    }
    if let Some(counter) = &logical.counter {
        counter.add_download(payload_len as u64);
    }
    assoc.inbound_bytes.fetch_add(payload_len as u64, Ordering::Relaxed);
    if let Some(observer) = observer {
        let actual_source = match datagram.source {
            OutboundTarget::Ip(addr) => addr,
            OutboundTarget::Domain { .. } => visible_source,
        };
        observer.observe(UdpFlowEvent::Returned {
            session: assoc.session_id,
            client: assoc.key.source,
            actual_source,
            visible_source,
            outbound: assoc.key.outbound.clone(),
            association: assoc.association_kind(),
            bytes: payload_len,
        });
    }
    Ok(())
}

async fn finish_receive_loop(
    assoc: Arc<PhysicalAssociation>,
    flows: Weak<Mutex<UdpFlows>>,
    result: io::Result<()>,
    observer: Option<Arc<dyn UdpFlowObserver>>,
) {
    let reason = assoc.current_close_reason().unwrap_or_else(|| match result {
        Ok(()) => UdpCloseReason::Stopped,
        Err(error) if error.kind() == io::ErrorKind::TimedOut => UdpCloseReason::Idle,
        Err(error) if error.kind() == io::ErrorKind::Interrupted => UdpCloseReason::Stopped,
        Err(error) if error.kind() == io::ErrorKind::NotFound => UdpCloseReason::MappingChanged,
        Err(error) => {
            crate::log::error(format_args!(
                "TUN UDP物理关联接收失败 flow_id={} source={}：{error}",
                assoc.session_id.get(), assoc.key.source,
            ));
            UdpCloseReason::SocketError
        }
    });
    assoc.stop(reason);
    if let Some(flows_arc) = flows.upgrade() {
        let mut cleanup = DeferredCleanup::default();
        lock(&flows_arc).remove_physical_and_logicals(&assoc.key, reason, &mut cleanup);
        cleanup.finish().await;
    } else {
        let _ = assoc.session.close().await;
    }
    if let Some(observer) = observer {
        observer.observe(UdpFlowEvent::Closed {
            session: assoc.session_id,
            source: assoc.key.source,
            outbound: assoc.key.outbound.clone(),
            association: assoc.association_kind(),
            reason,
            summary: assoc.summary(),
        });
    }
}
