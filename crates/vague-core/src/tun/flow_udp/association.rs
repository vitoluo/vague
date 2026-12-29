use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{oneshot, watch},
    time::Instant,
};

use super::quic_probe::{ProxyQuicCommit, QuicPostSendAction, QuicProbeContext, QuicProbeState};
use super::{
    LogicalKey, LogicalTargetKey, PhysicalKey, UDP_DOWNLINK_ONLY_TIMEOUT,
    UDP_IDLE_TIMEOUT_BIDIRECTIONAL, UDP_IDLE_TIMEOUT_PROBE, UdpAssociationKind,
    UdpAssociationSummary, UdpCloseReason, UdpOutboundKey, lock,
};
use crate::{
    inbound::tun::TunFlowDecision,
    outbound::{OutboundTarget, OutboundUdpSession},
    probe::{ProxyVerifyToken, TempProbeCoordinator},
    tracker::{ConnectionGuard, TrafficCounter},
};

#[derive(Default)]
pub(super) struct DeferredCleanup {
    pub(super) guards: Vec<ConnectionGuard>,
    pub(super) physical: Vec<(Arc<PhysicalAssociation>, UdpCloseReason)>,
    pub(super) temp_probe: Option<Arc<TempProbeCoordinator>>,
    pub(super) proxy_verify_closes: Vec<(ProxyVerifyToken, bool, UdpCloseReason)>,
}

impl DeferredCleanup {
    pub(super) fn finish(self) {
        drop(self.guards);
        dispatch_proxy_verify_closes(self.temp_probe, self.proxy_verify_closes);
        for (assoc, reason) in self.physical {
            assoc.stop(reason);
            let _ = assoc.session.close();
        }
    }
}

fn dispatch_proxy_verify_closes(
    temp_probe: Option<Arc<TempProbeCoordinator>>,
    closes: Vec<(ProxyVerifyToken, bool, UdpCloseReason)>,
) {
    let Some(tp) = temp_probe else {
        return;
    };
    for (token, has_inbound, reason) in closes {
        match reason {
            UdpCloseReason::Stopped | UdpCloseReason::ClosedByTracker => tp.on_external_cancel(&token),
            _ if !has_inbound => tp.on_zero_byte_close(&token),
            _ => tp.on_data_close(&token),
        }
    }
}

pub(super) fn register_physical_routes(
    physical: &PhysicalAssociation,
    logical_key: &LogicalKey,
    resolved_candidates: &[IpAddr],
) {
    // 注册 Fake-IP / 真实 IP 映射供物理回包路由至对应逻辑流。
    match &logical_key.target {
        LogicalTargetKey::Ip(destination) => {
            physical.register_return_route(*destination, None, logical_key.clone());
        }
        LogicalTargetKey::FakeDomain {
            fake_ip,
            domain,
            port,
        } => {
            physical.register_domain_route(domain.clone(), *port, *fake_ip, logical_key.clone());
            for ip in resolved_candidates {
                physical.register_return_route(
                    SocketAddr::new(*ip, *port),
                    Some(*fake_ip),
                    logical_key.clone(),
                );
            }
        }
    }
}

pub(super) struct LogicalUdpFlow {
    pub(super) connection_id: Option<u64>,
    pub(super) physical_key: PhysicalKey,
    pub(super) resolved_candidates: Vec<IpAddr>,
    guard: Mutex<Option<ConnectionGuard>>,
    pub(super) counter: Option<TrafficCounter>,
    pub(super) flow_counter: crate::probe::FlowTrafficCounter,
    pub(super) created_at: Instant,
    last_active_ms: AtomicU64,
    last_uplink_ms: AtomicU64,
    downlink_expired: AtomicBool,
    pub(super) has_inbound: AtomicBool,
    pub(super) proxy_first_downlink_reported: AtomicBool,
    pub(super) closed: AtomicBool,
    pub(super) quic_probe: Mutex<QuicProbeState>,
}

impl LogicalUdpFlow {
    pub(super) fn new(
        connection_id: Option<u64>,
        physical_key: PhysicalKey,
        guard: Option<ConnectionGuard>,
        counter: Option<TrafficCounter>,
        now: Instant,
    ) -> Self {
        Self {
            connection_id,
            physical_key,
            resolved_candidates: Vec::new(),
            guard: Mutex::new(guard),
            counter,
            flow_counter: crate::probe::FlowTrafficCounter::new(),
            created_at: now,
            last_active_ms: AtomicU64::new(0),
            last_uplink_ms: AtomicU64::new(0),
            downlink_expired: AtomicBool::new(false),
            has_inbound: AtomicBool::new(false),
            proxy_first_downlink_reported: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            quic_probe: Mutex::new(QuicProbeState::default()),
        }
    }

    pub(super) fn with_resolved_candidates(mut self, candidates: Vec<IpAddr>) -> Self {
        self.resolved_candidates = candidates;
        self
    }

    pub(super) fn mark_quic_initial_in_flight(
        &self,
        ctx: QuicProbeContext,
        cached_initial: Option<(TunFlowDecision, Vec<u8>)>,
    ) {
        let mut state = lock(&self.quic_probe);
        if state.context.is_none() {
            state.context = Some(ctx);
        }
        if state.cached_initial.is_none()
            && !state.initial_sent
            && !self.has_inbound.load(Ordering::Acquire)
            && !self.closed.load(Ordering::Acquire)
            && cached_initial.is_some()
        {
            state.cached_initial = cached_initial;
        }
        state.in_flight_initials = state.in_flight_initials.saturating_add(1);
    }

    pub(super) fn rollback_quic_initial_in_flight(&self) {
        let mut state = lock(&self.quic_probe);
        state.in_flight_initials = state.in_flight_initials.saturating_sub(1);
        if !state.initial_sent && state.in_flight_initials == 0 {
            state.context = None;
            state.cached_initial = None;
        }
    }

    pub(super) fn take_cached_initial(&self) -> Option<(TunFlowDecision, Vec<u8>)> {
        lock(&self.quic_probe).cached_initial.take()
    }

    pub(super) fn complete_quic_probe_send(&self, marked_in_flight: bool) -> QuicPostSendAction {
        let mut state = lock(&self.quic_probe);
        if marked_in_flight {
            state.in_flight_initials = state.in_flight_initials.saturating_sub(1);
            state.initial_sent = true;
        }
        if !state.initial_sent || self.closed.load(Ordering::Acquire) {
            return QuicPostSendAction::None;
        }
        let Some(ctx) = state.context.clone() else {
            return QuicPostSendAction::None;
        };
        if self.has_inbound.load(Ordering::Acquire) {
            if !state.low_speed_registered {
                state.low_speed_registered = true;
                return QuicPostSendAction::RegisterLowSpeed(ctx);
            }
            return QuicPostSendAction::None;
        }
        if !state.timeout_started {
            state.timeout_started = true;
            let (tx, rx) = oneshot::channel();
            state.timeout_cancel = Some(tx);
            return QuicPostSendAction::SpawnTimeout(ctx, rx);
        }
        QuicPostSendAction::None
    }

    pub(super) fn cancel_quic_timeout_on_inbound(&self) {
        self.has_inbound.store(true, Ordering::Release);
        let tx = {
            let mut state = lock(&self.quic_probe);
            state.cached_initial = None;
            state.timeout_cancel.take()
        };
        if let Some(tx) = tx {
            let _ = tx.send(());
        }
    }

    pub(super) fn mark_proxy_quic_in_flight(&self) -> bool {
        let mut state = lock(&self.quic_probe);
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        state.proxy_in_flight_initials = state.proxy_in_flight_initials.saturating_add(1);
        true
    }

    pub(super) fn rollback_proxy_quic_in_flight(&self) -> bool {
        let mut state = lock(&self.quic_probe);
        state.proxy_in_flight_initials = state.proxy_in_flight_initials.saturating_sub(1);
        !state.proxy_initial_sent
            && state.proxy_in_flight_initials == 0
            && state.proxy_verify_token.is_none()
    }

    pub(super) fn reserve_proxy_quic_registration(&self) -> bool {
        let mut state = lock(&self.quic_probe);
        state.proxy_in_flight_initials = state.proxy_in_flight_initials.saturating_sub(1);
        if self.closed.load(Ordering::Acquire)
            || state.proxy_initial_sent
            || state.proxy_verify_token.is_some()
        {
            return false;
        }
        state.proxy_initial_sent = true;
        true
    }

    pub(super) fn commit_proxy_quic_token(&self, token: ProxyVerifyToken) -> ProxyQuicCommit {
        let mut state = lock(&self.quic_probe);
        if self.closed.load(Ordering::Acquire) {
            return ProxyQuicCommit::Closed;
        }
        state.proxy_verify_token = Some(token);
        if self.has_inbound.load(Ordering::Acquire) {
            ProxyQuicCommit::AlreadyInbound
        } else {
            ProxyQuicCommit::Pending
        }
    }

    pub(super) fn close_quic_probe(&self) -> (Option<ProxyVerifyToken>, bool) {
        self.closed.store(true, Ordering::Release);
        self.flow_counter.mark_closed();
        let (tx, token, had_inbound) = {
            let mut state = lock(&self.quic_probe);
            state.cached_initial = None;
            let had_inbound = self.has_inbound.load(Ordering::Acquire);
            (state.timeout_cancel.take(), state.proxy_verify_token.take(), had_inbound)
        };
        if let Some(tx) = tx {
            let _ = tx.send(());
        }
        (token, had_inbound)
    }

    pub(super) fn take_guard(&self) -> Option<ConnectionGuard> {
        lock(&self.guard).take()
    }

    pub(super) fn touch_uplink(&self, now: Instant) {
        let ms = now.saturating_duration_since(self.created_at).as_millis() as u64;
        self.last_uplink_ms.store(ms, Ordering::Relaxed);
        self.last_active_ms.store(ms, Ordering::Relaxed);
        self.downlink_expired.store(false, Ordering::Release);
    }

    pub(super) fn touch_downlink(&self, now: Instant) -> bool {
        if now.saturating_duration_since(self.last_uplink_instant()) >= UDP_DOWNLINK_ONLY_TIMEOUT {
            self.downlink_expired.store(true, Ordering::Release);
            return false;
        }
        let ms = now.saturating_duration_since(self.created_at).as_millis() as u64;
        self.last_active_ms.store(ms, Ordering::Relaxed);
        true
    }

    pub(super) fn last_uplink_instant(&self) -> Instant {
        self.created_at + Duration::from_millis(self.last_uplink_ms.load(Ordering::Relaxed))
    }

    pub(super) fn is_uplink_older_than(&self, now: Instant, grace: Duration) -> bool {
        now.saturating_duration_since(self.last_uplink_instant()) >= grace
    }

    fn idle_timeout(&self) -> Duration {
        if self.has_inbound.load(Ordering::Acquire) {
            UDP_IDLE_TIMEOUT_BIDIRECTIONAL
        } else {
            UDP_IDLE_TIMEOUT_PROBE
        }
    }

    fn idle_deadline(&self) -> Instant {
        self.created_at
            + Duration::from_millis(self.last_active_ms.load(Ordering::Relaxed))
            + self.idle_timeout()
    }

    pub(super) fn is_active(&self, now: Instant) -> bool {
        !self.closed.load(Ordering::Acquire)
            && !self.downlink_expired.load(Ordering::Acquire)
            && now < self.idle_deadline()
    }
}

pub(super) fn canonicalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    crate::routing::process_exclusion::canonicalize_socket_addr(addr)
}

#[derive(Default)]
struct ReturnRouteTable {
    by_addr: HashMap<SocketAddr, (Option<IpAddr>, LogicalKey)>,
    by_ip: HashMap<IpAddr, (Option<IpAddr>, LogicalKey)>,
    by_domain: HashMap<(String, u16), (IpAddr, LogicalKey)>,
}

pub(super) struct PhysicalAssociation {
    pub(super) key: PhysicalKey,
    pub(super) flow_id: u64,
    pub(super) session: OutboundUdpSession,
    has_fake: bool,
    pub(super) ref_count: AtomicUsize,
    recv_ready: watch::Sender<bool>,
    stopped: watch::Sender<bool>,
    close_reason: watch::Sender<Option<UdpCloseReason>>,
    routes: Mutex<ReturnRouteTable>,
    pub(super) outbound_bytes: AtomicU64,
    pub(super) inbound_bytes: AtomicU64,
}

impl PhysicalAssociation {
    pub(super) fn new(
        key: PhysicalKey,
        session: OutboundUdpSession,
        flow_id: u64,
        has_fake: bool,
    ) -> Self {
        let (recv_ready, _) = watch::channel(false);
        let (stopped, _) = watch::channel(false);
        let (close_reason, _) = watch::channel(None);
        Self {
            key,
            flow_id,
            session,
            has_fake,
            ref_count: AtomicUsize::new(0),
            recv_ready,
            stopped,
            close_reason,
            routes: Mutex::new(ReturnRouteTable::default()),
            outbound_bytes: AtomicU64::new(0),
            inbound_bytes: AtomicU64::new(0),
        }
    }

    pub(super) fn mark_recv_ready(&self) {
        self.recv_ready.send_if_modified(|ready| {
            if *ready { false } else { *ready = true; true }
        });
    }

    pub(super) fn subscribe_recv_ready(&self) -> watch::Receiver<bool> {
        self.recv_ready.subscribe()
    }

    pub(super) fn subscribe_stopped(&self) -> watch::Receiver<bool> {
        self.stopped.subscribe()
    }

    pub(super) fn current_close_reason(&self) -> Option<UdpCloseReason> {
        *self.close_reason.borrow()
    }

    pub(super) fn is_stopped(&self) -> bool {
        *self.stopped.borrow()
    }

    pub(super) fn association_kind(&self) -> UdpAssociationKind {
        match (&self.key.outbound, self.has_fake) {
            (UdpOutboundKey::Direct { .. }, false) => UdpAssociationKind::DirectReal,
            (UdpOutboundKey::Direct { .. }, true) => UdpAssociationKind::DirectFakeIp,
            (UdpOutboundKey::Proxy { .. }, false) => UdpAssociationKind::ProxyReal,
            (UdpOutboundKey::Proxy { .. }, true) => UdpAssociationKind::ProxyFakeIp,
        }
    }

    fn register_return_route(&self, actual: SocketAddr, fake_ip: Option<IpAddr>, key: LogicalKey) {
        let mut table = lock(&self.routes);
        table.by_addr.insert(actual, (fake_ip, key.clone()));
        table.by_ip.insert(actual.ip(), (fake_ip, key));
    }

    fn register_domain_route(&self, domain: String, port: u16, fake_ip: IpAddr, key: LogicalKey) {
        lock(&self.routes).by_domain.insert((domain, port), (fake_ip, key));
    }

    pub(super) fn unregister_logical(&self, key: &LogicalKey) {
        let mut table = lock(&self.routes);
        table.by_addr.retain(|_, (_, mapped)| mapped != key);
        table.by_ip.retain(|_, (_, mapped)| mapped != key);
        table.by_domain.retain(|_, (_, mapped)| mapped != key);
    }

    pub(super) fn match_return(
        &self,
        source: &OutboundTarget,
    ) -> Option<(SocketAddr, Option<IpAddr>, LogicalKey)> {
        let table = lock(&self.routes);
        match source {
            OutboundTarget::Ip(addr) => {
                if let Some((fake_ip, key)) = table.by_addr.get(addr) {
                    let visible = fake_ip.map_or(*addr, |ip| SocketAddr::new(ip, addr.port()));
                    return Some((visible, *fake_ip, key.clone()));
                }
                table.by_ip.get(&addr.ip()).map(|(fake_ip, key)| {
                    (fake_ip.map_or(*addr, |ip| SocketAddr::new(ip, addr.port())), *fake_ip, key.clone())
                })
            }
            OutboundTarget::Domain { host, port } => table
                .by_domain
                .get(&(host.clone(), *port))
                .map(|(fake_ip, key)| (SocketAddr::new(*fake_ip, *port), Some(*fake_ip), key.clone())),
        }
    }

    pub(super) fn summary(&self) -> UdpAssociationSummary {
        UdpAssociationSummary {
            outbound_bytes: self.outbound_bytes.load(Ordering::Relaxed),
            inbound_bytes: self.inbound_bytes.load(Ordering::Relaxed),
        }
    }

    pub(super) fn stop(&self, reason: UdpCloseReason) {
        if !*self.stopped.borrow() {
            self.close_reason.send_replace(Some(reason));
            self.stopped.send_replace(true);
        }
    }
}
