use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use lru::LruCache;
use tokio::{
    sync::{oneshot, watch},
    time::Instant,
};
use vague_platform::socket_process::LocalUdpEndpoints;

use super::forward::{PreparedUdpForward, receive_loop};
use super::quic_probe::{ProxyQuicCommit, QuicPostSendAction, QuicProbeContext, QuicProbeState};
use super::{
    LogicalKey, LogicalTargetKey, PhysicalKey, UDP_DOWNLINK_ONLY_TIMEOUT,
    UDP_IDLE_TIMEOUT_BIDIRECTIONAL, UDP_IDLE_TIMEOUT_PROBE, UdpAssociationKind,
    UdpAssociationSummary, UdpCloseReason, UdpFlowObserver, UdpFlowOperations, UdpFlowPath,
    UdpFlowSender, UdpLimits, UdpOutboundKey, core_unavailable_error, lock,
};
use crate::{
    TunSessionContext, TunSessionId,
    inbound::tun::TunFlowDecision,
    outbound::{OutboundTarget, OutboundUdpSession},
    probe::{ProxyVerifyToken, TempProbeCoordinator},
    routing::TrackPolicy,
    tracker::{CloseCallback, ConnectionGuard, TrafficCounter},
};

#[derive(Default)]
pub(super) struct DeferredCleanup {
    guards: Vec<ConnectionGuard>,
    physical: Vec<(Arc<PhysicalAssociation>, UdpCloseReason)>,
    pub(super) temp_probe: Option<Arc<TempProbeCoordinator>>,
    pub(super) proxy_verify_closes: Vec<(ProxyVerifyToken, bool, UdpCloseReason)>,
}

impl DeferredCleanup {
    pub(super) async fn finish(self) {
        drop(self.guards);
        dispatch_proxy_verify_closes(self.temp_probe, self.proxy_verify_closes);
        for (assoc, reason) in self.physical {
            assoc.stop(reason);
            let _ = assoc.session.close().await;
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

pub(super) struct UdpFlows {
    sender: Arc<dyn UdpFlowSender>,
    operations: Arc<dyn UdpFlowOperations>,
    pub(super) session: TunSessionContext,
    observer: Option<Arc<dyn UdpFlowObserver>>,
    limits: UdpLimits,
    pub(super) logical: HashMap<LogicalKey, Arc<LogicalUdpFlow>>,
    id_index: HashMap<u64, LogicalKey>,
    pub(super) global_lru: LruCache<LogicalKey, ()>,
    pub(super) per_source_lru: HashMap<SocketAddr, LruCache<LogicalKey, ()>>,
    pub(super) physical: HashMap<PhysicalKey, Arc<PhysicalAssociation>>,
}

impl UdpFlows {
    pub(super) fn new(
        sender: Arc<dyn UdpFlowSender>,
        operations: Arc<dyn UdpFlowOperations>,
        session: TunSessionContext,
        observer: Option<Arc<dyn UdpFlowObserver>>,
        limits: UdpLimits,
    ) -> Self {
        Self {
            sender,
            operations,
            session,
            observer,
            limits,
            logical: HashMap::new(),
            id_index: HashMap::new(),
            global_lru: LruCache::unbounded(),
            per_source_lru: HashMap::new(),
            physical: HashMap::new(),
        }
    }

    pub(super) fn has_active_physical(&self, key: &PhysicalKey, _now: Instant) -> bool {
        self.physical.get(key).is_some_and(|assoc| !assoc.is_stopped())
    }

    pub(super) fn has_active_logical(&self, key: &LogicalKey, now: Instant) -> bool {
        self.logical.get(key).is_some_and(|flow| flow.is_active(now))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn prepare_forward(
        &mut self,
        flows_arc: &Arc<Mutex<UdpFlows>>,
        decision: &TunFlowDecision,
        path: UdpFlowPath,
        physical_key: PhysicalKey,
        logical_key: LogicalKey,
        prepared_session: Option<OutboundUdpSession>,
        resolved_candidates: Vec<IpAddr>,
        now: Instant,
    ) -> io::Result<(PreparedUdpForward, DeferredCleanup)> {
        if let Some(fake_ip) = decision.fake_ip
            && let Some(domain) = decision.fake_domain()
        {
            self.operations.check_fake_mapping(fake_ip, domain)?;
        }
        let mut cleanup = DeferredCleanup::default();
        let (physical, spawned_physical) =
            self.acquire_physical_assoc(decision, &physical_key, prepared_session, &mut cleanup)?;
        let (logical, is_new_logical) =
            self.acquire_logical_flow(flows_arc, decision, &logical_key, &physical, now, &mut cleanup);
        register_physical_routes(&physical, &logical_key, &resolved_candidates);
        if let Some(assoc) = spawned_physical {
            self.spawn_assoc_receive_loop(flows_arc, assoc);
        }
        Ok((
            PreparedUdpForward {
                path,
                logical,
                is_new_logical,
                physical,
                operations: Arc::clone(&self.operations),
                resolved_candidates,
                observer: self.observer.clone(),
            },
            cleanup,
        ))
    }

    fn acquire_physical_assoc(
        &mut self,
        decision: &TunFlowDecision,
        physical_key: &PhysicalKey,
        prepared_session: Option<OutboundUdpSession>,
        cleanup: &mut DeferredCleanup,
    ) -> io::Result<(Arc<PhysicalAssociation>, Option<Arc<PhysicalAssociation>>)> {
        if let Some(existing) = self.physical.get(physical_key).cloned()
            && existing.is_stopped()
        {
            self.remove_physical_and_logicals(physical_key, UdpCloseReason::Stopped, cleanup);
        }
        if let Some(existing) = self.physical.get(physical_key).cloned() {
            drop(prepared_session);
            return Ok((existing, None));
        }
        let session = prepared_session.ok_or_else(core_unavailable_error)?;
        let assoc = Arc::new(PhysicalAssociation::new(
            physical_key.clone(),
            session,
            self.session.new_flow().id(),
            decision.fake_ip.is_some(),
        ));
        self.physical.insert(physical_key.clone(), Arc::clone(&assoc));
        Ok((Arc::clone(&assoc), Some(assoc)))
    }

    fn acquire_logical_flow(
        &mut self,
        flows_arc: &Arc<Mutex<UdpFlows>>,
        decision: &TunFlowDecision,
        logical_key: &LogicalKey,
        physical: &Arc<PhysicalAssociation>,
        now: Instant,
        cleanup: &mut DeferredCleanup,
    ) -> (Arc<LogicalUdpFlow>, bool) {
        if let Some(existing) = self.logical.get(logical_key).cloned() {
            if existing.is_active(now) {
                self.touch_lru(logical_key);
                existing.touch_uplink(now);
                return (existing, false);
            }
            self.remove_logical(logical_key, UdpCloseReason::Idle, cleanup);
        } else {
            self.evict_for_capacity(logical_key.source, cleanup);
        }
        (
            self.create_logical_flow(flows_arc, decision, logical_key, physical, now),
            true,
        )
    }

    fn spawn_assoc_receive_loop(
        &self,
        flows_arc: &Arc<Mutex<UdpFlows>>,
        assoc: Arc<PhysicalAssociation>,
    ) {
        let flows_weak = Arc::downgrade(flows_arc);
        let sender = Arc::clone(&self.sender);
        let operations = Arc::clone(&self.operations);
        let session = self.session.clone();
        let observer = self.observer.clone();
        let flow_id = assoc.session_id.get();
        tokio::spawn(crate::flow_log::scope_flow_id(flow_id, async move {
            receive_loop(assoc, flows_weak, sender, operations, session, observer).await;
        }));
    }

    fn create_logical_flow(
        &mut self,
        flows_arc: &Arc<Mutex<UdpFlows>>,
        decision: &TunFlowDecision,
        logical_key: &LogicalKey,
        physical: &Arc<PhysicalAssociation>,
        now: Instant,
    ) -> Arc<LogicalUdpFlow> {
        let (tracker_id, guard, counter) =
            if decision.decision.track_policy == TrackPolicy::Untracked {
                (None, None, None)
            } else {
                let tracker_id_cell = Arc::new(AtomicU64::new(0));
                let close_cb =
                    build_udp_tracker_close_callback(Arc::downgrade(flows_arc), Arc::clone(&tracker_id_cell));
                let guard = self.operations.register_connection(decision, Some(close_cb));
                let tracker_id = guard.id();
                tracker_id_cell.store(tracker_id, Ordering::Release);
                let counter = guard.counter();
                (Some(tracker_id), Some(guard), Some(counter))
            };
        let flow = Arc::new(LogicalUdpFlow::new(
            tracker_id,
            physical.key.clone(),
            guard,
            counter,
            now,
        ));
        physical.ref_count.fetch_add(1, Ordering::AcqRel);
        self.logical.insert(logical_key.clone(), Arc::clone(&flow));
        if let Some(tracker_id) = tracker_id {
            self.id_index.insert(tracker_id, logical_key.clone());
        }
        self.touch_lru(logical_key);
        flow
    }

    fn touch_lru(&mut self, key: &LogicalKey) {
        self.global_lru.put(key.clone(), ());
        self.per_source_lru
            .entry(key.source)
            .or_insert_with(LruCache::unbounded)
            .put(key.clone(), ());
    }

    fn evict_for_capacity(&mut self, source: SocketAddr, cleanup: &mut DeferredCleanup) {
        if self.limits.per_source > 0 {
            while self
                .per_source_lru
                .get(&source)
                .is_some_and(|lru| lru.len() >= self.limits.per_source)
            {
                let Some(victim) = self
                    .per_source_lru
                    .get_mut(&source)
                    .and_then(|lru| lru.pop_lru().map(|(k, _)| k))
                else {
                    break;
                };
                self.remove_logical(&victim, UdpCloseReason::Evicted, cleanup);
            }
        }
        if self.limits.total > 0 {
            while self.global_lru.len() >= self.limits.total {
                let Some((victim, _)) = self.global_lru.pop_lru() else {
                    break;
                };
                self.remove_logical(&victim, UdpCloseReason::Evicted, cleanup);
            }
        }
    }

    fn remove_logical(
        &mut self,
        key: &LogicalKey,
        reason: UdpCloseReason,
        cleanup: &mut DeferredCleanup,
    ) {
        self.global_lru.pop(key);
        if let Some(src_lru) = self.per_source_lru.get_mut(&key.source) {
            src_lru.pop(key);
            if src_lru.is_empty() {
                self.per_source_lru.remove(&key.source);
            }
        }
        let Some(flow) = self.logical.remove(key) else {
            return;
        };
        let (proxy_verify_token, had_inbound) = flow.close_quic_probe();
        if let Some(token) = proxy_verify_token {
            if cleanup.temp_probe.is_none() {
                cleanup.temp_probe = self.operations.temp_probe();
            }
            cleanup.proxy_verify_closes.push((token, had_inbound, reason));
        }
        if let Some(tracker_id) = flow.tracker_id {
            self.id_index.remove(&tracker_id);
        }
        if let Some(guard) = flow.take_guard() {
            cleanup.guards.push(guard);
        }
        if let Some(phys) = self.physical.get(&flow.physical_key).cloned() {
            phys.unregister_logical(key);
            if phys.ref_count.fetch_sub(1, Ordering::AcqRel) <= 1 {
                self.physical.remove(&flow.physical_key);
                cleanup.physical.push((phys, reason));
            }
        }
    }

    pub(super) fn remove_physical_and_logicals(
        &mut self,
        physical_key: &PhysicalKey,
        reason: UdpCloseReason,
        cleanup: &mut DeferredCleanup,
    ) {
        let matching = self
            .logical
            .iter()
            .filter_map(|(k, v)| (v.physical_key == *physical_key).then_some(k.clone()))
            .collect::<Vec<_>>();
        for logical_key in matching {
            self.remove_logical(&logical_key, reason, cleanup);
        }
        if let Some(phys) = self.physical.remove(physical_key) {
            cleanup.physical.push((phys, reason));
        }
    }

    /// 供连接追踪器 `close_connection(id)` 精确关闭单条逻辑流并按引用计数决定是否释放物理关联。
    pub(super) fn close_by_tracker_id(&mut self, id: u64) -> DeferredCleanup {
        let mut cleanup = DeferredCleanup::default();
        if let Some(key) = self.id_index.get(&id).cloned() {
            self.remove_logical(&key, UdpCloseReason::ClosedByTracker, &mut cleanup);
        }
        cleanup
    }

    pub(super) fn invalidate_proxy_associations(&mut self) -> DeferredCleanup {
        let mut cleanup = DeferredCleanup::default();
        let proxy_keys = self
            .physical
            .keys()
            .filter_map(|k| matches!(k.outbound, UdpOutboundKey::Proxy { .. }).then_some(k.clone()))
            .collect::<Vec<_>>();
        for key in proxy_keys {
            self.remove_physical_and_logicals(&key, UdpCloseReason::Stopped, &mut cleanup);
        }
        cleanup
    }

    pub(super) fn reap_idle_at(&mut self, now: Instant) -> DeferredCleanup {
        let mut cleanup = DeferredCleanup::default();
        let stale = self
            .logical
            .iter()
            .filter_map(|(key, flow)| (!flow.is_active(now)).then_some(key.clone()))
            .collect::<Vec<_>>();
        for key in stale {
            self.remove_logical(&key, UdpCloseReason::Idle, &mut cleanup);
        }
        cleanup
    }

    pub(super) fn close_by_source_endpoint(&mut self, source: SocketAddr) -> DeferredCleanup {
        let mut cleanup = DeferredCleanup::default();
        let canonical = canonicalize_socket_addr(source);
        let matching = self
            .logical
            .keys()
            .filter(|key| canonicalize_socket_addr(key.source) == canonical)
            .cloned()
            .collect::<Vec<_>>();
        for key in matching {
            self.remove_logical(&key, UdpCloseReason::PortUnreachable, &mut cleanup);
        }
        cleanup
    }

    pub(super) fn has_liveness_candidate(&self, now: Instant, grace: Duration) -> bool {
        self.logical
            .values()
            .any(|flow| flow.is_active(now) && flow.is_uplink_older_than(now, grace))
    }

    pub(super) fn reap_missing_local_sockets(
        &mut self,
        endpoints: &LocalUdpEndpoints,
        now: Instant,
        grace: Duration,
    ) -> DeferredCleanup {
        let mut cleanup = DeferredCleanup::default();
        let missing = self
            .logical
            .iter()
            .filter_map(|(key, flow)| {
                (flow.is_active(now)
                    && flow.is_uplink_older_than(now, grace)
                    && !endpoints.contains(key.source.ip(), key.source.port()))
                .then_some(key.clone())
            })
            .collect::<Vec<_>>();
        for key in missing {
            self.remove_logical(&key, UdpCloseReason::Idle, &mut cleanup);
        }
        cleanup
    }

    pub(super) fn stop(&mut self) -> DeferredCleanup {
        let mut cleanup = DeferredCleanup::default();
        let all_keys = self.logical.keys().cloned().collect::<Vec<_>>();
        for key in all_keys {
            self.remove_logical(&key, UdpCloseReason::Stopped, &mut cleanup);
        }
        for (_, phys) in self.physical.drain() {
            cleanup.physical.push((phys, UdpCloseReason::Stopped));
        }
        cleanup
    }

    pub(super) fn lookup_active_logical(
        &mut self,
        key: &LogicalKey,
        now: Instant,
    ) -> Option<Arc<LogicalUdpFlow>> {
        let flow = self.logical.get(key).cloned()?;
        if !flow.is_active(now) {
            return None;
        }
        flow.has_inbound.store(true, Ordering::Release);
        if !flow.touch_downlink(now) {
            return None;
        }
        self.touch_lru(key);
        Some(flow)
    }
}

fn register_physical_routes(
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

fn build_udp_tracker_close_callback(
    flows_weak: Weak<Mutex<UdpFlows>>,
    cb_id_cell: Arc<AtomicU64>,
) -> CloseCallback {
    Arc::new(move || {
        let id = cb_id_cell.load(Ordering::Acquire);
        if id == 0 {
            return;
        }
        let Some(flows) = flows_weak.upgrade() else {
            return;
        };
        let cleanup = lock(&flows).close_by_tracker_id(id);
        drop(cleanup.guards);
        dispatch_proxy_verify_closes(cleanup.temp_probe, cleanup.proxy_verify_closes);
        for (assoc, reason) in &cleanup.physical {
            assoc.stop(*reason);
        }
        if !cleanup.physical.is_empty()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                for (assoc, _) in cleanup.physical {
                    let _ = assoc.session.close().await;
                }
            });
        }
    })
}

pub(super) struct LogicalUdpFlow {
    pub(super) tracker_id: Option<u64>,
    pub(super) physical_key: PhysicalKey,
    guard: Mutex<Option<ConnectionGuard>>,
    pub(super) counter: Option<TrafficCounter>,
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
        tracker_id: Option<u64>,
        physical_key: PhysicalKey,
        guard: Option<ConnectionGuard>,
        counter: Option<TrafficCounter>,
        now: Instant,
    ) -> Self {
        Self {
            tracker_id,
            physical_key,
            guard: Mutex::new(guard),
            counter,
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

    pub(super) fn mark_quic_initial_in_flight(&self, ctx: QuicProbeContext) {
        let mut state = lock(&self.quic_probe);
        if state.context.is_none() {
            state.context = Some(ctx);
        }
        state.in_flight_initials = state.in_flight_initials.saturating_add(1);
    }

    pub(super) fn rollback_quic_initial_in_flight(&self) {
        let mut state = lock(&self.quic_probe);
        state.in_flight_initials = state.in_flight_initials.saturating_sub(1);
        if !state.initial_sent && state.in_flight_initials == 0 {
            state.context = None;
        }
    }

    pub(super) fn complete_quic_probe_send(&self, marked_in_flight: bool) -> QuicPostSendAction {
        let mut state = lock(&self.quic_probe);
        if marked_in_flight {
            state.in_flight_initials = state.in_flight_initials.saturating_sub(1);
            state.initial_sent = true;
        }
        if !state.initial_sent || state.closed {
            return QuicPostSendAction::None;
        }
        let Some(ctx) = state.context.clone() else {
            return QuicPostSendAction::None;
        };
        if state.has_inbound || self.has_inbound.load(Ordering::Acquire) {
            state.has_inbound = true;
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
        let tx = {
            let mut state = lock(&self.quic_probe);
            state.has_inbound = true;
            state.timeout_cancel.take()
        };
        if let Some(tx) = tx {
            let _ = tx.send(());
        }
    }

    pub(super) fn mark_proxy_quic_in_flight(&self) -> bool {
        let mut state = lock(&self.quic_probe);
        if state.closed {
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
        if state.closed || state.proxy_initial_sent || state.proxy_verify_token.is_some() {
            return false;
        }
        state.proxy_initial_sent = true;
        true
    }

    pub(super) fn commit_proxy_quic_token(&self, token: ProxyVerifyToken) -> ProxyQuicCommit {
        let mut state = lock(&self.quic_probe);
        if state.closed {
            return ProxyQuicCommit::Closed;
        }
        state.proxy_verify_token = Some(token);
        if state.has_inbound || self.has_inbound.load(Ordering::Acquire) {
            state.has_inbound = true;
            ProxyQuicCommit::AlreadyInbound
        } else {
            ProxyQuicCommit::Pending
        }
    }

    pub(super) fn close_quic_probe(&self) -> (Option<ProxyVerifyToken>, bool) {
        self.closed.store(true, Ordering::Release);
        let (tx, token, had_inbound) = {
            let mut state = lock(&self.quic_probe);
            state.closed = true;
            let had_inbound = state.has_inbound || self.has_inbound.load(Ordering::Acquire);
            (state.timeout_cancel.take(), state.proxy_verify_token.take(), had_inbound)
        };
        if let Some(tx) = tx {
            let _ = tx.send(());
        }
        (token, had_inbound)
    }

    fn take_guard(&self) -> Option<ConnectionGuard> {
        lock(&self.guard).take()
    }

    pub(super) fn touch_uplink(&self, now: Instant) {
        let ms = now.saturating_duration_since(self.created_at).as_millis() as u64;
        self.last_uplink_ms.store(ms, Ordering::Relaxed);
        self.last_active_ms.store(ms, Ordering::Relaxed);
        self.downlink_expired.store(false, Ordering::Release);
    }

    fn touch_downlink(&self, now: Instant) -> bool {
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

    fn is_uplink_older_than(&self, now: Instant, grace: Duration) -> bool {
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

    fn is_active(&self, now: Instant) -> bool {
        !self.closed.load(Ordering::Acquire)
            && !self.downlink_expired.load(Ordering::Acquire)
            && now < self.idle_deadline()
    }
}

pub(super) fn canonicalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => addr,
        SocketAddr::V6(v6) => match v6.ip().to_canonical() {
            IpAddr::V4(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            IpAddr::V6(ip) => SocketAddr::V6(std::net::SocketAddrV6::new(
                ip, v6.port(), v6.flowinfo(), v6.scope_id(),
            )),
        },
    }
}

#[derive(Default)]
struct ReturnRouteTable {
    by_addr: HashMap<SocketAddr, (Option<IpAddr>, LogicalKey)>,
    by_ip: HashMap<IpAddr, (Option<IpAddr>, LogicalKey)>,
    by_domain: HashMap<(String, u16), (IpAddr, LogicalKey)>,
}

pub(super) struct PhysicalAssociation {
    pub(super) key: PhysicalKey,
    pub(super) session_id: TunSessionId,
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
        session_id: TunSessionId,
        has_fake: bool,
    ) -> Self {
        let (recv_ready, _) = watch::channel(false);
        let (stopped, _) = watch::channel(false);
        let (close_reason, _) = watch::channel(None);
        Self {
            key,
            session_id,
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

    fn unregister_logical(&self, key: &LogicalKey) {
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

#[cfg(test)]
#[path = "logical_test.rs"]
mod tests;
