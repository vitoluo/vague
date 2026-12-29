use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, Weak, atomic::{AtomicU64, Ordering}},
    time::Duration,
};

use lru::LruCache;
use tokio::time::Instant;
use vague_platform::socket_process::LocalUdpEndpoints;

pub(super) use super::association::{
    DeferredCleanup, LogicalUdpFlow, PhysicalAssociation, canonicalize_socket_addr,
};
use super::association::register_physical_routes;
use super::dispatch::PreparedUdpForward;
use super::receive::receive_loop;
use super::{
    LogicalKey, LogicalTargetKey, PhysicalKey, UdpCloseReason, UdpFlowObserver,
    UdpFlowOperations, UdpFlowPath, UdpFlowSender, UdpLimits, UdpOutboundKey,
    core_unavailable_error, lock,
};
use crate::{
    TunSessionContext,
    inbound::tun::TunFlowDecision,
    outbound::OutboundUdpSession,
    routing::TrackPolicy,
    tracker::CloseCallback,
};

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

    /// 沿单源 LRU 查找同源、同 Fake-IP 域名的活跃直连流键及缓存候选，避免后续包重复 DNS 与错建物理键。
    pub(super) fn lookup_active_fake_direct_keys(
        &self,
        source: SocketAddr,
        target: &LogicalTargetKey,
        now: Instant,
    ) -> Option<(PhysicalKey, LogicalKey, Vec<IpAddr>)> {
        let lru = self.per_source_lru.get(&source)?;
        for (key, ()) in lru {
            if key.target == *target
                && matches!(key.outbound, UdpOutboundKey::Direct { .. })
                && let Some(flow) = self.logical.get(key)
                && flow.is_active(now)
            {
                let physical_key = PhysicalKey {
                    source: key.source,
                    outbound: key.outbound.clone(),
                };
                return Some((
                    physical_key,
                    key.clone(),
                    flow.resolved_candidates.clone(),
                ));
            }
        }
        None
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "逻辑 UDP 流准备需显式接收决策、路径、物理与逻辑键、会话与解析候选"
    )]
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
        let mut cleanup = DeferredCleanup::default();
        let (physical, spawned_physical) =
            self.acquire_physical_assoc(decision, &physical_key, prepared_session, &mut cleanup)?;
        let (logical, is_new_logical) = self.acquire_logical_flow(
            flows_arc, decision, &logical_key, &physical, &resolved_candidates, now, &mut cleanup,
        );
        register_physical_routes(&physical, &logical_key, &resolved_candidates);
        if let Some(assoc) = spawned_physical {
            self.spawn_assoc_receive_loop(flows_arc, assoc);
        }
        Ok((
            PreparedUdpForward {
                path,
                logical_key,
                flows_weak: Arc::downgrade(flows_arc),
                session: self.session.clone(),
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
            crate::flow_log::next_flow_id(),
            decision.fake_ip.is_some(),
        ));
        self.physical.insert(physical_key.clone(), Arc::clone(&assoc));
        Ok((Arc::clone(&assoc), Some(assoc)))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "创建/复用逻辑 UDP 流需显式接收归属表、决策、键、物理关联、缓存候选与时间戳"
    )]
    fn acquire_logical_flow(
        &mut self,
        flows_arc: &Arc<Mutex<UdpFlows>>,
        decision: &TunFlowDecision,
        logical_key: &LogicalKey,
        physical: &Arc<PhysicalAssociation>,
        resolved_candidates: &[IpAddr],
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
            self.create_logical_flow(
                flows_arc,
                decision,
                logical_key,
                physical,
                resolved_candidates,
                now,
            ),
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
        let flow_id = assoc.flow_id;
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
        resolved_candidates: &[IpAddr],
        now: Instant,
    ) -> Arc<LogicalUdpFlow> {
        let (connection_id, guard, counter) =
            if decision.decision.track_policy == TrackPolicy::Untracked {
                (None, None, None)
            } else {
                let connection_id_cell = Arc::new(AtomicU64::new(0));
                let close_cb =
                    build_udp_tracker_close_callback(Arc::downgrade(flows_arc), Arc::clone(&connection_id_cell));
                let guard = self.operations.register_connection(decision, Some(close_cb));
                let connection_id = guard.id();
                connection_id_cell.store(connection_id, Ordering::Release);
                let counter = guard.counter();
                (Some(connection_id), Some(guard), Some(counter))
            };
        let flow = Arc::new(
            LogicalUdpFlow::new(connection_id, physical.key.clone(), guard, counter, now)
                .with_resolved_candidates(resolved_candidates.to_vec()),
        );
        physical.ref_count.fetch_add(1, Ordering::AcqRel);
        self.logical.insert(logical_key.clone(), Arc::clone(&flow));
        if let Some(connection_id) = connection_id {
            self.id_index.insert(connection_id, logical_key.clone());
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
        if let Some(connection_id) = flow.connection_id {
            self.id_index.remove(&connection_id);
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
    pub(super) fn close_by_connection_id(&mut self, id: u64) -> DeferredCleanup {
        let mut cleanup = DeferredCleanup::default();
        if let Some(key) = self.id_index.get(&id).cloned() {
            self.remove_logical(&key, UdpCloseReason::ClosedByTracker, &mut cleanup);
        }
        cleanup
    }

    /// 按逻辑键精确关闭原直连逻辑流（供 QUIC Initial 超时同流重放前清理）。
    pub(super) fn close_by_logical_key(&mut self, key: &LogicalKey) -> DeferredCleanup {
        let mut cleanup = DeferredCleanup::default();
        self.remove_logical(key, UdpCloseReason::ClosedByTracker, &mut cleanup);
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
        let cleanup = lock(&flows).close_by_connection_id(id);
        cleanup.finish();
    })
}

#[cfg(test)]
#[path = "logical_test.rs"]
mod tests;
