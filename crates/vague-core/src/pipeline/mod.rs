use std::io;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwapOption;

use crate::SsProxyConfig;
use crate::dns::{DnsResolver, FakeIpManager, cache::DnsCache};
use crate::outbound::SsOutbound;
use crate::probe::{
    ProbeDetector, ProbeRulePersister, ProbeTarget, TempProbeCoordinator, VerifiedProbeTarget,
};
use crate::routing::process_exclusion::FlowEndpoints;
use crate::routing::process_lookup::{ProcessInfo, ProcessLookupCoordinator, ProcessLookupResult};
use crate::routing::{
    ActiveRouteTable, CoreDnsDomainResolver, DomainResolver, RouteTable, RoutingEngine,
    RoutingMode, RoutingPaths, TunExclusions,
};
use crate::tracker::ConnectionTracker;

mod connect;
mod managed;
mod reload;

pub(crate) use connect::is_dial_probe_failure;
pub use managed::{ManagedOutboundIo, ManagedTcpParts, ManagedTcpStream};

struct PipelineInner {
    routing: RoutingEngine,
    active_routes: ActiveRouteTable,
    fake_ips: Arc<FakeIpManager>,
    dns: Arc<DnsResolver>,
    domain_resolver: Arc<dyn DomainResolver>,
    process_lookup: ProcessLookupCoordinator,
    tracker: Arc<ConnectionTracker>,
    probe: Arc<ProbeDetector>,
    temp_probe: Arc<TempProbeCoordinator>,
    probe_persister: Arc<ProbeRulePersister>,
    ss_outbound: Arc<ArcSwapOption<SsOutbound>>,
    ss_update_lock: Mutex<()>,
}

/// 统一核心流量管线，持有路由、动态原路由表、DNS、进程查询、连接追踪与多用户 SS 出站。
#[derive(Clone)]
pub struct CorePipeline {
    inner: Arc<PipelineInner>,
}

impl CorePipeline {
    /// 基于路由配置路径与默认运行模式构造完整核心管线。
    pub fn new(paths: RoutingPaths, mode: RoutingMode) -> Self {
        let active_routes = ActiveRouteTable::new();
        let fake_ips = Arc::new(FakeIpManager::default());
        let dns_cache = Arc::new(DnsCache::new());
        let dns = Arc::new(DnsResolver::with_active_route_table(
            Arc::clone(&fake_ips),
            active_routes.clone(),
            dns_cache,
        ));
        let domain_resolver: Arc<dyn DomainResolver> =
            Arc::new(CoreDnsDomainResolver::new(Arc::clone(&dns)));
        let routing = RoutingEngine::new(
            paths,
            mode,
            TunExclusions::default(),
            Some(Arc::clone(&domain_resolver)),
        );
        Self::with_components(
            routing,
            active_routes,
            fake_ips,
            dns,
            domain_resolver,
            ProcessLookupCoordinator::new(),
            Arc::new(ConnectionTracker::new()),
        )
    }

    /// 使用调用方注入组件构造核心管线，供单元测试与集成测试隔离环境。
    pub fn with_components(
        routing: RoutingEngine,
        active_routes: ActiveRouteTable,
        fake_ips: Arc<FakeIpManager>,
        dns: Arc<DnsResolver>,
        domain_resolver: Arc<dyn DomainResolver>,
        process_lookup: ProcessLookupCoordinator,
        tracker: Arc<ConnectionTracker>,
    ) -> Self {
        let probe = Arc::new(ProbeDetector::new_from_paths_with_skip(
            &routing.paths().probe_config_yaml,
            &routing.paths().skip_probe_auto_yaml,
            |entries| routing.compile_skip_matcher(entries),
        ));
        let ss_outbound = Arc::new(ArcSwapOption::empty());
        let temp_routes = routing.temp_probe_routes();
        temp_routes.attach_ss_outbound(Arc::clone(&ss_outbound));
        let temp_probe = Arc::new(TempProbeCoordinator::new(
            Arc::clone(&probe),
            temp_routes,
            Arc::clone(&tracker),
            Arc::clone(&ss_outbound),
        ));
        let probe_persister = Arc::new(ProbeRulePersister::new(
            routing.clone(),
            Arc::downgrade(&temp_probe),
        ));
        wire_probe_hooks(&routing, &tracker, &probe, &temp_probe, &probe_persister);
        Self {
            inner: Arc::new(PipelineInner {
                routing,
                active_routes,
                fake_ips,
                dns,
                domain_resolver,
                process_lookup,
                tracker,
                probe,
                temp_probe,
                probe_persister,
                ss_outbound,
                ss_update_lock: Mutex::new(()),
            }),
        }
    }

    pub fn routing(&self) -> &RoutingEngine {
        &self.inner.routing
    }

    pub fn active_routes(&self) -> &ActiveRouteTable {
        &self.inner.active_routes
    }

    pub fn fake_ips(&self) -> &Arc<FakeIpManager> {
        &self.inner.fake_ips
    }

    pub fn dns(&self) -> &Arc<DnsResolver> {
        &self.inner.dns
    }

    pub fn domain_resolver(&self) -> &Arc<dyn DomainResolver> {
        &self.inner.domain_resolver
    }

    pub fn process_lookup(&self) -> &ProcessLookupCoordinator {
        &self.inner.process_lookup
    }

    pub fn tracker(&self) -> &Arc<ConnectionTracker> {
        &self.inner.tracker
    }

    /// 原子更新运行模式，并在切换至非 `Rule` 模式时清理低速探测与未完成临时探测状态。
    pub fn set_mode(&self, mode: RoutingMode) {
        self.inner.routing.set_mode(mode);
        self.inner.probe.on_mode_changed(mode);
        self.inner.temp_probe.on_mode_changed(mode);
    }

    /// 设置当前专属 probe 策略组名，同步至临时探测路由器并在变化时清理未完成状态。
    pub fn set_probe_group(&self, group: Option<String>) {
        self.inner.temp_probe.set_probe_group(group);
    }

    /// 获取当前已生效的专属 probe 策略组名。
    pub fn probe_group(&self) -> Option<String> {
        self.inner.routing.temp_probe_routes().probe_group()
    }

    /// 获取代理探测检测器引用。
    pub fn probe(&self) -> &ProbeDetector {
        &self.inner.probe
    }

    /// 获取代理探测检测器共享句柄。
    pub(crate) fn probe_arc(&self) -> Arc<ProbeDetector> {
        Arc::clone(&self.inner.probe)
    }

    /// 获取临时探测协调器引用。
    pub(crate) fn temp_probe(&self) -> &TempProbeCoordinator {
        &self.inner.temp_probe
    }

    /// 获取临时探测协调器共享句柄。
    pub(crate) fn temp_probe_arc(&self) -> Arc<TempProbeCoordinator> {
        Arc::clone(&self.inner.temp_probe)
    }

    /// 订阅代理验证通过待持久化目标事件流。
    pub fn subscribe_verified_probes(&self) -> tokio::sync::broadcast::Receiver<VerifiedProbeTarget> {
        self.inner.temp_probe.subscribe_verified()
    }

    /// 外部移除指定目标的临时代理路由。
    pub fn remove_temp_probe_route(&self, target: &ProbeTarget) -> bool {
        self.inner.temp_probe.remove_temp_route(target)
    }

    /// 读取当前存活的 SS 出站实例。
    pub fn ss_outbound(&self) -> Option<Arc<SsOutbound>> {
        self.inner.ss_outbound.load_full()
    }

    /// 原子更新 SS 代理配置；配置未变化且实例存活时直接复用并返回 `false`。
    pub fn update_ss_proxy(&self, config: SsProxyConfig) -> io::Result<bool> {
        let _guard = self
            .inner
            .ss_update_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(current) = self.inner.ss_outbound.load_full()
            && current.config() == &config
            && !current.is_stopped()
        {
            return Ok(false);
        }

        let next = Arc::new(SsOutbound::new(config)?);
        let previous = self.inner.ss_outbound.swap(Some(next));
        if let Some(previous) = previous {
            previous.stop();
        }
        self.inner.temp_probe.on_ss_proxy_updated();
        Ok(true)
    }

    /// 标记代理核心不可用：置空当前 SS 出站并强制关闭旧 SS 会话。
    pub fn mark_core_unavailable(&self) {
        let _guard = self
            .inner
            .ss_update_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(previous) = self.inner.ss_outbound.swap(None) {
            previous.stop();
        }
        self.inner.temp_probe.on_core_unavailable();
    }

    /// 原子切换动态原始路由表（TUN 启动设置、停止或失败回滚清 `None`）。
    pub fn set_active_route_table(&self, table: Option<Arc<RouteTable>>) {
        self.inner.active_routes.set(table);
    }

    /// 获取是否拦截代理出站 QUIC 握手。
    pub fn block_quic_proxy(&self) -> bool {
        self.inner.routing.block_quic_proxy()
    }

    /// 原子更新是否拦截代理出站 QUIC 握手。
    pub fn set_block_quic_proxy(&self, enabled: bool) {
        self.inner.routing.set_block_quic_proxy(enabled);
    }

    /// 原子更新 TUN 内部防环回与排除网段配置。
    pub fn update_tun_exclusions(&self, exclusions: TunExclusions) {
        self.inner.routing.update_tun_exclusions(exclusions);
    }

    /// 停止连接追踪器、SS 出站、动态路由监听桥接与进程归属查询协调器。
    pub async fn shutdown(&self) {
        self.inner.tracker.shutdown();
        self.mark_core_unavailable();
        self.inner.active_routes.set(None);
        let _ = self.inner.process_lookup.shutdown().await;
        self.inner.probe_persister.wait_idle().await;
    }

    /// 查询流对应的完整进程信息（名称与可选可执行文件路径）。
    pub async fn lookup_process(&self, endpoints: FlowEndpoints) -> Option<ProcessInfo> {
        match self.inner.process_lookup.lookup_process(endpoints).await {
            Ok(ProcessLookupResult::Found(info)) => Some(info),
            Ok(ProcessLookupResult::Unknown) | Err(_) => None,
        }
    }
}

fn wire_probe_hooks(
    routing: &RoutingEngine,
    tracker: &ConnectionTracker,
    probe: &Arc<ProbeDetector>,
    temp_probe: &Arc<TempProbeCoordinator>,
    probe_persister: &Arc<ProbeRulePersister>,
) {
    let persister_weak = Arc::downgrade(probe_persister);
    temp_probe.set_verified_hook(Arc::new(move |target| {
        if let Some(persister) = persister_weak.upgrade() {
            persister.enqueue(target.clone());
        }
    }));

    let temp_for_event = Arc::downgrade(temp_probe);
    let routing_for_event = routing.clone();
    probe.set_event_hook(Arc::new(move |event| {
        if let Some(temp) = temp_for_event.upgrade() {
            temp.on_probe_event(event, routing_for_event.mode());
        }
    }));

    let probe_weak = Arc::downgrade(probe);
    let temp_for_sample = Arc::downgrade(temp_probe);
    let routing_for_sample = routing.clone();
    tracker.set_sample_hook(Arc::new(move |snapshot, sample_at| {
        if let Some(probe) = probe_weak.upgrade() {
            probe.on_tracker_sample(snapshot, sample_at, || routing_for_sample.mode());
        }
        if let Some(temp) = temp_for_sample.upgrade() {
            temp.on_tracker_sample(snapshot, sample_at);
        }
    }));
}

#[cfg(test)]
mod test_support;

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
