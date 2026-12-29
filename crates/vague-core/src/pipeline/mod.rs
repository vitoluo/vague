use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use arc_swap::{ArcSwap, ArcSwapOption};
use vague_rule::FakeIpPools;

use crate::SsProxyConfig;
use crate::dns::{DnsResolver, FakeIpManager, cache::DnsCache};
use crate::outbound::SsOutbound;
use crate::platform;
use crate::probe::{
    ProbeDetector, ProbeRulePersister, ProbeTarget, TempProbeCoordinator, VerifiedProbeTarget,
};
use crate::routing::process_exclusion::FlowEndpoints;
use crate::routing::process_lookup::{ProcessInfo, ProcessLookupCoordinator, ProcessLookupResult};
use crate::routing::{
    ActiveRouteTable, CoreDnsDomainResolver, DomainResolver, IpRuntimeState, RouteSnapshot,
    RouteTable, RoutingEngine, RoutingMode, RoutingPaths, TunExclusions, has_usable_ipv6_outbound,
};
use crate::tracker::{ConnectionMeta, ConnectionTracker, InboundType};

mod connect;
mod managed;
mod reload;
pub(crate) mod replay;

pub(crate) use connect::{
    ManagedTcpOutcome, REPLAY_MIN_BUDGET, build_temp_probe_decision, compute_replay_deadline,
    is_dial_probe_failure,
};
pub use managed::{ManagedOutboundIo, ManagedTcpParts, ManagedTcpStream};
pub(crate) use replay::{
    FIRST_PACKET_BUFFER_LIMIT, ReplayStream, TcpReplayContext, relay_with_ttfb_replay,
};

struct PipelineInner {
    routing: RoutingEngine,
    active_routes: ActiveRouteTable,
    fake_ips: Arc<FakeIpManager>,
    ip_runtime: Arc<IpRuntimeState>,
    dns: Arc<DnsResolver>,
    dns_config: ArcSwap<vague_rule::proxy_config::DnsConfig>,
    domain_resolver: Arc<dyn DomainResolver>,
    process_lookup: ProcessLookupCoordinator,
    tracker: Arc<ConnectionTracker>,
    probe: Arc<ProbeDetector>,
    temp_probe: Arc<TempProbeCoordinator>,
    probe_persister: Arc<ProbeRulePersister>,
    ss_outbound: Arc<ArcSwapOption<SsOutbound>>,
    ss_update_lock: Mutex<()>,
    ipv6_watcher: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for PipelineInner {
    fn drop(&mut self) {
        if let Some(task) = self
            .ipv6_watcher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
    }
}

/// 统一核心流量管线，持有路由、动态原路由表、DNS、进程查询、连接追踪与多用户 SS 出站。
#[derive(Clone)]
pub struct CorePipeline {
    inner: Arc<PipelineInner>,
}

impl CorePipeline {
    /// 基于路由配置路径与已加载的代理配置构造完整核心管线。
    pub fn new_with_proxy_config(
        paths: RoutingPaths,
        proxy_cfg: &vague_rule::proxy_config::ProxyConfig,
    ) -> Self {
        let pools = match FakeIpPools::try_from_tun_config(&proxy_cfg.tun) {
            Ok(pools) => pools,
            Err(error) => {
                crate::log::warning(format_args!(
                    "初始化 Fake-IP 地址池失败，已回退默认值：{error}"
                ));
                FakeIpPools::default()
            }
        };
        let active_routes = ActiveRouteTable::new();
        let fake_ips = Arc::new(FakeIpManager::with_pools(pools));
        let ip_runtime = Arc::new(IpRuntimeState::with_initial(
            platform::routing::is_ipv6_stack_available(),
            false,
            proxy_cfg.dns.outbound_priority,
        ));
        let dns_cache = Arc::new(DnsCache::new());
        let dns = Arc::new(DnsResolver::with_active_route_table_and_runtime(
            Arc::clone(&fake_ips),
            active_routes.clone(),
            dns_cache,
            Arc::clone(&ip_runtime),
        ));
        let domain_resolver: Arc<dyn DomainResolver> =
            Arc::new(CoreDnsDomainResolver::new(Arc::clone(&dns)));
        let routing = RoutingEngine::new(
            paths,
            proxy_cfg.routing_mode,
            TunExclusions::default(),
            Some(Arc::clone(&domain_resolver)),
        );
        let active_dns_config = init_dns_split_state(&dns, &routing, &proxy_cfg.dns);
        routing.set_block_quic_proxy(proxy_cfg.proxy.block_quic_proxy);
        let pipeline = Self::with_components(
            routing,
            active_routes,
            fake_ips,
            dns,
            domain_resolver,
            ProcessLookupCoordinator::new(),
            Arc::new(ConnectionTracker::new()),
        );
        pipeline
            .inner
            .dns_config
            .store(Arc::new(active_dns_config));
        pipeline.start_ipv6_outbound_watcher();
        pipeline
    }

    /// 基于路由配置路径与显式运行模式构造完整核心管线。
    pub fn new(paths: RoutingPaths, mode: RoutingMode) -> Self {
        let mut proxy_cfg = load_initial_proxy_config(&paths);
        proxy_cfg.routing_mode = mode;
        Self::new_with_proxy_config(paths, &proxy_cfg)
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
            Arc::clone(&ss_outbound),
        ));
        let probe_persister = Arc::new(ProbeRulePersister::new(
            routing.clone(),
            Arc::clone(&probe),
            Arc::downgrade(&temp_probe),
        ));
        wire_probe_hooks(&routing, &tracker, &probe, &temp_probe, &probe_persister);
        let ip_runtime = Arc::clone(dns.ip_runtime());
        Self {
            inner: Arc::new(PipelineInner {
                routing,
                active_routes,
                fake_ips,
                ip_runtime,
                dns,
                dns_config: ArcSwap::from_pointee(vague_rule::proxy_config::DnsConfig::default()),
                domain_resolver,
                process_lookup,
                tracker,
                probe,
                temp_probe,
                probe_persister,
                ss_outbound,
                ss_update_lock: Mutex::new(()),
                ipv6_watcher: Mutex::new(None),
            }),
        }
    }

    fn start_ipv6_outbound_watcher(&self) {
        if !self.inner.ip_runtime.ipv6_stack_available() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut watcher_slot = self
            .inner
            .ipv6_watcher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if watcher_slot.is_some() {
            return;
        }
        let active_routes = self.inner.active_routes.clone();
        let fake_ips = Arc::clone(&self.inner.fake_ips);
        let ip_runtime = Arc::clone(&self.inner.ip_runtime);
        let mut generation_rx = active_routes.subscribe_generation();
        // 仅捕获独立句柄，避免强引用 PipelineInner 导致 Drop 环。
        let task = handle.spawn(async move {
            recompute_ipv6_outbound_async(&active_routes, &fake_ips, &ip_runtime).await;
            while generation_rx.changed().await.is_ok() {
                recompute_ipv6_outbound_async(&active_routes, &fake_ips, &ip_runtime).await;
            }
        });
        *watcher_slot = Some(task);
    }

    pub fn ip_runtime(&self) -> &Arc<IpRuntimeState> {
        &self.inner.ip_runtime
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
    #[cfg(test)]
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
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(previous) = self.inner.ss_outbound.swap(None) {
            previous.stop();
        }
        self.inner.temp_probe.on_core_unavailable();
    }

    /// 原子切换动态原始路由表（TUN 启动设置、停止或失败回滚清 `None`）。
    pub fn set_active_route_table(&self, table: Option<Arc<RouteTable>>) {
        self.set_active_route_table_without_refresh(table);
        self.refresh_ipv6_outbound();
    }

    /// 原子切换动态原始路由表但不立即重算 IPv6 出站（供候选 TUN 重载在 `fake_ips.reconfigure` 后统一刷新）。
    pub fn set_active_route_table_without_refresh(&self, table: Option<Arc<RouteTable>>) {
        self.inner.active_routes.set(table);
    }

    /// 按当前路由表与 Fake-IP 池异步重算 IPv6 出站可用性。
    pub fn refresh_ipv6_outbound(&self) {
        if !self.inner.ip_runtime.ipv6_stack_available() {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let active_routes = self.inner.active_routes.clone();
            let fake_ips = Arc::clone(&self.inner.fake_ips);
            let ip_runtime = Arc::clone(&self.inner.ip_runtime);
            handle.spawn_blocking(move || {
                recompute_ipv6_outbound(&active_routes, &fake_ips, &ip_runtime);
            });
        }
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

    /// 停止连接追踪器、按需探测采样器、SS 出站、动态路由监听桥接与进程归属查询协调器。
    pub async fn shutdown(&self) {
        if let Some(task) = self
            .inner
            .ipv6_watcher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
        self.inner.probe.shutdown_sampler();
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

/// 判断活跃追踪连接是否为给定探测目标的合格直连连接。
pub(crate) fn is_direct_conn_for_target(meta: &ConnectionMeta, target: &ProbeTarget) -> bool {
    if !matches!(meta.inbound_type, InboundType::Http | InboundType::Tun)
        || meta.outbound != "DIRECT"
        || meta.rule_type.starts_with("TUN-EXCLUDE-")
    {
        return false;
    }
    let host = meta.host.trim().trim_start_matches('[').trim_end_matches(']');
    let host_ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    match target {
        ProbeTarget::Domain(domain) => {
            host_ip.is_none()
                && !host.is_empty()
                && host.trim_end_matches('.').eq_ignore_ascii_case(domain)
        }
        ProbeTarget::Ip(ip) => {
            host_ip == Some(*ip)
                || (host.is_empty()
                    && meta.destination_ip.map(|addr| addr.to_canonical()) == Some(*ip))
        }
    }
}

fn load_initial_proxy_config(paths: &RoutingPaths) -> vague_rule::proxy_config::ProxyConfig {
    match vague_rule::proxy_config::load_proxy_config(&paths.proxy_config_yaml) {
        Ok(cfg) => cfg,
        Err(error) => {
            crate::log::warning(format_args!(
                "启动加载代理配置失败（{}），已回退默认值：{error}",
                paths.proxy_config_yaml.display()
            ));
            vague_rule::proxy_config::ProxyConfig::default()
        }
    }
}

async fn recompute_ipv6_outbound_async(
    active_routes: &ActiveRouteTable,
    fake_ips: &Arc<FakeIpManager>,
    ip_runtime: &Arc<IpRuntimeState>,
) {
    let active_routes = active_routes.clone();
    let fake_ips = Arc::clone(fake_ips);
    let ip_runtime = Arc::clone(ip_runtime);
    let _ = tokio::task::spawn_blocking(move || {
        recompute_ipv6_outbound(&active_routes, &fake_ips, &ip_runtime);
    })
    .await;
}

fn recompute_ipv6_outbound(
    active_routes: &ActiveRouteTable,
    fake_ips: &FakeIpManager,
    ip_runtime: &IpRuntimeState,
) {
    let stack_ok = ip_runtime.ipv6_stack_available();
    if !stack_ok {
        ip_runtime.set_ipv6_outbound_available(false);
        return;
    }
    let pools = fake_ips.pools();
    let result = match active_routes.load() {
        Some(table) => table.snapshot().and_then(|snapshot| {
            let addrs = platform::tun::non_session_addresses(table.identity())?;
            Ok(has_usable_ipv6_outbound(
                stack_ok,
                snapshot.ipv6(),
                &addrs,
                &pools,
            ))
        }),
        None => RouteSnapshot::capture_system().and_then(|snapshot| {
            let addrs = platform::tun::all_interface_addresses()?;
            Ok(has_usable_ipv6_outbound(
                stack_ok,
                snapshot.ipv6(),
                &addrs,
                &pools,
            ))
        }),
    };
    match result {
        Ok(usable) => {
            ip_runtime.set_ipv6_outbound_available(usable);
        }
        Err(error) => {
            crate::log::warning(format_args!(
                "重算 IPv6 出站可用性失败，保留原状态：{error}"
            ));
        }
    }
}

fn init_dns_split_state(
    dns: &DnsResolver,
    routing: &RoutingEngine,
    config: &vague_rule::proxy_config::DnsConfig,
) -> vague_rule::proxy_config::DnsConfig {
    let (state, active_config) = match routing.compile_dns_split_state(config) {
        Ok(state) => (state, config.clone()),
        Err(error) => {
            crate::log::warning(format_args!(
                "初始化 DNS 分流配置失败，已回退默认值：{error}"
            ));
            let default_cfg = vague_rule::proxy_config::DnsConfig::default();
            match routing.compile_dns_split_state(&default_cfg) {
                Ok(fallback) => (fallback, default_cfg),
                Err(fallback_error) => {
                    crate::log::warning(format_args!(
                        "回退默认 DNS 分流配置仍失败：{fallback_error}"
                    ));
                    return default_cfg;
                }
            }
        }
    };
    dns.replace_split_state(state);
    active_config
}

fn wire_probe_hooks(
    routing: &RoutingEngine,
    tracker: &Arc<ConnectionTracker>,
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

    let tracker_for_close = Arc::downgrade(tracker);
    temp_probe.set_close_direct_hook(Arc::new(move |target| {
        tracker_for_close.upgrade().map_or(0, |tracker| {
            tracker.close_connections_matching(|meta| is_direct_conn_for_target(meta, target))
        })
    }));

    let probe_for_wake = Arc::downgrade(probe);
    temp_probe.set_wake_sampler_hook(Arc::new(move || {
        if let Some(probe) = probe_for_wake.upgrade() {
            probe.ensure_sampler_running();
        }
    }));

    let routing_for_mode = routing.clone();
    probe.set_mode_getter(Arc::new(move || routing_for_mode.mode()));

    let temp_for_event = Arc::downgrade(temp_probe);
    let routing_for_event = routing.clone();
    probe.set_event_hook(Arc::new(move |event| {
        if let Some(temp) = temp_for_event.upgrade() {
            temp.on_probe_event(event, routing_for_event.mode());
        }
    }));

    let temp_for_sample = Arc::downgrade(temp_probe);
    probe.set_sample_hook(Arc::new(move |sample_at| {
        temp_for_sample.upgrade().is_some_and(|temp| {
            temp.on_sample(sample_at);
            temp.has_verifying_entries()
        })
    }));
}

#[cfg(test)]
mod test_support;

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
