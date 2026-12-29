use std::{
    collections::HashMap,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
};

use anyhow::Result;
use arc_swap::ArcSwap;
use ipnet::IpNet;

use super::{
    geodata::{GeoDataStore, GeoSiteQuery},
    matcher::{CompiledRule, EvalContext, MatchInput},
    parser::{ParsedExpr, ParsedRuleConfig, RuleAction, RuleProviderType, RuleSetBehavior, RuleSetFormat},
    process_exclusion::{ExclusionRules, FlowProtocol},
    resolver::{DomainResolver, IpFamily},
    ruleset::{CompiledRuleSet, ParsedRuleSet, normalize_lexical_path, resolve_provider_path},
};
use crate::probe::TempProbeRouteTable;

mod compile;
mod decision;
mod reload;

#[cfg(test)]
mod test_support;

use compile::{compile_from_config, load_and_parse_rule_yaml};
use decision::{apply_quic_block_policy, resolve_track_policy};

/// 路由动作类型重导出。
pub type RouteAction = RuleAction;

/// 路由引擎所需的全部持久化与运行时文件路径。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutingPaths {
    pub rule_yaml: PathBuf,
    pub ruleset_dir: PathBuf,
    pub geosite_dat: PathBuf,
    pub geoip_dat: PathBuf,
    pub probe_config_yaml: PathBuf,
    pub proxy_config_yaml: PathBuf,
    pub skip_probe_auto_yaml: PathBuf,
    pub probe_yaml: PathBuf,
}

impl RoutingPaths {
    /// 从应用 `data` 根目录构造标准路由路径布局。
    pub fn from_data_dir(data_dir: impl AsRef<Path>) -> Self {
        let data_dir = data_dir.as_ref();
        Self {
            rule_yaml: data_dir.join("rule.yaml"),
            ruleset_dir: data_dir.join("ruleset"),
            geosite_dat: data_dir.join("geodata").join("geosite.dat"),
            geoip_dat: data_dir.join("geodata").join("geoip.dat"),
            probe_config_yaml: data_dir.join("probe-config.yaml"),
            proxy_config_yaml: data_dir.join("proxy-config.yaml"),
            skip_probe_auto_yaml: data_dir.join("skip-probe-auto.yaml"),
            probe_yaml: data_dir.join("ruleset").join("probe.yaml"),
        }
    }
}

pub use vague_ipc::RuleSnapshotEntry;
pub use vague_rule::RoutingMode;

/// 请求进入核心的入站来源类别。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InboundKind {
    Tun,
    Http,
    Internal,
}

/// TUN 内部最高优先级排除配置（自身进程防环回与网段排除）。
#[derive(Clone, Debug, Default)]
pub struct TunExclusions {
    pub process_exclusions: Arc<ExclusionRules>,
    pub exclude_addresses: Vec<IpNet>,
}

impl TunExclusions {
    /// 构造 TUN 内部排除配置。
    pub fn new(process_exclusions: Arc<ExclusionRules>, exclude_addresses: Vec<IpNet>) -> Self {
        Self {
            process_exclusions,
            exclude_addresses,
        }
    }

    /// 从 `smoltcp::wire::IpCidr` 网段切片构造 TUN 内部排除配置。
    pub fn with_cidr_exclusions(
        process_exclusions: Arc<ExclusionRules>,
        exclude_cidrs: &[smoltcp::wire::IpCidr],
    ) -> Self {
        let exclude_addresses = exclude_cidrs
            .iter()
            .filter_map(|cidr| {
                let ip = match cidr.address() {
                    smoltcp::wire::IpAddress::Ipv4(addr) => IpAddr::V4(addr),
                    smoltcp::wire::IpAddress::Ipv6(addr) => IpAddr::V6(addr),
                };
                IpNet::new(ip, cidr.prefix_len()).ok()
            })
            .collect();
        Self {
            process_exclusions,
            exclude_addresses,
        }
    }
}

/// 连接追踪旁路策略。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrackPolicy {
    Tracked,
    Untracked,
}

/// 单次路由求值输入请求。
#[derive(Clone, Debug)]
pub struct RouteRequest<'a> {
    pub inbound: InboundKind,
    pub protocol: FlowProtocol,
    pub domain: Option<String>,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub ip_family_hint: Option<IpFamily>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub udp_payload: Option<&'a [u8]>,
}

/// 路由决策来源类别。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MatchSource {
    TunProcessExclusion,
    TunAddressExclusion,
    TempProbe,
    Mode,
    Rule,
    Fallback,
    QuicBlock,
}

/// 单次路由求值结果。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteDecision {
    pub action: RouteAction,
    pub source: MatchSource,
    pub rule_type: String,
    pub rule_payload: String,
    pub outbound: String,
    pub resolved_ips: Vec<IpAddr>,
    pub track_policy: TrackPolicy,
}

/// 规则重载目标。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReloadTarget {
    /// 全量重载 `rule.yaml` 并失效地理数据库缓存。
    All,
    /// 按名称批量增量重载本地规则集。
    RuleSet(Vec<String>),
    /// 按需或强制重新加载地理数据库。
    GeoData { force: bool },
}

pub(super) struct CachedRuleSet {
    pub(super) compiled: Arc<CompiledRuleSet>,
    pub(super) geodata_dependent_parsed: Option<Arc<ParsedRuleSet>>,
}

pub(super) struct CompiledRouting {
    pub(super) parsed_config: Arc<ParsedRuleConfig>,
    pub(super) rule_geosites: Arc<[GeoSiteQuery]>,
    pub(super) rule_geoips: Arc<[String]>,
    pub(super) rulesets: HashMap<String, Arc<CachedRuleSet>>,
    pub(super) compiled_rules: Vec<Arc<CompiledRule>>,
    pub(super) snapshot: Vec<RuleSnapshotEntry>,
}

impl CompiledRouting {
    fn empty() -> Self {
        Self {
            parsed_config: Arc::new(ParsedRuleConfig::default()),
            rule_geosites: Arc::from([]),
            rule_geoips: Arc::from([]),
            rulesets: HashMap::new(),
            compiled_rules: Vec::new(),
            snapshot: Vec::new(),
        }
    }
}

pub(super) struct EngineInner {
    pub(super) paths: RoutingPaths,
    pub(super) mode: AtomicU8,
    pub(super) block_quic_proxy: AtomicBool,
    pub(super) tun_exclusions: ArcSwap<TunExclusions>,
    pub(super) routing: ArcSwap<CompiledRouting>,
    pub(super) temp_probe_routes: Arc<TempProbeRouteTable>,
    pub(super) geodata: Mutex<GeoDataStore>,
    pub(super) resolver: Option<Arc<dyn DomainResolver>>,
    pub(super) reload_lock: Mutex<()>,
}

/// 独立核心路由引擎，负责规则加载、原子热重载与模式分流。
#[derive(Clone)]
pub struct RoutingEngine {
    inner: Arc<EngineInner>,
}

impl RoutingEngine {
    /// 创建路由引擎并在启动时主动加载 `rule.yaml`（缺失或失败时降级为空规则集并记录 warning）。
    pub fn new(
        paths: RoutingPaths,
        mode: RoutingMode,
        tun_exclusions: TunExclusions,
        resolver: Option<Arc<dyn DomainResolver>>,
    ) -> Self {
        let mut geodata = GeoDataStore::new(paths.geosite_dat.clone(), paths.geoip_dat.clone());
        let compiled = init_compiled_routing(&paths, &mut geodata);
        let inner = Arc::new(EngineInner {
            paths,
            mode: AtomicU8::new(mode as u8),
            block_quic_proxy: AtomicBool::new(true),
            tun_exclusions: ArcSwap::from_pointee(tun_exclusions),
            routing: ArcSwap::from_pointee(compiled),
            temp_probe_routes: Arc::new(TempProbeRouteTable::new()),
            geodata: Mutex::new(geodata),
            resolver,
            reload_lock: Mutex::new(()),
        });
        Self { inner }
    }

    pub(crate) fn temp_probe_routes(&self) -> Arc<TempProbeRouteTable> {
        Arc::clone(&self.inner.temp_probe_routes)
    }

    /// 统一原子重载入口；成功发布新快照返回 `Ok(true)`，无实际变更返回 `Ok(false)`，失败返回错误并完整保留旧快照。
    pub fn reload(&self, target: ReloadTarget) -> Result<bool> {
        let _reload_guard = self
            .inner
            .reload_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match target {
            ReloadTarget::All => self.reload_all_locked(),
            ReloadTarget::RuleSet(names) => self.reload_rulesets_locked(names),
            ReloadTarget::GeoData { force } => Ok(self.reload_geodata_locked(force)),
        }
    }

    /// 原子重载路由与共享 GeoData，并在单次 `reload_lock -> geodata` 锁内同步编译并提交探测跳过与 DNS 分流。
    pub(crate) fn reload_with_consumers(
        &self,
        target: ReloadTarget,
        get_skip_list: impl FnOnce() -> Vec<String>,
        get_dns_config: impl FnOnce() -> vague_rule::proxy_config::DnsConfig,
        on_commit: impl FnOnce(
            Option<crate::probe::skip::SkipMatcher>,
            Option<crate::dns::split::DnsSplitState>,
        ),
    ) -> Result<bool> {
        let _reload_guard = self
            .inner
            .reload_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match target {
            ReloadTarget::All => {
                let skip_list = get_skip_list();
                let dns_cfg = get_dns_config();
                self.reload_all_with_consumers_locked(&skip_list, &dns_cfg, on_commit)
            }
            ReloadTarget::RuleSet(names) => self.reload_rulesets_locked(names),
            ReloadTarget::GeoData { force } => {
                let skip_list = get_skip_list();
                let dns_cfg = get_dns_config();
                Ok(self.reload_geodata_with_consumers_locked(force, &skip_list, &dns_cfg, on_commit))
            }
        }
    }

    /// 在 `reload_lock -> geodata` 锁序内编译 DNS 分流状态。
    pub(crate) fn compile_dns_split_state(
        &self,
        dns: &vague_rule::proxy_config::DnsConfig,
    ) -> Result<crate::dns::split::DnsSplitState> {
        let _reload_guard = self
            .inner
            .reload_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut geodata = self
            .inner
            .geodata
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ensure_dns_geodata(dns, &mut geodata);
        crate::dns::split::DnsSplitState::from_config_with_geodata(dns, &geodata)
    }

    /// 在 `reload_lock -> geodata` 锁序内编译并原子提交 DNS 分流状态，防止与并发 `ReloadGeoData` 交错覆盖。
    pub(crate) fn apply_dns_config_locked(
        &self,
        dns: &vague_rule::proxy_config::DnsConfig,
        commit: impl FnOnce(crate::dns::split::DnsSplitState),
    ) -> Result<()> {
        let _reload_guard = self
            .inner
            .reload_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let split = {
            let mut geodata = self
                .inner
                .geodata
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ensure_dns_geodata(dns, &mut geodata);
            crate::dns::split::DnsSplitState::from_config_with_geodata(dns, &geodata)?
        };
        commit(split);
        Ok(())
    }

    /// 在 `reload_lock -> geodata` 锁序内编译并原子提交探测跳过规则，防止与并发 `ReloadGeoData` 交错覆盖。
    pub(crate) fn reload_probe_skip_locked<R>(
        &self,
        cfg: crate::probe::ProbeConfig,
        commit: impl FnOnce(crate::probe::ProbeConfig, crate::probe::skip::SkipMatcher) -> R,
    ) -> R {
        let _reload_guard = self
            .inner
            .reload_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let matcher = {
            let mut geodata = self
                .inner
                .geodata
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::probe::skip::SkipMatcher::from_entries_with_geodata(&cfg.skip_list, &mut geodata)
        };
        commit(cfg, matcher)
    }

    pub fn paths(&self) -> &RoutingPaths {
        &self.inner.paths
    }

    pub(crate) fn compile_skip_matcher(
        &self,
        entries: &[String],
    ) -> crate::probe::skip::SkipMatcher {
        let _reload_guard = self
            .inner
            .reload_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut geodata = self
            .inner
            .geodata
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::probe::skip::SkipMatcher::from_entries_with_geodata(entries, &mut geodata)
    }

    pub fn mode(&self) -> RoutingMode {
        RoutingMode::from_u8(self.inner.mode.load(Ordering::Acquire))
    }

    pub fn set_mode(&self, mode: RoutingMode) {
        self.inner.mode.store(mode as u8, Ordering::Release);
    }

    pub fn block_quic_proxy(&self) -> bool {
        self.inner.block_quic_proxy.load(Ordering::Acquire)
    }

    pub fn set_block_quic_proxy(&self, enabled: bool) {
        self.inner
            .block_quic_proxy
            .store(enabled, Ordering::Release);
    }

    pub fn update_tun_exclusions(&self, exclusions: TunExclusions) {
        self.inner.tun_exclusions.store(Arc::new(exclusions));
    }

    pub fn rules_snapshot(&self) -> Vec<RuleSnapshotEntry> {
        self.inner.routing.load().snapshot.clone()
    }

    /// 检查当前规则首位是否为指向 `probe.yaml` 且目标为 `probe_group` 的 classical YAML 规则集。
    pub(crate) fn active_probe_ruleset_provider(&self, probe_group: &str) -> Option<String> {
        let routing = self.inner.routing.load();
        let first = routing.parsed_config.rules.first()?;
        let ParsedExpr::RuleSet { name, .. } = &first.expr else {
            return None;
        };
        if first.action != RuleAction::Proxy(probe_group.to_owned()) {
            return None;
        }
        let provider = routing.parsed_config.providers.get(name)?;
        if provider.provider_type != RuleProviderType::File
            || provider.behavior != RuleSetBehavior::Classical
            || provider.format != RuleSetFormat::Yaml
        {
            return None;
        }
        let resolved = resolve_provider_path(&self.inner.paths.ruleset_dir, provider).ok()?;
        let expected = normalize_lexical_path(self.inner.paths.probe_yaml.clone());
        (resolved == expected).then(|| name.clone())
    }

    /// 执行单次请求路由决策（TUN 内部排除 > 运行模式/规则/回退 > 后置协议策略改写）。
    pub async fn route(&self, request: &RouteRequest<'_>) -> RouteDecision {
        let input = MatchInput {
            domain: request.domain.as_deref(),
            dst_ip: request.dst_ip,
            ip_family_hint: request.ip_family_hint,
            process_name: request.process_name.as_deref(),
            process_path: request.process_path.as_deref(),
        };
        let mut ctx = EvalContext::new(&input, self.inner.resolver.as_deref());
        if request.inbound == InboundKind::Tun
            && let Some(decision) = self.check_tun_exclusions(request, &mut ctx).await
        {
            return decision;
        }
        let mut decision = match self.mode() {
            RoutingMode::Direct => mode_decision("Direct", RouteAction::Direct, ctx),
            RoutingMode::Global => {
                mode_decision("Global", RouteAction::Proxy("GLOBAL".to_owned()), ctx)
            }
            RoutingMode::Rule => self.route_rule_mode(request, ctx).await,
        };
        apply_quic_block_policy(&mut decision, request, self.block_quic_proxy());
        decision
    }
}

fn ensure_dns_geodata(dns: &vague_rule::proxy_config::DnsConfig, geodata: &mut GeoDataStore) {
    let geosites = crate::dns::split::DnsSplitState::collect_geosite_queries(dns);
    if !geosites.is_empty() {
        geodata.ensure_geosites(&geosites);
    }
    geodata.ensure_geoips(&["cn".to_owned()]);
}

fn init_compiled_routing(paths: &RoutingPaths, geodata: &mut GeoDataStore) -> CompiledRouting {
    match load_and_parse_rule_yaml(&paths.rule_yaml) {
        Ok(Some(parsed_config)) => {
            compile_from_config(&paths.ruleset_dir, parsed_config, geodata)
        }
        Ok(None) => {
            crate::log::warning(format_args!(
                "路由规则文件缺失（{}），已使用空规则集初始化",
                paths.rule_yaml.display()
            ));
            CompiledRouting::empty()
        }
        Err(error) => {
            crate::log::warning(format_args!(
                "启动加载路由规则失败（{}），已使用空规则集初始化：{error}",
                paths.rule_yaml.display()
            ));
            CompiledRouting::empty()
        }
    }
}

fn mode_decision(payload: &str, action: RouteAction, ctx: EvalContext<'_>) -> RouteDecision {
    let track_policy = resolve_track_policy(MatchSource::Mode, &action);
    RouteDecision {
        outbound: action.as_outbound().to_owned(),
        action,
        source: MatchSource::Mode,
        rule_type: "MODE".to_owned(),
        rule_payload: payload.to_owned(),
        resolved_ips: ctx.into_resolved_ips(),
        track_policy,
    }
}

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
