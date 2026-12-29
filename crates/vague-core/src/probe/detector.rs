use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior, interval_at};

use super::config::{ProbeConfig, load_probe_config};
use super::low_speed::{LowSpeedMonitor, LowSpeedRegistration, LowSpeedTriggered};
use super::skip::{AutoSkipStore, SkipMatcher};
use crate::outbound::OutboundTarget;
use crate::routing::matcher::MatchInput;
use crate::routing::{InboundKind, MatchSource, RouteAction, RouteDecision, RoutingMode};

const PROBE_EVENT_CHANNEL_CAPACITY: usize = 256;
const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

/// 探测事件同步回调钩子类型。
pub type EventHook = Arc<dyn Fn(&ProbeEvent) + Send + Sync>;

/// 采样回调钩子：返回 `true` 表示协调器仍有待采样的验证条目。
pub type ProbeSampleHook = Arc<dyn Fn(Instant) -> bool + Send + Sync>;

/// 当前路由模式读取回调。
pub type ModeGetter = Arc<dyn Fn() -> RoutingMode + Send + Sync>;

/// 轻量流级下行字节与存活状态计数器（与连接追踪器解耦）。
#[derive(Clone, Debug)]
pub struct FlowTrafficCounter {
    download_bytes: Arc<AtomicU64>,
    alive: Arc<AtomicBool>,
}

impl Default for FlowTrafficCounter {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowTrafficCounter {
    /// 创建处于存活状态的空计数器。
    pub fn new() -> Self {
        Self {
            download_bytes: Arc::new(AtomicU64::new(0)),
            alive: Arc::new(AtomicBool::new(true)),
        }
    }

    /// 累加下行字节数。
    pub fn add_download(&self, bytes: u64) {
        if bytes > 0 {
            self.download_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    /// 读取累计下行字节数。
    pub fn download_bytes(&self) -> u64 {
        self.download_bytes.load(Ordering::Relaxed)
    }

    /// 标记关联流已关闭，供按需采样器及时回收条目。
    pub fn mark_closed(&self) {
        self.alive.store(false, Ordering::Release);
    }

    /// 判断关联流是否仍处于存活状态。
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }
}

/// 探测事件识别出的规范化目标。
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum ProbeTarget {
    Domain(String),
    Ip(IpAddr),
}

impl ProbeTarget {
    /// 规范化域名（去空白/尾点/转小写）与 IP（转 canonical）；空域名返回 `None`。
    pub fn normalize(self) -> Option<Self> {
        match self {
            Self::Domain(domain) => {
                let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                (!norm.is_empty()).then_some(Self::Domain(norm))
            }
            Self::Ip(ip) => Some(Self::Ip(ip.to_canonical())),
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Some(Self::Ip(ip.to_canonical()));
        }
        Self::Domain(trimmed.to_owned()).normalize()
    }
}

impl fmt::Display for ProbeTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(domain) => formatter.write_str(domain),
            Self::Ip(ip) => ip.fmt(formatter),
        }
    }
}

/// 探测事件关联的传输协议。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeProtocol {
    Tcp,
    Quic,
}

/// 触发探测事件的具体原因。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeTrigger {
    TcpConnectFailed,
    TcpConnectTimeout,
    QuicInitialTimeout,
    LowSpeed {
        avg_bytes_per_second: u64,
        threshold_bytes_per_second: u64,
        window_seconds: u32,
    },
}

/// 流量管线产出的结构化代理探测事件。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProbeEvent {
    pub target: ProbeTarget,
    pub protocol: ProbeProtocol,
    pub trigger: ProbeTrigger,
    pub inbound: InboundKind,
    pub flow_id: Option<u64>,
    pub destination_port: u16,
    pub source_ip: IpAddr,
    pub source_port: u16,
}

/// 从出站目标提取并规范化探测目标标识。
pub fn extract_probe_target(target: &OutboundTarget) -> Option<ProbeTarget> {
    match target {
        OutboundTarget::Domain { host, .. } => ProbeTarget::Domain(host.clone()).normalize(),
        OutboundTarget::Ip(addr) => Some(ProbeTarget::Ip(addr.ip().to_canonical())),
    }
}

/// 探测配置热重载结果摘要，供临时探测协调器判定清理策略。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeReloadOutcome {
    pub probe_proxy_changed: bool,
    pub low_speed_disabled: bool,
}

struct DetectorState {
    config: ArcSwap<ProbeConfig>,
    skip_matcher: ArcSwap<SkipMatcher>,
    auto_skip: Arc<AutoSkipStore>,
    events: broadcast::Sender<ProbeEvent>,
    event_hook: Mutex<Option<EventHook>>,
    sample_hook: Mutex<Option<ProbeSampleHook>>,
    mode_getter: Mutex<Option<ModeGetter>>,
    low_speed: Mutex<LowSpeedMonitor>,
    sampler_task: Mutex<Option<JoinHandle<()>>>,
}

impl DetectorState {
    fn current_mode(&self) -> RoutingMode {
        let getter = self
            .mode_getter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        getter.map_or(RoutingMode::Rule, |f| f())
    }

    fn emit_event(&self, event: ProbeEvent) {
        log_probe_event(&event);
        let hook = self
            .event_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            let _ = self.events.send(event.clone());
            hook(&event);
        } else {
            let _ = self.events.send(event);
        }
    }

    fn is_skipped_input(&self, target: &ProbeTarget, input: &MatchInput<'_>) -> bool {
        self.skip_matcher.load().matches_input(input) || self.auto_skip.contains(target)
    }

    /// 执行一次采样推进低速观察与协调器验证，返回是否仍有活跃采样需求。
    fn sample_once(&self, sample_at: Instant) -> bool {
        let mode = self.current_mode();
        let (triggered, low_speed_active) = {
            let cfg = self.config.load_full();
            let mut monitor = self
                .low_speed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let triggered = monitor.on_sample(sample_at, mode, &cfg);
            (triggered, !monitor.is_empty())
        };
        if !triggered.is_empty() {
            let live_cfg = self.config.load_full();
            if self.current_mode() == RoutingMode::Rule
                && live_cfg.enabled
                && live_cfg.low_speed.enabled
            {
                for item in triggered {
                    self.emit_if_not_skipped(item);
                }
            }
        }
        let sample_hook = self
            .sample_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let verify_active = sample_hook.is_some_and(|hook| hook(sample_at));
        low_speed_active || verify_active
    }

    fn emit_if_not_skipped(&self, item: LowSpeedTriggered) {
        let input = build_match_input(
            &item.event.target,
            item.dst_ip,
            item.process_name.as_deref(),
            item.process_path.as_deref(),
        );
        if !self.is_skipped_input(&item.event.target, &input) {
            self.emit_event(item.event);
        }
    }

    fn shutdown_sampler(&self) {
        if let Some(task) = self
            .sampler_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
    }
}

/// 代理探测核心检测器：维护热重载配置、资格判断、低速观察与按需采样器。
pub struct ProbeDetector {
    state: Arc<DetectorState>,
}

impl Drop for ProbeDetector {
    fn drop(&mut self) {
        if Arc::strong_count(&self.state) == 1 {
            self.state.shutdown_sampler();
        }
    }
}

impl ProbeDetector {
    /// 从配置文件与自动跳过文件构造检测器；加载失败时记录警告并回退默认值。
    pub fn new_from_paths(config_path: &Path, auto_skip_path: &Path) -> Self {
        Self::new_from_paths_with_skip(config_path, auto_skip_path, SkipMatcher::from_entries)
    }

    /// 从配置文件与自动跳过文件构造检测器，并使用自定义跳过规则编译器。
    pub(crate) fn new_from_paths_with_skip(
        config_path: &Path,
        auto_skip_path: &Path,
        compile_skip: impl FnOnce(&[String]) -> SkipMatcher,
    ) -> Self {
        let cfg = load_config_or_default(config_path);
        let auto_skip = Arc::new(AutoSkipStore::load(
            auto_skip_path.to_path_buf(),
            cfg.auto_skip_ttl_days,
        ));
        Self::new_with_parts(cfg, auto_skip, compile_skip)
    }

    /// 从磁盘配置文件构造检测器；加载失败时记录警告并回退默认关闭配置。
    pub fn new_from_path(path: &Path) -> Self {
        Self::new_with_parts(
            load_config_or_default(path),
            Arc::new(AutoSkipStore::in_memory()),
            SkipMatcher::from_entries,
        )
    }

    /// 使用显式配置构造检测器（供测试或内存构造使用）。
    pub fn new_with_config(cfg: ProbeConfig) -> Self {
        Self::new_with_parts(
            cfg,
            Arc::new(AutoSkipStore::in_memory()),
            SkipMatcher::from_entries,
        )
    }

    fn new_with_parts(
        cfg: ProbeConfig,
        auto_skip: Arc<AutoSkipStore>,
        compile_skip: impl FnOnce(&[String]) -> SkipMatcher,
    ) -> Self {
        let (events, _) = broadcast::channel(PROBE_EVENT_CHANNEL_CAPACITY);
        let skip_matcher = compile_skip(&cfg.skip_list);
        Self {
            state: Arc::new(DetectorState {
                config: ArcSwap::from_pointee(cfg),
                skip_matcher: ArcSwap::from_pointee(skip_matcher),
                auto_skip,
                events,
                event_hook: Mutex::new(None),
                sample_hook: Mutex::new(None),
                mode_getter: Mutex::new(None),
                low_speed: Mutex::new(LowSpeedMonitor::default()),
                sampler_task: Mutex::new(None),
            }),
        }
    }

    /// 获取当前生效的探测配置快照。
    pub fn config(&self) -> Arc<ProbeConfig> {
        self.state.config.load_full()
    }

    /// 判断目标是否命中人工跳过列表或自动跳过列表。
    pub fn is_skipped(&self, target: &ProbeTarget) -> bool {
        self.state.skip_matcher.load().matches(target) || self.state.auto_skip.contains(target)
    }

    /// 结合完整连接匹配输入判断是否应跳过探测。
    pub fn is_skipped_input(&self, target: &ProbeTarget, input: &MatchInput<'_>) -> bool {
        self.state.is_skipped_input(target, input)
    }

    /// 获取自动跳过目标持久化存储句柄。
    pub(crate) fn auto_skip(&self) -> &Arc<AutoSkipStore> {
        &self.state.auto_skip
    }

    /// 订阅结构化探测事件流。
    pub fn subscribe(&self) -> broadcast::Receiver<ProbeEvent> {
        self.state.events.subscribe()
    }

    /// 判断当前模式、入站来源与路由决策是否满足探测观测边界。
    pub fn is_eligible(
        &self,
        mode: RoutingMode,
        inbound: InboundKind,
        decision: &RouteDecision,
    ) -> bool {
        mode == RoutingMode::Rule
            && self.config().enabled
            && matches!(inbound, InboundKind::Http | InboundKind::Tun)
            && matches!(decision.action, RouteAction::Direct)
            && matches!(decision.source, MatchSource::Rule | MatchSource::Fallback)
    }

    /// 注册同步探测事件回调钩子（在日志与广播后锁外调用）。
    pub(crate) fn set_event_hook(&self, hook: EventHook) {
        *self
            .state
            .event_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    /// 注册按需采样回调钩子（在 `low_speed` 锁外调用）。
    pub(crate) fn set_sample_hook(&self, hook: ProbeSampleHook) {
        *self
            .state
            .sample_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    /// 注册当前路由模式读取回调。
    pub(crate) fn set_mode_getter(&self, getter: ModeGetter) {
        *self
            .state
            .mode_getter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(getter);
    }

    /// 广播探测事件并输出结构化日志。
    pub fn emit_event(&self, event: ProbeEvent) {
        self.state.emit_event(event);
    }

    /// 从磁盘热重载探测配置；校验失败时保留旧配置并返回错误。
    pub fn reload_from_path(&self, path: &Path) -> anyhow::Result<ProbeReloadOutcome> {
        self.reload_from_path_with_skip(path, SkipMatcher::from_entries)
    }

    /// 原子替换跳过规则匹配器（供共享 GeoData 重载后同步刷新）。
    pub(crate) fn replace_skip_matcher(&self, matcher: SkipMatcher) {
        self.state.skip_matcher.store(Arc::new(matcher));
    }

    /// 原子应用已加载的探测配置与预编译跳过匹配器。
    pub(crate) fn apply_loaded_config(
        &self,
        cfg: ProbeConfig,
        skip_matcher: SkipMatcher,
    ) -> ProbeReloadOutcome {
        let prev = self.config();
        let outcome = ProbeReloadOutcome {
            probe_proxy_changed: prev.probe_proxy != cfg.probe_proxy,
            low_speed_disabled: !cfg.enabled || !cfg.low_speed.enabled,
        };
        let auto_skip_ttl_days = cfg.auto_skip_ttl_days;
        self.state.skip_matcher.store(Arc::new(skip_matcher));
        self.state.config.store(Arc::new(cfg));
        if self.state.auto_skip.set_ttl_days(auto_skip_ttl_days) {
            self.state.auto_skip.persist_async();
        }
        if outcome.low_speed_disabled {
            self.state
                .low_speed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
        outcome
    }

    /// 从磁盘热重载探测配置，并使用自定义跳过规则编译器。
    pub(crate) fn reload_from_path_with_skip(
        &self,
        path: &Path,
        compile_skip: impl FnOnce(&[String]) -> SkipMatcher,
    ) -> anyhow::Result<ProbeReloadOutcome> {
        let cfg = load_probe_config(path)?;
        let skip_matcher = compile_skip(&cfg.skip_list);
        Ok(self.apply_loaded_config(cfg, skip_matcher))
    }

    /// 响应运行模式变更：切换至非 `Rule` 模式时清空低速观察状态。
    pub fn on_mode_changed(&self, mode: RoutingMode) {
        if mode != RoutingMode::Rule {
            self.state
                .low_speed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear();
        }
    }

    /// 推进一次低速观察与代理低速验证采样（供按需定时器与确定性单测调用）。
    pub fn sample_once(&self, sample_at: Instant) {
        let _ = self.state.sample_once(sample_at);
    }

    /// 确保按需 1 秒采样任务在运行时内处于活跃状态。
    pub fn ensure_sampler_running(&self) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut slot = self
            .state
            .sampler_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        let weak: Weak<DetectorState> = Arc::downgrade(&self.state);
        let task = handle.spawn(async move {
            let mut ticker = interval_at(Instant::now() + SAMPLE_INTERVAL, SAMPLE_INTERVAL);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                let Some(state) = weak.upgrade() else {
                    break;
                };
                let keep_running = state.sample_once(Instant::now());
                if !keep_running {
                    let mut guard = state
                        .sampler_task
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *guard = None;
                    break;
                }
            }
        });
        *slot = Some(task);
    }

    /// 显式中止按需采样后台任务。
    pub fn shutdown_sampler(&self) {
        self.state.shutdown_sampler();
    }

    /// 注册流级低速观察条目并唤醒按需采样器。
    pub fn register_low_speed(&self, reg: LowSpeedRegistration, counter: FlowTrafficCounter) {
        let cfg = self.config();
        if !cfg.enabled || !cfg.low_speed.enabled {
            return;
        }
        {
            let mut monitor = self
                .state
                .low_speed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            monitor.register(reg, counter, &cfg);
        }
        self.ensure_sampler_running();
    }
}

fn load_config_or_default(path: &Path) -> ProbeConfig {
    match load_probe_config(path) {
        Ok(cfg) => cfg,
        Err(error) => {
            crate::log::warning(format_args!(
                "加载探测配置失败（{}），已回退默认关闭配置：{error}",
                path.display()
            ));
            ProbeConfig::default()
        }
    }
}

/// 构造跳过规则匹配输入（统一供实时探测判定与低速触发复核复用）。
pub(crate) fn build_match_input<'a>(
    target: &'a ProbeTarget,
    dst_ip: Option<IpAddr>,
    process_name: Option<&'a str>,
    process_path: Option<&'a str>,
) -> MatchInput<'a> {
    let (domain, resolved_ip) = match target {
        ProbeTarget::Domain(d) => (Some(d.as_str()), dst_ip),
        ProbeTarget::Ip(ip) => (None, Some(*ip)),
    };
    MatchInput {
        domain,
        dst_ip: resolved_ip,
        ip_family_hint: None,
        process_name,
        process_path,
    }
}

fn log_probe_event(event: &ProbeEvent) {
    let trigger_desc = match event.trigger {
        ProbeTrigger::TcpConnectFailed => "TCP 连接失败".to_owned(),
        ProbeTrigger::TcpConnectTimeout => "TCP 连接超时".to_owned(),
        ProbeTrigger::QuicInitialTimeout => "QUIC Initial 超时".to_owned(),
        ProbeTrigger::LowSpeed {
            avg_bytes_per_second,
            threshold_bytes_per_second,
            window_seconds,
        } => format!(
            "下载低速（平均 {avg_bytes_per_second} B/s < 阈值 {threshold_bytes_per_second} B/s，窗口 {window_seconds} 秒）"
        ),
    };
    crate::log::debug(format_args!(
        "进入代理探测 flow_id={} 目标={} 端口={} 协议={:?} 触发={} 入站={:?} 来源={}:{}",
        crate::flow_log::flow_id_label(event.flow_id),
        event.target,
        event.destination_port,
        event.protocol,
        trigger_desc,
        event.inbound,
        event.source_ip,
        event.source_port
    ));
}

#[cfg(test)]
#[path = "detector_test.rs"]
mod tests;
