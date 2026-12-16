use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use tokio::sync::broadcast;
use tokio::time::Instant;

use super::config::{ProbeConfig, load_probe_config};
use super::low_speed::{LowSpeedMonitor, LowSpeedRegistration, LowSpeedStartMode};
use super::skip::{AutoSkipStore, SkipMatcher};
use crate::outbound::OutboundTarget;
use crate::routing::matcher::MatchInput;
use crate::routing::{InboundKind, MatchSource, RouteAction, RouteDecision, RoutingMode};
use crate::tracker::{ConnectionMeta, ConnectionSnapshot, InboundType, TrackerSnapshot, TrafficCounter};

const PROBE_EVENT_CHANNEL_CAPACITY: usize = 256;

/// 探测事件同步回调钩子类型。
pub type EventHook = Arc<dyn Fn(&ProbeEvent) + Send + Sync>;

/// 探测事件识别出的规范化目标。
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum ProbeTarget {
    Domain(String),
    Ip(IpAddr),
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
    pub inbound: InboundType,
    pub connection_id: Option<u64>,
    pub flow_id: Option<u64>,
    pub destination_port: u16,
    pub source_ip: IpAddr,
    pub source_port: u16,
}

/// 从出站目标提取并规范化探测目标标识。
pub fn extract_probe_target(target: &OutboundTarget) -> Option<ProbeTarget> {
    match target {
        OutboundTarget::Domain { host, .. } => {
            let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
            (!normalized.is_empty()).then_some(ProbeTarget::Domain(normalized))
        }
        OutboundTarget::Ip(addr) => Some(ProbeTarget::Ip(addr.ip().to_canonical())),
    }
}

/// 探测配置热重载结果摘要，供临时探测协调器判定清理策略。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeReloadOutcome {
    pub probe_proxy_changed: bool,
    pub low_speed_disabled: bool,
}

/// 代理探测核心检测器：维护热重载配置、资格判断、低速观察与事件广播。
pub struct ProbeDetector {
    config: ArcSwap<ProbeConfig>,
    skip_matcher: ArcSwap<SkipMatcher>,
    auto_skip: Arc<AutoSkipStore>,
    events: broadcast::Sender<ProbeEvent>,
    event_hook: Mutex<Option<EventHook>>,
    low_speed: Mutex<LowSpeedMonitor>,
}

impl ProbeDetector {
    /// 从配置文件与自动跳过文件构造检测器；加载失败时记录警告并回退默认值。
    pub fn new_from_paths(config_path: &Path, auto_skip_path: &Path) -> Self {
        Self::new_from_paths_with_skip(config_path, auto_skip_path, SkipMatcher::from_entries)
    }

    /// 从配置文件与自动跳过文件构造检测器，并使用自定义跳过规则编译器（支持注入共享地理数据库）。
    pub(crate) fn new_from_paths_with_skip(
        config_path: &Path,
        auto_skip_path: &Path,
        compile_skip: impl FnOnce(&[String]) -> SkipMatcher,
    ) -> Self {
        let cfg = load_config_or_default(config_path);
        let auto_skip = Arc::new(AutoSkipStore::load(auto_skip_path.to_path_buf()));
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
            config: ArcSwap::from_pointee(cfg),
            skip_matcher: ArcSwap::from_pointee(skip_matcher),
            auto_skip,
            events,
            event_hook: Mutex::new(None),
            low_speed: Mutex::new(LowSpeedMonitor::default()),
        }
    }

    /// 获取当前生效的探测配置快照。
    pub fn config(&self) -> Arc<ProbeConfig> {
        self.config.load_full()
    }

    /// 判断目标是否命中人工跳过列表或自动跳过列表。
    pub fn is_skipped(&self, target: &ProbeTarget) -> bool {
        self.skip_matcher.load().matches(target) || self.auto_skip.contains(target)
    }

    /// 结合完整连接匹配输入（含进程、域名与 IP）判断是否应跳过探测。
    pub fn is_skipped_input(&self, target: &ProbeTarget, input: &MatchInput<'_>) -> bool {
        self.skip_matcher.load().matches_input(input) || self.auto_skip.contains(target)
    }

    /// 获取自动跳过目标持久化存储句柄。
    pub(crate) fn auto_skip(&self) -> &Arc<AutoSkipStore> {
        &self.auto_skip
    }

    /// 订阅结构化探测事件流。
    pub fn subscribe(&self) -> broadcast::Receiver<ProbeEvent> {
        self.events.subscribe()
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
            .event_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(hook);
    }

    /// 广播探测事件并输出结构化日志。
    pub fn emit_event(&self, event: ProbeEvent) {
        log_probe_event(&event);
        let hook = self
            .event_hook
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(hook) = hook {
            let _ = self.events.send(event.clone());
            hook(&event);
        } else {
            let _ = self.events.send(event);
        }
    }

    /// 从磁盘热重载探测配置；校验失败时保留旧配置并返回错误。
    pub fn reload_from_path(&self, path: &Path) -> anyhow::Result<ProbeReloadOutcome> {
        self.reload_from_path_with_skip(path, SkipMatcher::from_entries)
    }

    /// 从磁盘热重载探测配置，并使用自定义跳过规则编译器（支持注入共享地理数据库）。
    pub(crate) fn reload_from_path_with_skip(
        &self,
        path: &Path,
        compile_skip: impl FnOnce(&[String]) -> SkipMatcher,
    ) -> anyhow::Result<ProbeReloadOutcome> {
        let cfg = load_probe_config(path)?;
        let prev = self.config();
        let outcome = ProbeReloadOutcome {
            probe_proxy_changed: prev.probe_proxy != cfg.probe_proxy,
            low_speed_disabled: !cfg.enabled || !cfg.low_speed.enabled,
        };
        let skip_matcher = compile_skip(&cfg.skip_list);
        self.skip_matcher.store(Arc::new(skip_matcher));
        self.config.store(Arc::new(cfg));
        if outcome.low_speed_disabled {
            self.low_speed
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clear();
        }
        Ok(outcome)
    }

    /// 响应运行模式变更：切换至非 `Rule` 模式时清空低速观察状态。
    pub fn on_mode_changed(&self, mode: RoutingMode) {
        if mode != RoutingMode::Rule {
            self.low_speed
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clear();
        }
    }

    /// 在追踪器采样回调中推进低速窗口，并在释放状态锁后二次校验实时状态再发事件。
    pub fn on_tracker_sample(
        &self,
        snapshot: &TrackerSnapshot,
        sample_at: Instant,
        current_mode: impl Fn() -> RoutingMode,
    ) {
        let events = {
            let cfg = self.config();
            let mode = current_mode();
            let mut monitor = self
                .low_speed
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            monitor.on_sample(snapshot, sample_at, mode, &cfg)
        };
        if events.is_empty() {
            return;
        }
        let live_cfg = self.config();
        if current_mode() != RoutingMode::Rule || !live_cfg.enabled || !live_cfg.low_speed.enabled {
            return;
        }
        for event in events {
            if !self.is_sample_event_skipped(&event, snapshot) {
                self.emit_event(event);
            }
        }
    }

    fn is_sample_event_skipped(&self, event: &ProbeEvent, snapshot: &TrackerSnapshot) -> bool {
        let conn = event
            .connection_id
            .and_then(|id| snapshot.connections.iter().find(|c| c.id == id));
        let input = match_input_for_event(&event.target, conn);
        self.is_skipped_input(&event.target, &input)
    }

    /// 注册连接级低速观察条目。
    pub fn register_low_speed(
        &self,
        conn_id: u64,
        reg: LowSpeedRegistration,
        counter: TrafficCounter,
        start_mode: LowSpeedStartMode,
    ) {
        let cfg = self.config();
        if !cfg.enabled || !cfg.low_speed.enabled {
            return;
        }
        self.low_speed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .register(conn_id, reg, counter, &cfg, start_mode);
    }

    /// 激活延迟模式的连接低速观察。
    pub fn begin_transfer(&self, conn_id: u64) {
        self.low_speed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .begin_transfer(conn_id);
    }

    /// 幂等结束延迟模式连接的当前传输观察。
    pub fn end_transfer(&self, conn_id: u64) {
        self.low_speed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .end_transfer(conn_id);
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

/// 从出站目标与连接元数据构造跳过规则匹配输入。
pub(crate) fn match_input_from_meta<'a>(
    target: &'a ProbeTarget,
    meta: &'a ConnectionMeta,
) -> MatchInput<'a> {
    let (domain, dst_ip) = match target {
        ProbeTarget::Domain(d) => (Some(d.as_str()), meta.destination_ip),
        ProbeTarget::Ip(ip) => (None, Some(*ip)),
    };
    MatchInput {
        domain,
        dst_ip,
        ip_family_hint: None,
        process_name: meta.process_name.as_deref(),
        process_path: meta.process_path.as_deref(),
    }
}

fn match_input_for_event<'a>(
    target: &'a ProbeTarget,
    conn: Option<&'a ConnectionSnapshot>,
) -> MatchInput<'a> {
    let (domain, dst_ip) = match target {
        ProbeTarget::Domain(d) => (Some(d.as_str()), conn.and_then(|c| c.destination_ip)),
        ProbeTarget::Ip(ip) => (None, Some(*ip)),
    };
    MatchInput {
        domain,
        dst_ip,
        ip_family_hint: None,
        process_name: conn.and_then(|c| c.process_name.as_deref()),
        process_path: conn.and_then(|c| c.process_path.as_deref()),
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
        "进入代理探测 flow_id={} 目标={} 端口={} 协议={:?} 触发={} 入站={:?} 连接ID={:?} 来源={}:{}",
        crate::flow_log::flow_id_label(event.flow_id),
        event.target,
        event.destination_port,
        event.protocol,
        trigger_desc,
        event.inbound,
        event.connection_id,
        event.source_ip,
        event.source_port
    ));
}

#[cfg(test)]
#[path = "detector_test.rs"]
mod tests;
