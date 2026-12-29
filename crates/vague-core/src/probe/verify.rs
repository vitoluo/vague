use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use tokio::sync::{broadcast, oneshot};
use tokio::time::Instant;

use super::config::ProbeConfig;
use super::detector::{
    FlowTrafficCounter, ProbeDetector, ProbeEvent, ProbeReloadOutcome, ProbeTarget, ProbeTrigger,
};
use super::route::TempProbeRouteTable;
use super::verify_state::{CoordinatorState, StateEffects};
use crate::outbound::SsOutbound;
use crate::routing::RoutingMode;

const VERIFIED_CHANNEL_CAPACITY: usize = 256;
const BYTES_PER_KIB: u64 = 1024;

/// 代理验证通过回调钩子类型。
pub type VerifiedHook = Arc<dyn Fn(&ProbeTarget) + Send + Sync>;

/// 关闭指定探测目标合格直连连接的回调钩子类型（由管线层注入）。
pub type CloseDirectHook = Arc<dyn Fn(&ProbeTarget) -> usize + Send + Sync>;

/// 唤醒按需采样器的回调钩子类型。
pub type WakeSamplerHook = Arc<dyn Fn() + Send + Sync>;

/// 代理验证通过后广播的待持久化目标事件。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedProbeTarget {
    pub target: ProbeTarget,
}

/// 临时代理连接验证模式。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifyMode {
    FirstByte {
        connect_timeout_seconds: u32,
    },
    LowSpeed {
        connect_timeout_seconds: u32,
        window_seconds: u32,
        proxy_threshold_bps: u64,
    },
}

impl VerifyMode {
    pub(crate) fn from_trigger(trigger: ProbeTrigger, cfg: &ProbeConfig) -> Self {
        match trigger {
            ProbeTrigger::LowSpeed {
                avg_bytes_per_second,
                ..
            } if cfg.low_speed.enabled => Self::LowSpeed {
                connect_timeout_seconds: cfg.connect_timeout_seconds,
                window_seconds: cfg.low_speed.window_seconds,
                proxy_threshold_bps: compute_proxy_threshold_bps(
                    avg_bytes_per_second,
                    cfg.low_speed.proxy_speed_ratio,
                    cfg.low_speed.min_proxy_kb_per_second,
                ),
            },
            _ => Self::FirstByte {
                connect_timeout_seconds: cfg.connect_timeout_seconds,
            },
        }
    }

    pub(crate) fn connect_timeout_seconds(self) -> u32 {
        match self {
            Self::FirstByte {
                connect_timeout_seconds,
            }
            | Self::LowSpeed {
                connect_timeout_seconds,
                ..
            } => connect_timeout_seconds,
        }
    }
}

fn compute_proxy_threshold_bps(
    direct_avg_bps: u64,
    proxy_speed_ratio: f64,
    min_proxy_kb_per_second: u32,
) -> u64 {
    let ratio_target = (direct_avg_bps as f64) * proxy_speed_ratio;
    let ratio_bps = if ratio_target.is_finite() && ratio_target >= 0.0 {
        if ratio_target >= u64::MAX as f64 {
            u64::MAX
        } else {
            ratio_target.ceil() as u64
        }
    } else {
        u64::MAX
    };
    let floor_bps = u64::from(min_proxy_kb_per_second).saturating_mul(BYTES_PER_KIB);
    ratio_bps.max(floor_bps)
}

/// 绑定单条临时代理在途连接的验证令牌。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProxyVerifyToken {
    pub target: ProbeTarget,
    pub attempt_id: u64,
    pub conn_key: u64,
    pub flow_id: Option<u64>,
}

/// 临时代理探测协调器：管理探测建表、直连清理回调、代理验证、回滚与自动跳过落盘。
pub struct TempProbeCoordinator {
    state: Mutex<CoordinatorState>,
    probe: Arc<ProbeDetector>,
    temp_routes: Arc<TempProbeRouteTable>,
    verified_tx: broadcast::Sender<VerifiedProbeTarget>,
    verified_hook: Mutex<Option<VerifiedHook>>,
    close_direct_hook: Mutex<Option<CloseDirectHook>>,
    wake_sampler_hook: Mutex<Option<WakeSamplerHook>>,
}

impl TempProbeCoordinator {
    /// 创建临时代理探测协调器。
    pub fn new(
        probe: Arc<ProbeDetector>,
        temp_routes: Arc<TempProbeRouteTable>,
        ss_outbound: Arc<ArcSwapOption<SsOutbound>>,
    ) -> Self {
        temp_routes.attach_ss_outbound(ss_outbound);
        let (verified_tx, _) = broadcast::channel(VERIFIED_CHANNEL_CAPACITY);
        Self {
            state: Mutex::new(CoordinatorState::default()),
            probe,
            temp_routes,
            verified_tx,
            verified_hook: Mutex::new(None),
            close_direct_hook: Mutex::new(None),
            wake_sampler_hook: Mutex::new(None),
        }
    }

    /// 订阅验证通过待持久化的探测目标事件流。
    pub fn subscribe_verified(&self) -> broadcast::Receiver<VerifiedProbeTarget> {
        self.verified_tx.subscribe()
    }

    /// 注册代理验证通过回调（用于在核心层直接触发异步落盘）。
    pub fn set_verified_hook(&self, hook: VerifiedHook) {
        *self
            .verified_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    /// 注册关闭目标直连连接回调（在状态锁外调用）。
    pub fn set_close_direct_hook(&self, hook: CloseDirectHook) {
        *self
            .close_direct_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    /// 注册唤醒按需采样器回调（进入低速验证时在状态锁外调用）。
    pub fn set_wake_sampler_hook(&self, hook: WakeSamplerHook) {
        *self
            .wake_sampler_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    /// 获取当前可用且在 SS 出站凭据中生效的专属 probe 策略组名。
    pub fn effective_probe_group(&self) -> Option<String> {
        self.temp_routes.effective_probe_group()
    }

    /// 响应探测事件：建立高优先级临时代理路由并经注入钩子关闭目标合格直连连接。
    pub fn on_probe_event(&self, event: &ProbeEvent, mode: RoutingMode) {
        if mode != RoutingMode::Rule {
            return;
        }
        let cfg = self.probe.config();
        if !cfg.enabled
            || self.probe.is_skipped(&event.target)
            || self.effective_probe_group().is_none()
        {
            return;
        }
        let verify_mode = VerifyMode::from_trigger(event.trigger, &cfg);
        let flow_id = event.flow_id.or_else(crate::flow_log::current_flow_id);
        let effects = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.on_probe_event(event.target.clone(), verify_mode, flow_id, Instant::now())
        };
        let Some(effects) = effects else {
            return;
        };
        self.apply_effects(effects);
        let close_hook = self
            .close_direct_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(close_hook) = close_hook {
            let closed = close_hook(&event.target);
            if closed > 0 {
                crate::log::debug(format_args!(
                    "已为临时代理探测目标 {} 关闭 {closed} 条原直连连接 flow_id={}",
                    event.target,
                    crate::flow_log::flow_id_label(flow_id),
                ));
            }
        }
    }

    /// 为命中临时路由的代理连接登记验证状态并启动首字节超时定时器。
    pub fn begin_proxy_conn(
        self: &Arc<Self>,
        target: &ProbeTarget,
        counter: Option<FlowTrafficCounter>,
    ) -> Option<ProxyVerifyToken> {
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let flow_id = crate::flow_log::current_flow_id();
        let (token, timeout_secs, wake_sampler) = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.begin_proxy_conn(target, flow_id, counter, cancel_tx, Instant::now())?
        };
        if wake_sampler {
            self.trigger_wake_sampler();
        }
        self.spawn_first_byte_timeout(token.clone(), timeout_secs, cancel_rx);
        Some(token)
    }

    /// 上报代理连接收到首个远端下行字节。
    pub fn on_first_downlink(&self, token: &ProxyVerifyToken) {
        let effects = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .on_first_downlink(token, Instant::now());
        self.apply_effects(effects);
    }

    /// 上报代理本地拨号失败。
    pub fn on_dial_failed(&self, target: &ProbeTarget) {
        let flow_id = crate::flow_log::current_flow_id();
        let effects = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .on_dial_failed(target, flow_id, Instant::now());
        self.apply_effects(effects);
    }

    /// 上报代理连接 0 字节提前关闭。
    pub fn on_zero_byte_close(&self, token: &ProxyVerifyToken) {
        let effects = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .on_zero_byte_close(token);
        self.apply_effects(effects);
    }

    /// 上报代理连接首字节超时。
    pub fn on_first_byte_timeout(&self, token: &ProxyVerifyToken) {
        let effects = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .on_first_byte_timeout(token);
        self.apply_effects(effects);
    }

    /// 上报代理连接收到数据后正常关闭（短连接）。
    pub fn on_data_close(&self, token: &ProxyVerifyToken) {
        let effects = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .on_data_close(token, Instant::now());
        self.apply_effects(effects);
    }

    /// 上报外部取消或停机关闭（不计代理失败）。
    pub fn on_external_cancel(&self, token: &ProxyVerifyToken) {
        let effects = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .on_external_cancel(token);
        self.apply_effects(effects);
    }

    /// 执行一次代理低速验证采样。
    pub fn on_sample(&self, sample_at: Instant) {
        let effects = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .on_sample(sample_at);
        self.apply_effects(effects);
    }

    /// 判断是否仍有在途验证连接需要驱动按需采样器。
    pub fn has_verifying_entries(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .has_verifying_entries()
    }

    /// 响应探测配置热重载：按需清零失败计数并清理失效验证中状态。
    pub fn on_probe_config_reloaded(&self, outcome: ProbeReloadOutcome, cfg: &ProbeConfig) {
        let effects = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut combined = StateEffects::default();
            if outcome.probe_proxy_changed {
                state.clear_failure_counts();
                state.reset_circuit_breaker();
                merge_effects(&mut combined, state.clear_verifying());
                if cfg.probe_proxy.is_none() {
                    merge_effects(&mut combined, state.clear_all());
                }
            }
            if !cfg.enabled {
                merge_effects(&mut combined, state.clear_verifying());
            } else if outcome.low_speed_disabled {
                merge_effects(&mut combined, state.clear_low_speed_verifying());
            }
            merge_effects(
                &mut combined,
                state.clear_matching_verifying(|target| self.probe.is_skipped(target)),
            );
            combined
        };
        self.apply_effects(effects);
    }

    /// 同步专属 probe 策略组名；组名变化清理未完成验证，置 `None` 时全量清理。
    pub fn set_probe_group(&self, group: Option<String>) {
        if !self.temp_routes.set_probe_group(group.clone()) {
            return;
        }
        let effects = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if group.as_deref().is_none_or(|g| g.trim().is_empty()) {
                state.clear_all()
            } else {
                state.clear_verifying()
            }
        };
        self.apply_effects(effects);
    }

    /// 响应核心不可用：清理未完成临时探测状态（不计失败）。
    pub fn on_core_unavailable(&self) {
        let effects = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear_verifying();
        self.apply_effects(effects);
    }

    /// 响应 SS 出站更新：若当前专属组凭据已缺失，则清理未完成验证状态。
    pub fn on_ss_proxy_updated(&self) {
        if self.effective_probe_group().is_none() {
            self.on_core_unavailable();
        }
    }

    /// 响应路由模式变更：切离 `Rule` 模式时清理未完成临时探测状态。
    pub fn on_mode_changed(&self, mode: RoutingMode) {
        if mode != RoutingMode::Rule {
            self.on_core_unavailable();
        }
    }

    /// 响应 `rule.yaml` 全量重载：在重匹配活跃连接前先清理未完成验证状态。
    pub fn on_full_rules_reloaded(&self) {
        self.on_core_unavailable();
    }

    /// 外部移除指定目标的临时代理路由（不计失败）。
    pub fn remove_temp_route(&self, target: &ProbeTarget) -> bool {
        let effects = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove_target(target);
        let Some(effects) = effects else {
            return false;
        };
        self.apply_effects(effects);
        true
    }

    /// 判断目标是否处于临时路由生命周期中。
    pub fn has_temp_route(&self, target: &ProbeTarget) -> bool {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_target(target)
    }

    fn trigger_wake_sampler(&self) {
        let hook = self
            .wake_sampler_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn spawn_first_byte_timeout(
        self: &Arc<Self>,
        token: ProxyVerifyToken,
        timeout_secs: u32,
        cancel_rx: oneshot::Receiver<()>,
    ) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let weak: Weak<Self> = Arc::downgrade(self);
        let deadline = Instant::now() + Duration::from_secs(u64::from(timeout_secs));
        let flow_id = token.flow_id;
        handle.spawn(async move {
            let fut = async move {
                tokio::select! {
                    biased;
                    _ = cancel_rx => return,
                    _ = tokio::time::sleep_until(deadline) => {}
                }
                if let Some(coordinator) = weak.upgrade() {
                    coordinator.on_first_byte_timeout(&token);
                }
            };
            match flow_id {
                Some(id) => crate::flow_log::scope_flow_id(id, fut).await,
                None => fut.await,
            }
        });
    }

    fn apply_effects(&self, effects: StateEffects) {
        for tx in effects.cancel_timers {
            let _ = tx.send(());
        }
        for target in effects.routes_to_insert {
            self.temp_routes.insert(target);
        }
        for target in effects.routes_to_remove {
            self.temp_routes.remove(&target);
        }
        for (target, flow_id, reason) in effects.rollback_events {
            crate::flow_log::log_probe_verify_rollback(flow_id, &target, reason);
        }
        let verified_hook = if effects.verified_flows.is_empty() {
            None
        } else {
            self.verified_hook
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        };
        for (target, flow_id) in effects.verified_flows {
            crate::flow_log::log_probe_verify_passed(flow_id, &target);
            let _ = self.verified_tx.send(VerifiedProbeTarget {
                target: target.clone(),
            });
            if let Some(ref hook) = verified_hook {
                hook(&target);
            }
        }
        if !effects.auto_skip_events.is_empty() {
            let auto_skip = self.probe.auto_skip();
            let mut changed = false;
            for (target, flow_id, reason) in effects.auto_skip_events {
                if auto_skip.insert(target.clone()) {
                    changed = true;
                    crate::flow_log::log_probe_auto_skip(flow_id, &target, reason);
                }
            }
            if changed {
                auto_skip.persist_async();
            }
        }
        if effects.circuit_opened {
            crate::log::warning(format_args!(
                "探测代理连续拨号失败已触发全局熔断，暂停新建临时路由 60 秒"
            ));
        }
        if effects.wake_sampler {
            self.trigger_wake_sampler();
        }
    }
}

fn merge_effects(dst: &mut StateEffects, src: StateEffects) {
    dst.verified_flows.extend(src.verified_flows);
    dst.auto_skip_events.extend(src.auto_skip_events);
    dst.rollback_events.extend(src.rollback_events);
    dst.cancel_timers.extend(src.cancel_timers);
    dst.routes_to_insert.extend(src.routes_to_insert);
    dst.routes_to_remove.extend(src.routes_to_remove);
    dst.wake_sampler |= src.wake_sampler;
    dst.circuit_opened |= src.circuit_opened;
}

#[cfg(test)]
#[path = "verify_test.rs"]
mod tests;
