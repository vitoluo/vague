use std::collections::{HashMap, HashSet};
use std::fmt;
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;

use super::detector::{FlowTrafficCounter, ProbeTarget};
use super::low_speed::evaluate_speed_window;
pub use super::verify::{ProxyVerifyToken, VerifiedProbeTarget, VerifyMode};

pub(crate) const AUTO_SKIP_FAILURE_THRESHOLD: u32 = 5;
pub(crate) const VERIFYING_TTL: Duration = Duration::from_secs(60);
pub(crate) const CIRCUIT_BREAKER_THRESHOLD: u32 = 5;
pub(crate) const CIRCUIT_BREAKER_COOLDOWN: Duration = Duration::from_secs(60);

/// 临时代理验证失败原因分类。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProbeFailureReason {
    FirstByteTimeout,
    ZeroByteClose,
    LowSpeedFailed,
    DialFailed,
}

impl fmt::Display for ProbeFailureReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::FirstByteTimeout => "first_byte_timeout",
            Self::ZeroByteClose => "zero_byte_close",
            Self::LowSpeedFailed => "low_speed_failed",
            Self::DialFailed => "dial_failed",
        })
    }
}

/// 状态迁移后需在锁外执行的结构化副作用集合。
#[derive(Default)]
pub(crate) struct StateEffects {
    pub verified_flows: Vec<(ProbeTarget, Option<u64>)>,
    pub auto_skip_events: Vec<(ProbeTarget, Option<u64>, ProbeFailureReason)>,
    pub rollback_events: Vec<(ProbeTarget, Option<u64>, ProbeFailureReason)>,
    pub cancel_timers: Vec<oneshot::Sender<()>>,
    pub routes_to_insert: Vec<ProbeTarget>,
    pub routes_to_remove: Vec<ProbeTarget>,
    pub wake_sampler: bool,
    pub circuit_opened: bool,
}

enum VerifyConnState {
    WaitingFirstByte {
        timeout_cancel: Option<oneshot::Sender<()>>,
    },
    LowSpeedWindowActive {
        window_start_bytes: u64,
        window_start_at: Instant,
        elapsed_ticks: u32,
    },
}

enum SampleOutcome {
    Pending,
    Passed,
    Failed,
}

struct InFlightVerifyConn {
    flow_id: Option<u64>,
    counter: Option<FlowTrafficCounter>,
    baseline_bytes: u64,
    state: VerifyConnState,
}

struct TargetVerifyEntry {
    attempt_id: u64,
    mode: VerifyMode,
    last_flow_id: Option<u64>,
    last_active_at: Instant,
    in_flight: HashMap<u64, InFlightVerifyConn>,
}

impl TargetVerifyEntry {
    fn has_active_in_flight(&self) -> bool {
        !self.in_flight.is_empty()
    }

    fn drain_timers(&mut self, effects: &mut StateEffects) {
        for conn in self.in_flight.values_mut() {
            if let VerifyConnState::WaitingFirstByte { timeout_cancel } = &mut conn.state
                && let Some(tx) = timeout_cancel.take()
            {
                effects.cancel_timers.push(tx);
            }
        }
    }

    fn remove_conn(&mut self, key: u64, effects: &mut StateEffects) -> Option<InFlightVerifyConn> {
        let mut conn = self.in_flight.remove(&key)?;
        if let VerifyConnState::WaitingFirstByte { timeout_cancel } = &mut conn.state
            && let Some(tx) = timeout_cancel.take()
        {
            effects.cancel_timers.push(tx);
        }
        Some(conn)
    }
}

enum TargetStatus {
    Verifying(TargetVerifyEntry),
    Verified,
}

/// 临时代理验证纯状态机（持锁内完成纯内存迁移，锁外执行返回副作用）。
#[derive(Default)]
pub(crate) struct CoordinatorState {
    next_attempt_id: u64,
    next_conn_key: u64,
    targets: HashMap<ProbeTarget, TargetStatus>,
    failure_counts: HashMap<ProbeTarget, u32>,
    consecutive_dial_failures: u32,
    circuit_open_until: Option<Instant>,
}

impl CoordinatorState {
    pub fn contains_target(&self, target: &ProbeTarget) -> bool {
        self.targets.contains_key(target)
    }

    pub fn has_verifying_entries(&self) -> bool {
        self.targets
            .values()
            .any(|status| matches!(status, TargetStatus::Verifying(_)))
    }

    fn is_circuit_open(&mut self, now: Instant) -> bool {
        let Some(until) = self.circuit_open_until else {
            return false;
        };
        if now >= until {
            self.circuit_open_until = None;
            self.consecutive_dial_failures = 0;
            false
        } else {
            true
        }
    }

    pub fn reset_circuit_breaker(&mut self) {
        self.consecutive_dial_failures = 0;
        self.circuit_open_until = None;
    }

    pub fn on_probe_event(
        &mut self,
        target: ProbeTarget,
        mode: VerifyMode,
        flow_id: Option<u64>,
        now: Instant,
    ) -> Option<StateEffects> {
        if self.is_circuit_open(now) || self.targets.contains_key(&target) {
            return None;
        }
        self.next_attempt_id = self.next_attempt_id.wrapping_add(1).max(1);
        self.targets.insert(
            target.clone(),
            TargetStatus::Verifying(TargetVerifyEntry {
                attempt_id: self.next_attempt_id,
                mode,
                last_flow_id: flow_id,
                last_active_at: now,
                in_flight: HashMap::new(),
            }),
        );
        let mut effects = StateEffects {
            wake_sampler: true,
            ..StateEffects::default()
        };
        effects.routes_to_insert.push(target);
        Some(effects)
    }

    pub fn begin_proxy_conn(
        &mut self,
        target: &ProbeTarget,
        flow_id: Option<u64>,
        counter: Option<FlowTrafficCounter>,
        timeout_cancel: oneshot::Sender<()>,
        now: Instant,
    ) -> Option<(ProxyVerifyToken, u32, bool)> {
        let TargetStatus::Verifying(entry) = self.targets.get_mut(target)? else {
            return None;
        };
        self.consecutive_dial_failures = 0;
        entry.last_active_at = now;
        if flow_id.is_some() {
            entry.last_flow_id = flow_id;
        }
        let baseline_bytes = counter.as_ref().map_or(0, FlowTrafficCounter::download_bytes);
        self.next_conn_key = self.next_conn_key.wrapping_add(1).max(1);
        let conn_key = self.next_conn_key;
        entry.in_flight.insert(
            conn_key,
            InFlightVerifyConn {
                flow_id,
                counter,
                baseline_bytes,
                state: VerifyConnState::WaitingFirstByte {
                    timeout_cancel: Some(timeout_cancel),
                },
            },
        );
        let wake_sampler = matches!(entry.mode, VerifyMode::LowSpeed { .. });
        let token = ProxyVerifyToken {
            target: target.clone(),
            attempt_id: entry.attempt_id,
            conn_key,
            flow_id,
        };
        Some((token, entry.mode.connect_timeout_seconds(), wake_sampler))
    }

    pub fn on_first_downlink(&mut self, token: &ProxyVerifyToken, now: Instant) -> StateEffects {
        let mut effects = StateEffects::default();
        let Some(TargetStatus::Verifying(entry)) = self.targets.get_mut(&token.target) else {
            return effects;
        };
        if entry.attempt_id != token.attempt_id {
            return effects;
        }
        self.consecutive_dial_failures = 0;
        let mode = entry.mode;
        let last_flow_id = entry.last_flow_id;
        let Some(conn) = entry.in_flight.get_mut(&token.conn_key) else {
            return effects;
        };
        let VerifyConnState::WaitingFirstByte { timeout_cancel } = &mut conn.state else {
            return effects;
        };
        if let Some(tx) = timeout_cancel.take() {
            effects.cancel_timers.push(tx);
        }
        let flow_id = conn.flow_id.or(token.flow_id).or(last_flow_id);
        match mode {
            VerifyMode::FirstByte { .. } => self.mark_verified(&token.target, flow_id, &mut effects),
            VerifyMode::LowSpeed { .. } => {
                conn.state = VerifyConnState::LowSpeedWindowActive {
                    window_start_bytes: conn.baseline_bytes,
                    window_start_at: now,
                    elapsed_ticks: 0,
                };
                effects.wake_sampler = true;
            }
        }
        effects
    }

    pub fn on_dial_failed(
        &mut self,
        target: &ProbeTarget,
        flow_id: Option<u64>,
        now: Instant,
    ) -> StateEffects {
        let mut effects = StateEffects::default();
        let in_cooldown = self.is_circuit_open(now);
        let should_handle = matches!(
            self.targets.get(target),
            Some(TargetStatus::Verifying(entry)) if !entry.has_active_in_flight()
        );
        if !should_handle {
            return effects;
        }
        if in_cooldown {
            self.remove_entry_without_failure(target, &mut effects);
            return effects;
        }
        let resolved_flow = match self.targets.get(target) {
            Some(TargetStatus::Verifying(entry)) => flow_id.or(entry.last_flow_id),
            _ => flow_id,
        };
        self.rollback_target(
            target,
            resolved_flow,
            ProbeFailureReason::DialFailed,
            &mut effects,
        );
        self.consecutive_dial_failures += 1;
        if self.consecutive_dial_failures >= CIRCUIT_BREAKER_THRESHOLD {
            self.circuit_open_until = Some(now + CIRCUIT_BREAKER_COOLDOWN);
            self.consecutive_dial_failures = 0;
            effects.circuit_opened = true;
        }
        effects
    }

    pub fn on_zero_byte_close(&mut self, token: &ProxyVerifyToken) -> StateEffects {
        self.fail_in_flight_conn(token, ProbeFailureReason::ZeroByteClose)
    }

    pub fn on_first_byte_timeout(&mut self, token: &ProxyVerifyToken) -> StateEffects {
        self.fail_in_flight_conn(token, ProbeFailureReason::FirstByteTimeout)
    }

    pub fn on_data_close(&mut self, token: &ProxyVerifyToken, now: Instant) -> StateEffects {
        let mut effects = StateEffects::default();
        let short_conn_passed = {
            let Some(TargetStatus::Verifying(entry)) = self.targets.get_mut(&token.target) else {
                return effects;
            };
            if entry.attempt_id != token.attempt_id {
                return effects;
            }
            entry.last_active_at = now;
            let Some(conn) = entry.remove_conn(token.conn_key, &mut effects) else {
                return effects;
            };
            if let (
                VerifyMode::LowSpeed {
                    proxy_threshold_bps,
                    ..
                },
                VerifyConnState::LowSpeedWindowActive {
                    window_start_bytes,
                    window_start_at,
                    ..
                },
            ) = (entry.mode, conn.state)
            {
                let effective_bytes = conn
                    .counter
                    .as_ref()
                    .map_or(0, FlowTrafficCounter::download_bytes)
                    .saturating_sub(window_start_bytes);
                let elapsed_ms = now
                    .saturating_duration_since(window_start_at)
                    .as_millis()
                    .max(1);
                if effective_bytes > 0
                    && u128::from(effective_bytes) * 1000
                        >= u128::from(proxy_threshold_bps) * elapsed_ms
                {
                    Some(conn.flow_id.or(token.flow_id).or(entry.last_flow_id))
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(flow_id) = short_conn_passed {
            self.mark_verified(&token.target, flow_id, &mut effects);
        }
        effects
    }

    pub fn on_external_cancel(&mut self, token: &ProxyVerifyToken) -> StateEffects {
        self.remove_in_flight_without_failure(token)
    }

    pub fn on_sample(&mut self, sample_at: Instant) -> StateEffects {
        let mut effects = StateEffects::default();
        let mut expired = Vec::new();
        let mut passed = Vec::new();
        let mut failed = Vec::new();
        for (target, status) in &mut self.targets {
            let TargetStatus::Verifying(entry) = status else {
                continue;
            };
            if sample_at.saturating_duration_since(entry.last_active_at) >= VERIFYING_TTL {
                expired.push(target.clone());
                continue;
            }
            entry.in_flight.retain(|_, conn| {
                matches!(conn.state, VerifyConnState::WaitingFirstByte { .. })
                    || conn.counter.as_ref().is_none_or(FlowTrafficCounter::is_alive)
            });
            let VerifyMode::LowSpeed {
                window_seconds,
                proxy_threshold_bps,
                ..
            } = entry.mode
            else {
                continue;
            };
            for (&conn_key, conn) in &mut entry.in_flight {
                let download_bytes = conn
                    .counter
                    .as_ref()
                    .map_or(0, FlowTrafficCounter::download_bytes);
                match advance_low_speed(
                    &mut conn.state,
                    download_bytes,
                    sample_at,
                    window_seconds,
                    proxy_threshold_bps,
                ) {
                    SampleOutcome::Pending => {}
                    SampleOutcome::Passed => {
                        passed.push((target.clone(), conn.flow_id.or(entry.last_flow_id)));
                    }
                    SampleOutcome::Failed => failed.push((target.clone(), conn_key)),
                }
            }
        }
        for target in expired {
            self.remove_entry_without_failure(&target, &mut effects);
        }
        let mut passed_set = HashSet::new();
        for (target, flow_id) in passed {
            if passed_set.insert(target.clone()) {
                self.mark_verified(&target, flow_id, &mut effects);
            }
        }
        for (target, conn_key) in failed {
            if !passed_set.contains(&target) {
                self.fail_conn_by_key(&target, conn_key, ProbeFailureReason::LowSpeedFailed, &mut effects);
            }
        }
        effects
    }

    pub fn clear_verifying(&mut self) -> StateEffects {
        self.remove_targets_where(|_, status| matches!(status, TargetStatus::Verifying(_)))
    }

    pub fn clear_all(&mut self) -> StateEffects {
        self.remove_targets_where(|_, _| true)
    }

    pub fn clear_matching_verifying(
        &mut self,
        mut pred: impl FnMut(&ProbeTarget) -> bool,
    ) -> StateEffects {
        self.remove_targets_where(|t, s| matches!(s, TargetStatus::Verifying(_)) && pred(t))
    }

    pub fn clear_low_speed_verifying(&mut self) -> StateEffects {
        self.remove_targets_where(|_, s| {
            matches!(s, TargetStatus::Verifying(e) if matches!(e.mode, VerifyMode::LowSpeed { .. }))
        })
    }

    pub fn clear_failure_counts(&mut self) {
        self.failure_counts.clear();
    }

    pub fn remove_target(&mut self, target: &ProbeTarget) -> Option<StateEffects> {
        self.targets.contains_key(target).then(|| {
            let mut effects = StateEffects::default();
            self.remove_entry_without_failure(target, &mut effects);
            effects
        })
    }

    fn remove_targets_where(
        &mut self,
        mut pred: impl FnMut(&ProbeTarget, &TargetStatus) -> bool,
    ) -> StateEffects {
        let mut effects = StateEffects::default();
        let targets: Vec<ProbeTarget> = self
            .targets
            .iter()
            .filter(|&(t, s)| pred(t, s))
            .map(|(t, _)| t.clone())
            .collect();
        for target in targets {
            self.remove_entry_without_failure(&target, &mut effects);
        }
        effects
    }

    fn fail_conn_by_key(
        &mut self,
        target: &ProbeTarget,
        conn_key: u64,
        reason: ProbeFailureReason,
        effects: &mut StateEffects,
    ) {
        let Some(TargetStatus::Verifying(entry)) = self.targets.get_mut(target) else {
            return;
        };
        let removed_flow = entry
            .remove_conn(conn_key, effects)
            .and_then(|removed| removed.flow_id)
            .or(entry.last_flow_id);
        if !entry.has_active_in_flight() {
            self.rollback_target(target, removed_flow, reason, effects);
        }
    }

    fn fail_in_flight_conn(
        &mut self,
        token: &ProxyVerifyToken,
        reason: ProbeFailureReason,
    ) -> StateEffects {
        let mut effects = StateEffects::default();
        let Some(TargetStatus::Verifying(entry)) = self.targets.get(&token.target) else {
            return effects;
        };
        if entry.attempt_id == token.attempt_id {
            self.fail_conn_by_key(&token.target, token.conn_key, reason, &mut effects);
        }
        effects
    }

    fn remove_in_flight_without_failure(&mut self, token: &ProxyVerifyToken) -> StateEffects {
        let mut effects = StateEffects::default();
        let Some(TargetStatus::Verifying(entry)) = self.targets.get_mut(&token.target) else {
            return effects;
        };
        if entry.attempt_id == token.attempt_id {
            entry.remove_conn(token.conn_key, &mut effects);
        }
        effects
    }

    fn mark_verified(
        &mut self,
        target: &ProbeTarget,
        flow_id: Option<u64>,
        effects: &mut StateEffects,
    ) {
        if let Some(TargetStatus::Verifying(mut entry)) =
            self.targets.insert(target.clone(), TargetStatus::Verified)
        {
            let resolved_flow = flow_id.or(entry.last_flow_id);
            entry.drain_timers(effects);
            self.failure_counts.remove(target);
            self.consecutive_dial_failures = 0;
            effects.verified_flows.push((target.clone(), resolved_flow));
        }
    }

    fn rollback_target(
        &mut self,
        target: &ProbeTarget,
        flow_id: Option<u64>,
        reason: ProbeFailureReason,
        effects: &mut StateEffects,
    ) {
        self.remove_entry_without_failure(target, effects);
        effects
            .rollback_events
            .push((target.clone(), flow_id, reason));
        let count = self.failure_counts.entry(target.clone()).or_insert(0);
        *count += 1;
        if *count >= AUTO_SKIP_FAILURE_THRESHOLD {
            self.failure_counts.remove(target);
            effects
                .auto_skip_events
                .push((target.clone(), flow_id, reason));
        }
    }

    fn remove_entry_without_failure(&mut self, target: &ProbeTarget, effects: &mut StateEffects) {
        let Some(status) = self.targets.remove(target) else {
            return;
        };
        effects.routes_to_remove.push(target.clone());
        if let TargetStatus::Verifying(mut entry) = status {
            entry.drain_timers(effects);
        }
    }
}

fn advance_low_speed(
    state: &mut VerifyConnState,
    download_bytes: u64,
    sample_at: Instant,
    window_seconds: u32,
    proxy_threshold_bps: u64,
) -> SampleOutcome {
    match state {
        VerifyConnState::LowSpeedWindowActive {
            window_start_bytes,
            window_start_at,
            elapsed_ticks,
        } => {
            let effective_bytes = download_bytes.saturating_sub(*window_start_bytes);
            if u128::from(effective_bytes)
                >= u128::from(proxy_threshold_bps) * u128::from(window_seconds)
            {
                return SampleOutcome::Passed;
            }
            *elapsed_ticks += 1;
            if *elapsed_ticks < window_seconds {
                return SampleOutcome::Pending;
            }
            let below = evaluate_speed_window(
                effective_bytes,
                *window_start_at,
                sample_at,
                window_seconds,
                proxy_threshold_bps,
            );
            if below.is_some() {
                SampleOutcome::Failed
            } else {
                SampleOutcome::Passed
            }
        }
        VerifyConnState::WaitingFirstByte { .. } => SampleOutcome::Pending,
    }
}

#[cfg(test)]
#[path = "verify_state_test.rs"]
mod tests;
