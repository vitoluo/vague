use std::collections::{HashMap, HashSet};

use tokio::sync::oneshot;
use tokio::time::Instant;

use super::detector::ProbeTarget;
use super::low_speed::LowSpeedStartMode;
#[cfg(test)]
pub(crate) use super::verify::is_direct_conn_for_target;
pub use super::verify::{ProxyVerifyToken, VerifiedProbeTarget, VerifyMode};
pub(crate) use super::verify_low_speed::{ProbeFailureReason, StateEffects};
use super::verify_low_speed::{
    SampleOutcome, SampleOutcomes, VerifyConnState, advance_low_speed, next_low_speed_state,
};
use crate::tracker::{TrackerSnapshot, TrafficCounter};

pub(crate) const AUTO_SKIP_FAILURE_THRESHOLD: u32 = 5;

struct InFlightVerifyConn {
    tracker_id: Option<u64>,
    flow_id: Option<u64>,
    counter: Option<TrafficCounter>,
    state: VerifyConnState,
}

struct TargetVerifyEntry {
    attempt_id: u64,
    mode: VerifyMode,
    last_flow_id: Option<u64>,
    in_flight: HashMap<u64, InFlightVerifyConn>,
    tracker_to_conn: HashMap<u64, u64>,
}

impl TargetVerifyEntry {
    fn has_active_in_flight(&self) -> bool {
        self.in_flight
            .values()
            .any(|conn| !matches!(conn.state, VerifyConnState::LowSpeedIdlePooled))
    }

    fn drain_timers(&mut self, effects: &mut StateEffects) {
        for conn in self.in_flight.values_mut() {
            if let VerifyConnState::WaitingFirstByte { timeout_cancel, .. } = &mut conn.state
                && let Some(tx) = timeout_cancel.take()
            {
                effects.cancel_timers.push(tx);
            }
        }
    }

    fn remove_conn(&mut self, key: u64, effects: &mut StateEffects) -> Option<InFlightVerifyConn> {
        let mut conn = self.in_flight.remove(&key)?;
        if let Some(tid) = conn.tracker_id {
            self.tracker_to_conn.remove(&tid);
        }
        if let VerifyConnState::WaitingFirstByte { timeout_cancel, .. } = &mut conn.state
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
    tracker_index: HashMap<u64, (ProbeTarget, u64)>,
    failure_counts: HashMap<ProbeTarget, u32>,
}

impl CoordinatorState {
    pub fn contains_target(&self, target: &ProbeTarget) -> bool {
        self.targets.contains_key(target)
    }

    pub fn on_probe_event(
        &mut self,
        target: ProbeTarget,
        mode: VerifyMode,
        flow_id: Option<u64>,
    ) -> Option<StateEffects> {
        if self.targets.contains_key(&target) {
            return None;
        }
        self.next_attempt_id = self.next_attempt_id.wrapping_add(1).max(1);
        self.targets.insert(
            target.clone(),
            TargetStatus::Verifying(TargetVerifyEntry {
                attempt_id: self.next_attempt_id,
                mode,
                last_flow_id: flow_id,
                in_flight: HashMap::new(),
                tracker_to_conn: HashMap::new(),
            }),
        );
        let mut effects = StateEffects::default();
        effects.routes_to_insert.push(target);
        Some(effects)
    }

    pub fn begin_proxy_conn(
        &mut self,
        target: &ProbeTarget,
        tracker_id: Option<u64>,
        flow_id: Option<u64>,
        counter: Option<TrafficCounter>,
        start_mode: LowSpeedStartMode,
        timeout_cancel: oneshot::Sender<()>,
    ) -> Option<(ProxyVerifyToken, u32)> {
        let TargetStatus::Verifying(entry) = self.targets.get_mut(target)? else {
            return None;
        };
        if flow_id.is_some() {
            entry.last_flow_id = flow_id;
        }
        self.next_conn_key = self.next_conn_key.wrapping_add(1).max(1);
        let conn_key = self.next_conn_key;
        let state = VerifyConnState::WaitingFirstByte {
            timeout_cancel: Some(timeout_cancel),
            transfer_active: false,
            start_mode,
        };
        entry.in_flight.insert(
            conn_key,
            InFlightVerifyConn {
                tracker_id,
                flow_id,
                counter,
                state,
            },
        );
        if let Some(tid) = tracker_id {
            entry.tracker_to_conn.insert(tid, conn_key);
            self.tracker_index.insert(tid, (target.clone(), conn_key));
        }
        let token = ProxyVerifyToken {
            target: target.clone(),
            attempt_id: entry.attempt_id,
            conn_key,
            tracker_id,
            flow_id,
        };
        Some((token, entry.mode.connect_timeout_seconds()))
    }

    pub fn begin_transfer(&mut self, tracker_id: u64) {
        let Some(conn) = self.conn_by_tracker_mut(tracker_id) else {
            return;
        };
        match &mut conn.state {
            VerifyConnState::WaitingFirstByte { transfer_active, .. } => *transfer_active = true,
            VerifyConnState::LowSpeedDeferred | VerifyConnState::LowSpeedIdlePooled => {
                let baseline_bytes = conn.counter.as_ref().map_or(0, TrafficCounter::current_download);
                conn.state = VerifyConnState::LowSpeedWaitingFirstTick { baseline_bytes };
            }
            _ => {}
        }
    }

    pub fn end_transfer(&mut self, tracker_id: u64) {
        let Some(conn) = self.conn_by_tracker_mut(tracker_id) else {
            return;
        };
        match &mut conn.state {
            VerifyConnState::WaitingFirstByte { transfer_active, .. } => *transfer_active = false,
            VerifyConnState::LowSpeedWaitingFirstTick { .. }
            | VerifyConnState::LowSpeedWindowActive { .. } => {
                conn.state = VerifyConnState::LowSpeedIdlePooled;
            }
            _ => {}
        }
    }

    pub fn on_first_downlink(&mut self, token: &ProxyVerifyToken) -> StateEffects {
        let mut effects = StateEffects::default();
        let Some(TargetStatus::Verifying(entry)) = self.targets.get_mut(&token.target) else {
            return effects;
        };
        if entry.attempt_id != token.attempt_id {
            return effects;
        }
        let mode = entry.mode;
        let last_flow_id = entry.last_flow_id;
        let Some(conn) = entry.in_flight.get_mut(&token.conn_key) else {
            return effects;
        };
        let VerifyConnState::WaitingFirstByte { timeout_cancel, transfer_active, start_mode } = &mut conn.state else {
            return effects;
        };
        if let Some(tx) = timeout_cancel.take() {
            effects.cancel_timers.push(tx);
        }
        let flow_id = conn.flow_id.or(token.flow_id).or(last_flow_id);
        match mode {
            VerifyMode::FirstByte { .. } => self.mark_verified(&token.target, flow_id, &mut effects),
            VerifyMode::LowSpeed { .. } => {
                conn.state =
                    next_low_speed_state(*start_mode, *transfer_active, conn.counter.as_ref());
            }
        }
        effects
    }

    pub fn on_dial_failed(&mut self, target: &ProbeTarget, flow_id: Option<u64>) -> StateEffects {
        let mut effects = StateEffects::default();
        if let Some(TargetStatus::Verifying(entry)) = self.targets.get(target)
            && !entry.has_active_in_flight()
        {
            let resolved_flow = flow_id.or(entry.last_flow_id);
            self.rollback_target(target, resolved_flow, ProbeFailureReason::DialFailed, &mut effects);
        }
        effects
    }

    pub fn on_zero_byte_close(&mut self, token: &ProxyVerifyToken) -> StateEffects {
        self.fail_in_flight_conn(token, ProbeFailureReason::ZeroByteClose)
    }

    pub fn on_first_byte_timeout(&mut self, token: &ProxyVerifyToken) -> StateEffects {
        self.fail_in_flight_conn(token, ProbeFailureReason::FirstByteTimeout)
    }

    pub fn on_data_close(&mut self, token: &ProxyVerifyToken) -> StateEffects {
        self.remove_in_flight_without_failure(token)
    }

    pub fn on_external_cancel(&mut self, token: &ProxyVerifyToken) -> StateEffects {
        self.remove_in_flight_without_failure(token)
    }

    pub fn on_tracker_sample(&mut self, snapshot: &TrackerSnapshot, sample_at: Instant) -> StateEffects {
        let mut effects = StateEffects::default();
        for closed in &snapshot.closed_connections {
            self.cleanup_closed_non_waiting_conn(closed.id, &mut effects);
        }
        let outcomes = self.evaluate_active_samples(snapshot, sample_at);
        self.apply_sample_outcomes(outcomes, &mut effects);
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

    fn conn_by_tracker_mut(&mut self, tracker_id: u64) -> Option<&mut InFlightVerifyConn> {
        let (target, conn_key) = self.tracker_index.get(&tracker_id)?;
        let TargetStatus::Verifying(entry) = self.targets.get_mut(target)? else {
            return None;
        };
        entry.in_flight.get_mut(conn_key)
    }

    fn evaluate_active_samples(
        &mut self,
        snapshot: &TrackerSnapshot,
        sample_at: Instant,
    ) -> SampleOutcomes {
        let mut passed = Vec::new();
        let mut failed = Vec::new();
        for conn in &snapshot.connections {
            let Some((target, conn_key)) = self.tracker_index.get(&conn.id).cloned() else {
                continue;
            };
            let Some(TargetStatus::Verifying(entry)) = self.targets.get_mut(&target) else {
                continue;
            };
            let VerifyMode::LowSpeed { window_seconds, proxy_threshold_bps, .. } = entry.mode else {
                continue;
            };
            let last_flow_id = entry.last_flow_id;
            let Some(in_flight) = entry.in_flight.get_mut(&conn_key) else {
                continue;
            };
            match advance_low_speed(
                &mut in_flight.state,
                conn.download_bytes,
                sample_at,
                window_seconds,
                proxy_threshold_bps,
            ) {
                SampleOutcome::Pending => {}
                SampleOutcome::Passed => {
                    passed.push((target, in_flight.flow_id.or(last_flow_id)));
                }
                SampleOutcome::Failed => failed.push((target, conn_key)),
            }
        }
        SampleOutcomes { passed, failed }
    }

    fn apply_sample_outcomes(
        &mut self,
        outcomes: SampleOutcomes,
        effects: &mut StateEffects,
    ) {
        let mut passed_set = HashSet::new();
        for (target, flow_id) in outcomes.passed {
            if passed_set.insert(target.clone()) {
                self.mark_verified(&target, flow_id, effects);
            }
        }
        for (target, conn_key) in outcomes.failed {
            if !passed_set.contains(&target) {
                self.fail_conn_by_key(&target, conn_key, ProbeFailureReason::LowSpeedFailed, effects);
            }
        }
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
        let removed_flow = if let Some(removed) = entry.remove_conn(conn_key, effects) {
            if let Some(tid) = removed.tracker_id {
                self.tracker_index.remove(&tid);
            }
            removed.flow_id.or(entry.last_flow_id)
        } else {
            entry.last_flow_id
        };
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
        if entry.attempt_id == token.attempt_id
            && let Some(removed) = entry.remove_conn(token.conn_key, &mut effects)
            && let Some(tid) = removed.tracker_id
        {
            self.tracker_index.remove(&tid);
        }
        effects
    }

    fn cleanup_closed_non_waiting_conn(&mut self, tracker_id: u64, effects: &mut StateEffects) {
        let Some((target, conn_key)) = self.tracker_index.get(&tracker_id).cloned() else {
            return;
        };
        let Some(TargetStatus::Verifying(entry)) = self.targets.get_mut(&target) else {
            return;
        };
        let is_waiting = entry
            .in_flight
            .get(&conn_key)
            .is_some_and(|conn| matches!(conn.state, VerifyConnState::WaitingFirstByte { .. }));
        if !is_waiting {
            entry.remove_conn(conn_key, effects);
            self.tracker_index.remove(&tracker_id);
        }
    }

    fn mark_verified(&mut self, target: &ProbeTarget, flow_id: Option<u64>, effects: &mut StateEffects) {
        if let Some(TargetStatus::Verifying(mut entry)) =
            self.targets.insert(target.clone(), TargetStatus::Verified)
        {
            let resolved_flow = flow_id.or(entry.last_flow_id);
            entry.drain_timers(effects);
            for tid in entry.tracker_to_conn.keys() {
                self.tracker_index.remove(tid);
            }
            self.failure_counts.remove(target);
            effects.verified.push(target.clone());
            effects.verified_flows.push((target.clone(), resolved_flow));
        }
    }

    fn rollback_target(&mut self, target: &ProbeTarget, flow_id: Option<u64>, reason: ProbeFailureReason, effects: &mut StateEffects) {
        self.remove_entry_without_failure(target, effects);
        effects
            .rollback_events
            .push((target.clone(), flow_id, reason));
        let count = self.failure_counts.entry(target.clone()).or_insert(0);
        *count += 1;
        if *count >= AUTO_SKIP_FAILURE_THRESHOLD {
            self.failure_counts.remove(target);
            effects.auto_skip_targets.push(target.clone());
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
            for tid in entry.tracker_to_conn.keys() {
                self.tracker_index.remove(tid);
            }
        }
    }
}

#[cfg(test)]
#[path = "verify_state_test.rs"]
mod tests;
