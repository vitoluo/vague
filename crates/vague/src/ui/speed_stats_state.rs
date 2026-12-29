// 网速统计状态与会话水位：60 点环形缓冲、防旧会话迟到覆盖与速率文本快照。

use std::collections::VecDeque;

use vague_ipc::TrafficSummary;

use super::bridge::{format_bytes, format_rate};
use crate::event::CoreState;

/// 环形缓冲上限（约 60 秒采样）。
pub(crate) const MAX_POINTS: usize = 60;

/// 供侧栏绘制层消费的只读快照。
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SpeedSnapshot {
    pub(crate) up: Vec<f32>,
    pub(crate) down: Vec<f32>,
    pub(crate) peak: f32,
    pub(crate) up_rate: String,
    pub(crate) down_rate: String,
    pub(crate) up_total: String,
    pub(crate) down_total: String,
}

impl Default for SpeedSnapshot {
    fn default() -> Self {
        Self {
            up: vec![0.0; MAX_POINTS],
            down: vec![0.0; MAX_POINTS],
            peak: 1.0,
            up_rate: "0 B/s".to_string(),
            down_rate: "0 B/s".to_string(),
            up_total: "0 B".to_string(),
            down_total: "0 B".to_string(),
        }
    }
}

/// 维护网速采样曲线与单调会话下界水位，拦截旧会话迟到快照。
pub(crate) struct SpeedSessionState {
    active_helper_session: Option<u64>,
    min_helper_session_id: u64,
    up: VecDeque<f32>,
    down: VecDeque<f32>,
    last_snapshot: (u64, u64, u64, u64),
}

impl Default for SpeedSessionState {
    fn default() -> Self {
        Self::new()
    }
}

impl SpeedSessionState {
    pub(crate) fn new() -> Self {
        Self {
            active_helper_session: None,
            min_helper_session_id: 0,
            up: zero_samples(),
            down: zero_samples(),
            last_snapshot: (0, 0, 0, 0),
        }
    }

    pub(crate) fn on_core_lifecycle_change(&mut self) {
        self.active_helper_session = None;
        reset_samples(&mut self.up, &mut self.down, &mut self.last_snapshot);
    }

    pub(crate) fn on_session_ended(&mut self, helper_session_id: u64) -> bool {
        self.min_helper_session_id = self
            .min_helper_session_id
            .max(helper_session_id.saturating_add(1));
        if self.active_helper_session == Some(helper_session_id) {
            self.active_helper_session = None;
            reset_samples(&mut self.up, &mut self.down, &mut self.last_snapshot);
            return true;
        }
        false
    }

    pub(crate) fn on_snapshot(&mut self, helper_session_id: u64, summary: TrafficSummary) -> bool {
        if helper_session_id < self.min_helper_session_id {
            return false;
        }
        if self
            .active_helper_session
            .is_some_and(|prev| prev != helper_session_id)
        {
            reset_samples(&mut self.up, &mut self.down, &mut self.last_snapshot);
        }
        self.min_helper_session_id = self.min_helper_session_id.max(helper_session_id);
        self.active_helper_session = Some(helper_session_id);

        push_sample(&mut self.up, summary.upload_rate as f32);
        push_sample(&mut self.down, summary.download_rate as f32);
        self.last_snapshot = (
            summary.upload_rate,
            summary.download_rate,
            summary.total_upload,
            summary.total_download,
        );
        true
    }

    pub(crate) fn snapshot(&self) -> SpeedSnapshot {
        build_snapshot(&self.up, &self.down, self.last_snapshot)
    }
}

pub(crate) fn accepts_traffic(current: CoreState, event_state: CoreState) -> bool {
    current.running && current.revision() == event_state.revision() && current.is_current()
}

pub(crate) fn zero_samples() -> VecDeque<f32> {
    VecDeque::from(vec![0.0; MAX_POINTS])
}

pub(crate) fn push_sample(samples: &mut VecDeque<f32>, value: f32) {
    let clamped = if value.is_finite() {
        value.max(0.0)
    } else {
        0.0
    };
    samples.push_back(clamped);
    samples.pop_front();
}

pub(crate) fn reset_samples(
    up: &mut VecDeque<f32>,
    down: &mut VecDeque<f32>,
    last_snapshot: &mut (u64, u64, u64, u64),
) {
    *up = zero_samples();
    *down = zero_samples();
    *last_snapshot = (0, 0, 0, 0);
}

pub(crate) fn build_snapshot(
    up: &VecDeque<f32>,
    down: &VecDeque<f32>,
    (up_bytes, down_bytes, up_total_bytes, down_total_bytes): (u64, u64, u64, u64),
) -> SpeedSnapshot {
    let peak = up
        .iter()
        .chain(down.iter())
        .copied()
        .filter(|value| value.is_finite())
        .fold(0.0_f32, f32::max)
        .max(1.0);
    SpeedSnapshot {
        up: up.iter().copied().collect(),
        down: down.iter().copied().collect(),
        peak,
        up_rate: format_rate(up_bytes as f64),
        down_rate: format_rate(down_bytes as f64),
        up_total: format_bytes(up_total_bytes),
        down_total: format_bytes(down_total_bytes),
    }
}

#[cfg(test)]
#[path = "speed_stats_state_test.rs"]
mod tests;
