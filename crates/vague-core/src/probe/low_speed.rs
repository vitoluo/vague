use std::collections::HashMap;
use std::net::IpAddr;

use tokio::time::Instant;

use super::config::ProbeConfig;
use super::detector::{
    FlowTrafficCounter, ProbeEvent, ProbeProtocol, ProbeTarget, ProbeTrigger,
};
use crate::routing::{InboundKind, RoutingMode};

const BYTES_PER_KIB: u64 = 1024;

/// 注册流级低速观察时携带的元数据快照（含跳过规则复核字段）。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LowSpeedRegistration {
    pub target: ProbeTarget,
    pub protocol: ProbeProtocol,
    pub inbound: InboundKind,
    pub flow_id: Option<u64>,
    pub source_ip: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub dst_ip: Option<IpAddr>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
}

/// 低速观察采样命中的事件及跳过复核上下文。
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct LowSpeedTriggered {
    pub event: ProbeEvent,
    pub dst_ip: Option<IpAddr>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LowSpeedState {
    WaitingFirstDownlink {
        baseline_bytes: u64,
    },
    WindowActive {
        window_start_bytes: u64,
        window_start_at: Instant,
        elapsed_ticks: u32,
        last_bytes: u64,
        active_ticks: u32,
        consecutive_zero_ticks: u32,
    },
    Finished,
}

struct LowSpeedEntry {
    reg: LowSpeedRegistration,
    window_seconds: u32,
    threshold_bps: u64,
    counter: FlowTrafficCounter,
    state: LowSpeedState,
}

/// 评估采样窗口平均下载速率；低于阈值时返回平均速率（bps），达标返回 `None`。
pub(super) fn evaluate_speed_window(
    window_bytes: u64,
    window_start_at: Instant,
    sample_at: Instant,
    window_seconds: u32,
    threshold_bps: u64,
) -> Option<u64> {
    let raw_ms = u64::try_from(
        sample_at
            .saturating_duration_since(window_start_at)
            .as_millis(),
    )
    .unwrap_or(u64::MAX);
    let elapsed_ms = if raw_ms == 0 {
        u64::from(window_seconds) * 1000
    } else {
        raw_ms
    };
    let lhs = u128::from(window_bytes) * 1000;
    let rhs = u128::from(threshold_bps) * u128::from(elapsed_ms);
    (lhs < rhs).then(|| (lhs / u128::from(elapsed_ms)) as u64)
}

/// 流级低速观察状态机（基于轻量 `FlowTrafficCounter` 累计下行字节与首正增量心跳起算窗口）。
#[derive(Default)]
pub struct LowSpeedMonitor {
    next_key: u64,
    entries: HashMap<u64, LowSpeedEntry>,
}

impl LowSpeedMonitor {
    /// 注册一条符合条件流的低速观察条目并返回自增条目键。
    pub fn register(
        &mut self,
        reg: LowSpeedRegistration,
        counter: FlowTrafficCounter,
        cfg: &ProbeConfig,
    ) -> u64 {
        if !cfg.enabled || !cfg.low_speed.enabled {
            return 0;
        }
        self.next_key = self.next_key.wrapping_add(1).max(1);
        let key = self.next_key;
        let baseline_bytes = counter.download_bytes();
        let threshold_bps = u64::from(cfg.low_speed.direct_kb_per_second) * BYTES_PER_KIB;
        self.entries.insert(
            key,
            LowSpeedEntry {
                reg,
                window_seconds: cfg.low_speed.window_seconds,
                threshold_bps,
                counter,
                state: LowSpeedState::WaitingFirstDownlink { baseline_bytes },
            },
        );
        key
    }

    /// 清空全部低速观察条目。
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// 返回当前是否无在途低速观察条目。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 返回当前仍在跟踪中的条目数量（供测试与诊断验证）。
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// 执行一次采样推进窗口状态，清理已关闭流条目并产出命中的低速探测事件。
    pub(super) fn on_sample(
        &mut self,
        sample_at: Instant,
        mode: RoutingMode,
        cfg: &ProbeConfig,
    ) -> Vec<LowSpeedTriggered> {
        if mode != RoutingMode::Rule || !cfg.enabled || !cfg.low_speed.enabled {
            self.entries.clear();
            return Vec::new();
        }
        if self.entries.is_empty() {
            return Vec::new();
        }

        self.entries.retain(|_, entry| entry.counter.is_alive());

        let mut events = Vec::new();
        for entry in self.entries.values_mut() {
            if let Some(event) = advance_entry(entry, sample_at) {
                events.push(event);
            }
        }
        self.entries
            .retain(|_, entry| !matches!(entry.state, LowSpeedState::Finished));
        events
    }
}

fn advance_entry(entry: &mut LowSpeedEntry, sample_at: Instant) -> Option<LowSpeedTriggered> {
    let cur_bytes = entry.counter.download_bytes();
    match entry.state {
        LowSpeedState::Finished => None,
        LowSpeedState::WaitingFirstDownlink { baseline_bytes } => {
            if cur_bytes.saturating_sub(baseline_bytes) > 0 {
                entry.state = LowSpeedState::WindowActive {
                    window_start_bytes: cur_bytes,
                    window_start_at: sample_at,
                    elapsed_ticks: 0,
                    last_bytes: cur_bytes,
                    active_ticks: 0,
                    consecutive_zero_ticks: 0,
                };
            }
            None
        }
        LowSpeedState::WindowActive {
            window_start_bytes,
            window_start_at,
            ref mut elapsed_ticks,
            ref mut last_bytes,
            ref mut active_ticks,
            ref mut consecutive_zero_ticks,
        } => {
            let delta = cur_bytes.saturating_sub(*last_bytes);
            *last_bytes = cur_bytes;
            if delta > 0 {
                *active_ticks += 1;
                *consecutive_zero_ticks = 0;
            } else {
                *consecutive_zero_ticks += 1;
                if *consecutive_zero_ticks >= 2 {
                    entry.state = LowSpeedState::WaitingFirstDownlink {
                        baseline_bytes: cur_bytes,
                    };
                    return None;
                }
            }
            *elapsed_ticks += 1;
            if *elapsed_ticks < entry.window_seconds {
                return None;
            }
            if *active_ticks < entry.window_seconds.saturating_sub(1) {
                entry.state = LowSpeedState::WaitingFirstDownlink {
                    baseline_bytes: cur_bytes,
                };
                return None;
            }
            let avg = evaluate_speed_window(
                cur_bytes.saturating_sub(window_start_bytes),
                window_start_at,
                sample_at,
                entry.window_seconds,
                entry.threshold_bps,
            );
            entry.state = LowSpeedState::Finished;
            avg.map(|avg_bytes_per_second| LowSpeedTriggered {
                event: ProbeEvent {
                    target: entry.reg.target.clone(),
                    protocol: entry.reg.protocol,
                    trigger: ProbeTrigger::LowSpeed {
                        avg_bytes_per_second,
                        threshold_bytes_per_second: entry.threshold_bps,
                        window_seconds: entry.window_seconds,
                    },
                    inbound: entry.reg.inbound,
                    flow_id: entry.reg.flow_id,
                    destination_port: entry.reg.destination_port,
                    source_ip: entry.reg.source_ip,
                    source_port: entry.reg.source_port,
                },
                dst_ip: entry.reg.dst_ip,
                process_name: entry.reg.process_name.clone(),
                process_path: entry.reg.process_path.clone(),
            })
        }
    }
}

#[cfg(test)]
#[path = "low_speed_test.rs"]
mod tests;
