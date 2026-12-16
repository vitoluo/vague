use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use tokio::time::Instant;

use super::config::ProbeConfig;
use super::detector::{ProbeEvent, ProbeProtocol, ProbeTarget, ProbeTrigger};
use crate::routing::RoutingMode;
use crate::tracker::{InboundType, TrackerSnapshot, TrafficCounter};

const BYTES_PER_KIB: u64 = 1024;

/// 低速观察初始模式。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LowSpeedStartMode {
    Immediate { baseline_bytes: u64 },
    Deferred,
}

/// 注册连接低速观察时携带的元数据快照。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LowSpeedRegistration {
    pub target: ProbeTarget,
    pub protocol: ProbeProtocol,
    pub inbound: InboundType,
    pub flow_id: Option<u64>,
    pub source_ip: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LowSpeedState {
    Deferred,
    WaitingFirstDownlink {
        baseline_bytes: u64,
    },
    WindowActive {
        window_start_bytes: u64,
        window_start_at: Instant,
        elapsed_ticks: u32,
    },
    Finished,
}

struct LowSpeedEntry {
    reg: LowSpeedRegistration,
    window_seconds: u32,
    threshold_bps: u64,
    counter: TrafficCounter,
    state: LowSpeedState,
}

/// 连接级低速观察状态机（基于累计下行字节与首正增量心跳起算窗口）。
#[derive(Default)]
pub struct LowSpeedMonitor {
    entries: HashMap<u64, LowSpeedEntry>,
}

impl LowSpeedMonitor {
    /// 注册一条符合条件连接的低速观察条目。
    pub fn register(
        &mut self,
        conn_id: u64,
        reg: LowSpeedRegistration,
        counter: TrafficCounter,
        cfg: &ProbeConfig,
        start_mode: LowSpeedStartMode,
    ) {
        if !cfg.enabled || !cfg.low_speed.enabled {
            return;
        }
        let state = match start_mode {
            LowSpeedStartMode::Immediate { baseline_bytes } => {
                LowSpeedState::WaitingFirstDownlink { baseline_bytes }
            }
            LowSpeedStartMode::Deferred => LowSpeedState::Deferred,
        };
        let threshold_bps = u64::from(cfg.low_speed.direct_kb_per_second) * BYTES_PER_KIB;
        self.entries.insert(
            conn_id,
            LowSpeedEntry {
                reg,
                window_seconds: cfg.low_speed.window_seconds,
                threshold_bps,
                counter,
                state,
            },
        );
    }

    /// 激活延迟模式的连接（如 HTTP 转发请求开始发送前）并锁定当前下行基线。
    pub fn begin_transfer(&mut self, conn_id: u64) {
        let Some(entry) = self.entries.get_mut(&conn_id) else {
            return;
        };
        if matches!(entry.state, LowSpeedState::Deferred) {
            entry.state = LowSpeedState::WaitingFirstDownlink {
                baseline_bytes: entry.counter.current_download(),
            };
        }
    }

    /// 幂等终止本次传输观察并退回延迟态（已结束条目保持不变）。
    pub fn end_transfer(&mut self, conn_id: u64) {
        let Some(entry) = self.entries.get_mut(&conn_id) else {
            return;
        };
        if matches!(
            entry.state,
            LowSpeedState::WaitingFirstDownlink { .. } | LowSpeedState::WindowActive { .. }
        ) {
            entry.state = LowSpeedState::Deferred;
        }
    }

    /// 清空全部低速观察条目。
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// 返回当前仍在跟踪中的条目数量（供测试与诊断验证）。
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// 处理一次追踪器采样快照，推进窗口状态并产出命中的低速探测事件。
    pub fn on_sample(
        &mut self,
        snapshot: &TrackerSnapshot,
        sample_at: Instant,
        mode: RoutingMode,
        cfg: &ProbeConfig,
    ) -> Vec<ProbeEvent> {
        if mode != RoutingMode::Rule || !cfg.enabled || !cfg.low_speed.enabled {
            self.entries.clear();
            return Vec::new();
        }
        if self.entries.is_empty() {
            return Vec::new();
        }

        prune_inactive_entries(&mut self.entries, snapshot);

        let mut events = Vec::new();
        for conn in &snapshot.connections {
            if let Some(entry) = self.entries.get_mut(&conn.id)
                && let Some(event) = advance_entry(entry, conn.id, conn.download_bytes, sample_at)
            {
                events.push(event);
            }
        }
        events
    }
}

fn prune_inactive_entries(entries: &mut HashMap<u64, LowSpeedEntry>, snapshot: &TrackerSnapshot) {
    for closed in &snapshot.closed_connections {
        entries.remove(&closed.id);
    }
    if entries.is_empty() {
        return;
    }
    let active_ids: HashSet<u64> = snapshot.connections.iter().map(|conn| conn.id).collect();
    entries.retain(|id, _| active_ids.contains(id));
}

fn advance_entry(
    entry: &mut LowSpeedEntry,
    conn_id: u64,
    cur_bytes: u64,
    sample_at: Instant,
) -> Option<ProbeEvent> {
    match entry.state {
        LowSpeedState::Deferred | LowSpeedState::Finished => None,
        LowSpeedState::WaitingFirstDownlink { baseline_bytes } => {
            if cur_bytes.saturating_sub(baseline_bytes) > 0 {
                entry.state = LowSpeedState::WindowActive {
                    window_start_bytes: cur_bytes,
                    window_start_at: sample_at,
                    elapsed_ticks: 0,
                };
            }
            None
        }
        LowSpeedState::WindowActive {
            window_start_bytes,
            window_start_at,
            ref mut elapsed_ticks,
        } => {
            *elapsed_ticks += 1;
            if *elapsed_ticks < entry.window_seconds {
                return None;
            }
            let event = evaluate_window(
                entry,
                conn_id,
                cur_bytes.saturating_sub(window_start_bytes),
                window_start_at,
                sample_at,
            );
            entry.state = LowSpeedState::Finished;
            event
        }
    }
}

fn evaluate_window(
    entry: &LowSpeedEntry,
    conn_id: u64,
    window_bytes: u64,
    window_start_at: Instant,
    sample_at: Instant,
) -> Option<ProbeEvent> {
    let raw_ms = u64::try_from(
        sample_at
            .saturating_duration_since(window_start_at)
            .as_millis(),
    )
    .unwrap_or(u64::MAX);
    let elapsed_ms = if raw_ms == 0 {
        u64::from(entry.window_seconds) * 1000
    } else {
        raw_ms
    };
    let lhs = u128::from(window_bytes) * 1000;
    let rhs = u128::from(entry.threshold_bps) * u128::from(elapsed_ms);
    if lhs >= rhs {
        return None;
    }
    let avg = (lhs / u128::from(elapsed_ms)) as u64;
    Some(ProbeEvent {
        target: entry.reg.target.clone(),
        protocol: entry.reg.protocol,
        trigger: ProbeTrigger::LowSpeed {
            avg_bytes_per_second: avg,
            threshold_bytes_per_second: entry.threshold_bps,
            window_seconds: entry.window_seconds,
        },
        inbound: entry.reg.inbound,
        connection_id: Some(conn_id),
        flow_id: entry.reg.flow_id,
        destination_port: entry.reg.destination_port,
        source_ip: entry.reg.source_ip,
        source_port: entry.reg.source_port,
    })
}

#[cfg(test)]
#[path = "low_speed_test.rs"]
mod tests;
