use std::fmt;

use tokio::sync::oneshot;
use tokio::time::Instant;

use super::detector::ProbeTarget;
use super::low_speed::LowSpeedStartMode;
use crate::tracker::TrafficCounter;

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
    pub verified: Vec<ProbeTarget>,
    pub verified_flows: Vec<(ProbeTarget, Option<u64>)>,
    pub auto_skip_targets: Vec<ProbeTarget>,
    pub auto_skip_events: Vec<(ProbeTarget, Option<u64>, ProbeFailureReason)>,
    pub rollback_events: Vec<(ProbeTarget, Option<u64>, ProbeFailureReason)>,
    pub cancel_timers: Vec<oneshot::Sender<()>>,
    pub routes_to_insert: Vec<ProbeTarget>,
    pub routes_to_remove: Vec<ProbeTarget>,
}

pub(super) struct SampleOutcomes {
    pub passed: Vec<(ProbeTarget, Option<u64>)>,
    pub failed: Vec<(ProbeTarget, u64)>,
}

pub(super) enum VerifyConnState {
    WaitingFirstByte {
        timeout_cancel: Option<oneshot::Sender<()>>,
        transfer_active: bool,
        start_mode: LowSpeedStartMode,
    },
    LowSpeedDeferred,
    LowSpeedIdlePooled,
    LowSpeedWaitingFirstTick { baseline_bytes: u64 },
    LowSpeedWindowActive {
        window_start_bytes: u64,
        window_start_at: Instant,
        elapsed_ticks: u32,
    },
}

pub(super) enum SampleOutcome {
    Pending,
    Passed,
    Failed,
}

pub(super) fn next_low_speed_state(
    start_mode: LowSpeedStartMode,
    transfer_active: bool,
    counter: Option<&TrafficCounter>,
) -> VerifyConnState {
    match start_mode {
        LowSpeedStartMode::Immediate { baseline_bytes } => {
            VerifyConnState::LowSpeedWaitingFirstTick { baseline_bytes }
        }
        LowSpeedStartMode::Deferred if transfer_active => {
            VerifyConnState::LowSpeedWaitingFirstTick {
                baseline_bytes: counter.map_or(0, TrafficCounter::current_download),
            }
        }
        LowSpeedStartMode::Deferred => VerifyConnState::LowSpeedDeferred,
    }
}

pub(super) fn advance_low_speed(
    state: &mut VerifyConnState,
    download_bytes: u64,
    sample_at: Instant,
    window_seconds: u32,
    proxy_threshold_bps: u64,
) -> SampleOutcome {
    match state {
        VerifyConnState::LowSpeedWaitingFirstTick { baseline_bytes } => {
            if download_bytes.saturating_sub(*baseline_bytes) > 0 {
                *state = VerifyConnState::LowSpeedWindowActive {
                    window_start_bytes: download_bytes,
                    window_start_at: sample_at,
                    elapsed_ticks: 0,
                };
            }
            SampleOutcome::Pending
        }
        VerifyConnState::LowSpeedWindowActive {
            window_start_bytes,
            window_start_at,
            elapsed_ticks,
        } => {
            *elapsed_ticks += 1;
            if *elapsed_ticks < window_seconds {
                return SampleOutcome::Pending;
            }
            let window_bytes = download_bytes.saturating_sub(*window_start_bytes);
            let raw_ms = u64::try_from(
                sample_at
                    .saturating_duration_since(*window_start_at)
                    .as_millis(),
            )
            .unwrap_or(u64::MAX);
            let elapsed_ms = if raw_ms == 0 {
                u64::from(window_seconds) * 1000
            } else {
                raw_ms
            };
            let passed = u128::from(window_bytes) * 1000
                >= u128::from(proxy_threshold_bps) * u128::from(elapsed_ms);
            if passed {
                SampleOutcome::Passed
            } else {
                SampleOutcome::Failed
            }
        }
        _ => SampleOutcome::Pending,
    }
}
