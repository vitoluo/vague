use std::ffi::OsStr;

use serde::{Deserialize, Serialize};
use vague_core::routing::{RoutingMode, RuleSnapshotEntry};
use vague_core::tracker::{ConnectionSnapshot, TrafficSummary};

use crate::SessionToken;

use super::snapshot::DataPlaneSnapshot;
use super::types::{DataPlaneState, ErrorCode, FramePriority};

/// IPC 协议消息体（使用 postcard 标准外部标签二进制编码，不实现 Debug）。
#[derive(Deserialize, Serialize)]
pub enum ControlMessage {
    Auth {
        token: String,
    },
    Ready,
    ApplySnapshot {
        snapshot: DataPlaneSnapshot,
    },
    SnapshotApplied,
    CoreUnavailable,
    CoreUnavailableApplied,
    DataPlaneState {
        state: DataPlaneState,
    },
    Shutdown,
    Complete,
    Error {
        code: ErrorCode,
    },
    ReloadRules {
        rulesets: Option<Vec<String>>,
    },
    RulesReloaded,
    SetMode {
        mode: RoutingMode,
    },
    ModeApplied {
        mode: RoutingMode,
    },
    SetBlockQuicProxy {
        enabled: bool,
    },
    BlockQuicProxyApplied {
        enabled: bool,
    },
    GetRules,
    CloseConnection {
        id: u64,
    },
    ConnectionClosed {
        id: u64,
        closed: bool,
    },
    CloseAllConnections,
    AllConnectionsClosed {
        count: usize,
    },
    RulesChunk {
        rules: Vec<RuleSnapshotEntry>,
    },
    TrackerSnapshotChunk {
        summary: Option<TrafficSummary>,
        connections: Vec<ConnectionSnapshot>,
        closed_connections: Vec<ConnectionSnapshot>,
    },
    ReloadProbeConfig,
    ProbeConfigReloaded,
    Memory {
        bytes: u64,
    },
    Log {
        time: String,
        level: String,
        message: String,
    },
}

impl ControlMessage {
    /// 返回该消息类型对应的固定调度优先级。
    pub fn priority(&self) -> FramePriority {
        match self {
            Self::Auth { .. }
            | Self::Ready
            | Self::ApplySnapshot { .. }
            | Self::SnapshotApplied
            | Self::CoreUnavailable
            | Self::CoreUnavailableApplied
            | Self::DataPlaneState { .. }
            | Self::Shutdown
            | Self::Complete
            | Self::Error { .. } => FramePriority::Control,
            Self::ReloadRules { .. }
            | Self::RulesReloaded
            | Self::SetMode { .. }
            | Self::ModeApplied { .. }
            | Self::SetBlockQuicProxy { .. }
            | Self::BlockQuicProxyApplied { .. }
            | Self::GetRules
            | Self::CloseConnection { .. }
            | Self::ConnectionClosed { .. }
            | Self::CloseAllConnections
            | Self::AllConnectionsClosed { .. }
            | Self::ReloadProbeConfig
            | Self::ProbeConfigReloaded => FramePriority::Normal,
            Self::RulesChunk { .. }
            | Self::TrackerSnapshotChunk { .. }
            | Self::Memory { .. }
            | Self::Log { .. } => FramePriority::Stream,
        }
    }

    /// 构造认证帧；消息类型不实现 Debug，避免意外格式化 token。
    pub fn auth(token: &SessionToken) -> Self {
        Self::Auth {
            token: token.to_argument(),
        }
    }

    /// 在不返回 token 内容的情况下校验认证帧。
    pub fn auth_matches(&self, expected: &SessionToken) -> bool {
        let Self::Auth { token } = self else {
            return false;
        };
        SessionToken::from_argument(OsStr::new(token)).is_ok_and(|actual| actual.matches(expected))
    }
}
