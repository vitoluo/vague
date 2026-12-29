use std::{
    collections::HashMap,
    sync::{Mutex, atomic::AtomicU64},
};

use tokio::sync::{Notify, broadcast, oneshot, watch};

use super::telemetry::ClientTelemetry;
use crate::{
    ConnectionSnapshot, DataPlaneState, ErrorCode, IpcError, RuleSnapshotEntry, TrackerSnapshot,
    TrafficSummary, protocol::ClientSendQueue,
};

pub(super) const TRACKER_BROADCAST_CAPACITY: usize = 16;

/// UI 模块收到的正常退出确认或当前认证会话断开确认。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownOutcome {
    Complete { reported_error: Option<ErrorCode> },
    CurrentSessionDisconnected { reported_error: Option<ErrorCode> },
}

/// 单个客户端请求的唯一等待方（入队与在途复用同一结构）。
pub(super) enum PendingCall {
    ApplySnapshot(oneshot::Sender<Result<(), IpcError>>),
    CoreUnavailable(oneshot::Sender<Result<(), IpcError>>),
    ReloadRules(oneshot::Sender<Result<(), IpcError>>),
    ReloadProbeConfig(oneshot::Sender<Result<(), IpcError>>),
    ReloadProxyConfig(oneshot::Sender<Result<(), IpcError>>),
    ReloadGeoData(oneshot::Sender<Result<(), IpcError>>),
    GetRules {
        rules: Vec<RuleSnapshotEntry>,
        waiter: oneshot::Sender<Result<Vec<RuleSnapshotEntry>, IpcError>>,
    },
    CloseConnection(oneshot::Sender<Result<bool, IpcError>>),
    CloseAllConnections(oneshot::Sender<Result<usize, IpcError>>),
    Shutdown(oneshot::Sender<Result<ShutdownOutcome, IpcError>>),
}

impl PendingCall {
    pub(super) fn fail(self, error: IpcError) {
        match self {
            Self::ApplySnapshot(tx)
            | Self::CoreUnavailable(tx)
            | Self::ReloadRules(tx)
            | Self::ReloadProbeConfig(tx)
            | Self::ReloadProxyConfig(tx)
            | Self::ReloadGeoData(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::CloseConnection(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::GetRules { waiter, .. } => {
                let _ = waiter.send(Err(error));
            }
            Self::CloseAllConnections(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::Shutdown(tx) => {
                let _ = tx.send(Err(error));
            }
        }
    }
}

pub(super) struct TrackerAssembly {
    pub(super) stream_id: u64,
    pub(super) summary: Option<TrafficSummary>,
    pub(super) connections: Vec<ConnectionSnapshot>,
    pub(super) closed_connections: Vec<ConnectionSnapshot>,
}

pub(super) struct OutboundState {
    pub(super) queue: ClientSendQueue<PendingCall>,
    pub(super) closed: Option<IpcError>,
}

impl OutboundState {
    pub(super) fn new() -> Self {
        Self {
            queue: ClientSendQueue::new(),
            closed: None,
        }
    }
}

pub(super) struct ClientInner {
    pub(super) next_stream_id: AtomicU64,
    pub(super) outbound: Mutex<OutboundState>,
    pub(super) outbound_notify: Notify,
    pub(super) pending: Mutex<HashMap<u64, PendingCall>>,
    pub(super) data_plane_state: watch::Sender<DataPlaneState>,
    pub(super) tracker_tx: broadcast::Sender<TrackerSnapshot>,
    pub(super) telemetry: ClientTelemetry,
    pub(super) session_error_tx: watch::Sender<Option<ErrorCode>>,
    pub(super) fatal_error: Mutex<Option<IpcError>>,
    pub(super) disconnected: watch::Sender<bool>,
    pub(super) shutdown_outcome: Mutex<Option<ShutdownOutcome>>,
    pub(super) shutdown_lock: tokio::sync::Mutex<()>,
    pub(super) stop_tx: watch::Sender<bool>,
}
