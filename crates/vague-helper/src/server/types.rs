use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant as StdInstant};
use std::{fmt, future::Future, io, pin::Pin};

use interprocess::local_socket::tokio::Listener as TokioListener;
use interprocess::local_socket::traits::tokio::Listener as _;
use tokio::sync::{Notify, watch};
use tokio::task::{JoinError, JoinHandle};
use vague_core::pipeline::CorePipeline;
use vague_core::routing::RoutingMode;
use vague_core::tracker::TrackerSnapshot;

use super::super::protocol::PrioritySendQueue;
#[cfg(unix)]
use super::super::endpoint;
use super::super::{
    ControlMessage, DataPlaneSnapshot, DataPlaneState, ErrorCode, FramedConnection, IpcError,
    IpcFrame, SessionToken, encode_tracker_snapshot_chunks,
};

pub(super) const CANDIDATE_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const FIRST_SESSION_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const NETWORK_MODULE_EXIT_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const GEODATA_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

pub struct Listener {
    pub(super) inner: TokioListener,
    // 字段按声明顺序释放，先关闭监听器，再删除 socket 路径。
    #[cfg(unix)]
    pub(super) _socket_cleanup: Option<endpoint::UnixSocketCleanup>,
}

impl Listener {
    /// 接受一个本机客户端并建立有 1 MiB 单帧上限的 typed transport。
    pub async fn accept(&self) -> Result<FramedConnection, IpcError> {
        self.inner
            .accept()
            .await
            .map(FramedConnection::new)
            .map_err(|_| IpcError::EndpointUnavailable)
    }
}

pub(crate) type ModuleFuture =
    Pin<Box<dyn Future<Output = Result<(), ModuleFailure>> + Send + 'static>>;
pub(crate) type ModuleRunner = Box<
    dyn FnOnce(
            Option<PathBuf>,
            watch::Receiver<bool>,
            Arc<OnceLock<StdInstant>>,
            DataPlaneControl,
        ) -> ModuleFuture
        + Send
        + 'static,
>;

#[derive(Clone)]
pub(crate) struct DataPlaneInputs {
    pub(crate) snapshot: Option<Arc<DataPlaneSnapshot>>,
    pub(crate) revision: u64,
    pub(crate) snapshot_revision: u64,
    pub(crate) core_unavailable_revision: u64,
    pub(crate) core_available: bool,
    pub(super) readiness: EntryReadiness,
}

#[derive(Clone, Copy, Default)]
pub(super) struct EntryReadiness {
    pub(super) tun: bool,
    pub(super) tun_active: bool,
    pub(super) tun_active_revision: u64,
    pub(super) system_proxy: bool,
    pub(super) failed: bool,
}

#[derive(Clone, Copy, Default)]
pub(super) struct CoreUnavailableAcks {
    pub(super) tun: u64,
    pub(super) system_proxy: u64,
}

#[derive(Clone, Default)]
pub(super) struct ProxyApplyStatus {
    pub(super) revision: u64,
    pub(super) error: Option<ProxyApplyError>,
}

#[derive(Clone)]
pub(super) struct ProxyApplyError {
    pub(super) code: ErrorCode,
    pub(super) message: String,
}

#[derive(Clone, Copy)]
pub(crate) enum DataPlaneEntry {
    Tun,
    SystemProxy,
}

#[derive(Default)]
pub(super) struct PolicySyncState {
    pub(super) explicit_mode: Option<RoutingMode>,
    pub(super) explicit_block_quic_proxy: Option<bool>,
    pub(super) pipeline: Option<CorePipeline>,
}

/// 向网络模块数据面模块提供有序快照、核心可用性、入口就绪状态与共享核心管线。
#[derive(Clone)]
pub(crate) struct DataPlaneControl {
    pub(super) inputs: watch::Receiver<DataPlaneInputs>,
    pub(super) input_sender: watch::Sender<DataPlaneInputs>,
    pub(super) states: watch::Sender<DataPlaneState>,
    pub(super) unavailable_acks: watch::Sender<CoreUnavailableAcks>,
    pub(super) proxy_apply: watch::Sender<ProxyApplyStatus>,
    pub(super) pipeline: watch::Sender<Option<CorePipeline>>,
    pub(super) policy_sync: Arc<Mutex<PolicySyncState>>,
    pub(super) proxy_stop_handle:
        Arc<Mutex<Option<vague_core::inbound::http_proxy::HttpProxyStopHandle>>>,
    pub(super) proxy_apply_required: bool,
    pub(super) session_token: SessionToken,
}

pub(crate) enum ModuleFailure {
    Initialization(io::Error),
    TunDeviceNameConflict(io::Error),
    Runtime(io::Error),
    Shutdown(io::Error),
}

impl ModuleFailure {
    pub(crate) fn initialization(error: io::Error) -> Self {
        Self::Initialization(error)
    }

    pub(crate) fn tun_device_name_conflict(error: io::Error) -> Self {
        Self::TunDeviceNameConflict(error)
    }

    pub(crate) fn runtime(error: io::Error) -> Self {
        Self::Runtime(error)
    }

    pub(crate) fn shutdown(error: io::Error) -> Self {
        Self::Shutdown(error)
    }

    pub(super) fn error_code(&self) -> ErrorCode {
        match self {
            Self::Initialization(_) => ErrorCode::InitializationFailed,
            Self::TunDeviceNameConflict(_) => ErrorCode::TunDeviceNameConflict,
            Self::Runtime(_) | Self::Shutdown(_) => ErrorCode::ShutdownFailed,
        }
    }
}

impl fmt::Display for ModuleFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Initialization(error) => write!(formatter, "网络模块初始化失败：{error}"),
            Self::TunDeviceNameConflict(error) => write!(formatter, "TUN同名网卡冲突：{error}"),
            Self::Runtime(error) => write!(formatter, "网络模块运行失败：{error}"),
            Self::Shutdown(error) => write!(formatter, "网络模块回收失败：{error}"),
        }
    }
}

pub(super) struct ModuleTask {
    pub(super) shutdown: watch::Sender<bool>,
    pub(super) exit_deadline: Arc<OnceLock<StdInstant>>,
    pub(super) task: JoinHandle<Result<(), ModuleFailure>>,
}

impl Drop for ModuleTask {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) enum SessionEvent {
    Shutdown(u64),
    Eof,
    ProtocolError(IpcError),
    Module(Result<Result<(), ModuleFailure>, JoinError>),
}

pub(super) struct ServerOutbound {
    queue: Mutex<PrioritySendQueue<()>>,
    pub(super) notify: Notify,
    next_push_id: AtomicU64,
}

impl ServerOutbound {
    pub(super) fn new() -> Self {
        Self {
            queue: Mutex::new(PrioritySendQueue::new()),
            notify: Notify::new(),
            next_push_id: AtomicU64::new(2),
        }
    }

    fn next_push_stream_id(&self) -> u64 {
        self.next_push_id.fetch_add(2, Ordering::Relaxed)
    }

    pub(super) fn enqueue(&self, frame: IpcFrame) {
        self.queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push_frame(frame, None);
        self.notify.notify_one();
    }

    pub(super) fn enqueue_all(&self, frames: Vec<IpcFrame>) {
        if frames.is_empty() {
            return;
        }
        {
            let mut queue = self
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for frame in frames {
                queue.push_frame(frame, None);
            }
        }
        self.notify.notify_one();
    }

    pub(super) fn push_state(&self, state: DataPlaneState) {
        let stream_id = self.next_push_stream_id();
        self.enqueue(IpcFrame::push(stream_id, ControlMessage::DataPlaneState { state }));
    }

    pub(super) fn push_memory(&self, bytes: u64) {
        let stream_id = self.next_push_stream_id();
        self.queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .replace_memory(IpcFrame::push(stream_id, ControlMessage::Memory { bytes }));
        self.notify.notify_one();
    }

    pub(super) fn push_log(&self, time: String, level: String, message: String) {
        let stream_id = self.next_push_stream_id();
        self.queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push_log(IpcFrame::push(
                stream_id,
                ControlMessage::Log {
                    time,
                    level,
                    message,
                },
            ));
        self.notify.notify_one();
    }

    pub(super) fn replace_tracker(&self, snapshot: &TrackerSnapshot) {
        let stream_id = self.next_push_stream_id();
        match encode_tracker_snapshot_chunks(stream_id, snapshot) {
            Ok(chunks) => {
                self.queue
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .replace_tracker_chunks(chunks);
                self.notify.notify_one();
            }
            Err(error) => {
                vague_common::log::error(format_args!("编码追踪器推送快照失败：{error}"));
            }
        }
    }

    pub(super) fn pop_next(&self) -> Option<IpcFrame> {
        self.queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_next_with(|| self.next_push_stream_id())
            .map(|(frame, _)| frame)
    }
}

#[derive(Clone, Copy)]
pub(super) enum ReloadKind {
    Rules,
    ProbeConfig,
}

pub(super) fn reload_kind_meta(
    kind: ReloadKind,
) -> (ControlMessage, ErrorCode, &'static str, &'static str) {
    match kind {
        ReloadKind::Rules => (
            ControlMessage::RulesReloaded,
            ErrorCode::ReloadRulesFailed,
            "路由规则重载失败",
            "路由规则重载任务异常结束",
        ),
        ReloadKind::ProbeConfig => (
            ControlMessage::ProbeConfigReloaded,
            ErrorCode::ReloadProbeConfigFailed,
            "探测配置重载失败",
            "探测配置重载任务异常结束",
        ),
    }
}
