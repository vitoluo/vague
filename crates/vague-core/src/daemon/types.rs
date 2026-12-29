use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant as StdInstant;
use std::{fmt, future::Future, io, pin::Pin};

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use vague_core::inbound::http_proxy::HttpProxyStopHandle;
use vague_core::pipeline::CorePipeline;
use vague_ipc::{ControlMessage, DataPlaneSnapshot, DataPlaneState, ErrorCode, SessionToken};
use vague_rule::FakeIpPools;
use vague_rule::proxy_config::{ProxyConfig, ProxySettings};

pub(super) type ModuleFuture =
    Pin<Box<dyn Future<Output = Result<(), ModuleFailure>> + Send + 'static>>;
pub(super) type ModuleRunner = Box<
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
pub(super) struct DataPlaneInputs {
    pub(super) snapshot: Option<Arc<DataPlaneSnapshot>>,
    pub(super) revision: u64,
    pub(super) snapshot_revision: u64,
    pub(super) core_unavailable_revision: u64,
    pub(super) core_available: bool,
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

pub(super) struct ProxyReloadRequest {
    pub(super) proxy: ProxySettings,
    pub(super) reply: oneshot::Sender<Result<(), ProxyApplyError>>,
}

pub(super) struct TunReloadRequest {
    pub(super) config: Arc<ProxyConfig>,
    pub(super) pools: FakeIpPools,
    pub(super) fake_ip_changed: bool,
    pub(super) reply: oneshot::Sender<Result<Option<u64>, ErrorCode>>,
}

#[derive(Clone, Copy)]
pub(super) enum DataPlaneEntry {
    Tun,
    SystemProxy,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct CoreUnavailableAcks {
    pub(super) tun: u64,
    pub(super) system_proxy: u64,
}

/// 向网络模块数据面提供有序快照、核心可用性、入口就绪状态与共享核心管线。
#[derive(Clone)]
pub(super) struct DataPlaneControl {
    pub(super) inputs: watch::Receiver<DataPlaneInputs>,
    pub(super) input_sender: watch::Sender<DataPlaneInputs>,
    pub(super) states: watch::Sender<DataPlaneState>,
    pub(super) unavailable_acks: watch::Sender<CoreUnavailableAcks>,
    pub(super) proxy_apply: watch::Sender<ProxyApplyStatus>,
    pub(super) pipeline: watch::Sender<Option<CorePipeline>>,
    /// 仅用于同步串行化 `register_pipeline` 与 `apply_snapshot` 的 `probe_group_name` 交接，严禁跨 `.await` 持有。
    pub(super) pipeline_sync: Arc<Mutex<()>>,
    pub(super) proxy_config: Arc<Mutex<Arc<ProxyConfig>>>,
    pub(super) control_op_lock: Arc<tokio::sync::Mutex<()>>,
    pub(super) proxy_reload_tx: mpsc::Sender<ProxyReloadRequest>,
    pub(super) proxy_reload_rx: Arc<Mutex<Option<mpsc::Receiver<ProxyReloadRequest>>>>,
    pub(super) tun_reload_tx: mpsc::Sender<TunReloadRequest>,
    pub(super) tun_reload_rx: Arc<Mutex<Option<mpsc::Receiver<TunReloadRequest>>>>,
    pub(super) proxy_stop_handle: Arc<Mutex<Option<HttpProxyStopHandle>>>,
    pub(super) proxy_apply_required: bool,
    pub(super) session_token: SessionToken,
}

pub(super) enum ModuleFailure {
    Initialization(io::Error),
    TunDeviceNameConflict(io::Error),
    Runtime(io::Error),
    Shutdown(io::Error),
}

impl ModuleFailure {
    pub(super) fn initialization(error: io::Error) -> Self {
        Self::Initialization(error)
    }

    pub(super) fn tun_device_name_conflict(error: io::Error) -> Self {
        Self::TunDeviceNameConflict(error)
    }

    pub(super) fn runtime(error: io::Error) -> Self {
        Self::Runtime(error)
    }

    pub(super) fn shutdown(error: io::Error) -> Self {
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
            Self::Initialization(error) => write!(formatter, "数据面初始化失败：{error}"),
            Self::TunDeviceNameConflict(error) => {
                write!(formatter, "TUN同名网卡无法接管：{error}")
            }
            Self::Runtime(error) => write!(formatter, "数据面运行失败：{error}"),
            Self::Shutdown(error) => write!(formatter, "数据面回收失败：{error}"),
        }
    }
}

pub(super) struct ModuleTask {
    pub(super) shutdown: watch::Sender<bool>,
    pub(super) exit_deadline: Arc<OnceLock<StdInstant>>,
    pub(super) task: JoinHandle<Result<(), ModuleFailure>>,
}

#[derive(Clone, Copy)]
pub(super) enum ReloadKind {
    Rules,
    ProbeConfig,
    ProxyConfig,
    GeoData,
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
        ReloadKind::ProxyConfig => (
            ControlMessage::ProxyConfigReloaded,
            ErrorCode::ReloadProxyConfigFailed,
            "代理配置重载失败",
            "代理配置重载任务异常结束",
        ),
        ReloadKind::GeoData => (
            ControlMessage::GeoDataReloaded,
            ErrorCode::ReloadGeoDataFailed,
            "GeoData 重载失败",
            "GeoData 重载任务异常结束",
        ),
    }
}
