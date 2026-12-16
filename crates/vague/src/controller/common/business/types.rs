use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::{broadcast, mpsc};
use vague_core::routing::RoutingMode;
use vague_core::tracker::TrackerSnapshot;

use crate::app::config::{self, ProxySettings, TunConfig};
use crate::clash::{core, ruleset};
use crate::event::CoreState;
use crate::helper::{
    self, ControlSession, DataPlaneSnapshot, IpcError, NetworkModuleArgs, ProxyListenerSnapshot,
    SsProxySnapshot, TunRuntimeSnapshot,
};
#[cfg(test)]
pub(super) use crate::network::http::active_http_proxy_addr;
use crate::network::http::set_active_http_proxy_addr;

pub(super) static SYSTEM_PROXY_ACTIVE: AtomicBool = AtomicBool::new(false);
pub(super) static SYSTEM_PROXY_CLEANUP_PENDING: AtomicBool = AtomicBool::new(false);
pub(super) static TUN_PROXY_ACTIVE: AtomicBool = AtomicBool::new(false);
static PROXY_ACTIVE_SIGNAL: OnceLock<tokio::sync::watch::Sender<bool>> = OnceLock::new();
pub(super) static OUTBOUND_MODE: AtomicU8 = AtomicU8::new(RoutingMode::Rule as u8);
pub(super) static OUTBOUND_MODE_SEQ: AtomicU64 = AtomicU64::new(0);
pub(super) static OUTBOUND_MODE_TARGET: AtomicU8 = AtomicU8::new(RoutingMode::Rule as u8);
static MODE_APPLY_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
pub(super) static BLOCK_QUIC_PROXY_SEQ: AtomicU64 = AtomicU64::new(0);
pub(super) static BLOCK_QUIC_PROXY_TARGET: AtomicBool = AtomicBool::new(true);
static BLOCK_QUIC_PROXY_APPLY_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
pub(super) static APP_EXITING: AtomicBool = AtomicBool::new(false);
static APP_EXIT_SIGNAL: OnceLock<tokio::sync::watch::Sender<bool>> = OnceLock::new();
pub(super) static LIFECYCLE_WATCHER_STARTED: AtomicBool = AtomicBool::new(false);
pub(super) static LIFECYCLE: OnceLock<tokio::sync::Mutex<Lifecycle>> = OnceLock::new();
pub(super) static ACTIVE_SESSION: OnceLock<RwLock<Option<ActiveHelperSession>>> = OnceLock::new();

pub(super) type TrackerMpscChannel = (
    mpsc::Sender<TrackerEvent>,
    Mutex<Option<mpsc::Receiver<TrackerEvent>>>,
);

pub(super) static TRACKER_MPSC: OnceLock<TrackerMpscChannel> = OnceLock::new();
pub(super) static TRACKER_BROADCAST: OnceLock<broadcast::Sender<TrackerEvent>> = OnceLock::new();
pub(super) static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static UNEXPECTED_EXIT_TX: OnceLock<
    mpsc::UnboundedSender<(u64, Option<helper::ErrorCode>)>,
> = OnceLock::new();

pub(super) const TRACKER_EVENT_CAPACITY: usize = 64;
pub(super) const ORDINARY_RESTART_MAX_ATTEMPTS: u32 = 5;
pub(super) const ORDINARY_STABLE_UPTIME: Duration = Duration::from_secs(10);
pub(super) const ORDINARY_RESTART_DELAYS: [Duration; 4] = [
    Duration::from_millis(200),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
];
pub(super) const ORDINARY_CHILD_WAIT_TIMEOUT: Duration = Duration::from_millis(500);
pub(crate) const TUN_DEVICE_NAME_CONFLICT_MESSAGE: &str = "存在同名网卡，请修改TUN设备名后再试";

/// 核心连接追踪器向 UI 转发的实时快照与会话切换事件。
#[derive(Clone, Debug)]
pub(crate) enum TrackerEvent {
    Snapshot {
        helper_session_id: u64,
        core_state: CoreState,
        snapshot: TrackerSnapshot,
    },
    SessionEnded {
        helper_session_id: u64,
    },
}

#[derive(Clone)]
pub(super) struct ActiveHelperSession {
    pub(super) id: u64,
    pub(super) control: Arc<ControlSession>,
    pub(super) ended: Arc<AtomicBool>,
    pub(super) stop_tx: tokio::sync::watch::Sender<bool>,
}

pub(super) struct Lifecycle {
    pub(super) root: PathBuf,
    pub(super) current: Option<ManagedNetworkModule>,
    pub(super) ordinary_restart_attempts: u32,
    pub(super) last_applied_revision: Option<crate::event::CoreRevision>,
    pub(super) ruleset_refresh: ruleset::RefreshTaskGroup,
    pub(super) ruleset_generation: Arc<AtomicU64>,
    pub(super) ruleset_commit_lock: Arc<Mutex<()>>,
    pub(super) ruleset_revision: Option<crate::event::CoreRevision>,
}

pub(super) struct ManagedNetworkModule {
    pub(super) id: u64,
    pub(super) args: NetworkModuleArgs,
    pub(super) control: Option<super::session::SessionHandle>,
    pub(super) child: Option<Child>,
    pub(super) elevated: bool,
    pub(super) launch_attempted: bool,
    pub(super) started_at: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ProxyModes {
    pub(super) system: bool,
    pub(super) tun: bool,
}

impl ProxyModes {
    pub(super) fn needs_elevation(self) -> bool {
        self.tun
    }
}

pub(super) enum NetworkModuleSessionOperationError {
    CurrentSessionDisconnected,
    CancelledByExit,
    DataPlaneFailed(String),
    ProxyListenerFailed(String),
    Failed(String),
}

fn proxy_port_in_use_message(port: u16) -> String {
    format!("系统代理端口 {port} 已被占用，请修改代理端口后再试")
}

impl NetworkModuleSessionOperationError {
    pub(super) fn from_ipc_with_port(prefix: &str, error: IpcError, proxy_port: u16) -> Self {
        match error {
            IpcError::PeerDisconnected => Self::CurrentSessionDisconnected,
            IpcError::RemoteError(helper::ErrorCode::TunDeviceNameConflict) => {
                Self::DataPlaneFailed(TUN_DEVICE_NAME_CONFLICT_MESSAGE.to_string())
            }
            IpcError::RemoteError(helper::ErrorCode::ProxyPortInUse) => {
                Self::ProxyListenerFailed(proxy_port_in_use_message(proxy_port))
            }
            IpcError::RemoteError(helper::ErrorCode::ProxyListenerFailed) => {
                Self::ProxyListenerFailed(format!("{prefix}：系统代理入口应用失败"))
            }
            IpcError::RemoteError(
                helper::ErrorCode::InitializationFailed | helper::ErrorCode::ShutdownFailed,
            ) => Self::DataPlaneFailed(format!("{prefix}：网络模块数据面失败")),
            error => Self::Failed(format!("{prefix}：{error}")),
        }
    }

    pub(super) fn from_ipc(prefix: &str, error: IpcError) -> Self {
        let port = if matches!(error, IpcError::RemoteError(helper::ErrorCode::ProxyPortInUse)) {
            config::get().settings.proxy.port
        } else {
            0
        };
        Self::from_ipc_with_port(prefix, error, port)
    }

    pub(super) fn message(&self) -> &str {
        match self {
            Self::CurrentSessionDisconnected => "当前已认证网络模块控制会话已断开",
            Self::CancelledByExit => "应用正在退出",
            Self::DataPlaneFailed(message)
            | Self::ProxyListenerFailed(message)
            | Self::Failed(message) => message,
        }
    }
}

/// 目标终端类型（决定复制的环境变量命令格式）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Terminal {
    PowerShell,
    Cmd,
    Bash,
}

/// 当前 Clash 可用于系统代理的可选端口。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyPorts {
    pub http: Option<u16>,
}

/// Clash API 返回的代理端点。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProxyEndpoint {
    pub(crate) host: String,
    pub(crate) ports: ProxyPorts,
}

pub(super) fn mode_apply_lock() -> &'static tokio::sync::Mutex<()> {
    MODE_APPLY_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

pub(super) fn block_quic_proxy_apply_lock() -> &'static tokio::sync::Mutex<()> {
    BLOCK_QUIC_PROXY_APPLY_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

pub(super) fn effective_block_quic_proxy(proxy: &ProxySettings) -> bool {
    if BLOCK_QUIC_PROXY_SEQ.load(Ordering::Acquire) == 0 {
        proxy.block_quic_proxy
    } else {
        BLOCK_QUIC_PROXY_TARGET.load(Ordering::Acquire)
    }
}

#[cfg(test)]
pub(crate) fn reset_block_quic_proxy_state_for_test() {
    BLOCK_QUIC_PROXY_SEQ.store(0, Ordering::Release);
    BLOCK_QUIC_PROXY_TARGET.store(true, Ordering::Release);
}

pub(super) fn lifecycle() -> &'static tokio::sync::Mutex<Lifecycle> {
    LIFECYCLE.get().expect("TUN/代理生命周期尚未初始化")
}

pub(super) fn app_exit_signal() -> &'static tokio::sync::watch::Sender<bool> {
    APP_EXIT_SIGNAL.get_or_init(|| tokio::sync::watch::channel(false).0)
}

pub(super) async fn await_unless_exiting<T: Send>(
    future: impl Future<Output = T> + Send,
) -> Option<T> {
    let mut exit = app_exit_signal().subscribe();
    if APP_EXITING.load(Ordering::Acquire) || *exit.borrow() {
        return None;
    }
    tokio::select! {
        biased;
        _ = exit.changed() => None,
        result = future => Some(result),
    }
}

pub(super) fn current_modes() -> ProxyModes {
    let status = config::get().proxy_status;
    ProxyModes {
        system: status.system,
        tun: status.tun,
    }
}

pub(crate) fn system_proxy_cleanup_needed() -> bool {
    SYSTEM_PROXY_ACTIVE.load(Ordering::Acquire)
        || SYSTEM_PROXY_CLEANUP_PENDING.load(Ordering::Acquire)
        || config::proxy_status().system
}

pub(crate) fn system_proxy_active() -> bool {
    SYSTEM_PROXY_ACTIVE.load(Ordering::Acquire)
}

pub(crate) fn tun_proxy_active() -> bool {
    TUN_PROXY_ACTIVE.load(Ordering::Acquire)
}

pub(super) fn routing_mode_from_u8(value: u8) -> RoutingMode {
    match value {
        1 => RoutingMode::Global,
        2 => RoutingMode::Direct,
        _ => RoutingMode::Rule,
    }
}

pub(super) fn routing_mode_to_str(mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::Rule => "rule",
        RoutingMode::Global => "global",
        RoutingMode::Direct => "direct",
    }
}

pub(super) fn parse_routing_mode(mode: &str) -> Option<RoutingMode> {
    match mode {
        "rule" => Some(RoutingMode::Rule),
        "global" => Some(RoutingMode::Global),
        "direct" => Some(RoutingMode::Direct),
        _ => None,
    }
}

/// 读取当前权威核心路由模式。
pub(crate) fn outbound_mode() -> RoutingMode {
    routing_mode_from_u8(OUTBOUND_MODE.load(Ordering::Acquire))
}

/// 读取当前权威核心路由模式字符串（`rule` / `global` / `direct`）。
pub(crate) fn outbound_mode_str() -> &'static str {
    routing_mode_to_str(outbound_mode())
}

pub(super) fn proxy_active_signal() -> &'static tokio::sync::watch::Sender<bool> {
    PROXY_ACTIVE_SIGNAL.get_or_init(|| {
        let (tx, _) = tokio::sync::watch::channel(false);
        tx
    })
}

fn sync_proxy_active_signal() {
    let active = system_proxy_active() || tun_proxy_active();
    proxy_active_signal().send_if_modified(|current| {
        if *current == active {
            false
        } else {
            *current = active;
            true
        }
    });
}

pub(super) fn publish_actual_system_proxy(enabled: bool) {
    SYSTEM_PROXY_ACTIVE.store(enabled, Ordering::Release);
    if !enabled {
        set_active_http_proxy_addr(None);
    }
    sync_proxy_active_signal();
    crate::event::publish_system_proxy(enabled);
}

pub(super) fn publish_actual_tun(enabled: bool) {
    TUN_PROXY_ACTIVE.store(enabled, Ordering::Release);
    sync_proxy_active_signal();
    crate::event::publish_tun_proxy(enabled);
}

/// 开关按持久化意图反转，避免运行入口故障时无法关闭目标模式。
pub(super) fn system_proxy_toggle_target(desired: bool) -> bool {
    !desired
}

pub(super) fn current_core_state() -> CoreState {
    *crate::event::subscribe_core_state().borrow()
}

pub(super) fn is_current_core_state(expected: CoreState) -> bool {
    expected.running && expected.is_current()
}

/// 按主页展示优先级生成代理地址。
pub(crate) fn proxy_address(endpoint: &ProxyEndpoint) -> Option<String> {
    let host = super::proxy_ops::proxy_url_host(&endpoint.host);
    endpoint
        .ports
        .http
        .map(|port| format!("http://{host}:{port}"))
}

pub(super) fn data_plane_snapshot(
    lease: &core::ControllerSnapshot,
    modes: ProxyModes,
    proxy: &ProxySettings,
    tun: &TunConfig,
) -> Result<DataPlaneSnapshot, String> {
    let clash_executable = absolute_utf8_path(lease.core_executable_path())?;
    let mut snapshot = DataPlaneSnapshot {
        system_proxy: ProxyListenerSnapshot {
            enabled: modes.system,
            allow_lan: proxy.allow_lan,
            bind_address: proxy.bind_address.clone(),
            port: proxy.port,
        },
        tun: TunRuntimeSnapshot {
            enabled: modes.tun,
            device: tun.device.clone(),
            mtu: tun.mtu,
            exclude_addresses: tun.exclude_address.clone(),
        },
        ss_proxy: SsProxySnapshot {
            endpoint: lease.listener_endpoint(),
            password: lease.listener_password().to_owned(),
            user_psks: lease.listener_user_psks(),
        },
        clash_executable,
        routing_mode: outbound_mode(),
        block_quic_proxy: effective_block_quic_proxy(proxy),
        probe_group_name: lease.probe_group_name().map(str::to_owned),
    };
    snapshot.tun.apply_device_default();
    snapshot
        .validate()
        .map_err(|error| format!("UI模块生成的网络模块运行快照无效：{error:?}"))?;
    Ok(snapshot)
}

pub(super) fn absolute_utf8_path(path: &Path) -> Result<String, String> {
    let absolute = std::fs::canonicalize(path)
        .map_err(|error| format!("解析可执行文件实际路径失败：{error}"))?;
    if !absolute.is_absolute() {
        return Err("可执行文件实际路径不是绝对路径".to_string());
    }
    absolute
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| "可执行文件实际路径无法转换为 UTF-8".to_string())
}
