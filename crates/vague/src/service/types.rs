use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::{broadcast, mpsc, watch};
use vague_ipc::client::ControlSession;
use vague_ipc::{
    DataPlaneSnapshot, ErrorCode, IpcError, NetworkModuleArgs, SsProxySnapshot, TrackerSnapshot,
};
use vague_rule::RoutingMode;

use crate::clash::{core, ruleset};
use crate::config::app_config as config;
use crate::config::proxy_config;
use crate::event::CoreState;
#[cfg(test)]
pub(super) use crate::network::http::active_http_proxy_addr;
use crate::network::http::set_active_http_proxy_addr;

/// 可合并并发更新的运行时设置槽位（仅保留最新目标值并单层串行下发）。
pub(super) struct CoalescedSetting<T: Copy> {
    seq: AtomicU64,
    #[allow(
        clippy::mutex_atomic,
        reason = "泛型 CoalescedSetting 统一承载 RoutingMode 与 bool 两种 Copy 设置类型"
    )]
    target: Mutex<T>,
    apply_lock: tokio::sync::Mutex<()>,
}

impl<T: Copy> CoalescedSetting<T> {
    fn new(initial: T) -> Self {
        Self {
            seq: AtomicU64::new(0),
            target: Mutex::new(initial),
            apply_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub(super) fn seq(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
    }

    pub(super) fn record_target(&self, value: T) -> u64 {
        *self
            .target
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = value;
        self.seq.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
    }

    #[cfg(all(test, windows))]
    pub(super) fn latest_target(&self) -> T {
        *self
            .target
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn restore_target_if_current(&self, request_seq: u64, value: T) {
        if self.seq() == request_seq {
            *self
                .target
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = value;
        }
    }

    pub(super) async fn lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.apply_lock.lock().await
    }
}

/// 业务控制面共享运行态（全局唯一事实源）。
pub(super) struct BusinessRuntime {
    pub(super) system_proxy_active: AtomicBool,
    pub(super) system_proxy_cleanup_pending: AtomicBool,
    pub(super) tun_proxy_active: AtomicBool,
    pub(super) proxy_active_signal: watch::Sender<bool>,
    #[allow(
        clippy::mutex_atomic,
        reason = "统一保存已生效 RoutingMode 枚举值"
    )]
    pub(super) outbound_mode: Mutex<RoutingMode>,
    pub(super) mode_setting: CoalescedSetting<RoutingMode>,
    pub(super) app_exit_signal: watch::Sender<bool>,
    pub(super) lifecycle_watcher_started: AtomicBool,
    pub(super) lifecycle: OnceLock<tokio::sync::Mutex<Lifecycle>>,
    pub(super) geodata_refresh: OnceLock<Mutex<super::geodata::GeoDataManager>>,
    pub(super) active_session: RwLock<Option<ActiveHelperSession>>,
    pub(super) tracker_broadcast: broadcast::Sender<Arc<TrackerEvent>>,
    pub(super) next_session_id: AtomicU64,
    pub(super) unexpected_exit_tx: OnceLock<mpsc::UnboundedSender<(u64, Option<ErrorCode>)>>,
}

static RUNTIME: OnceLock<BusinessRuntime> = OnceLock::new();

pub(super) fn business_runtime() -> &'static BusinessRuntime {
    RUNTIME.get_or_init(|| {
        let initial_mode = proxy_config::try_get().map_or(RoutingMode::Rule, |c| c.routing_mode);
        BusinessRuntime {
            system_proxy_active: AtomicBool::new(false),
            system_proxy_cleanup_pending: AtomicBool::new(false),
            tun_proxy_active: AtomicBool::new(false),
            proxy_active_signal: watch::channel(false).0,
            outbound_mode: Mutex::new(initial_mode),
            mode_setting: CoalescedSetting::new(initial_mode),
            app_exit_signal: watch::channel(false).0,
            lifecycle_watcher_started: AtomicBool::new(false),
            lifecycle: OnceLock::new(),
            geodata_refresh: OnceLock::new(),
            active_session: RwLock::new(None),
            tracker_broadcast: broadcast::channel(TRACKER_EVENT_CAPACITY).0,
            next_session_id: AtomicU64::new(1),
            unexpected_exit_tx: OnceLock::new(),
        }
    })
}

pub(super) const TRACKER_EVENT_CAPACITY: usize = 64;
pub(super) const ORDINARY_RESTART_MAX_ATTEMPTS: u32 = 5;
pub(super) const ORDINARY_STABLE_UPTIME: Duration = Duration::from_secs(10);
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
    pub(super) stop_tx: watch::Sender<bool>,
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
            IpcError::RemoteError(ErrorCode::TunDeviceNameConflict) => {
                Self::DataPlaneFailed(TUN_DEVICE_NAME_CONFLICT_MESSAGE.to_string())
            }
            IpcError::RemoteError(ErrorCode::ProxyPortInUse) => {
                Self::ProxyListenerFailed(proxy_port_in_use_message(proxy_port))
            }
            IpcError::RemoteError(ErrorCode::ProxyListenerFailed) => {
                Self::ProxyListenerFailed(format!("{prefix}：系统代理入口应用失败"))
            }
            IpcError::RemoteError(ErrorCode::InitializationFailed | ErrorCode::ShutdownFailed) => {
                Self::DataPlaneFailed(format!("{prefix}：网络模块数据面失败"))
            }
            IpcError::RemoteError(ErrorCode::ReloadProxyConfigFailed) => {
                Self::DataPlaneFailed(format!("{prefix}：代理配置重载失败"))
            }
            error => Self::Failed(format!("{prefix}：{error}")),
        }
    }

    pub(super) fn from_ipc(prefix: &str, error: IpcError) -> Self {
        // 先落盘后重载，故端口冲突时读取到的 proxy.port 即本次目标端口。
        let port = if matches!(error, IpcError::RemoteError(ErrorCode::ProxyPortInUse)) {
            proxy_config::get().proxy.port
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

/// 当前 Clash 可用于系统代理的端口。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyPorts {
    pub http: u16,
}

/// Clash API 返回的代理端点。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProxyEndpoint {
    pub(crate) host: String,
    pub(crate) ports: ProxyPorts,
}

pub(super) fn is_app_exiting() -> bool {
    *business_runtime().app_exit_signal.borrow()
}

#[expect(
    clippy::expect_used,
    reason = "AppContext::new 已先调用 start_lifecycle 初始化 lifecycle"
)]
pub(super) fn lifecycle() -> &'static tokio::sync::Mutex<Lifecycle> {
    business_runtime()
        .lifecycle
        .get()
        .expect("TUN/代理生命周期尚未初始化")
}

pub(super) fn app_exit_signal() -> &'static watch::Sender<bool> {
    &business_runtime().app_exit_signal
}

pub(super) async fn await_unless_exiting<T: Send>(
    future: impl Future<Output = T> + Send,
) -> Option<T> {
    let mut exit = app_exit_signal().subscribe();
    if *exit.borrow() {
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
    let rt = business_runtime();
    rt.system_proxy_active.load(Ordering::Acquire)
        || rt.system_proxy_cleanup_pending.load(Ordering::Acquire)
        || config::proxy_status().system
}

pub(crate) fn system_proxy_active() -> bool {
    business_runtime()
        .system_proxy_active
        .load(Ordering::Acquire)
}

pub(crate) fn tun_proxy_active() -> bool {
    business_runtime().tun_proxy_active.load(Ordering::Acquire)
}

/// 读取当前权威核心路由模式。
pub(crate) fn outbound_mode() -> RoutingMode {
    *business_runtime()
        .outbound_mode
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(super) fn set_outbound_mode_cached(mode: RoutingMode) {
    *business_runtime()
        .outbound_mode
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = mode;
}

/// 读取当前权威核心路由模式字符串（`rule` / `global` / `direct`）。
pub(crate) fn outbound_mode_str() -> &'static str {
    outbound_mode().as_str()
}

pub(super) fn proxy_active_signal() -> &'static watch::Sender<bool> {
    &business_runtime().proxy_active_signal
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
    business_runtime()
        .system_proxy_active
        .store(enabled, Ordering::Release);
    if !enabled {
        set_active_http_proxy_addr(None);
    }
    sync_proxy_active_signal();
    crate::event::publish_system_proxy(enabled);
}

pub(super) fn publish_actual_tun(enabled: bool) {
    business_runtime()
        .tun_proxy_active
        .store(enabled, Ordering::Release);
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

/// 读取当前核心控制器快照并在异常时记录告警。
pub(super) fn try_controller_snapshot(context: &str) -> Option<core::ControllerSnapshot> {
    match core::get_controller_snapshot() {
        Ok(snapshot) => snapshot,
        Err(error) => {
            crate::log::warning(format_args!("{context}：{error}"));
            None
        }
    }
}

/// 按主页展示优先级生成代理地址。
pub(crate) fn proxy_address(endpoint: &ProxyEndpoint) -> String {
    let host = super::proxy_ops::proxy_url_host(&endpoint.host);
    format!("http://{host}:{}", endpoint.ports.http)
}

pub(super) fn data_plane_snapshot(
    lease: &core::ControllerSnapshot,
    modes: ProxyModes,
) -> Result<DataPlaneSnapshot, String> {
    let clash_executable = absolute_utf8_path(lease.core_executable_path())?;
    let snapshot = DataPlaneSnapshot {
        system_proxy_enabled: modes.system,
        tun_enabled: modes.tun,
        ss_proxy: SsProxySnapshot {
            endpoint: lease.listener_endpoint(),
            password: lease.listener_password().to_owned(),
            user_psks: lease.listener_user_psks(),
        },
        clash_executable,
        probe_group_name: lease.probe_group_name().map(str::to_owned),
    };
    Ok(snapshot)
}

pub(super) fn absolute_utf8_path(path: &Path) -> Result<String, String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| "可执行文件路径无法转换为 UTF-8".to_string())
}
