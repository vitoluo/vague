use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::super::api::ControllerClient;
use super::super::config_merge;
use super::snapshot::published_snapshot;

pub(super) const CORE_READY_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const PROCESS_STATUS_CHECK_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const RECEIPT_LINE_LIMIT: usize = 4096;

// Clash 核心管理错误，携带必要上下文以便定位启动或配置生成失败。
pub enum CoreError {
    Io(String, std::io::Error),
    Parse(String),
    Serialize,
    CoreMissing,
    Spawn(std::io::Error),
    ProcessGuard(String),
    Stream(String),
    ReadyTimeout(String),
    Cleanup(String),
    StaleSnapshot,
    Cancelled,
    ProcessExited(Option<i32>),
    ProcessStatus,
    OutputClosedMissingListener,
    OutputClosedMissingController,
    OutputClosedMissingBoth,
    Controller(String),
    Lock,
}

impl std::fmt::Display for CoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(context, error) => write!(formatter, "{context}：{error}"),
            Self::Parse(context) => write!(formatter, "{context}"),
            Self::Serialize => write!(formatter, "序列化合并配置失败"),
            Self::CoreMissing => write!(formatter, "未找到 clash 核心可执行文件"),
            Self::Spawn(error) => write!(formatter, "启动核心失败：{error}"),
            Self::ProcessGuard(error) => write!(formatter, "监管核心进程失败：{error}"),
            Self::Stream(error) => write!(formatter, "启动核心数据流失败：{error}"),
            Self::ReadyTimeout(error) => write!(formatter, "等待 clash 核心就绪超时：{error}"),
            Self::Cleanup(error) => write!(formatter, "清理核心运行资源失败：{error}"),
            Self::StaleSnapshot => write!(formatter, "核心运行快照已变化"),
            Self::Cancelled => write!(formatter, "核心启动已取消"),
            Self::ProcessExited(Some(code)) => write!(formatter, "核心在就绪前退出，退出码：{code}"),
            Self::ProcessExited(None) => write!(formatter, "核心在就绪前退出，退出码不可用"),
            Self::ProcessStatus => write!(formatter, "无法确认核心进程状态"),
            Self::OutputClosedMissingListener => {
                write!(formatter, "核心启动输出已关闭，缺少受控 SS 监听凭据")
            }
            Self::OutputClosedMissingController => {
                write!(formatter, "核心启动输出已关闭，缺少受控控制 API 凭据")
            }
            Self::OutputClosedMissingBoth => {
                write!(formatter, "核心启动输出已关闭，缺少受控 SS 与控制 API 凭据")
            }
            Self::Controller(error) => write!(formatter, "核心控制 API 核验失败：{error}"),
            Self::Lock => write!(formatter, "会话锁被污染"),
        }
    }
}

impl std::fmt::Debug for CoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("CoreError")
            .field(&self.to_string())
            .finish()
    }
}

impl std::error::Error for CoreError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SupervisorStatus {
    Alive,
    Exited(Option<i32>),
    CheckError,
}

#[derive(Clone, Copy)]
pub(super) enum MissingBootstrapReceipts {
    Listener,
    Controller,
    Both,
}

pub(super) enum OutputEvent {
    Listener(ListenerReceipt),
    Controller(ControllerBindReceipt),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoreAvailability {
    Ready,
    Applying,
}

/// 绑定真实核心进程身份；同代配置快照共享同一个实例。
pub(crate) struct CoreIdentity {
    pub(crate) core_generation: u64,
    pub(crate) pid: u32,
    pub(crate) alive: Arc<AtomicBool>,
}

impl CoreIdentity {
    pub(crate) fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub(super) fn mark_dead(&self) {
        self.alive.store(false, Ordering::Release);
    }
}

/// 只由受控监听器就绪观察器构造的本地监听凭据。
pub(crate) struct ListenerReceipt {
    pub(crate) core_generation: u64,
    pub(crate) inbound_generation: u64,
    pub(crate) listener_name: String,
    pub(crate) endpoint: std::net::SocketAddr,
}

/// 由同一子进程输出确认的受控 REST API 监听凭据。
pub(crate) struct ControllerBindReceipt {
    pub(crate) core_generation: u64,
    pub(crate) endpoint: std::net::SocketAddr,
}

/// 单次发布的完整、不可变核心运行视图。
#[derive(Clone)]
pub(crate) struct RuntimeSnapshot {
    pub(crate) operation_id: u64,
    pub(crate) identity: Arc<CoreIdentity>,
    pub(crate) core_executable: Arc<PathBuf>,
    pub(crate) core_generation: u64,
    pub(crate) inbound_generation: u64,
    pub(crate) protocol_version: Arc<str>,
    pub(crate) credential_version: u64,
    pub(crate) config_version: u64,
    pub(crate) availability: CoreAvailability,
    pub(crate) listener: Arc<config_merge::ControlledListener>,
    pub(crate) controller: Arc<ControllerClient>,
    pub(crate) candidate: Arc<config_merge::RuntimeCandidate>,
    pub(crate) receipt: Option<Arc<ListenerReceipt>>,
    pub(crate) controller_receipt: Option<Arc<ControllerBindReceipt>>,
}

impl RuntimeSnapshot {
    pub(super) fn is_ready(&self) -> bool {
        self.operation_id != 0
            && self.availability == CoreAvailability::Ready
            && self.identity.core_generation == self.core_generation
            && self.identity.pid != 0
            && self.identity.is_alive()
            && self.inbound_generation != 0
            && self.credential_version != 0
            && self.config_version != 0
            && !self.protocol_version.trim().is_empty()
            && self.controller.endpoint().ip().is_loopback()
            && self.controller.endpoint().port() != 0
            && self.controller.endpoint().port() != self.listener.endpoint().port()
            && !self.listener.users().is_empty()
            && self
                .listener
                .users()
                .iter()
                .all(|user| user.password().expose() != self.controller.secret_for_ui())
            && self.controller.secret_for_ui() != self.listener.password().expose()
            && self.receipt.as_ref().is_some_and(|receipt| {
                receipt.core_generation == self.core_generation
                    && receipt.inbound_generation == self.inbound_generation
                    && receipt.listener_name == self.listener.name()
                    && receipt.endpoint == self.listener.endpoint()
            })
            && self.controller_receipt.as_ref().is_some_and(|receipt| {
                receipt.core_generation == self.core_generation
                    && receipt.endpoint == self.controller.endpoint()
            })
    }
}

/// 对完整核心快照的不可变业务租约。
#[derive(Clone)]
pub struct ControllerSnapshot(pub(super) Arc<RuntimeSnapshot>);

impl ControllerSnapshot {
    pub fn core_generation(&self) -> u64 {
        self.0.core_generation
    }

    pub fn inbound_generation(&self) -> u64 {
        self.0.inbound_generation
    }

    pub fn config_version(&self) -> u64 {
        self.0.config_version
    }

    pub(crate) fn core_executable_path(&self) -> &Path {
        self.0.core_executable.as_path()
    }

    pub(crate) fn credential_version(&self) -> u64 {
        self.0.credential_version
    }

    pub(crate) fn controller_client(&self) -> &Arc<ControllerClient> {
        &self.0.controller
    }

    pub(crate) fn controller_secret_for_ui(&self) -> &str {
        self.0.controller.secret_for_ui()
    }

    pub(crate) fn listener_endpoint(&self) -> std::net::SocketAddr {
        self.0.listener.endpoint()
    }

    pub(crate) fn listener_name(&self) -> &str {
        self.0.listener.name()
    }

    pub(crate) fn listener_password(&self) -> &str {
        self.0.listener.password().expose()
    }

    pub(crate) fn listener_user_psks(&self) -> std::collections::BTreeMap<String, String> {
        self.0.listener.user_psks()
    }

    pub(crate) fn core_identity(&self) -> &Arc<CoreIdentity> {
        &self.0.identity
    }

    pub(crate) fn candidate(&self) -> &Arc<config_merge::RuntimeCandidate> {
        &self.0.candidate
    }

    pub(crate) fn config_yaml(&self) -> &str {
        self.0.candidate.yaml()
    }

    pub(crate) fn probe_group_name(&self) -> Option<&str> {
        self.0.candidate.probe_group_name()
    }

    pub(crate) fn is_current(&self) -> bool {
        self.0.is_ready()
            && published_snapshot()
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &self.0))
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct CorePorts {
    pub(super) controller: u16,
    pub(super) inbound: u16,
}

pub(super) struct PortReservation {
    pub(super) port: u16,
    pub(super) _tcp: std::net::TcpListener,
    pub(super) _udp: Option<std::net::UdpSocket>,
}
