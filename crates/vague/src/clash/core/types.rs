use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::super::api::ControllerClient;
use super::super::config_merge;
use super::snapshot::published_snapshot;

pub(super) const CORE_READY_TIMEOUT: Duration = Duration::from_secs(30);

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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoreAvailability {
    Ready,
    Applying,
}

/// 绑定真实核心进程身份；同代配置快照共享同一个实例。
pub(crate) struct CoreIdentity {
    pub(crate) core_generation: u64,
    #[allow(dead_code, reason = "保留子进程 PID 身份字段供排障与快照构造")]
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

/// 单次发布的完整、不可变核心运行视图。
#[derive(Clone)]
pub(crate) struct RuntimeSnapshot {
    pub(crate) identity: Arc<CoreIdentity>,
    pub(crate) core_executable: Arc<Path>,
    pub(crate) core_generation: u64,
    pub(crate) config_version: u64,
    pub(crate) availability: CoreAvailability,
    pub(crate) listener: Arc<config_merge::ControlledListener>,
    pub(crate) controller: Arc<ControllerClient>,
    pub(crate) candidate: Arc<config_merge::RuntimeCandidate>,
}

impl RuntimeSnapshot {
    // 依赖 commit_ready_session 建立的构造不变式，此处仅检查运行态可用性与进程存活。
    pub(super) fn is_ready(&self) -> bool {
        self.availability == CoreAvailability::Ready && self.identity.is_alive()
    }
}

/// 对完整核心快照的不可变业务租约。
#[derive(Clone)]
pub struct ControllerSnapshot(pub(super) Arc<RuntimeSnapshot>);

impl ControllerSnapshot {
    pub fn core_generation(&self) -> u64 {
        self.0.core_generation
    }

    pub fn config_version(&self) -> u64 {
        self.0.config_version
    }

    pub(crate) fn core_executable_path(&self) -> &Path {
        &self.0.core_executable
    }

    pub(crate) fn controller_client(&self) -> &Arc<ControllerClient> {
        &self.0.controller
    }

    pub(crate) fn listener_endpoint(&self) -> std::net::SocketAddr {
        self.0.listener.endpoint()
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

    pub(crate) fn providers(
        &self,
    ) -> &std::collections::HashMap<String, vague_rule::parser::ParsedRuleProvider> {
        self.0.candidate.providers()
    }

    pub(crate) fn is_current(&self) -> bool {
        if !self.0.is_ready() {
            return false;
        }
        match published_snapshot() {
            Ok(Some(current)) => Arc::ptr_eq(&current, &self.0),
            Ok(None) => false,
            Err(error) => {
                crate::log::warning(format_args!("校验核心快照有效性失败：{error}"));
                false
            }
        }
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
