use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use super::super::config_merge;
use super::guards::{ProcessOwner, StartOperation};
use super::types::{ControllerSnapshot, CoreAvailability, CoreError, CoreIdentity, RuntimeSnapshot};

pub(super) struct ManagedCoreSession {
    pub(super) process: Arc<ProcessOwner>,
    pub(super) identity: Arc<CoreIdentity>,
}

/// 统一的核心监督器状态（单锁保护，严禁跨 `.await` 持锁）。
pub(super) struct CoreSupervisorState {
    pub(super) session: Option<ManagedCoreSession>,
    pub(super) start_operation: Option<Arc<StartOperation>>,
}

impl CoreSupervisorState {
    const fn new() -> Self {
        Self {
            session: None,
            start_operation: None,
        }
    }
}

// 全局核心监督器状态，应用进程中最多运行一个核心实例与一次启动操作。
pub(super) static SUPERVISOR_STATE: Mutex<CoreSupervisorState> =
    Mutex::new(CoreSupervisorState::new());
pub(super) static CORE_GENERATION: AtomicU64 = AtomicU64::new(0);
pub(super) static STOP_REQUESTS: AtomicUsize = AtomicUsize::new(0);
pub(super) static STOP_EPOCH: AtomicU64 = AtomicU64::new(0);
static PUBLISHED_SNAPSHOT: OnceLock<RwLock<Option<Arc<RuntimeSnapshot>>>> = OnceLock::new();
static SNAPSHOT_EVENTS: OnceLock<tokio::sync::broadcast::Sender<Option<Arc<RuntimeSnapshot>>>> =
    OnceLock::new();
static LIFECYCLE_LOCK: OnceLock<Arc<tokio::sync::Mutex<()>>> = OnceLock::new();
static LIFECYCLE_WAKE: OnceLock<tokio::sync::Notify> = OnceLock::new();
static STOP_REQUEST_WAKE: OnceLock<tokio::sync::Notify> = OnceLock::new();

pub(super) fn snapshot_cell() -> &'static RwLock<Option<Arc<RuntimeSnapshot>>> {
    PUBLISHED_SNAPSHOT.get_or_init(|| RwLock::new(None))
}

fn snapshot_events() -> &'static tokio::sync::broadcast::Sender<Option<Arc<RuntimeSnapshot>>> {
    SNAPSHOT_EVENTS.get_or_init(|| tokio::sync::broadcast::channel(32).0)
}

pub(super) fn publish_snapshot_event(snapshot: Option<Arc<RuntimeSnapshot>>) {
    let _ = snapshot_events().send(snapshot);
}

pub(super) fn published_snapshot() -> Result<Option<Arc<RuntimeSnapshot>>, CoreError> {
    Ok(snapshot_cell().read().map_err(|_| CoreError::Lock)?.clone())
}

pub(crate) fn is_revision_current(revision: crate::event::CoreRevision) -> bool {
    match published_snapshot() {
        Ok(Some(snapshot)) => {
            snapshot.is_ready() && (snapshot.core_generation, snapshot.config_version) == revision
        }
        Ok(None) => false,
        Err(error) => {
            crate::log::warning(format_args!("读取核心快照版本失败：{error}"));
            false
        }
    }
}

pub(super) fn lifecycle_lock() -> Arc<tokio::sync::Mutex<()>> {
    LIFECYCLE_LOCK
        .get_or_init(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

pub(super) fn lifecycle_wake() -> &'static tokio::sync::Notify {
    LIFECYCLE_WAKE.get_or_init(tokio::sync::Notify::new)
}

pub(super) fn stop_request_wake() -> &'static tokio::sync::Notify {
    STOP_REQUEST_WAKE.get_or_init(tokio::sync::Notify::new)
}

pub(super) fn is_superseded(stop_epoch: u64) -> bool {
    STOP_REQUESTS.load(Ordering::Acquire) != 0 || STOP_EPOCH.load(Ordering::SeqCst) != stop_epoch
}

pub(super) async fn lock_lifecycle_unless_stopping(
    stop_epoch: u64,
) -> Result<tokio::sync::OwnedMutexGuard<()>, CoreError> {
    loop {
        let notified = stop_request_wake().notified();
        tokio::pin!(notified);
        if is_superseded(stop_epoch) {
            return Err(CoreError::Cancelled);
        }
        tokio::select! {
            guard = lifecycle_lock().lock_owned() => {
                if is_superseded(stop_epoch) {
                    drop(guard);
                    return Err(CoreError::Cancelled);
                }
                return Ok(guard);
            }
            _ = &mut notified => {
                if is_superseded(stop_epoch) {
                    return Err(CoreError::Cancelled);
                }
            }
        }
    }
}

pub(crate) fn publish_runtime_snapshot(
    snapshot: Option<Arc<RuntimeSnapshot>>,
) -> Result<(), CoreError> {
    *snapshot_cell().write().map_err(|_| CoreError::Lock)? = snapshot.clone();
    publish_snapshot_event(snapshot);
    Ok(())
}

/// 订阅不合并的核心快照生命周期事件；接收端遇到 Lagged 时应先发布不可用事件。
pub(crate) fn subscribe_runtime_snapshot_events()
-> tokio::sync::broadcast::Receiver<Option<Arc<RuntimeSnapshot>>> {
    snapshot_events().subscribe()
}

pub(super) fn matches_lease_revision(
    snapshot: &RuntimeSnapshot,
    lease: &ControllerSnapshot,
    expected: CoreAvailability,
) -> bool {
    snapshot.availability == expected
        && snapshot.identity.is_alive()
        && Arc::ptr_eq(&snapshot.identity, lease.core_identity())
        && snapshot.core_generation == lease.core_generation()
        && snapshot.config_version == lease.config_version()
}

/// 进入同代配置应用状态，阻止readiness租约继续生效。
pub(crate) fn mark_snapshot_applying(lease: &ControllerSnapshot) -> Result<(), CoreError> {
    let mut published = snapshot_cell().write().map_err(|_| CoreError::Lock)?;
    let Some(current) = published.as_ref() else {
        return Err(CoreError::StaleSnapshot);
    };
    if !Arc::ptr_eq(current, &lease.0) || !current.is_ready() {
        return Err(CoreError::StaleSnapshot);
    }
    let mut applying = current.as_ref().clone();
    applying.availability = CoreAvailability::Applying;
    let applying = Arc::new(applying);
    *published = Some(applying.clone());
    publish_snapshot_event(Some(applying));
    Ok(())
}

/// 同一核心的普通安全PATCH核验后仅递增配置版本，并返回更新后的就绪快照租约。
pub(crate) fn advance_config_version(
    lease: &ControllerSnapshot,
    candidate: Arc<config_merge::RuntimeCandidate>,
) -> Result<ControllerSnapshot, CoreError> {
    let mut published = snapshot_cell().write().map_err(|_| CoreError::Lock)?;
    let Some(current) = published.as_ref() else {
        return Err(CoreError::StaleSnapshot);
    };
    if !matches_lease_revision(current, lease, CoreAvailability::Applying) {
        return Err(CoreError::StaleSnapshot);
    }
    let config_version = current
        .config_version
        .checked_add(1)
        .ok_or(CoreError::Serialize)?;
    let mut updated = current.as_ref().clone();
    updated.config_version = config_version;
    updated.availability = CoreAvailability::Ready;
    updated.listener = candidate.listener().clone();
    updated.candidate = candidate;
    let core_generation = updated.core_generation;
    let updated = Arc::new(updated);
    *published = Some(updated.clone());
    publish_snapshot_event(Some(updated.clone()));
    crate::event::publish_core_state(true, core_generation, config_version);
    Ok(ControllerSnapshot(updated))
}

/// 读取当前核心会话代次。
pub fn generation() -> u64 {
    CORE_GENERATION.load(Ordering::SeqCst)
}

pub(super) fn advance_generation() -> u64 {
    CORE_GENERATION
        .fetch_add(1, Ordering::SeqCst)
        .wrapping_add(1)
}

// 读取当前核心控制端点。
pub fn get_controller_snapshot() -> Result<Option<ControllerSnapshot>, CoreError> {
    Ok(published_snapshot()?
        .filter(|snapshot| snapshot.is_ready())
        .map(ControllerSnapshot))
}

/// 读取当前核心候选中的专属 probe 策略组名；未就绪或未注入时返回 `None`。
pub(crate) fn current_probe_group_name() -> Option<String> {
    match published_snapshot() {
        Ok(Some(snapshot)) => snapshot
            .is_ready()
            .then(|| snapshot.candidate.probe_group_name().map(str::to_owned))
            .flatten(),
        Ok(None) => None,
        Err(error) => {
            crate::log::warning(format_args!("读取专属 probe 策略组失败：{error}"));
            None
        }
    }
}

pub(super) fn withdraw_identity_snapshot(identity: &Arc<CoreIdentity>) {
    let mut snapshot = snapshot_cell()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if snapshot
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(&current.identity, identity))
    {
        *snapshot = None;
        publish_snapshot_event(None);
    }
}

pub(super) fn managed_process_for(
    identity: &Arc<CoreIdentity>,
) -> Result<Option<Arc<ProcessOwner>>, CoreError> {
    Ok(SUPERVISOR_STATE
        .lock()
        .map_err(|_| CoreError::Lock)?
        .session
        .as_ref()
        .filter(|session| Arc::ptr_eq(&session.identity, identity))
        .map(|session| session.process.clone()))
}

pub(super) fn clear_managed_session_for(identity: &Arc<CoreIdentity>) {
    let mut state = SUPERVISOR_STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if state
        .session
        .as_ref()
        .is_some_and(|session| Arc::ptr_eq(&session.identity, identity))
    {
        state.session.take();
    }
}
