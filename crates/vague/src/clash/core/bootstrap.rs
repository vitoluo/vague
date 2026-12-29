use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::super::config_merge;
use super::guards::{ProcessOwner, StartOperation};
use super::snapshot::{
    ManagedCoreSession, STOP_EPOCH, STOP_REQUESTS, SUPERVISOR_STATE,
    publish_snapshot_event, snapshot_cell,
};
use super::types::{CoreError, RuntimeSnapshot};

pub(super) struct RuleYamlCommit {
    path: PathBuf,
    previous: Option<Vec<u8>>,
    committed: bool,
}

impl RuleYamlCommit {
    pub(super) fn write(candidate: &config_merge::RuntimeCandidate) -> Result<Self, CoreError> {
        let path = candidate.rule_yaml_path().to_path_buf();
        let previous = match std::fs::read(&path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(CoreError::Io("备份规则文件失败".into(), error)),
        };
        super::super::rule_extract::write_rule_yaml(&path, candidate.rule_yaml())?;
        Ok(Self {
            path,
            previous,
            committed: false,
        })
    }

    pub(super) fn commit(&mut self) {
        self.committed = true;
    }

    fn rollback(&mut self) {
        if self.committed {
            return;
        }
        self.committed = true;
        match &self.previous {
            Some(bytes) => {
                if let Err(error) = vague_common::fs::atomic_write_file(&self.path, bytes, None) {
                    crate::log::error(format_args!(
                        "回滚恢复规则文件失败 {}: {error}",
                        self.path.display()
                    ));
                }
            }
            None => {
                if let Err(error) = std::fs::remove_file(&self.path)
                    && error.kind() != std::io::ErrorKind::NotFound
                {
                    crate::log::error(format_args!(
                        "回滚删除规则文件失败 {}: {error}",
                        self.path.display()
                    ));
                }
            }
        }
    }
}

impl Drop for RuleYamlCommit {
    fn drop(&mut self) {
        self.rollback();
    }
}

pub(super) fn remaining_budget(deadline: tokio::time::Instant) -> Result<Duration, CoreError> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        Err(CoreError::ReadyTimeout(format!(
            "超过 {} 秒绝对启动预算",
            super::types::CORE_READY_TIMEOUT.as_secs()
        )))
    } else {
        Ok(remaining)
    }
}

pub(super) fn commit_ready_session(
    operation: &Arc<StartOperation>,
    session: ManagedCoreSession,
    snapshot: Arc<RuntimeSnapshot>,
) -> Result<(), CoreError> {
    let mut supervisor = SUPERVISOR_STATE.lock().map_err(|_| CoreError::Lock)?;
    let mut published = snapshot_cell().write().map_err(|_| CoreError::Lock)?;
    let operation_is_current = supervisor.start_operation.as_ref().is_some_and(|current| {
        Arc::ptr_eq(current, operation)
            && current.stop_epoch == STOP_EPOCH.load(Ordering::SeqCst)
    });
    if !operation_is_current
        || operation.is_cancelled()
        || STOP_REQUESTS.load(Ordering::Acquire) != 0
        || !snapshot.is_ready()
        || supervisor.session.is_some()
    {
        return Err(CoreError::StaleSnapshot);
    }
    supervisor.session = Some(session);
    *published = Some(snapshot.clone());
    publish_snapshot_event(Some(snapshot));
    Ok(())
}

pub(super) fn startup_phase_error(
    operation: &StartOperation,
    process: &ProcessOwner,
) -> Option<CoreError> {
    if operation.is_cancelled() || STOP_REQUESTS.load(Ordering::Acquire) != 0 {
        Some(CoreError::Cancelled)
    } else if *process.finished.borrow() {
        Some(process.completed_status_error())
    } else {
        None
    }
}

pub(super) async fn await_startup_step<T, F>(
    operation: &StartOperation,
    process: &ProcessOwner,
    deadline: tokio::time::Instant,
    timeout_message: &'static str,
    future: F,
) -> Result<T, CoreError>
where
    F: Future<Output = Result<T, CoreError>>,
{
    let mut future = Box::pin(future);
    let mut cancel = operation.cancel.subscribe();
    let mut finished = process.finished.clone();
    if let Some(error) = startup_phase_error(operation, process) {
        return Err(error);
    }
    tokio::select! {
        biased;
        changed = cancel.changed() => { let _ = changed; Err(CoreError::Cancelled) }
        changed = finished.changed() => {
            let _ = changed;
            Err(startup_phase_error(operation, process).unwrap_or_else(|| process.completed_status_error()))
        }
        _ = tokio::time::sleep_until(deadline) => Err(CoreError::ReadyTimeout(timeout_message.into())),
        result = &mut future => {
            if let Some(error) = startup_phase_error(operation, process) {
                return Err(error);
            }
            result
        }
    }
}
