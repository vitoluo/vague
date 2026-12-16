use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::super::config_merge;
use super::guards::{ProcessOwner, StartOperation};
use super::snapshot::{
    MANAGED_SESSION, ManagedCoreSession, START_OPERATION, STOP_EPOCH, STOP_REQUESTS,
    publish_snapshot_event, snapshot_cell,
};
use super::types::{
    ControllerBindReceipt, CoreError, ListenerReceipt, MissingBootstrapReceipts, OutputEvent,
    RuntimeSnapshot, SupervisorStatus,
};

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
                if let Err(error) = vague_common::fs::atomic_write_file(&self.path, bytes) {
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
        Err(CoreError::ReadyTimeout("超过 30 秒绝对启动预算".into()))
    } else {
        Ok(remaining)
    }
}

pub(super) fn commit_ready_session(
    operation: &Arc<StartOperation>,
    session: ManagedCoreSession,
    snapshot: Arc<RuntimeSnapshot>,
    output_failed: &tokio::sync::watch::Receiver<bool>,
) -> Result<(), CoreError> {
    let active = START_OPERATION.lock().map_err(|_| CoreError::Lock)?;
    let mut current_session = MANAGED_SESSION.lock().map_err(|_| CoreError::Lock)?;
    let mut published = snapshot_cell().write().map_err(|_| CoreError::Lock)?;
    let output_failed_guard = output_failed.borrow();
    if *output_failed_guard {
        return Err(CoreError::Stream("读取核心启动输出失败".into()));
    }
    let operation_is_current = active.as_ref().is_some_and(|current| {
        Arc::ptr_eq(current, operation)
            && current.id == snapshot.operation_id
            && current.stop_epoch == STOP_EPOCH.load(Ordering::SeqCst)
    });
    let receipt_is_current = snapshot.receipt.as_ref().is_some_and(|receipt| {
        receipt.core_generation == snapshot.core_generation
            && receipt.inbound_generation == snapshot.inbound_generation
            && receipt.listener_name == snapshot.listener.name()
            && receipt.endpoint == snapshot.listener.endpoint()
    });
    if !operation_is_current
        || operation.is_cancelled()
        || STOP_REQUESTS.load(Ordering::Acquire) != 0
        || !session.identity.is_alive()
        || !receipt_is_current
        || !snapshot.is_ready()
        || current_session.is_some()
    {
        return Err(CoreError::StaleSnapshot);
    }
    *current_session = Some(session);
    *published = Some(snapshot.clone());
    publish_snapshot_event(Some(snapshot));
    drop(output_failed_guard);
    Ok(())
}

async fn watch_output_failure(
    output_failed: &mut tokio::sync::watch::Receiver<bool>,
    open: &mut bool,
) -> Result<(), CoreError> {
    match output_failed.changed().await {
        Ok(()) if *output_failed.borrow() => Err(CoreError::Stream("读取核心启动输出失败".into())),
        Ok(()) => Ok(()),
        Err(_) => {
            *open = false;
            Ok(())
        }
    }
}

fn check_receipt_preconditions(
    operation: &StartOperation,
    output_failed: &tokio::sync::watch::Receiver<bool>,
    process: &ProcessOwner,
) -> Result<(), CoreError> {
    if operation.is_cancelled() || STOP_REQUESTS.load(Ordering::Acquire) != 0 {
        return Err(CoreError::Cancelled);
    }
    if *output_failed.borrow() {
        return Err(CoreError::Stream("读取核心启动输出失败".into()));
    }
    if *process.finished.borrow() {
        return Err(process.completed_status_error());
    }
    Ok(())
}

async fn wait_closed_output_status(
    cancel: &mut tokio::sync::watch::Receiver<bool>,
    output_failed: &mut tokio::sync::watch::Receiver<bool>,
    output_failed_open: &mut bool,
    operation: &StartOperation,
    process: &ProcessOwner,
    deadline: tokio::time::Instant,
) -> Result<SupervisorStatus, CoreError> {
    let status = loop {
        tokio::select! {
            biased;
            changed = cancel.changed() => { let _ = changed; return Err(CoreError::Cancelled); }
            changed = watch_output_failure(output_failed, output_failed_open), if *output_failed_open => changed?,
            status = process.check_status_until(deadline) => break status,
        }
    };
    if operation.is_cancelled() || STOP_REQUESTS.load(Ordering::Acquire) != 0 {
        return Err(CoreError::Cancelled);
    }
    if *output_failed.borrow() {
        return Err(CoreError::Stream("读取核心启动输出失败".into()));
    }
    if tokio::time::Instant::now() >= deadline {
        return Err(CoreError::ReadyTimeout("等待受控监听凭据超时".into()));
    }
    Ok(status)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn wait_for_bootstrap_receipts(
    receiver: &mut tokio::sync::mpsc::Receiver<OutputEvent>,
    output_failed: &mut tokio::sync::watch::Receiver<bool>,
    candidate: &config_merge::RuntimeCandidate,
    core_generation: u64,
    inbound_generation: u64,
    deadline: tokio::time::Instant,
    operation: &StartOperation,
    process: &ProcessOwner,
) -> Result<(Arc<ListenerReceipt>, Arc<ControllerBindReceipt>), CoreError> {
    let mut cancel = operation.cancel.subscribe();
    let mut finished = process.finished.clone();
    let mut listener_receipt: Option<Arc<ListenerReceipt>> = None;
    let mut controller_receipt: Option<Arc<ControllerBindReceipt>> = None;
    let mut output_failed_open = true;
    loop {
        check_receipt_preconditions(operation, output_failed, process)?;
        if let (Some(l), Some(c)) = (listener_receipt.as_ref(), controller_receipt.as_ref()) {
            return Ok((l.clone(), c.clone()));
        }
        tokio::select! {
            biased;
            changed = cancel.changed() => { let _ = changed; return Err(CoreError::Cancelled); }
            res = watch_output_failure(output_failed, &mut output_failed_open), if output_failed_open => res?,
            changed = finished.changed() => {
                let _ = changed;
                check_receipt_preconditions(operation, output_failed, process)?;
                return Err(process.completed_status_error());
            }
            _ = tokio::time::sleep_until(deadline) => return Err(CoreError::ReadyTimeout("等待受控监听凭据超时".into())),
            event = receiver.recv() => match event {
                Some(OutputEvent::Listener(r)) if r.core_generation == core_generation && r.inbound_generation == inbound_generation && r.listener_name == candidate.listener().name() && r.endpoint == candidate.listener().endpoint() => listener_receipt = Some(Arc::new(r)),
                Some(OutputEvent::Controller(r)) if r.core_generation == core_generation && r.endpoint == candidate.controller().address() => controller_receipt = Some(Arc::new(r)),
                Some(OutputEvent::Listener(_)) | Some(OutputEvent::Controller(_)) => {}
                None => {
                    let status = wait_closed_output_status(&mut cancel, output_failed, &mut output_failed_open, operation, process, deadline).await?;
                    let missing = match (listener_receipt.is_none(), controller_receipt.is_none()) {
                        (true, true) => MissingBootstrapReceipts::Both,
                        (true, false) => MissingBootstrapReceipts::Listener,
                        (false, true) => MissingBootstrapReceipts::Controller,
                        (false, false) => return Err(process.completed_status_error()),
                    };
                    return Err(bootstrap_status_error(status, missing));
                }
            }
        }
    }
}

pub(super) fn startup_phase_error(
    operation: &StartOperation,
    process: &ProcessOwner,
    output_failed: &tokio::sync::watch::Receiver<bool>,
) -> Option<CoreError> {
    if operation.is_cancelled() || STOP_REQUESTS.load(Ordering::Acquire) != 0 {
        Some(CoreError::Cancelled)
    } else if *output_failed.borrow() {
        Some(CoreError::Stream("读取核心启动输出失败".into()))
    } else if *process.finished.borrow() {
        Some(process.completed_status_error())
    } else {
        None
    }
}

pub(super) async fn await_startup_step<T, F>(
    operation: &StartOperation,
    process: &ProcessOwner,
    output_failed: &mut tokio::sync::watch::Receiver<bool>,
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
    let mut output_failed_open = true;
    loop {
        if let Some(error) = startup_phase_error(operation, process, output_failed) {
            return Err(error);
        }
        tokio::select! {
            biased;
            changed = cancel.changed() => { let _ = changed; return Err(CoreError::Cancelled); }
            res = watch_output_failure(output_failed, &mut output_failed_open), if output_failed_open => res?,
            changed = finished.changed() => {
                let _ = changed;
                return Err(startup_phase_error(operation, process, output_failed).unwrap_or_else(|| process.completed_status_error()));
            }
            _ = tokio::time::sleep_until(deadline) => return Err(CoreError::ReadyTimeout(timeout_message.into())),
            result = &mut future => {
                if let Some(error) = startup_phase_error(operation, process, output_failed) {
                    return Err(error);
                }
                return result;
            }
        }
    }
}

pub(super) fn bootstrap_status_error(
    status: SupervisorStatus,
    missing: MissingBootstrapReceipts,
) -> CoreError {
    match status {
        SupervisorStatus::Alive => match missing {
            MissingBootstrapReceipts::Listener => CoreError::OutputClosedMissingListener,
            MissingBootstrapReceipts::Controller => CoreError::OutputClosedMissingController,
            MissingBootstrapReceipts::Both => CoreError::OutputClosedMissingBoth,
        },
        SupervisorStatus::Exited(code) => CoreError::ProcessExited(code),
        SupervisorStatus::CheckError => CoreError::ProcessStatus,
    }
}
