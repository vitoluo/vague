use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::app::config;

use super::discovery::{allocate_core_ports, prepare_runtime_candidate};
use super::guards::{StartOperation, StartOperationGuard, StopRequestGuard, revoke_process_owner};
use super::snapshot::{
    MANAGED_SESSION, OPERATION_ID, START_OPERATION, STOP_EPOCH, STOP_REQUESTS, generation,
    lifecycle_sequence, lifecycle_wake, lock_operation, lock_operation_unless_stopping,
    publish_runtime_snapshot,
};
use super::spawn::run_candidate;
use super::types::CoreError;
use super::update::on_config_changed_supervised;

// 重启核心。
pub fn restart_core(root: &Path) -> Result<(), CoreError> {
    crate::runtime::block(start_core_supervised(root.to_path_buf()))
}

// 配置变更统一入口：保留当前受控监听凭据并应用完整内存候选。
pub fn on_config_changed(root: &Path) -> Result<(), CoreError> {
    let stop_epoch = STOP_EPOCH.load(Ordering::SeqCst);
    crate::runtime::block(on_config_changed_supervised(
        root.to_path_buf(),
        stop_epoch,
        config::get,
    ))
}

// 立即撤销 ready，再取消候选并等待监督器清理。
pub fn stop_core() -> Result<(), CoreError> {
    crate::runtime::block(stop_core_supervised())
}

pub(crate) async fn start_core_supervised(root: PathBuf) -> Result<(), CoreError> {
    let stop_epoch = STOP_EPOCH.load(Ordering::SeqCst);
    let (_sequence, _operation) = acquire_lifecycle_operation(stop_epoch).await?;
    start_core_with_config_locked(root, config::get(), stop_epoch).await
}

pub(super) async fn start_core_with_config_locked(
    root: PathBuf,
    cfg: config::AppConfig,
    stop_epoch: u64,
) -> Result<(), CoreError> {
    ensure_stop_epoch(stop_epoch)?;
    reap_abandoned_start_operation().await?;
    ensure_stop_epoch(stop_epoch)?;
    let id = OPERATION_ID.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
    let operation = StartOperation::new(id, stop_epoch);
    {
        let mut current = START_OPERATION.lock().map_err(|_| CoreError::Lock)?;
        *current = Some(operation.clone());
    }
    if STOP_REQUESTS.load(Ordering::Acquire) != 0 {
        operation.cancel();
    }
    let mut operation_guard = StartOperationGuard::new(operation.clone());

    let deadline = tokio::time::Instant::now() + super::types::CORE_READY_TIMEOUT;
    let result = run_start_operation(&root, &operation, deadline, &cfg).await;
    if result.is_err() {
        let _ = publish_runtime_snapshot(None);
        crate::event::publish_core_state(false, generation(), 0);
    }
    clear_start_operation(&operation);
    operation.done.send_replace(true);
    operation_guard.finish();
    lifecycle_wake().notify_one();
    result
}

pub(super) fn ensure_stop_epoch(stop_epoch: u64) -> Result<(), CoreError> {
    if STOP_REQUESTS.load(Ordering::Acquire) != 0 || STOP_EPOCH.load(Ordering::SeqCst) != stop_epoch
    {
        Err(CoreError::Cancelled)
    } else {
        Ok(())
    }
}

pub(super) async fn reap_abandoned_start_operation() -> Result<(), CoreError> {
    let abandoned = START_OPERATION
        .lock()
        .map_err(|_| CoreError::Lock)?
        .as_ref()
        .filter(|operation| *operation.done.borrow())
        .cloned();
    let Some(operation) = abandoned else {
        return Ok(());
    };
    stop_start_operation_owner(&operation).await?;
    clear_start_operation(&operation);
    Ok(())
}

async fn stop_start_operation_owner(operation: &Arc<StartOperation>) -> Result<(), CoreError> {
    let mut processes = Vec::new();
    if let Some(process) = operation.previous_process.as_ref() {
        processes.push(process.clone());
    }
    let process = operation
        .process_owner
        .lock()
        .map_err(|_| CoreError::Lock)?
        .clone();
    if let Some(process) = process
        && processes
            .iter()
            .all(|existing| !Arc::ptr_eq(existing, &process))
    {
        processes.push(process);
    }
    for process in &processes {
        revoke_process_owner(process);
    }
    let mut errors = Vec::new();
    for process in processes {
        if let Err(error) = process.stop_and_join().await {
            errors.push(error.to_string());
        }
        if let Ok(mut current) = MANAGED_SESSION.lock()
            && current
                .as_ref()
                .is_some_and(|session| Arc::ptr_eq(&session.identity, &process.identity))
        {
            current.take();
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(CoreError::Cleanup(errors.join("；")))
    }
}

pub(super) fn clear_start_operation(operation: &Arc<StartOperation>) {
    if let Ok(mut current) = START_OPERATION.lock()
        && current
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, operation))
    {
        *current = None;
    }
}

async fn acquire_lifecycle_sequence() -> tokio::sync::OwnedMutexGuard<()> {
    loop {
        let sequence = lifecycle_sequence().lock_owned().await;
        if STOP_REQUESTS.load(Ordering::Acquire) == 0 {
            return sequence;
        }
        drop(sequence);
        lifecycle_wake().notified().await;
    }
}

async fn acquire_lifecycle_sequence_for_start(
    stop_epoch: u64,
) -> Result<tokio::sync::OwnedMutexGuard<()>, CoreError> {
    ensure_stop_epoch(stop_epoch)?;
    let sequence = acquire_lifecycle_sequence().await;
    if let Err(error) = ensure_stop_epoch(stop_epoch) {
        drop(sequence);
        return Err(error);
    }
    Ok(sequence)
}

/// 生命周期入口统一按序取得两个异步锁；stop epoch阻止旧请求在停机后迟到。
pub(super) async fn acquire_lifecycle_operation(
    stop_epoch: u64,
) -> Result<
    (
        tokio::sync::OwnedMutexGuard<()>,
        tokio::sync::OwnedMutexGuard<()>,
    ),
    CoreError,
> {
    let sequence = acquire_lifecycle_sequence_for_start(stop_epoch).await?;
    let operation = lock_operation_unless_stopping(stop_epoch).await?;
    ensure_stop_epoch(stop_epoch)?;
    Ok((sequence, operation))
}

async fn run_start_operation(
    root: &Path,
    operation: &Arc<StartOperation>,
    deadline: tokio::time::Instant,
    cfg: &config::AppConfig,
) -> Result<(), CoreError> {
    ensure_not_cancelled(operation)?;
    if let Some(process) = operation.previous_process.as_ref() {
        revoke_process_owner(process);
    }
    publish_runtime_snapshot(None)?;
    crate::clash::stream::reset()
        .await
        .map_err(|error| CoreError::Stream(error.to_string()))?;
    stop_managed_session().await?;
    ensure_not_cancelled(operation)?;

    if !cfg.configs.iter().any(|entry| entry.enabled) {
        super::super::rule_extract::write_empty_rules(root)?;
        crate::event::publish_core_state(false, generation(), 0);
        return Ok(());
    }
    let ports = allocate_core_ports()?;
    let candidate = Arc::new(prepare_runtime_candidate(root, cfg, ports)?);
    run_candidate(root, candidate, operation, deadline).await
}

pub(super) fn ensure_not_cancelled(operation: &StartOperation) -> Result<(), CoreError> {
    if operation.is_cancelled()
        || STOP_REQUESTS.load(Ordering::Acquire) != 0
        || STOP_EPOCH.load(Ordering::SeqCst) != operation.stop_epoch
    {
        Err(CoreError::Cancelled)
    } else {
        Ok(())
    }
}

pub(super) async fn stop_managed_session() -> Result<(), CoreError> {
    let session = MANAGED_SESSION
        .lock()
        .map_err(|_| CoreError::Lock)?
        .as_ref()
        .map(|session| (session.process.clone(), session.identity.clone()));
    let Some((process, identity)) = session else {
        return Ok(());
    };
    identity.mark_dead();
    process.cancel.send_replace(true);
    let _ = crate::clash::stream::reset_generation(identity.core_generation).await;
    let result = process.stop_and_join().await;
    super::snapshot::clear_managed_session_for(&identity);
    result
}

pub(crate) async fn stop_core_supervised() -> Result<(), CoreError> {
    let mut stop_guard = StopRequestGuard::new();
    let _ = publish_runtime_snapshot(None);
    request_managed_process_stop();
    let mut errors = Vec::new();

    let active = START_OPERATION
        .lock()
        .ok()
        .and_then(|current| current.clone());
    if let Some(active) = active {
        active.cancel();
        let mut done = active.done.subscribe();
        while !*done.borrow() {
            if done.changed().await.is_err() {
                break;
            }
        }
        if let Err(error) = stop_start_operation_owner(&active).await {
            errors.push(error.to_string());
        }
        clear_start_operation(&active);
    }

    let _sequence = lifecycle_sequence().lock_owned().await;
    let _operation = lock_operation().await;
    if let Err(error) = crate::clash::stream::reset().await {
        errors.push(error.to_string());
    }
    if let Err(error) = stop_managed_session().await {
        errors.push(error.to_string());
    }
    crate::event::publish_core_state(false, generation(), 0);
    drop(_sequence);

    stop_guard.finish();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(CoreError::Cleanup(errors.join("；")))
    }
}

fn request_managed_process_stop() {
    if let Ok(session) = MANAGED_SESSION.lock()
        && let Some(session) = session.as_ref()
    {
        session.identity.mark_dead();
        session.process.cancel.send_replace(true);
    }
}
