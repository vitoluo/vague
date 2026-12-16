use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use super::snapshot::{
    MANAGED_SESSION, STOP_EPOCH, STOP_REQUESTS, lifecycle_wake, stop_request_wake,
    withdraw_identity_snapshot,
};
use super::types::{CoreError, CoreIdentity, SupervisorStatus};

pub(super) struct StartOperation {
    pub(super) id: u64,
    pub(super) stop_epoch: u64,
    pub(super) cancel: tokio::sync::watch::Sender<bool>,
    pub(super) done: tokio::sync::watch::Sender<bool>,
    pub(super) previous_process: Option<Arc<ProcessOwner>>,
    pub(super) process_owner: Mutex<Option<Arc<ProcessOwner>>>,
    pub(super) process_owner_ready: tokio::sync::Notify,
}

/// 不变量：生命周期入口先持序列锁再持配置操作锁，启动guard在二者之内建立；guard先于锁析构，
/// 因而捕获的前代/候选owner不会被新一代覆盖。显式stop先锁外取消，再按同一顺序清理。
/// 外层启动future被丢弃时，确保候选监督器立即收到取消并开放清理屏障。
pub(super) struct StartOperationGuard {
    operation: Arc<StartOperation>,
    armed: bool,
}

impl StartOperationGuard {
    pub(super) fn new(operation: Arc<StartOperation>) -> Self {
        Self {
            operation,
            armed: true,
        }
    }

    pub(super) fn finish(&mut self) {
        self.armed = false;
    }
}

impl Drop for StartOperationGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Some(process) = self.operation.previous_process.as_ref() {
                revoke_process_owner(process);
            }
            if let Ok(owner) = self.operation.process_owner.lock()
                && let Some(process) = owner.as_ref()
            {
                revoke_process_owner(process);
            }
            self.operation.cancel();
            self.operation.done.send_replace(true);
        }
    }
}

pub(super) struct StopRequestGuard {
    armed: bool,
}

impl StopRequestGuard {
    pub(super) fn new() -> Self {
        STOP_EPOCH.fetch_add(1, Ordering::SeqCst);
        STOP_REQUESTS.fetch_add(1, Ordering::AcqRel);
        stop_request_wake().notify_one();
        Self { armed: true }
    }

    pub(super) fn finish(&mut self) {
        self.release();
    }

    fn release(&mut self) {
        if self.armed {
            self.armed = false;
            STOP_REQUESTS.fetch_sub(1, Ordering::AcqRel);
            lifecycle_wake().notify_one();
        }
    }
}

impl Drop for StopRequestGuard {
    fn drop(&mut self) {
        self.release();
    }
}

impl StartOperation {
    pub(super) fn new(id: u64, stop_epoch: u64) -> Arc<Self> {
        let (cancel, _) = tokio::sync::watch::channel(false);
        let (done, _) = tokio::sync::watch::channel(false);
        let previous_process = MANAGED_SESSION
            .lock()
            .ok()
            .and_then(|session| session.as_ref().map(|session| session.process.clone()));
        Arc::new(Self {
            id,
            stop_epoch,
            cancel,
            done,
            previous_process,
            process_owner: Mutex::new(None),
            process_owner_ready: tokio::sync::Notify::new(),
        })
    }

    pub(super) fn cancel(&self) {
        self.cancel.send_replace(true);
    }

    pub(super) fn is_cancelled(&self) -> bool {
        *self.cancel.borrow()
    }
}

pub(super) struct ProcessOwner {
    pub(super) identity: Arc<CoreIdentity>,
    pub(super) cancel: tokio::sync::watch::Sender<bool>,
    pub(super) finished: tokio::sync::watch::Receiver<bool>,
    pub(super) status: tokio::sync::watch::Receiver<SupervisorStatus>,
    pub(super) checks:
        tokio::sync::mpsc::UnboundedSender<tokio::sync::oneshot::Sender<SupervisorStatus>>,
    pub(super) join: tokio::sync::Mutex<Option<tokio::task::JoinHandle<Result<(), String>>>>,
}

/// 远端配置写入期间被取消时，立即撤销lease并通知唯一子进程监督器回收。
pub(super) struct UpdateFailureGuard {
    process: Arc<ProcessOwner>,
    armed: bool,
}

impl UpdateFailureGuard {
    pub(super) fn new(process: Arc<ProcessOwner>) -> Self {
        Self {
            process,
            armed: false,
        }
    }

    pub(super) fn arm(&mut self) {
        self.armed = true;
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }

    pub(super) fn invalidate(&self) {
        self.process.identity.mark_dead();
        withdraw_identity_snapshot(&self.process.identity);
        self.process.cancel.send_replace(true);
    }
}

impl Drop for UpdateFailureGuard {
    fn drop(&mut self) {
        if self.armed {
            self.invalidate();
        }
    }
}

impl ProcessOwner {
    pub(super) async fn check_status_until(
        &self,
        deadline: tokio::time::Instant,
    ) -> SupervisorStatus {
        let current = *self.status.borrow();
        if current != SupervisorStatus::Alive {
            return current;
        }
        if !self.identity.is_alive() {
            return SupervisorStatus::CheckError;
        }
        let (reply, result) = tokio::sync::oneshot::channel();
        if self.checks.send(reply).is_err() {
            let current = *self.status.borrow();
            return if current == SupervisorStatus::Alive {
                SupervisorStatus::CheckError
            } else {
                current
            };
        }
        let result = tokio::select! {
            biased;
            result = result => Some(result),
            _ = tokio::time::sleep_until(deadline) => None,
        };
        match result {
            Some(Ok(status)) => status,
            Some(Err(_)) | None => {
                let current = *self.status.borrow();
                if current == SupervisorStatus::Alive {
                    SupervisorStatus::CheckError
                } else {
                    current
                }
            }
        }
    }

    pub(super) fn completed_status_error(&self) -> CoreError {
        process_status_error(*self.status.borrow())
    }

    async fn wait_finished(&self) {
        let mut finished = self.finished.clone();
        while !*finished.borrow() {
            if finished.changed().await.is_err() {
                break;
            }
        }
    }

    pub(super) async fn stop_and_join(&self) -> Result<(), CoreError> {
        self.cancel.send_replace(true);
        let mut join_slot = self.join.lock().await;
        if let Some(join) = join_slot.as_mut() {
            let result = join.await;
            *join_slot = None;
            match result {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(CoreError::Cleanup(error)),
                Err(error) => Err(CoreError::Cleanup(format!("等待核心监督器失败：{error}"))),
            }
        } else {
            drop(join_slot);
            self.wait_finished().await;
            Ok(())
        }
    }
}

pub(super) fn process_status_error(status: SupervisorStatus) -> CoreError {
    match status {
        SupervisorStatus::Alive | SupervisorStatus::CheckError => CoreError::ProcessStatus,
        SupervisorStatus::Exited(code) => CoreError::ProcessExited(code),
    }
}

pub(super) fn child_wait_status(
    previous: SupervisorStatus,
    exit_code: Option<i32>,
) -> SupervisorStatus {
    if previous == SupervisorStatus::CheckError {
        previous
    } else {
        SupervisorStatus::Exited(exit_code)
    }
}

pub(super) fn revoke_process_owner(process: &ProcessOwner) {
    process.identity.mark_dead();
    withdraw_identity_snapshot(&process.identity);
    process.cancel.send_replace(true);
}
