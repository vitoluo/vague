use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use tokio::sync::{broadcast, mpsc};

use vague_ipc::client::{ControlSession, ShutdownOutcome};
use vague_ipc::{DataPlaneSnapshot, IpcError};

use super::reconcile::apply_snapshot_until_ready;
use super::recovery::on_unexpected_network_module_exit;
use super::types::{
    ActiveHelperSession, NetworkModuleSessionOperationError, TrackerEvent, app_exit_signal,
    await_unless_exiting, business_runtime, current_core_state,
};

fn active_session_slot() -> &'static RwLock<Option<ActiveHelperSession>> {
    &business_runtime().active_session
}

fn tracker_broadcast_sender() -> &'static broadcast::Sender<Arc<TrackerEvent>> {
    &business_runtime().tracker_broadcast
}

fn emit_tracker_event(event: TrackerEvent) {
    let _ = tracker_broadcast_sender().send(Arc::new(event));
}

fn emit_session_ended_once(helper_session_id: u64, ended: &AtomicBool) {
    if !ended.swap(true, Ordering::AcqRel) {
        emit_tracker_event(TrackerEvent::SessionEnded { helper_session_id });
    }
}

fn spawn_tracker_forwarder(
    session_id: u64,
    control: &ControlSession,
    ended_flag: Arc<AtomicBool>,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) {
    let mut tracker_rx = control.subscribe_tracker();
    let mut exit_rx = app_exit_signal().subscribe();
    crate::runtime::spawn_task(async move {
        loop {
            let stop = *exit_rx.borrow()
                || *stop_rx.borrow()
                || ended_flag.load(Ordering::Acquire);
            if stop {
                break;
            }
            tokio::select! {
                biased;
                _ = exit_rx.changed() => break,
                _ = stop_rx.changed() => break,
                result = tracker_rx.recv() => match result {
                    Ok(_snapshot) if *stop_rx.borrow() || ended_flag.load(Ordering::Acquire) => break,
                    Ok(snapshot) => emit_tracker_event(TrackerEvent::Snapshot {
                        helper_session_id: session_id,
                        core_state: current_core_state(),
                        snapshot,
                    }),
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
        emit_session_ended_once(session_id, &ended_flag);
    });
}

fn spawn_log_forwarder(
    control: &ControlSession,
    ended_flag: Arc<AtomicBool>,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) {
    let mut log_rx = control.subscribe_logs();
    let mut exit_rx = app_exit_signal().subscribe();
    crate::runtime::spawn_task(async move {
        loop {
            let stop = *exit_rx.borrow()
                || *stop_rx.borrow()
                || ended_flag.load(Ordering::Acquire);
            if stop {
                break;
            }
            tokio::select! {
                biased;
                _ = exit_rx.changed() => break,
                _ = stop_rx.changed() => break,
                result = log_rx.recv() => match result {
                    Ok(_) if *stop_rx.borrow() || ended_flag.load(Ordering::Acquire) => break,
                    Ok(line) => vague_common::log::write_console(&format!(
                        "[vague-core] {} [{}] {}",
                        line.time, line.level, line.message
                    )),
                    Err(broadcast::error::RecvError::Lagged(dropped)) => {
                        vague_common::log::write_console(&format!(
                            "[vague-core] {} [WARN] 日志订阅通道溢出，已丢失 {dropped} 条日志",
                            vague_common::log::shanghai_timestamp()
                        ));
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    });
}

pub(super) fn register_active_session(session_id: u64, control: Arc<ControlSession>) {
    let ended = Arc::new(AtomicBool::new(false));
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let previous = {
        let mut slot = active_session_slot()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slot.replace(ActiveHelperSession {
            id: session_id,
            control: Arc::clone(&control),
            ended: Arc::clone(&ended),
            stop_tx,
        })
    };
    if let Some(prev) = previous {
        prev.stop_tx.send_replace(true);
        emit_session_ended_once(prev.id, &prev.ended);
    }
    spawn_log_forwarder(&control, Arc::clone(&ended), stop_rx.clone());
    spawn_tracker_forwarder(session_id, &control, ended, stop_rx);
}

pub(super) fn clear_active_session(session_id: u64) {
    let removed = {
        let mut slot = active_session_slot()
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.as_ref().is_some_and(|active| active.id == session_id) {
            slot.take()
        } else {
            None
        }
    };
    if let Some(active) = removed {
        active.stop_tx.send_replace(true);
        emit_session_ended_once(active.id, &active.ended);
    }
}

pub(super) fn active_control() -> Option<Arc<ControlSession>> {
    active_session_slot()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .map(|active| Arc::clone(&active.control))
}

/// 返回当前活跃网络模块最近上报的进程 RSS（未连接或已退网返回 0）。
pub(super) fn helper_memory_bytes() -> u64 {
    active_control().map_or(0, |control| control.core_memory_bytes())
}

pub(super) fn active_control_for_session(expected_session_id: u64) -> Option<Arc<ControlSession>> {
    active_session_slot()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .filter(|active| active.id == expected_session_id)
        .map(|active| Arc::clone(&active.control))
}

/// 订阅核心追踪器实时流量与会话切换广播事件。
pub(crate) fn subscribe_tracker_events() -> broadcast::Receiver<Arc<TrackerEvent>> {
    tracker_broadcast_sender().subscribe()
}

pub(super) fn unexpected_exit_sender()
-> &'static mpsc::UnboundedSender<(u64, Option<vague_ipc::ErrorCode>)> {
    business_runtime().unexpected_exit_tx.get_or_init(|| {
        let (sender, mut receiver) = mpsc::unbounded_channel();
        crate::runtime::spawn_task(async move {
            while let Some((session_id, reported_error)) = receiver.recv().await {
                crate::runtime::spawn_task(on_unexpected_network_module_exit(
                    session_id,
                    reported_error,
                ));
            }
        });
        sender
    })
}

pub(super) struct SessionHandle {
    pub(super) control: Arc<ControlSession>,
    pub(super) disconnected: Arc<AtomicBool>,
    intentional_stop: Arc<AtomicBool>,
    reported_error: Arc<Mutex<Option<vague_ipc::ErrorCode>>>,
    watcher: Option<tokio::task::JoinHandle<()>>,
}

fn record_disconnect_error(
    control: &ControlSession,
    event: Result<Option<vague_ipc::ErrorCode>, IpcError>,
    reported_error: &Mutex<Option<vague_ipc::ErrorCode>>,
    disconnected: &AtomicBool,
) -> Option<vague_ipc::ErrorCode> {
    let error_code = match event {
        Ok(error_code) => error_code,
        Err(error) => {
            crate::log::error(format_args!(
                "代理退出失败（监听网络模块断连异常）：{error}"
            ));
            control.session_error()
        }
    };
    *reported_error
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = error_code;
    disconnected.store(true, Ordering::Release);
    error_code
}

impl SessionHandle {
    pub(super) fn spawn(
        control: ControlSession,
        on_unexpected_exit: impl FnMut(Option<vague_ipc::ErrorCode>) + Send + 'static,
    ) -> Self {
        Self::spawn_with_exit(control, app_exit_signal().subscribe(), on_unexpected_exit)
    }

    pub(super) fn spawn_with_exit(
        control: ControlSession,
        mut exit: tokio::sync::watch::Receiver<bool>,
        mut on_unexpected_exit: impl FnMut(Option<vague_ipc::ErrorCode>) + Send + 'static,
    ) -> Self {
        let control = Arc::new(control);
        let disconnected = Arc::new(AtomicBool::new(false));
        let intentional_stop = Arc::new(AtomicBool::new(false));
        let reported_error = Arc::new(Mutex::new(None));

        let watch_control = Arc::clone(&control);
        let watch_disconnected = Arc::clone(&disconnected);
        let watch_intentional = Arc::clone(&intentional_stop);
        let watch_error = Arc::clone(&reported_error);
        let exit_check = exit.clone();
        let watcher = crate::runtime::spawn_task(async move {
            tokio::select! {
                biased;
                _ = exit.wait_for(|exiting| *exiting) => {}
                event = watch_control.wait_disconnected() => {
                    let error_code = record_disconnect_error(
                        &watch_control, event, &watch_error, &watch_disconnected,
                    );
                    let ignored = *exit_check.borrow()
                        || watch_intentional.load(Ordering::Acquire);
                    if !ignored {
                        on_unexpected_exit(error_code);
                    }
                }
            }
        });

        Self {
            control,
            disconnected,
            intentional_stop,
            reported_error,
            watcher: Some(watcher),
        }
    }

    pub(super) fn reported_error(&self) -> Option<vague_ipc::ErrorCode> {
        *self
            .reported_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) async fn apply_snapshot(
        &self,
        snapshot: DataPlaneSnapshot,
    ) -> Result<(), NetworkModuleSessionOperationError> {
        if self.disconnected.load(Ordering::Acquire) {
            return Err(NetworkModuleSessionOperationError::CurrentSessionDisconnected);
        }
        let result =
            await_unless_exiting(apply_snapshot_until_ready(&self.control, &snapshot))
                .await
                .unwrap_or(Err(NetworkModuleSessionOperationError::CancelledByExit));
        if matches!(
            &result,
            Err(NetworkModuleSessionOperationError::CurrentSessionDisconnected)
        ) {
            self.disconnected.store(true, Ordering::Release);
        }
        result
    }

    pub(super) async fn core_unavailable(&self) -> Option<Result<(), IpcError>> {
        if self.disconnected.load(Ordering::Acquire) {
            return Some(Err(IpcError::PeerDisconnected));
        }
        let result = await_unless_exiting(self.control.core_unavailable()).await?;
        if matches!(&result, Err(IpcError::PeerDisconnected)) {
            self.disconnected.store(true, Ordering::Release);
        }
        Some(result)
    }

    pub(super) async fn shutdown(&self) -> Option<Result<ShutdownOutcome, IpcError>> {
        if self.disconnected.load(Ordering::Acquire) {
            return Some(Ok(ShutdownOutcome::CurrentSessionDisconnected {
                reported_error: self.reported_error(),
            }));
        }
        self.intentional_stop.store(true, Ordering::Release);
        let result = await_unless_exiting(self.control.shutdown()).await?;
        if result.is_err() {
            self.intentional_stop.store(false, Ordering::Release);
        } else {
            self.disconnected.store(true, Ordering::Release);
        }
        Some(result)
    }

    pub(super) async fn drop_now(mut self) {
        self.intentional_stop.store(true, Ordering::Release);
        if let Some(watcher) = self.watcher.take() {
            watcher.abort();
            let _ = watcher.await;
        }
    }
}

impl Drop for SessionHandle {
    fn drop(&mut self) {
        self.intentional_stop.store(true, Ordering::Release);
        if let Some(watcher) = self.watcher.take() {
            watcher.abort();
        }
    }
}
