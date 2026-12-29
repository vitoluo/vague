mod io;
mod state;
mod telemetry;

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{Notify, broadcast, oneshot, watch},
    task::JoinHandle,
    time::{Instant, sleep, timeout_at},
};

use io::run_io_supervisor;
use state::{ClientInner, OutboundState, PendingCall, TRACKER_BROADCAST_CAPACITY};
pub use state::ShutdownOutcome;
use telemetry::ClientTelemetry;
pub use telemetry::CoreLogLine;

use crate::{
    ControlMessage, DataPlaneSnapshot, DataPlaneState, ErrorCode, FramedConnection,
    HANDSHAKE_STREAM_ID, IpcError, IpcFrame, NetworkModuleArgs, RuleSnapshotEntry,
    TrackerSnapshot, endpoint,
};

const CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(25);
const CONNECT_AUTH_TIMEOUT: Duration = Duration::from_secs(5);

pub struct ControlSession {
    inner: Arc<ClientInner>,
    state_events_rx: tokio::sync::Mutex<watch::Receiver<DataPlaneState>>,
    _io_task: JoinHandle<()>,
}

/// 在单个五秒绝对期限内连接网络模块并完成 Auth/Ready 握手。
pub async fn connect(args: &NetworkModuleArgs) -> Result<ControlSession, IpcError> {
    let endpoint = endpoint::Endpoint::from_bootstrap(args)?;
    let deadline = Instant::now() + CONNECT_AUTH_TIMEOUT;
    let mut attempts = 0u64;
    let stream_result = timeout_at(deadline, async {
        loop {
            attempts = attempts.saturating_add(1);
            match endpoint::connect_endpoint(&endpoint).await {
                Ok(stream) => break Ok(stream),
                Err(error) if endpoint_not_ready(&error) => {
                    let delay = match attempts {
                        1 => Duration::from_millis(5),
                        2 => Duration::from_millis(10),
                        _ => CONNECT_RETRY_INTERVAL,
                    };
                    sleep(delay).await;
                }
                Err(error) => break Err(error),
            }
        }
    })
    .await;
    let stream = match stream_result {
        Ok(result) => result?,
        Err(_) => return Err(IpcError::DeadlineExceeded),
    };
    let mut connection = FramedConnection::new(stream);

    let result = timeout_at(deadline, async {
        connection
            .send(&IpcFrame::handshake(ControlMessage::auth(args.token())))
            .await?;
        match connection.receive().await? {
            Some(frame)
                if frame.header.stream_id == HANDSHAKE_STREAM_ID
                    && frame.header.is_end_stream() =>
            {
                match frame.message {
                    ControlMessage::Ready => Ok(()),
                    ControlMessage::Error { code } => Err(IpcError::RemoteError(code)),
                    _ => Err(IpcError::InvalidMessage),
                }
            }
            Some(_) => Err(IpcError::InvalidMessage),
            None => Err(IpcError::AuthenticationFailed),
        }
    })
    .await
    .unwrap_or(Err(IpcError::DeadlineExceeded));
    match result {
        Ok(()) => {
            // Ready 证明网络模块已完整读取 Auth。
            connection.assume_flushed();
            Ok(start_session(connection))
        }
        Err(error) => {
            connection.assume_flushed();
            Err(error)
        }
    }
}

fn start_session(connection: FramedConnection) -> ControlSession {
    let (data_plane_state, state_events_rx) = watch::channel(DataPlaneState::Stopped);
    let (tracker_tx, _) = broadcast::channel(TRACKER_BROADCAST_CAPACITY);
    let (session_error_tx, _) = watch::channel(None);
    let (disconnected, _) = watch::channel(false);
    let (stop_tx, stop_rx) = watch::channel(false);
    let inner = Arc::new(ClientInner {
        next_stream_id: AtomicU64::new(1),
        outbound: Mutex::new(OutboundState::new()),
        outbound_notify: Notify::new(),
        pending: Mutex::new(HashMap::new()),
        data_plane_state,
        tracker_tx,
        telemetry: ClientTelemetry::new(),
        session_error_tx,
        fatal_error: Mutex::new(None),
        disconnected,
        shutdown_outcome: Mutex::new(None),
        shutdown_lock: tokio::sync::Mutex::new(()),
        stop_tx,
    });
    let io_inner = Arc::clone(&inner);
    let io_task = tokio::spawn(run_io_supervisor(connection, io_inner, stop_rx));
    ControlSession {
        inner,
        state_events_rx: tokio::sync::Mutex::new(state_events_rx),
        _io_task: io_task,
    }
}

fn endpoint_not_ready(error: &IpcError) -> bool {
    let IpcError::EndpointConnectFailed { kind, raw_os_error } = error else {
        return false;
    };

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};
        let _ = kind;

        raw_os_error.is_some_and(|code| {
            code == ERROR_FILE_NOT_FOUND as i32 || code == ERROR_PIPE_BUSY as i32
        })
    }
    #[cfg(unix)]
    {
        let _ = raw_os_error;
        matches!(
            *kind,
            std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
        )
    }
}

impl ControlSession {
    fn next_stream_id(&self) -> u64 {
        self.inner.next_stream_id.fetch_add(2, Ordering::Relaxed)
    }

    fn enqueue_simple(
        &self,
        message: ControlMessage,
        waiter: PendingCall,
        next_state: Option<DataPlaneState>,
    ) -> Result<(), IpcError> {
        let mut outbound = self
            .inner
            .outbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(err) = outbound.closed {
            drop(outbound);
            waiter.fail(err);
            return Err(err);
        }
        let stream_id = self.next_stream_id();
        outbound
            .queue
            .push_frame(IpcFrame::request(stream_id, message), Some(waiter));
        if let Some(state) = next_state {
            self.inner.data_plane_state.send_replace(state);
        }
        drop(outbound);
        self.inner.outbound_notify.notify_one();
        Ok(())
    }

    /// 发送完整配置快照，并等待网络模块完成校验和原子应用。
    /// 入队前校验帧长与纯值合法性，避免超大或非法快照提前切至 `Starting` 或卡死状态机。
    pub async fn apply_snapshot(&self, snapshot: &DataPlaneSnapshot) -> Result<(), IpcError> {
        if crate::protocol::encoded_apply_snapshot_len(snapshot)? > crate::MAX_FRAME_LENGTH {
            return Err(IpcError::FrameTooLarge);
        }
        snapshot.validate().map_err(|_| IpcError::InvalidSnapshot)?;
        let message = ControlMessage::ApplySnapshot {
            snapshot: snapshot.clone(),
        };
        let (tx, rx) = oneshot::channel();
        self.enqueue_simple(
            message,
            PendingCall::ApplySnapshot(tx),
            Some(DataPlaneState::Starting),
        )?;
        rx.await.map_err(|_| IpcError::PeerDisconnected)??;
        Ok(())
    }

    /// 通知网络模块核心暂不可用并等待确认。
    pub async fn core_unavailable(&self) -> Result<(), IpcError> {
        let (tx, rx) = oneshot::channel();
        self.enqueue_simple(
            ControlMessage::CoreUnavailable,
            PendingCall::CoreUnavailable(tx),
            None,
        )?;
        rx.await.map_err(|_| IpcError::PeerDisconnected)??;
        Ok(())
    }

    /// 通知核心全量重载 `rule.yaml`（`None`）或批量增量重载指定规则集（`Some(names)`）。
    pub async fn reload_rules(&self, rulesets: Option<Vec<String>>) -> Result<(), IpcError> {
        let (tx, rx) = oneshot::channel();
        self.enqueue_simple(
            ControlMessage::ReloadRules { rulesets },
            PendingCall::ReloadRules(tx),
            None,
        )?;
        rx.await.map_err(|_| IpcError::PeerDisconnected)?
    }

    /// 通知核心从磁盘热重载 `data/probe-config.yaml`。
    pub async fn reload_probe_config(&self) -> Result<(), IpcError> {
        let (tx, rx) = oneshot::channel();
        self.enqueue_simple(
            ControlMessage::ReloadProbeConfig,
            PendingCall::ReloadProbeConfig(tx),
            None,
        )?;
        rx.await.map_err(|_| IpcError::PeerDisconnected)?
    }

    /// 通知核心从磁盘热重载 `data/proxy-config.yaml`。
    pub async fn reload_proxy_config(&self) -> Result<(), IpcError> {
        let (tx, rx) = oneshot::channel();
        self.enqueue_simple(
            ControlMessage::ReloadProxyConfig,
            PendingCall::ReloadProxyConfig(tx),
            None,
        )?;
        rx.await.map_err(|_| IpcError::PeerDisconnected)?
    }

    /// 通知核心热重载 `data/geodata/` 下的地理数据库并同步更新路由、探测跳过与 DNS 分流。
    pub async fn reload_geodata(&self) -> Result<(), IpcError> {
        let (tx, rx) = oneshot::channel();
        self.enqueue_simple(
            ControlMessage::ReloadGeoData,
            PendingCall::ReloadGeoData(tx),
            None,
        )?;
        rx.await.map_err(|_| IpcError::PeerDisconnected)?
    }

    /// 拉取核心当前已加载的规则列表（自动重组流式分片）。
    pub async fn get_rules(&self) -> Result<Vec<RuleSnapshotEntry>, IpcError> {
        let (tx, rx) = oneshot::channel();
        self.enqueue_simple(
            ControlMessage::GetRules,
            PendingCall::GetRules {
                rules: Vec::new(),
                waiter: tx,
            },
            None,
        )?;
        rx.await.map_err(|_| IpcError::PeerDisconnected)?
    }

    /// 关闭指定 ID 的活跃连接。
    pub async fn close_connection(&self, id: u64) -> Result<bool, IpcError> {
        let (tx, rx) = oneshot::channel();
        self.enqueue_simple(
            ControlMessage::CloseConnection { id },
            PendingCall::CloseConnection(tx),
            None,
        )?;
        rx.await.map_err(|_| IpcError::PeerDisconnected)?
    }

    /// 关闭当前全部活跃连接并返回关闭数量。
    pub async fn close_all_connections(&self) -> Result<usize, IpcError> {
        let (tx, rx) = oneshot::channel();
        self.enqueue_simple(
            ControlMessage::CloseAllConnections,
            PendingCall::CloseAllConnections(tx),
            None,
        )?;
        rx.await.map_err(|_| IpcError::PeerDisconnected)?
    }

    /// 等待一条网络模块发布的数据面状态并保留最新状态。
    pub async fn receive_data_plane_state(&self) -> Result<DataPlaneState, IpcError> {
        let mut state_rx = self.state_events_rx.lock().await;
        let mut error_rx = self.inner.session_error_tx.subscribe();
        let mut disc_rx = self.inner.disconnected.subscribe();

        if let Some(code) = *self.inner.session_error_tx.borrow()
            && !state_rx.has_changed().unwrap_or(false)
        {
            return Err(IpcError::RemoteError(code));
        }

        loop {
            if state_rx.has_changed().unwrap_or(false) {
                return Ok(*state_rx.borrow_and_update());
            }
            if *disc_rx.borrow() {
                if let Some(code) = *self.inner.session_error_tx.borrow() {
                    return Err(IpcError::RemoteError(code));
                }
                let fatal = *self
                    .inner
                    .fatal_error
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                return Err(fatal.unwrap_or(IpcError::PeerDisconnected));
            }
            tokio::select! {
                biased;
                changed = state_rx.changed() => {
                    if changed.is_ok() {
                        return Ok(*state_rx.borrow_and_update());
                    }
                }
                _ = error_rx.changed() => {
                    if let Some(code) = *error_rx.borrow_and_update() {
                        return Err(IpcError::RemoteError(code));
                    }
                }
                _ = disc_rx.wait_for(|done| *done) => {}
            }
        }
    }

    pub fn data_plane_state(&self) -> DataPlaneState {
        *self.inner.data_plane_state.borrow()
    }

    pub fn subscribe_data_plane_state(&self) -> watch::Receiver<DataPlaneState> {
        self.inner.data_plane_state.subscribe()
    }

    /// 订阅每秒服务端推送的追踪器全局快照流。
    pub fn subscribe_tracker(&self) -> broadcast::Receiver<TrackerSnapshot> {
        self.inner.tracker_tx.subscribe()
    }

    /// 返回服务端最近推送的进程常驻内存（RSS）字节数。
    pub fn core_memory_bytes(&self) -> u64 {
        self.inner.telemetry.memory_bytes()
    }

    /// 订阅服务端主动推送的实时日志流。
    pub fn subscribe_logs(&self) -> broadcast::Receiver<CoreLogLine> {
        self.inner.telemetry.subscribe_logs()
    }

    /// 返回当前控制会话已记录的服务端错误码（如有）。
    pub fn session_error(&self) -> Option<ErrorCode> {
        *self.inner.session_error_tx.borrow()
    }

    /// 在控制会话空闲期间等待当前已认证会话断开。
    pub async fn wait_disconnected(&self) -> Result<Option<ErrorCode>, IpcError> {
        let mut disc_rx = self.inner.disconnected.subscribe();
        let _ = disc_rx.wait_for(|done| *done).await;
        if let Some(fatal) = *self
            .inner
            .fatal_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            && fatal != IpcError::PeerDisconnected
        {
            return Err(fatal);
        }
        Ok(*self.inner.session_error_tx.borrow())
    }

    /// 请求网络模块自行退出；只以 Complete 或当前认证会话断开确认退出。
    pub async fn shutdown(&self) -> Result<ShutdownOutcome, IpcError> {
        let _guard = self.inner.shutdown_lock.lock().await;
        if let Some(outcome) = *self
            .inner
            .shutdown_outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return Ok(outcome);
        }
        if *self.inner.disconnected.borrow() {
            return self.disconnected_shutdown_outcome();
        }

        let (tx, rx) = oneshot::channel();
        if let Err(error) =
            self.enqueue_simple(ControlMessage::Shutdown, PendingCall::Shutdown(tx), None)
        {
            if error == IpcError::PeerDisconnected {
                return self.disconnected_shutdown_outcome();
            }
            return Err(error);
        }
        match rx.await {
            Ok(result) => result,
            Err(_) => self.disconnected_shutdown_outcome(),
        }
    }

    fn disconnected_shutdown_outcome(&self) -> Result<ShutdownOutcome, IpcError> {
        if let Some(fatal) = *self
            .inner
            .fatal_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            && fatal != IpcError::PeerDisconnected
        {
            return Err(fatal);
        }
        let reported_error = *self.inner.session_error_tx.borrow();
        let outcome = ShutdownOutcome::CurrentSessionDisconnected { reported_error };
        *self
            .inner
            .shutdown_outcome
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(outcome);
        Ok(outcome)
    }
}

impl Drop for ControlSession {
    fn drop(&mut self) {
        // UI 模块退出时只关闭控制连接，不等待网络模块的清理或 EOF。
        self.inner.stop_tx.send_replace(true);
    }
}

#[cfg(test)]
#[path = "client_test.rs"]
mod tests;
