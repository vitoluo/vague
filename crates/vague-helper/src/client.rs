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
use vague_core::routing::{RoutingMode, RuleSnapshotEntry};
use vague_core::tracker::{ConnectionSnapshot, TrackerSnapshot, TrafficSummary};

use crate::client_telemetry::{ClientTelemetry, HelperLogLine};

use super::{
    ControlMessage, DataPlaneSnapshot, DataPlaneState, ErrorCode, FramedConnection,
    HANDSHAKE_STREAM_ID, IpcError, IpcFrame, NetworkModuleArgs, endpoint, is_push_stream_id,
    protocol::{FramedReader, FramedWriter, PrioritySendQueue, receive_split, send_split},
};

const CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(25);
const CONNECT_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const TRACKER_BROADCAST_CAPACITY: usize = 16;

/// UI模块收到的正常退出确认或当前认证会话断开确认。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShutdownOutcome {
    Complete { reported_error: Option<ErrorCode> },
    CurrentSessionDisconnected { reported_error: Option<ErrorCode> },
}

/// `SetMode` 请求在发送队列合并下的最终结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetModeOutcome {
    Applied(RoutingMode),
    Superseded,
}

/// `SetBlockQuicProxy` 请求在发送队列合并下的最终结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetBlockQuicProxyOutcome {
    Applied(bool),
    Superseded,
}

enum ClientWaiter {
    ApplySnapshot(oneshot::Sender<Result<(), IpcError>>),
    CoreUnavailable(oneshot::Sender<Result<(), IpcError>>),
    ReloadRules(oneshot::Sender<Result<(), IpcError>>),
    ReloadProbeConfig(oneshot::Sender<Result<(), IpcError>>),
    SetMode(oneshot::Sender<Result<SetModeOutcome, IpcError>>),
    SetBlockQuicProxy(oneshot::Sender<Result<SetBlockQuicProxyOutcome, IpcError>>),
    GetRules(oneshot::Sender<Result<Vec<RuleSnapshotEntry>, IpcError>>),
    CloseConnection(oneshot::Sender<Result<bool, IpcError>>),
    CloseAllConnections(oneshot::Sender<Result<usize, IpcError>>),
    Shutdown(oneshot::Sender<Result<ShutdownOutcome, IpcError>>),
}

impl ClientWaiter {
    fn fail(self, error: IpcError) {
        match self {
            Self::ApplySnapshot(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::CoreUnavailable(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::ReloadRules(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::ReloadProbeConfig(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::SetMode(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::SetBlockQuicProxy(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::GetRules(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::CloseConnection(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::CloseAllConnections(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::Shutdown(tx) => {
                let _ = tx.send(Err(error));
            }
        }
    }
}

enum PendingCall {
    ApplySnapshot(oneshot::Sender<Result<(), IpcError>>),
    CoreUnavailable(oneshot::Sender<Result<(), IpcError>>),
    ReloadRules(oneshot::Sender<Result<(), IpcError>>),
    ReloadProbeConfig(oneshot::Sender<Result<(), IpcError>>),
    SetMode(oneshot::Sender<Result<SetModeOutcome, IpcError>>),
    SetBlockQuicProxy(oneshot::Sender<Result<SetBlockQuicProxyOutcome, IpcError>>),
    GetRules {
        rules: Vec<RuleSnapshotEntry>,
        waiters: Vec<oneshot::Sender<Result<Vec<RuleSnapshotEntry>, IpcError>>>,
    },
    CloseConnection(oneshot::Sender<Result<bool, IpcError>>),
    CloseAllConnections(Vec<oneshot::Sender<Result<usize, IpcError>>>),
    Shutdown(oneshot::Sender<Result<ShutdownOutcome, IpcError>>),
}

impl PendingCall {
    fn from_waiters(waiters: Vec<ClientWaiter>) -> Option<Self> {
        let mut iter = waiters.into_iter();
        let first = iter.next()?;
        Some(match first {
            ClientWaiter::ApplySnapshot(tx) => Self::ApplySnapshot(tx),
            ClientWaiter::CoreUnavailable(tx) => Self::CoreUnavailable(tx),
            ClientWaiter::ReloadRules(tx) => Self::ReloadRules(tx),
            ClientWaiter::ReloadProbeConfig(tx) => Self::ReloadProbeConfig(tx),
            ClientWaiter::SetMode(tx) => Self::SetMode(tx),
            ClientWaiter::SetBlockQuicProxy(tx) => Self::SetBlockQuicProxy(tx),
            ClientWaiter::GetRules(tx) => {
                let mut list = vec![tx];
                for w in iter {
                    if let ClientWaiter::GetRules(other) = w {
                        list.push(other);
                    }
                }
                Self::GetRules {
                    rules: Vec::new(),
                    waiters: list,
                }
            }
            ClientWaiter::CloseConnection(tx) => Self::CloseConnection(tx),
            ClientWaiter::CloseAllConnections(tx) => {
                let mut list = vec![tx];
                for w in iter {
                    if let ClientWaiter::CloseAllConnections(other) = w {
                        list.push(other);
                    }
                }
                Self::CloseAllConnections(list)
            }
            ClientWaiter::Shutdown(tx) => Self::Shutdown(tx),
        })
    }

    fn fail(self, error: IpcError) {
        match self {
            Self::ApplySnapshot(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::CoreUnavailable(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::ReloadRules(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::ReloadProbeConfig(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::SetMode(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::SetBlockQuicProxy(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::GetRules { waiters, .. } => {
                for tx in waiters {
                    let _ = tx.send(Err(error));
                }
            }
            Self::CloseConnection(tx) => {
                let _ = tx.send(Err(error));
            }
            Self::CloseAllConnections(waiters) => {
                for tx in waiters {
                    let _ = tx.send(Err(error));
                }
            }
            Self::Shutdown(tx) => {
                let _ = tx.send(Err(error));
            }
        }
    }
}

struct TrackerAssembly {
    stream_id: u64,
    summary: Option<TrafficSummary>,
    connections: Vec<ConnectionSnapshot>,
    closed_connections: Vec<ConnectionSnapshot>,
}

struct OutboundState {
    queue: PrioritySendQueue<ClientWaiter>,
    closed: Option<IpcError>,
}

impl OutboundState {
    fn new() -> Self {
        Self {
            queue: PrioritySendQueue::new(),
            closed: None,
        }
    }
}

struct ClientInner {
    next_stream_id: AtomicU64,
    outbound: Mutex<OutboundState>,
    outbound_notify: Notify,
    pending: Mutex<HashMap<u64, PendingCall>>,
    data_plane_state: watch::Sender<DataPlaneState>,
    tracker_tx: broadcast::Sender<TrackerSnapshot>,
    telemetry: ClientTelemetry,
    session_error: Mutex<Option<ErrorCode>>,
    session_error_tx: watch::Sender<Option<ErrorCode>>,
    fatal_error: Mutex<Option<IpcError>>,
    disconnected: watch::Sender<bool>,
    shutdown_outcome: Mutex<Option<ShutdownOutcome>>,
    shutdown_lock: tokio::sync::Mutex<()>,
    stop_tx: watch::Sender<bool>,
}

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
        session_error: Mutex::new(None),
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

async fn run_io_supervisor(
    connection: FramedConnection,
    inner: Arc<ClientInner>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let (mut reader, mut writer) = connection.split();
    let stop_error = tokio::select! {
        biased;
        _ = stop_rx.wait_for(|stopped| *stopped) => IpcError::PeerDisconnected,
        error = run_client_reader(&mut reader, &inner) => error,
        error = run_client_writer(&mut writer, &inner) => error,
    };

    if let Ok(mut reunited) = FramedConnection::reunite(reader, writer) {
        reunited.assume_flushed();
    }

    if stop_error != IpcError::PeerDisconnected {
        let mut fatal = inner
            .fatal_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if fatal.is_none() {
            *fatal = Some(stop_error);
        }
    }

    let reported_error = *inner
        .session_error
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    fail_all_waiters(&inner, stop_error, reported_error);
    inner.telemetry.clear_memory();
    inner.disconnected.send_replace(true);
}

async fn run_client_writer(writer: &mut FramedWriter, inner: &ClientInner) -> IpcError {
    loop {
        let next = {
            let mut outbound = inner
                .outbound
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(error) = outbound.closed {
                return error;
            }
            outbound.queue.pop_next()
        };
        let Some((frame, waiters)) = next else {
            inner.outbound_notify.notified().await;
            continue;
        };

        let stream_id = frame.header.stream_id;
        if let Some(call) = PendingCall::from_waiters(waiters) {
            inner
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(stream_id, call);
        }

        if let Err(error) = send_split(writer, &frame).await {
            if let Some(call) = inner
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&stream_id)
            {
                call.fail(error);
            }
            return error;
        }
    }
}

async fn run_client_reader(reader: &mut FramedReader, inner: &ClientInner) -> IpcError {
    let mut tracker_assembly: Option<TrackerAssembly> = None;
    loop {
        match receive_split(reader).await {
            Ok(Some(frame)) => {
                if let Err(error) = handle_incoming_frame(inner, &mut tracker_assembly, frame) {
                    return error;
                }
            }
            Ok(None) => return IpcError::PeerDisconnected,
            Err(error) => return error,
        }
    }
}

fn handle_incoming_frame(
    inner: &ClientInner,
    tracker_assembly: &mut Option<TrackerAssembly>,
    frame: IpcFrame,
) -> Result<(), IpcError> {
    let stream_id = frame.header.stream_id;
    let is_end = frame.header.is_end_stream();
    let is_push = frame.header.is_push();

    match frame.message {
        ControlMessage::DataPlaneState { state } => {
            if !is_end || (stream_id != HANDSHAKE_STREAM_ID && !is_push) {
                return Err(IpcError::InvalidMessage);
            }
            inner.data_plane_state.send_replace(state);
            Ok(())
        }
        ControlMessage::Memory { bytes } => {
            if !is_end || !is_push || !is_push_stream_id(stream_id) {
                return Err(IpcError::InvalidMessage);
            }
            inner.telemetry.update_memory(bytes);
            Ok(())
        }
        ControlMessage::Log {
            time,
            level,
            message,
        } => {
            if !is_end || !is_push || !is_push_stream_id(stream_id) {
                return Err(IpcError::InvalidMessage);
            }
            inner
                .telemetry
                .push_log(HelperLogLine { time, level, message });
            Ok(())
        }
        ControlMessage::TrackerSnapshotChunk {
            summary,
            connections,
            closed_connections,
        } => {
            if !is_push || !is_push_stream_id(stream_id) {
                return Err(IpcError::InvalidMessage);
            }
            if let Some(current) = tracker_assembly.as_ref()
                && stream_id < current.stream_id
            {
                return Ok(());
            }
            if tracker_assembly
                .as_ref()
                .is_none_or(|current| current.stream_id < stream_id)
            {
                *tracker_assembly = Some(TrackerAssembly {
                    stream_id,
                    summary: None,
                    connections: Vec::new(),
                    closed_connections: Vec::new(),
                });
            }
            if let Some(assembly) = tracker_assembly.as_mut() {
                if let Some(summary) = summary {
                    assembly.summary = Some(summary);
                }
                assembly.connections.extend(connections);
                assembly.closed_connections.extend(closed_connections);
                if is_end {
                    let completed = tracker_assembly.take().expect("必须存在组装缓冲区");
                    let snapshot = TrackerSnapshot {
                        summary: completed.summary.unwrap_or_default(),
                        connections: completed.connections,
                        closed_connections: completed.closed_connections,
                    };
                    let _ = inner.tracker_tx.send(snapshot);
                }
            }
            Ok(())
        }
        ControlMessage::Error { code } if stream_id == HANDSHAKE_STREAM_ID => {
            *inner
                .session_error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(code);
            inner.session_error_tx.send_replace(Some(code));
            Ok(())
        }
        other => dispatch_response_frame(inner, stream_id, is_end, other),
    }
}

fn dispatch_response_frame(
    inner: &ClientInner,
    stream_id: u64,
    is_end: bool,
    message: ControlMessage,
) -> Result<(), IpcError> {
    if matches!(message, ControlMessage::RulesChunk { .. }) {
        let completed = {
            let mut pending = inner
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(call) = pending.get_mut(&stream_id) else {
                return Err(IpcError::InvalidMessage);
            };
            match (call, message) {
                (
                    PendingCall::GetRules { rules, .. },
                    ControlMessage::RulesChunk { rules: part },
                ) => {
                    rules.extend(part);
                    if is_end {
                        pending.remove(&stream_id)
                    } else {
                        None
                    }
                }
                _ => {
                    let removed = pending.remove(&stream_id);
                    drop(pending);
                    if let Some(call) = removed {
                        call.fail(IpcError::InvalidMessage);
                    }
                    return Ok(());
                }
            }
        };
        if let Some(PendingCall::GetRules { rules, waiters }) = completed {
            for tx in waiters {
                let _ = tx.send(Ok(rules.clone()));
            }
        }
        return Ok(());
    }

    let removed = inner
        .pending
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&stream_id);

    let Some(call) = removed else {
        // 未知流收到异常响应时，仅当存在 Shutdown 等待方且为协议违例时通知其失败。
        fail_pending_shutdown(inner, IpcError::InvalidMessage);
        return Ok(());
    };

    if let ControlMessage::Error { code } = message {
        call.fail(IpcError::RemoteError(code));
        return Ok(());
    }

    if !is_end {
        call.fail(IpcError::InvalidMessage);
        return Ok(());
    }

    match (call, message) {
        (PendingCall::ApplySnapshot(tx), ControlMessage::SnapshotApplied) => {
            let _ = tx.send(Ok(()));
        }
        (PendingCall::CoreUnavailable(tx), ControlMessage::CoreUnavailableApplied) => {
            let _ = tx.send(Ok(()));
        }
        (PendingCall::ReloadRules(tx), ControlMessage::RulesReloaded) => {
            let _ = tx.send(Ok(()));
        }
        (PendingCall::ReloadProbeConfig(tx), ControlMessage::ProbeConfigReloaded) => {
            let _ = tx.send(Ok(()));
        }
        (PendingCall::SetMode(tx), ControlMessage::ModeApplied { mode }) => {
            let _ = tx.send(Ok(SetModeOutcome::Applied(mode)));
        }
        (PendingCall::SetBlockQuicProxy(tx), ControlMessage::BlockQuicProxyApplied { enabled }) => {
            let _ = tx.send(Ok(SetBlockQuicProxyOutcome::Applied(enabled)));
        }
        (PendingCall::CloseConnection(tx), ControlMessage::ConnectionClosed { closed, .. }) => {
            let _ = tx.send(Ok(closed));
        }
        (
            PendingCall::CloseAllConnections(waiters),
            ControlMessage::AllConnectionsClosed { count },
        ) => {
            for tx in waiters {
                let _ = tx.send(Ok(count));
            }
        }
        (PendingCall::Shutdown(tx), ControlMessage::Complete) => {
            let reported_error = *inner
                .session_error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let outcome = ShutdownOutcome::Complete { reported_error };
            *inner
                .shutdown_outcome
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(outcome);
            let _ = tx.send(Ok(outcome));
        }
        (call, _) => {
            call.fail(IpcError::InvalidMessage);
        }
    }
    Ok(())
}

fn fail_pending_shutdown(inner: &ClientInner, error: IpcError) {
    let shutdown_keys: Vec<u64> = {
        let pending = inner
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pending
            .iter()
            .filter_map(|(&id, call)| matches!(call, PendingCall::Shutdown(_)).then_some(id))
            .collect()
    };
    for key in shutdown_keys {
        if let Some(call) = inner
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&key)
        {
            call.fail(error);
        }
    }
}

fn fail_all_waiters(inner: &ClientInner, error: IpcError, reported_error: Option<ErrorCode>) {
    let queued = {
        let mut outbound = inner
            .outbound
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if outbound.closed.is_none() {
            outbound.closed = Some(error);
        }
        outbound.queue.drain_waiters()
    };
    for (_, waiters) in queued {
        for waiter in waiters {
            resolve_waiter_on_disconnect(waiter, inner, error, reported_error);
        }
    }

    let pending: Vec<(u64, PendingCall)> = inner
        .pending
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .drain()
        .collect();
    for (_, call) in pending {
        match call {
            PendingCall::Shutdown(tx) if error == IpcError::PeerDisconnected => {
                let outcome = ShutdownOutcome::CurrentSessionDisconnected { reported_error };
                *inner
                    .shutdown_outcome
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(outcome);
                let _ = tx.send(Ok(outcome));
            }
            other => other.fail(error),
        }
    }
}

fn resolve_waiter_on_disconnect(
    waiter: ClientWaiter,
    inner: &ClientInner,
    error: IpcError,
    reported_error: Option<ErrorCode>,
) {
    match waiter {
        ClientWaiter::Shutdown(tx) if error == IpcError::PeerDisconnected => {
            let outcome = ShutdownOutcome::CurrentSessionDisconnected { reported_error };
            *inner
                .shutdown_outcome
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(outcome);
            let _ = tx.send(Ok(outcome));
        }
        other => other.fail(error),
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
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (kind, raw_os_error);
        false
    }
}

impl ControlSession {
    fn next_stream_id(&self) -> u64 {
        self.inner.next_stream_id.fetch_add(2, Ordering::Relaxed)
    }

    fn enqueue_simple(
        &self,
        message: ControlMessage,
        waiter: ClientWaiter,
    ) -> Result<(), IpcError> {
        let mut outbound = self
            .inner
            .outbound
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(err) = outbound.closed {
            drop(outbound);
            waiter.fail(err);
            return Err(err);
        }
        let stream_id = self.next_stream_id();
        outbound
            .queue
            .push_frame(IpcFrame::request(stream_id, message), Some(waiter));
        drop(outbound);
        self.inner.outbound_notify.notify_one();
        Ok(())
    }

    /// 发送完整配置快照，并等待网络模块完成校验和原子应用。
    pub async fn apply_snapshot(&self, snapshot: &DataPlaneSnapshot) -> Result<(), IpcError> {
        snapshot.validate().map_err(|_| IpcError::InvalidSnapshot)?;
        let frame_check = IpcFrame::request(
            1,
            ControlMessage::ApplySnapshot {
                snapshot: snapshot.clone(),
            },
        );
        super::encode_frame(&frame_check)?;

        self.inner
            .data_plane_state
            .send_replace(DataPlaneState::Starting);
        let (tx, rx) = oneshot::channel();
        self.enqueue_simple(
            ControlMessage::ApplySnapshot {
                snapshot: snapshot.clone(),
            },
            ClientWaiter::ApplySnapshot(tx),
        )?;
        rx.await.map_err(|_| IpcError::PeerDisconnected)??;
        Ok(())
    }

    /// 通知网络模块核心暂不可用并等待确认。
    pub async fn core_unavailable(&self) -> Result<(), IpcError> {
        let (tx, rx) = oneshot::channel();
        self.enqueue_simple(
            ControlMessage::CoreUnavailable,
            ClientWaiter::CoreUnavailable(tx),
        )?;
        rx.await.map_err(|_| IpcError::PeerDisconnected)??;
        Ok(())
    }

    /// 通知核心全量重载 `rule.yaml`（`None`）或批量增量重载指定规则集（`Some(names)`）。
    pub async fn reload_rules(&self, rulesets: Option<Vec<String>>) -> Result<(), IpcError> {
        let (tx, rx) = oneshot::channel();
        self.enqueue_simple(
            ControlMessage::ReloadRules { rulesets },
            ClientWaiter::ReloadRules(tx),
        )?;
        rx.await.map_err(|_| IpcError::PeerDisconnected)?
    }

    /// 通知核心从磁盘热重载 `data/probe-config.yaml`。
    pub async fn reload_probe_config(&self) -> Result<(), IpcError> {
        let (tx, rx) = oneshot::channel();
        self.enqueue_simple(
            ControlMessage::ReloadProbeConfig,
            ClientWaiter::ReloadProbeConfig(tx),
        )?;
        rx.await.map_err(|_| IpcError::PeerDisconnected)?
    }

    /// 切换核心路由模式；若发送前被更新的 `SetMode` 覆盖则返回 `SetModeOutcome::Superseded`。
    pub async fn set_mode(&self, mode: RoutingMode) -> Result<SetModeOutcome, IpcError> {
        let (tx, rx) = oneshot::channel();
        let superseded = {
            let mut outbound = self
                .inner
                .outbound
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(err) = outbound.closed {
                return Err(err);
            }
            let stream_id = self.next_stream_id();
            outbound.queue.push_set_mode(
                IpcFrame::request(stream_id, ControlMessage::SetMode { mode }),
                ClientWaiter::SetMode(tx),
            )
        };
        if let Some(ClientWaiter::SetMode(old_tx)) = superseded {
            let _ = old_tx.send(Ok(SetModeOutcome::Superseded));
        }
        self.inner.outbound_notify.notify_one();
        rx.await.map_err(|_| IpcError::PeerDisconnected)?
    }

    /// 热更新核心 QUIC 代理出站拦截开关；发送前被更新请求覆盖时返回 `SetBlockQuicProxyOutcome::Superseded`。
    pub async fn set_block_quic_proxy(
        &self,
        enabled: bool,
    ) -> Result<SetBlockQuicProxyOutcome, IpcError> {
        let (tx, rx) = oneshot::channel();
        let superseded = {
            let mut outbound = self
                .inner
                .outbound
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(err) = outbound.closed {
                return Err(err);
            }
            let stream_id = self.next_stream_id();
            outbound.queue.push_set_block_quic_proxy(
                IpcFrame::request(stream_id, ControlMessage::SetBlockQuicProxy { enabled }),
                ClientWaiter::SetBlockQuicProxy(tx),
            )
        };
        if let Some(ClientWaiter::SetBlockQuicProxy(old_tx)) = superseded {
            let _ = old_tx.send(Ok(SetBlockQuicProxyOutcome::Superseded));
        }
        self.inner.outbound_notify.notify_one();
        rx.await.map_err(|_| IpcError::PeerDisconnected)?
    }

    /// 拉取核心当前已加载的规则列表（自动重组流式分片；未发送前会合并并发请求）。
    pub async fn get_rules(&self) -> Result<Vec<RuleSnapshotEntry>, IpcError> {
        let (tx, rx) = oneshot::channel();
        {
            let mut outbound = self
                .inner
                .outbound
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(err) = outbound.closed {
                return Err(err);
            }
            let stream_id = self.next_stream_id();
            let _ = outbound.queue.push_get_rules(
                IpcFrame::request(stream_id, ControlMessage::GetRules),
                ClientWaiter::GetRules(tx),
            );
        }
        self.inner.outbound_notify.notify_one();
        rx.await.map_err(|_| IpcError::PeerDisconnected)?
    }

    /// 关闭指定 ID 的活跃连接。
    pub async fn close_connection(&self, id: u64) -> Result<bool, IpcError> {
        let (tx, rx) = oneshot::channel();
        self.enqueue_simple(
            ControlMessage::CloseConnection { id },
            ClientWaiter::CloseConnection(tx),
        )?;
        rx.await.map_err(|_| IpcError::PeerDisconnected)?
    }

    /// 关闭当前全部活跃连接并返回关闭数量（未发送前会合并并发请求）。
    pub async fn close_all_connections(&self) -> Result<usize, IpcError> {
        let (tx, rx) = oneshot::channel();
        {
            let mut outbound = self
                .inner
                .outbound
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(err) = outbound.closed {
                return Err(err);
            }
            let stream_id = self.next_stream_id();
            let _ = outbound.queue.push_close_all(
                IpcFrame::request(stream_id, ControlMessage::CloseAllConnections),
                ClientWaiter::CloseAllConnections(tx),
            );
        }
        self.inner.outbound_notify.notify_one();
        rx.await.map_err(|_| IpcError::PeerDisconnected)?
    }

    /// 等待一条网络模块发布的数据面状态并保留最新状态。
    pub async fn receive_data_plane_state(&self) -> Result<DataPlaneState, IpcError> {
        let mut state_rx = self.state_events_rx.lock().await;
        let mut error_rx = self.inner.session_error_tx.subscribe();
        let mut disc_rx = self.inner.disconnected.subscribe();

        if let Some(code) = *self
            .inner
            .session_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            && !state_rx.has_changed().unwrap_or(false)
        {
            return Err(IpcError::RemoteError(code));
        }

        loop {
            if state_rx.has_changed().unwrap_or(false) {
                return Ok(*state_rx.borrow_and_update());
            }
            if *disc_rx.borrow() {
                if let Some(code) = *self
                    .inner
                    .session_error
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                {
                    return Err(IpcError::RemoteError(code));
                }
                let fatal = *self
                    .inner
                    .fatal_error
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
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
    pub fn helper_memory_bytes(&self) -> u64 {
        self.inner.telemetry.memory_bytes()
    }

    /// 订阅服务端主动推送的实时日志流。
    pub fn subscribe_logs(&self) -> broadcast::Receiver<HelperLogLine> {
        self.inner.telemetry.subscribe_logs()
    }

    /// 返回当前控制会话已记录的服务端错误码（如有）。
    pub fn session_error(&self) -> Option<ErrorCode> {
        *self
            .inner
            .session_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 在控制会话空闲期间等待当前已认证会话断开。
    ///
    /// 仅在会话结束时返回 `Ok(reported_error)`；
    /// 收到会话级 `Error` 时记录错误码并继续等待，不将 `Error` 视为退出信号。
    pub async fn wait_disconnected(&self) -> Result<Option<ErrorCode>, IpcError> {
        let mut disc_rx = self.inner.disconnected.subscribe();
        let _ = disc_rx.wait_for(|done| *done).await;
        if let Some(fatal) = *self
            .inner
            .fatal_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            && fatal != IpcError::PeerDisconnected
        {
            return Err(fatal);
        }
        Ok(*self
            .inner
            .session_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()))
    }

    /// 请求网络模块自行退出；只以 Complete 或当前认证会话断开确认退出。
    pub async fn shutdown(&self) -> Result<ShutdownOutcome, IpcError> {
        let _guard = self.inner.shutdown_lock.lock().await;
        if let Some(outcome) = *self
            .inner
            .shutdown_outcome
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
        {
            return Ok(outcome);
        }
        if *self.inner.disconnected.borrow() {
            if let Some(fatal) = *self
                .inner
                .fatal_error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                && fatal != IpcError::PeerDisconnected
            {
                return Err(fatal);
            }
            let reported_error = *self
                .inner
                .session_error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let outcome = ShutdownOutcome::CurrentSessionDisconnected { reported_error };
            *self
                .inner
                .shutdown_outcome
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(outcome);
            return Ok(outcome);
        }

        let (tx, rx) = oneshot::channel();
        if let Err(error) =
            self.enqueue_simple(ControlMessage::Shutdown, ClientWaiter::Shutdown(tx))
        {
            if error == IpcError::PeerDisconnected {
                let reported_error = *self
                    .inner
                    .session_error
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let outcome = ShutdownOutcome::CurrentSessionDisconnected { reported_error };
                *self
                    .inner
                    .shutdown_outcome
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(outcome);
                return Ok(outcome);
            }
            return Err(error);
        }
        match rx.await {
            Ok(result) => result,
            Err(_) => {
                if let Some(fatal) = *self
                    .inner
                    .fatal_error
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    && fatal != IpcError::PeerDisconnected
                {
                    return Err(fatal);
                }
                let reported_error = *self
                    .inner
                    .session_error
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let outcome = ShutdownOutcome::CurrentSessionDisconnected { reported_error };
                *self
                    .inner
                    .shutdown_outcome
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(outcome);
                Ok(outcome)
            }
        }
    }
}

impl Drop for ControlSession {
    fn drop(&mut self) {
        // UI模块退出时只关闭控制连接，不等待网络模块的清理或 EOF。
        self.inner.stop_tx.send_replace(true);
    }
}

#[cfg(test)]
#[path = "client_test.rs"]
mod tests;
