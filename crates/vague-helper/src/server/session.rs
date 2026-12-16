use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant as StdInstant};

use tokio::sync::{broadcast, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

use super::super::{
    ControlMessage, DataPlaneState, ErrorCode, FramedConnection, HANDSHAKE_STREAM_ID, IpcError,
    IpcFrame, NetworkModuleArgs, SessionToken, endpoint,
};
use super::dispatch::{
    module_task_failure, record_module_failure, run_server_control, run_server_writer,
    send_session_error,
};
use super::runner::data_plane_runner;
use super::types::{
    CANDIDATE_AUTH_TIMEOUT, CoreUnavailableAcks, DataPlaneControl, DataPlaneInputs,
    EntryReadiness, FIRST_SESSION_TIMEOUT, Listener, ModuleFailure, ModuleRunner, ModuleTask,
    NETWORK_MODULE_EXIT_TIMEOUT, PolicySyncState, ProxyApplyStatus, ServerOutbound, SessionEvent,
};

const LOG_BROADCAST_CAPACITY: usize = 1024;

#[derive(Clone)]
pub(super) struct ServerLogLine {
    pub(super) time: String,
    pub(super) level: String,
    pub(super) message: String,
}

static LOG_BROADCAST: OnceLock<broadcast::Sender<ServerLogLine>> = OnceLock::new();

fn ensure_log_broadcast() -> &'static broadcast::Sender<ServerLogLine> {
    LOG_BROADCAST.get_or_init(|| {
        let (tx, _) = broadcast::channel(LOG_BROADCAST_CAPACITY);
        let hook_tx = tx.clone();
        vague_common::log::set_hook(Some(Arc::new(move |time, level, message| {
            let _ = hook_tx.send(ServerLogLine {
                time: time.to_owned(),
                level: level.to_owned(),
                message: message.to_owned(),
            });
        })));
        tx
    })
}

pub(super) fn cleanup_deadline(triggered_at: Instant, exit_timeout: Duration) -> Instant {
    triggered_at + exit_timeout
}

/// 创建 Windows 本机监听端点。
#[cfg(windows)]
pub fn bind(args: &NetworkModuleArgs) -> Result<Listener, IpcError> {
    endpoint::bind(args).map(|inner| Listener { inner })
}

/// 运行最小网络模块控制服务，直到 Shutdown 或当前认证会话 EOF。
#[cfg(windows)]
pub async fn serve(args: NetworkModuleArgs) -> Result<(), IpcError> {
    let listener = bind(&args)?;
    serve_bound(
        listener,
        args,
        CANDIDATE_AUTH_TIMEOUT,
        NETWORK_MODULE_EXIT_TIMEOUT,
        Some(data_plane_runner()),
        true,
        true,
    )
    .await
}

/// 运行 Unix网络模块控制服务；此入口仅由独立 helper 进程的 current-thread runtime 调用。
#[cfg(unix)]
pub(crate) async fn serve(args: NetworkModuleArgs) -> Result<(), IpcError> {
    let (inner, socket_cleanup) = endpoint::bind_unix_server(&args)?;
    let listener = Listener {
        inner,
        _socket_cleanup: Some(socket_cleanup),
    };
    serve_bound(
        listener,
        args,
        CANDIDATE_AUTH_TIMEOUT,
        NETWORK_MODULE_EXIT_TIMEOUT,
        Some(data_plane_runner()),
        true,
        true,
    )
    .await
}

async fn accept_first_authenticated_connection(
    listener: &Listener,
    expected_token: Arc<SessionToken>,
    candidate_auth_timeout: Duration,
    first_session_deadline: Instant,
) -> Result<Option<FramedConnection>, IpcError> {
    let mut candidates = JoinSet::new();
    let connection = loop {
        tokio::select! {
            _ = tokio::time::sleep_until(first_session_deadline) => break Ok(None),
            accepted = listener.accept() => match accepted {
                Ok(connection) => {
                    let expected_token = Arc::clone(&expected_token);
                    let deadline = first_session_deadline.min(Instant::now() + candidate_auth_timeout);
                    candidates.spawn(authenticate_candidate(connection, expected_token, deadline));
                }
                Err(error) => break Err(error),
            },
            candidate = candidates.join_next(), if !candidates.is_empty() => {
                if let Some(Ok(Some(connection))) = candidate {
                    break Ok(Some(connection));
                }
            }
        }
    };
    cancel_and_join_candidates(&mut candidates).await;
    connection
}

async fn send_ready_handshake(
    connection: &mut FramedConnection,
    deadline: Instant,
) -> Result<(), IpcError> {
    // Ready 只确认当前控制会话已认证；数据面状态通过独立消息报告。
    timeout_at(
        deadline,
        connection.send(&IpcFrame::handshake(ControlMessage::Ready)),
    )
    .await
    .unwrap_or(Err(IpcError::DeadlineExceeded))
}

fn create_data_plane_and_module(
    args: &NetworkModuleArgs,
    module_runner: Option<ModuleRunner>,
    proxy_apply_required: bool,
) -> (DataPlaneControl, watch::Receiver<DataPlaneState>, Option<ModuleTask>) {
    let (input_sender, inputs) = watch::channel(DataPlaneInputs {
        snapshot: None,
        revision: 0,
        snapshot_revision: 0,
        core_unavailable_revision: 0,
        core_available: true,
        readiness: EntryReadiness::default(),
    });
    let (state_sender, state_receiver) = watch::channel(DataPlaneState::Stopped);
    let (unavailable_acks, _) = watch::channel(CoreUnavailableAcks::default());
    let (proxy_apply, _) = watch::channel(ProxyApplyStatus::default());
    let (pipeline_sender, _) = watch::channel(None);
    let data_plane = DataPlaneControl {
        inputs,
        input_sender,
        states: state_sender,
        unavailable_acks,
        proxy_apply,
        pipeline: pipeline_sender,
        policy_sync: Arc::new(Mutex::new(PolicySyncState::default())),
        proxy_stop_handle: Arc::new(Mutex::new(None)),
        proxy_apply_required,
        session_token: args.token().clone(),
    };
    let module = module_runner.map(|run| {
        let (shutdown, receiver) = watch::channel(false);
        let data_dir = args.data_dir().map(PathBuf::from);
        let exit_deadline = Arc::new(OnceLock::new());
        ModuleTask {
            shutdown,
            exit_deadline: Arc::clone(&exit_deadline),
            task: tokio::spawn(run(data_dir, receiver, exit_deadline, data_plane.clone())),
        }
    });
    (data_plane, state_receiver, module)
}

fn spawn_exit_watchdog(
    exit_deadline_std: StdInstant,
) -> Option<(std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>)> {
    let (cancel_sender, cancel_receiver) = std::sync::mpsc::channel();
    match std::thread::Builder::new()
        .name("helper-exit-deadline".to_owned())
        .spawn(move || {
            let remaining = exit_deadline_std.saturating_duration_since(StdInstant::now());
            if cancel_receiver.recv_timeout(remaining).is_err() {
                std::process::exit(1);
            }
        }) {
        Ok(watchdog) => Some((cancel_sender, watchdog)),
        Err(error) => {
            vague_common::log::error(format_args!(
                "启动网络模块退出期限看门狗失败，继续依赖 Tokio 截止：{error}"
            ));
            None
        }
    }
}

struct SessionShutdownOutcome {
    peer_disconnected: bool,
    module_failed: bool,
    shutdown_stream_id: Option<u64>,
    module_error_code: Option<ErrorCode>,
    failure: Option<ModuleFailure>,
}

fn classify_session_event(
    event: SessionEvent,
    data_plane: &DataPlaneControl,
) -> SessionShutdownOutcome {
    let module_failed = matches!(&event, SessionEvent::Module(_));
    let shutdown_stream_id = match &event {
        SessionEvent::Shutdown(stream_id) => Some(*stream_id),
        _ => None,
    };
    let peer_disconnected = matches!(&event, SessionEvent::Eof);
    let mut module_error_code =
        matches!(&event, SessionEvent::ProtocolError(_)).then_some(ErrorCode::InvalidMessage);
    let failure = match event {
        SessionEvent::Shutdown(_) | SessionEvent::Eof => None,
        SessionEvent::ProtocolError(error) => Some(ModuleFailure::runtime(
            std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string()),
        )),
        SessionEvent::Module(result) => {
            let err = module_task_failure(result);
            Some(record_module_failure(err, data_plane, &mut module_error_code))
        }
    };
    SessionShutdownOutcome {
        peer_disconnected,
        module_failed,
        shutdown_stream_id,
        module_error_code,
        failure,
    }
}

async fn await_module_and_send_final_frame(
    connection: &mut FramedConnection,
    data_plane: &DataPlaneControl,
    module: &mut Option<ModuleTask>,
    outcome: &mut SessionShutdownOutcome,
) -> Result<(), IpcError> {
    let cleanup_err = match module.as_mut() {
        Some(m) if !outcome.module_failed => match (&mut m.task).await {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error),
            Err(error) => Some(ModuleFailure::shutdown(std::io::Error::other(format!(
                "网络模块任务回收失败：{error}"
            )))),
        },
        _ => None,
    };
    if let Some(error) = cleanup_err {
        let mf = record_module_failure(error, data_plane, &mut outcome.module_error_code);
        if outcome.failure.is_none() {
            outcome.failure = Some(mf);
        }
    }
    if let Some(code) = outcome.module_error_code {
        if !outcome.peer_disconnected {
            let _ = send_session_error(connection, code).await;
        }
    } else if let Some(stream_id) = outcome.shutdown_stream_id
        && outcome.failure.is_none()
    {
        connection.send(&IpcFrame::response(stream_id, ControlMessage::Complete)).await?;
        connection.flush_transport().await?;
    }
    Ok(())
}

async fn finish_session_shutdown(
    mut connection: FramedConnection,
    data_plane: &DataPlaneControl,
    mut module: Option<ModuleTask>,
    event: SessionEvent,
    exit_timeout: Duration,
    force_exit_on_timeout: bool,
) -> Result<(), IpcError> {
    let exit_deadline = cleanup_deadline(Instant::now(), exit_timeout);
    let exit_deadline_std = exit_deadline.into_std();
    let watchdog = force_exit_on_timeout.then(|| spawn_exit_watchdog(exit_deadline_std)).flatten();
    let mut outcome = classify_session_event(event, data_plane);

    if force_exit_on_timeout {
        data_plane.stop_active_proxy_now();
    }
    if let Some(module) = module.as_ref() {
        module.exit_deadline.get_or_init(|| exit_deadline_std);
        module.shutdown.send_replace(true);
    }
    let completion_result = timeout_at(
        exit_deadline,
        await_module_and_send_final_frame(&mut connection, data_plane, &mut module, &mut outcome),
    )
    .await
    .unwrap_or(Err(IpcError::DeadlineExceeded));

    if let Some((cancel_sender, handle)) = watchdog {
        let _ = cancel_sender.send(());
        let _ = handle.join();
    }
    if completion_result == Err(IpcError::DeadlineExceeded) && force_exit_on_timeout {
        connection.assume_flushed();
        drop(connection);
        std::process::exit(1);
    }
    // 成功路径的真实刷新已清 dirty；其余路径明确放弃未确认帧，避免 named pipe linger。
    connection.assume_flushed();
    drop(connection);
    completion_result?;
    match outcome.failure {
        Some(error) => Err(IpcError::RemoteError(error.error_code())),
        None => Ok(()),
    }
}

pub(super) async fn serve_bound(
    listener: Listener,
    args: NetworkModuleArgs,
    candidate_auth_timeout: Duration,
    exit_timeout: Duration,
    module_runner: Option<ModuleRunner>,
    force_exit_on_timeout: bool,
    proxy_apply_required: bool,
) -> Result<(), IpcError> {
    let first_session_deadline = Instant::now() + FIRST_SESSION_TIMEOUT;
    let Some(mut connection) = accept_first_authenticated_connection(
        &listener,
        Arc::new(args.token().clone()),
        candidate_auth_timeout,
        first_session_deadline,
    )
    .await?
    else {
        return Ok(());
    };
    if let Err(error) = send_ready_handshake(&mut connection, first_session_deadline).await {
        drop(listener);
        connection.assume_flushed();
        drop(connection);
        return Err(error);
    }

    let (data_plane, mut state_receiver, mut module) =
        create_data_plane_and_module(&args, module_runner, proxy_apply_required);
    let log_rx = ensure_log_broadcast().subscribe();
    let (mut reader, mut writer) = connection.split();
    let outbound = ServerOutbound::new();
    let event = tokio::select! {
        biased;
        event = run_server_control(&listener, &data_plane, &mut state_receiver, &mut module, &mut reader, &outbound, log_rx) => event,
        writer_error = run_server_writer(&mut writer, &outbound) => match writer_error {
            IpcError::PeerDisconnected => SessionEvent::Eof,
            other => SessionEvent::ProtocolError(other),
        },
    };
    let connection = FramedConnection::reunite(reader, writer)?;
    // 先停接入并通知数据面；其资源回收与5秒总期限从本处同时开始。
    drop(listener);
    finish_session_shutdown(
        connection,
        &data_plane,
        module,
        event,
        exit_timeout,
        force_exit_on_timeout,
    )
    .await
}

async fn authenticate_candidate(
    mut connection: FramedConnection,
    expected_token: Arc<SessionToken>,
    deadline: Instant,
) -> Option<FramedConnection> {
    match timeout_at(deadline, connection.receive()).await {
        Ok(Ok(Some(frame)))
            if frame.header.stream_id == HANDSHAKE_STREAM_ID
                && frame.header.is_end_stream()
                && frame.message.auth_matches(&expected_token) =>
        {
            Some(connection)
        }
        Ok(Ok(Some(_))) | Ok(Ok(None)) | Ok(Err(_)) | Err(_) => None,
    }
}

async fn cancel_and_join_candidates(candidates: &mut JoinSet<Option<FramedConnection>>) {
    candidates.abort_all();
    while candidates.join_next().await.is_some() {}
}
