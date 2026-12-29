use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

use super::Listener;
use super::outbound::{ServerOutbound, run_server_writer};
use crate::protocol::{FramedReader, receive_split};
use crate::{
    ControlMessage, ErrorCode, FramedConnection, HANDSHAKE_STREAM_ID, IpcError, IpcFrame,
    SessionToken,
};

pub const DEFAULT_CANDIDATE_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_FIRST_SESSION_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_EXIT_TIMEOUT: Duration = Duration::from_secs(5);

/// 服务端控制会话参数配置。
#[derive(Clone, Copy, Debug)]
pub struct SessionConfig {
    pub candidate_auth_timeout: Duration,
    pub first_session_timeout: Duration,
    pub exit_timeout: Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            candidate_auth_timeout: DEFAULT_CANDIDATE_AUTH_TIMEOUT,
            first_session_timeout: DEFAULT_FIRST_SESSION_TIMEOUT,
            exit_timeout: DEFAULT_EXIT_TIMEOUT,
        }
    }
}

/// 会话结束触发原因。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionStop {
    Shutdown(u64),
    Eof,
    ProtocolError(IpcError),
    Failed(ErrorCode),
}

/// 已认证会话的读端包装。
pub struct ServerFrameReader {
    inner: FramedReader,
}

impl ServerFrameReader {
    pub async fn receive(&mut self) -> Result<Option<IpcFrame>, IpcError> {
        receive_split(&mut self.inner).await
    }
}

/// 无业务依赖的 IPC 会话宿主回调接口，由上层实现数据面调度。
pub trait SessionController: Send + 'static {
    fn run<'a>(
        &'a mut self,
        listener: &'a Listener,
        reader: &'a mut ServerFrameReader,
        outbound: Arc<ServerOutbound>,
    ) -> Pin<Box<dyn Future<Output = SessionStop> + Send + 'a>>;

    fn finish(
        self: Box<Self>,
        stop: SessionStop,
        exit_deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorCode>> + Send>>;

    fn abort_now(&self) {}
}

/// 在已绑定监听器上接受首个通过 token 认证的会话，并运行至关闭或断开。
pub async fn serve_session(
    listener: Listener,
    expected_token: SessionToken,
    config: SessionConfig,
    mut controller: Box<dyn SessionController>,
) -> Result<(), IpcError> {
    let first_session_deadline = Instant::now() + config.first_session_timeout;
    let Some(mut connection) = accept_first_authenticated_connection(
        &listener,
        Arc::new(expected_token),
        config.candidate_auth_timeout,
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

    let (reader, mut writer) = connection.split();
    let mut frame_reader = ServerFrameReader { inner: reader };
    let outbound = Arc::new(ServerOutbound::new());
    let stop = tokio::select! {
        biased;
        stop = controller.run(&listener, &mut frame_reader, Arc::clone(&outbound)) => stop,
        writer_error = run_server_writer(&mut writer, &outbound) => match writer_error {
            IpcError::PeerDisconnected => SessionStop::Eof,
            other => SessionStop::ProtocolError(other),
        },
    };
    let connection = FramedConnection::reunite(frame_reader.inner, writer)?;
    // 先停接入再开始退出期限，保证清理与最终确认帧共享同一个截止时间。
    drop(listener);
    finish_with_connection(connection, stop, config, controller).await
}

async fn finish_with_connection(
    mut connection: FramedConnection,
    stop: SessionStop,
    config: SessionConfig,
    controller: Box<dyn SessionController>,
) -> Result<(), IpcError> {
    let exit_deadline = Instant::now() + config.exit_timeout;
    controller.abort_now();
    let peer_disconnected = matches!(stop, SessionStop::Eof);
    let shutdown_stream_id = match stop {
        SessionStop::Shutdown(id) => Some(id),
        _ => None,
    };
    let completion_result = timeout_at(exit_deadline, async {
        let finish_code = controller.finish(stop, exit_deadline).await.err();
        let error_code = finish_code.or(match stop {
            SessionStop::Failed(code) => Some(code),
            SessionStop::ProtocolError(_) => Some(ErrorCode::InvalidMessage),
            SessionStop::Shutdown(_) | SessionStop::Eof => None,
        });
        if let Some(code) = error_code {
            if !peer_disconnected {
                let _ = connection
                    .send(&IpcFrame::handshake(ControlMessage::Error { code }))
                    .await;
            }
            return Err(IpcError::RemoteError(code));
        }
        if let Some(stream_id) = shutdown_stream_id {
            connection
                .send(&IpcFrame::response(stream_id, ControlMessage::Complete))
                .await?;
            connection.flush_transport().await?;
        }
        Ok(())
    })
    .await
    .unwrap_or(Err(IpcError::DeadlineExceeded));

    // 成功路径的真实刷新已清 dirty；其余路径明确放弃未确认帧，避免 named pipe linger。
    connection.assume_flushed();
    drop(connection);
    completion_result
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
    timeout_at(
        deadline,
        connection.send(&IpcFrame::handshake(ControlMessage::Ready)),
    )
    .await
    .unwrap_or(Err(IpcError::DeadlineExceeded))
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
        Ok(Ok(Some(frame))) => {
            if frame.header.stream_id != HANDSHAKE_STREAM_ID || !frame.header.is_end_stream() {
                vague_common::log::warning(format_args!(
                    "拒绝网络模块控制会话候选连接：reason=invalid_handshake stream_id={} end_stream={}",
                    frame.header.stream_id,
                    frame.header.is_end_stream(),
                ));
            } else {
                vague_common::log::warning(format_args!(
                    "拒绝网络模块控制会话候选连接：reason=auth_mismatch"
                ));
            }
            None
        }
        Ok(Ok(None)) => {
            vague_common::log::warning(format_args!(
                "拒绝网络模块控制会话候选连接：reason=eof"
            ));
            None
        }
        Ok(Err(error)) => {
            vague_common::log::warning(format_args!(
                "拒绝网络模块控制会话候选连接：reason=transport_error error={error}"
            ));
            None
        }
        Err(_) => {
            vague_common::log::warning(format_args!(
                "拒绝网络模块控制会话候选连接：reason=timeout"
            ));
            None
        }
    }
}

async fn cancel_and_join_candidates(candidates: &mut JoinSet<Option<FramedConnection>>) {
    candidates.abort_all();
    while candidates.join_next().await.is_some() {}
}
