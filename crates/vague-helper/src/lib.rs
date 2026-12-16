mod args;
mod client;
mod client_telemetry;
#[cfg(feature = "integration-tests")]
#[doc(hidden)]
pub mod endpoint;
#[cfg(not(feature = "integration-tests"))]
mod endpoint;
mod launch;
mod protocol;
mod proxy;
mod server;
mod task;
#[cfg(windows)]
pub mod uwp;

mod tun;

pub use args::{
    ElevationTask, EndpointBasename, HelperCommand, HelperError, NetworkModuleArgs, SessionToken,
    StartNetworkModuleArgs, UwpTaskArgs, WindowsUserSid, parse_from,
};
pub use client::{
    ControlSession, SetBlockQuicProxyOutcome, SetModeOutcome, ShutdownOutcome, connect,
};
pub use client_telemetry::HelperLogLine;
pub use launch::{LaunchError, start_elevated_network_module, start_network_module};
pub use protocol::{
    ControlMessage, DataPlaneSnapshot, DataPlaneState, ErrorCode, FLAG_END_STREAM, FLAG_PUSH,
    FRAME_HEADER_LEN, FRAME_VERSION, FrameHeader, FramePriority, FramedConnection,
    HANDSHAKE_STREAM_ID, IpcError, IpcFrame, MAX_FRAME_LENGTH, ProxyListenerSnapshot,
    SnapshotValidationError, SsProxySnapshot, TunRuntimeSnapshot, decode_frame, encode_frame,
    encode_rules_chunks, encode_tracker_snapshot_chunks, is_client_stream_id, is_push_stream_id,
};
pub use server::Listener;
#[cfg(windows)]
pub use server::{bind, serve};

/// 执行已解析的固定 helper 命令。
pub fn dispatch(command: HelperCommand) -> Result<(), HelperError> {
    match command {
        HelperCommand::NetworkModule(args) => {
            if let Some(root) = args
                .data_dir()
                .and_then(std::path::Path::parent)
                .filter(|root| !root.as_os_str().is_empty())
            {
                vague_common::log::init(root);
            }

            #[cfg(unix)]
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| HelperError::RuntimeUnavailable)?;
            #[cfg(windows)]
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|_| HelperError::RuntimeUnavailable)?;
            let result = runtime.block_on(server::serve(args));
            // 刷新超时只会丢弃等待任务，不会取消已启动的 FlushFileBuffers。
            // shutdown_background 不等待该 OS 调用；网络模块随后返回 main，由进程退出关闭句柄。
            runtime.shutdown_background();
            result.map_err(|_| HelperError::ControlSessionFailed)
        }
        HelperCommand::Elevation(task) => task::execute(task),
    }
}
