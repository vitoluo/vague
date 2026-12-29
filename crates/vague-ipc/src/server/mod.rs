mod outbound;
mod session;

use interprocess::local_socket::tokio::Listener as TokioListener;
use interprocess::local_socket::traits::tokio::Listener as _;

#[cfg(unix)]
use crate::endpoint;
use crate::{FramedConnection, IpcError, NetworkModuleArgs};

pub use outbound::ServerOutbound;
pub use session::{
    DEFAULT_CANDIDATE_AUTH_TIMEOUT, DEFAULT_EXIT_TIMEOUT, DEFAULT_FIRST_SESSION_TIMEOUT,
    ServerFrameReader, SessionConfig, SessionController, SessionStop, serve_session,
};

pub struct Listener {
    inner: TokioListener,
    // 字段按声明顺序释放，先关闭监听器，再删除 socket 路径。
    #[cfg(unix)]
    _socket_cleanup: Option<endpoint::UnixSocketCleanup>,
}

impl Listener {
    /// 接受一个本机客户端并建立有 1 MiB 单帧上限的 typed transport。
    pub async fn accept(&self) -> Result<FramedConnection, IpcError> {
        self.inner
            .accept()
            .await
            .map(FramedConnection::new)
            .map_err(|_| IpcError::EndpointUnavailable)
    }
}

/// 创建 Windows 本机监听端点。
#[cfg(windows)]
pub fn bind(args: &NetworkModuleArgs) -> Result<Listener, IpcError> {
    crate::endpoint::bind(args).map(|inner| Listener { inner })
}

/// 创建 Unix 本机监听端点；调用方必须是独立网络模块进程的单线程启动路径。
#[cfg(unix)]
pub fn bind_unix_server(args: &NetworkModuleArgs) -> Result<Listener, IpcError> {
    let (inner, socket_cleanup) = endpoint::bind_unix_server(args)?;
    Ok(Listener {
        inner,
        _socket_cleanup: Some(socket_cleanup),
    })
}

/// 创建仅用于测试的 Unix 本机监听端点（复用运行目录校验、0o666 权限与 `UnixSocketCleanup`）。
#[cfg(all(unix, any(test, feature = "integration-tests")))]
#[cfg_attr(
    not(feature = "integration-tests"),
    allow(dead_code, reason = "仅在 Unix 集成测试 feature 下由 tests/*.rs 调用")
)]
pub fn bind_for_test(args: &NetworkModuleArgs) -> Result<Listener, IpcError> {
    use std::ffi::CString;
    use std::os::unix::fs::PermissionsExt;

    use interprocess::local_socket::{GenericFilePath, ListenerOptions, ToFsName};

    let runtime_dir = args.runtime_dir().ok_or(IpcError::InvalidEndpoint)?;
    let directory = endpoint::open_validated_runtime_directory(runtime_dir)?;
    let socket_path = runtime_dir.join(args.basename().as_str());
    let cleanup_basename =
        CString::new(args.basename().as_str()).map_err(|_| IpcError::InvalidEndpoint)?;
    let name = socket_path
        .clone()
        .to_fs_name::<GenericFilePath>()
        .map_err(|_| IpcError::InvalidEndpoint)?;
    let listener = ListenerOptions::new()
        .name(name)
        .reclaim_name(false)
        .try_overwrite(false)
        .create_tokio()
        .map_err(|_| IpcError::EndpointUnavailable)?;
    let cleanup = endpoint::UnixSocketCleanup {
        directory,
        basename: cleanup_basename,
    };
    if std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o666)).is_err() {
        drop(listener);
        drop(cleanup);
        return Err(IpcError::PermissionConfigurationFailed);
    }
    Ok(Listener {
        inner: listener,
        _socket_cleanup: Some(cleanup),
    })
}

#[cfg(test)]
#[path = "server_test.rs"]
mod tests;
