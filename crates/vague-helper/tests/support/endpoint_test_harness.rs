use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use interprocess::local_socket::tokio::Listener as TokioListener;
use interprocess::local_socket::traits::tokio::Listener as TokioListenerExt;
use interprocess::local_socket::{GenericFilePath, ListenerOptions, ToFsName};
use vague_helper::{FramedConnection, IpcError, NetworkModuleArgs};

pub struct TestListener {
    inner: TokioListener,
    _cleanup: SocketPathCleanup,
}

struct SocketPathCleanup(PathBuf);

impl Drop for SocketPathCleanup {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_file(&self.0)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            vague_common::log::error(format_args!("删除集成测试 socket 失败：{error}"));
        }
    }
}

impl TestListener {
    pub async fn accept(&self) -> Result<FramedConnection, IpcError> {
        self.inner
            .accept()
            .await
            .map(FramedConnection::new)
            .map_err(|_| IpcError::EndpointUnavailable)
    }
}

pub fn bind(args: &NetworkModuleArgs) -> Result<TestListener, IpcError> {
    let path = args
        .runtime_dir()
        .ok_or(IpcError::InvalidEndpoint)?
        .join(args.basename().as_str());
    let name = path
        .clone()
        .to_fs_name::<GenericFilePath>()
        .map_err(|_| IpcError::InvalidEndpoint)?;
    let listener = ListenerOptions::new()
        .name(name)
        .reclaim_name(false)
        .try_overwrite(false)
        .create_tokio()
        .map_err(|_| IpcError::EndpointUnavailable)?;
    if std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).is_err() {
        drop(listener);
        let _ = std::fs::remove_file(&path);
        return Err(IpcError::PermissionConfigurationFailed);
    }
    Ok(TestListener {
        inner: listener,
        _cleanup: SocketPathCleanup(path),
    })
}
