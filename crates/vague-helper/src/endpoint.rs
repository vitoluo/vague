use std::path::PathBuf;

use interprocess::local_socket::tokio::{Listener as TokioListener, Stream as LocalSocketStream};
use interprocess::local_socket::{GenericFilePath, ListenerOptions, Name, ToFsName};

#[cfg(windows)]
use super::HelperError;
use super::{IpcError, NetworkModuleArgs};

pub struct Endpoint {
    name: Name<'static>,
}

impl Endpoint {
    #[doc(hidden)]
    pub fn from_bootstrap(args: &NetworkModuleArgs) -> Result<Self, IpcError> {
        #[cfg(unix)]
        {
            let runtime_dir = args.runtime_dir().ok_or(IpcError::InvalidEndpoint)?;
            let path = runtime_dir.join(args.basename().as_str());
            if !path.is_absolute() {
                return Err(IpcError::InvalidEndpoint);
            }
            let name = path
                .clone()
                .to_fs_name::<GenericFilePath>()
                .map_err(|_| IpcError::InvalidEndpoint)?;
            std::os::unix::net::SocketAddr::from_pathname(&path)
                .map_err(|_| IpcError::EndpointUnavailable)?;
            Ok(Self { name })
        }

        #[cfg(windows)]
        {
            let pipe_path = PathBuf::from(format!(r"\\.\pipe\vague-{}", args.basename().as_str()));
            let name = pipe_path
                .to_fs_name::<GenericFilePath>()
                .map_err(|_| IpcError::InvalidEndpoint)?;
            Ok(Self { name })
        }

        #[cfg(not(any(unix, windows)))]
        {
            let _ = args;
            Err(IpcError::InvalidEndpoint)
        }
    }
}

#[cfg(windows)]
pub(crate) fn bind(args: &NetworkModuleArgs) -> Result<TokioListener, IpcError> {
    let endpoint = Endpoint::from_bootstrap(args)?;

    let options = ListenerOptions::new()
        .name(endpoint.name.clone())
        .reclaim_name(true)
        .try_overwrite(false);

    let options = {
        use interprocess::os::windows::{
            local_socket::ListenerOptionsExt, security_descriptor::SecurityDescriptor,
        };
        use widestring::U16CString;

        let sid = args.ui_user_sid().ok_or(IpcError::InvalidEndpoint)?;
        let sddl = format!("D:P(A;;GRGW;;;{})", sid.as_str());
        let sddl = U16CString::from_str(sddl).map_err(|_| IpcError::InvalidEndpoint)?;
        let descriptor = SecurityDescriptor::deserialize(sddl.as_ucstr())
            .map_err(|_| IpcError::PermissionConfigurationFailed)?;

        // interprocess 2.4.7 的 PipeListenerOptions 默认 accept_remote=false，本机 named pipe 保持拒绝远端连接。
        options.security_descriptor(descriptor)
    };

    let listener = options
        .create_tokio()
        .map_err(|_| IpcError::EndpointUnavailable)?;

    Ok(listener)
}

/// 在固定运行目录中创建网络模块端点；调用方必须是独立网络模块进程的单线程启动路径。
#[cfg(unix)]
pub(crate) fn bind_unix_server(
    args: &NetworkModuleArgs,
) -> Result<(TokioListener, UnixSocketCleanup), IpcError> {
    use std::{
        ffi::CString,
        os::unix::{fs::MetadataExt, io::AsRawFd},
    };

    struct WorkingDirectoryGuard {
        original: std::fs::File,
        restored: bool,
    }

    impl WorkingDirectoryGuard {
        fn restore(&mut self) -> std::io::Result<()> {
            if self.restored {
                return Ok(());
            }
            if unsafe { libc::fchdir(self.original.as_raw_fd()) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            self.restored = true;
            Ok(())
        }
    }

    impl Drop for WorkingDirectoryGuard {
        fn drop(&mut self) {
            if let Err(error) = self.restore() {
                vague_common::log::error(format_args!("恢复原工作目录失败：{error}"));
            }
        }
    }

    let runtime_dir = args.runtime_dir().ok_or(IpcError::InvalidEndpoint)?;
    let basename = PathBuf::from(args.basename().as_str());
    let cleanup_basename =
        CString::new(args.basename().as_str()).map_err(|_| IpcError::InvalidEndpoint)?;
    let name = basename
        .clone()
        .to_fs_name::<GenericFilePath>()
        .map_err(|_| IpcError::InvalidEndpoint)?;

    let directory = open_runtime_directory(runtime_dir)?;
    let metadata = directory
        .metadata()
        .map_err(|_| IpcError::UnsafeRuntimeDirectory)?;
    if !metadata.is_dir() || metadata.uid() == 0 || metadata.mode() & 0o777 != 0o700 {
        return Err(IpcError::UnsafeRuntimeDirectory);
    }
    let mut working_directory = WorkingDirectoryGuard {
        original: std::fs::File::open(".").map_err(|_| IpcError::EndpointUnavailable)?,
        restored: false,
    };
    if unsafe { libc::fchdir(directory.as_raw_fd()) } != 0 {
        return Err(IpcError::UnsafeRuntimeDirectory);
    }

    let options = ListenerOptions::new()
        .name(name)
        .reclaim_name(false)
        .try_overwrite(false);

    // 此处仅在单线程网络模块启动绑定期间调整进程 umask；Drop 确保所有返回路径都恢复原值。
    struct UmaskGuard(libc::mode_t);
    impl Drop for UmaskGuard {
        fn drop(&mut self) {
            unsafe {
                libc::umask(self.0);
            }
        }
    }

    let listener = {
        let _umask = UmaskGuard(unsafe { libc::umask(0o111) });
        options
            .create_tokio()
            .map_err(|_| IpcError::EndpointUnavailable)?
    };
    let cleanup = UnixSocketCleanup {
        directory,
        basename: cleanup_basename,
    };
    if validate_bound_socket(&basename).is_err() {
        drop(listener);
        drop(cleanup);
        return Err(IpcError::PermissionConfigurationFailed);
    }
    if working_directory.restore().is_err() {
        drop(listener);
        drop(cleanup);
        return Err(IpcError::UnsafeRuntimeDirectory);
    }
    Ok((listener, cleanup))
}

#[cfg(unix)]
pub(super) struct UnixSocketCleanup {
    directory: std::fs::File,
    basename: std::ffi::CString,
}

#[cfg(unix)]
impl Drop for UnixSocketCleanup {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;

        let result =
            unsafe { libc::unlinkat(self.directory.as_raw_fd(), self.basename.as_ptr(), 0) };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::NotFound {
                vague_common::log::error(format_args!("删除本机监听端点失败：{error}"));
            }
        }
    }
}

#[cfg(unix)]
fn open_runtime_directory(path: &std::path::Path) -> Result<std::fs::File, IpcError> {
    use std::os::unix::fs::OpenOptionsExt;

    if !path.is_absolute() {
        return Err(IpcError::InvalidEndpoint);
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        normalized.push(component.as_os_str());
    }
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(normalized)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                IpcError::RuntimeDirectoryUnavailable
            } else {
                IpcError::UnsafeRuntimeDirectory
            }
        })
}

#[cfg(unix)]
fn validate_bound_socket(path: &std::path::Path) -> Result<(), IpcError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| IpcError::PermissionConfigurationFailed)?;
    if !metadata.file_type().is_socket() || metadata.mode() & 0o777 != 0o666 {
        return Err(IpcError::PermissionConfigurationFailed);
    }
    Ok(())
}

pub async fn connect_endpoint(endpoint: &Endpoint) -> Result<LocalSocketStream, IpcError> {
    interprocess::local_socket::ConnectOptions::new()
        .name(endpoint.name.clone())
        .connect_tokio()
        .await
        .map_err(|error| IpcError::EndpointConnectFailed {
            kind: error.kind(),
            raw_os_error: error.raw_os_error(),
        })
}

#[cfg(windows)]
pub(super) fn current_user_sid() -> Result<super::WindowsUserSid, HelperError> {
    use std::{
        mem::size_of,
        ptr::{NonNull, null_mut},
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{
            GetSidIdentifierAuthority, GetSidSubAuthority, GetSidSubAuthorityCount,
            GetTokenInformation, IsValidSid, TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    struct TokenHandle(HANDLE);

    impl Drop for TokenHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    let mut handle = null_mut();
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) };
    if opened == 0 {
        return Err(HelperError::IdentityUnavailable);
    }
    let _handle = TokenHandle(handle);

    let mut required = 0_u32;
    unsafe {
        GetTokenInformation(handle, TokenUser, null_mut(), 0, &mut required);
    }
    if required < size_of::<TOKEN_USER>() as u32 {
        return Err(HelperError::IdentityUnavailable);
    }

    let word_count = (required as usize).div_ceil(size_of::<usize>());
    let mut storage = vec![0_usize; word_count];
    let read = unsafe {
        GetTokenInformation(
            handle,
            TokenUser,
            storage.as_mut_ptr().cast(),
            required,
            &mut required,
        )
    };
    if read == 0 {
        return Err(HelperError::IdentityUnavailable);
    }

    let user = unsafe { &*storage.as_ptr().cast::<TOKEN_USER>() };
    let sid = user.User.Sid;
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return Err(HelperError::IdentityUnavailable);
    }

    let authority = NonNull::new(unsafe { GetSidIdentifierAuthority(sid) })
        .ok_or(HelperError::IdentityUnavailable)?;
    let count = NonNull::new(unsafe { GetSidSubAuthorityCount(sid) })
        .ok_or(HelperError::IdentityUnavailable)?;
    let count = unsafe { *count.as_ptr() };
    if count == 0 || count > 15 {
        return Err(HelperError::IdentityUnavailable);
    }
    let authority = unsafe { authority.as_ref().Value }
        .iter()
        .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte));

    let mut sid_text = format!("S-1-{authority}");
    for index in 0..u32::from(count) {
        let sub_authority = NonNull::new(unsafe { GetSidSubAuthority(sid, index) })
            .ok_or(HelperError::IdentityUnavailable)?;
        sid_text.push('-');
        sid_text.push_str(&unsafe { *sub_authority.as_ptr() }.to_string());
    }

    Ok(super::WindowsUserSid::from_verified(sid_text))
}

#[cfg(test)]
#[path = "endpoint_test.rs"]
pub(crate) mod tests;
