#[cfg(any(windows, feature = "server"))]
use std::path::PathBuf;

#[cfg(feature = "server")]
use interprocess::local_socket::ListenerOptions;
#[cfg(any(feature = "client", feature = "integration-tests"))]
pub use interprocess::local_socket::tokio::Stream as LocalSocketStream;
#[cfg(all(unix, feature = "server"))]
use interprocess::local_socket::tokio::Listener as TokioListener;
#[cfg(any(windows, feature = "client", feature = "integration-tests", test))]
use interprocess::local_socket::Name;
use interprocess::local_socket::{GenericFilePath, ToFsName};

#[cfg(windows)]
use crate::SessionArgsError;
use crate::{IpcError, NetworkModuleArgs};

#[cfg(any(windows, feature = "client", feature = "integration-tests", test))]
pub struct Endpoint {
    #[cfg_attr(
        not(any(feature = "client", feature = "server", test)),
        allow(dead_code, reason = "未启用 client/server feature 时字段仅作类型占位保留")
    )]
    pub(crate) name: Name<'static>,
}

#[cfg(any(windows, feature = "client", feature = "integration-tests", test))]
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
                .to_fs_name::<GenericFilePath>()
                .map_err(|_| IpcError::InvalidEndpoint)?;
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
    }
}

#[cfg(all(windows, feature = "server"))]
pub(crate) fn bind(
    args: &NetworkModuleArgs,
) -> Result<interprocess::local_socket::tokio::Listener, IpcError> {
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
#[cfg(all(unix, feature = "server"))]
pub(crate) fn bind_unix_server(
    args: &NetworkModuleArgs,
) -> Result<(TokioListener, UnixSocketCleanup), IpcError> {
    use std::{ffi::CString, os::unix::io::AsRawFd};

    struct WorkingDirectoryGuard {
        original: std::fs::File,
        restored: bool,
    }

    impl WorkingDirectoryGuard {
        fn restore(&mut self) -> std::io::Result<()> {
            if self.restored {
                return Ok(());
            }
            // SAFETY: `self.original` 是仍处于打开状态的原工作目录文件描述符，`fchdir` 仅恢复调用进程 cwd。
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

    let directory = open_validated_runtime_directory(runtime_dir)?;
    let mut working_directory = WorkingDirectoryGuard {
        original: std::fs::File::open(".").map_err(|_| IpcError::EndpointUnavailable)?,
        restored: false,
    };
    // SAFETY: `directory` 是经 `O_DIRECTORY | O_NOFOLLOW` 校验并打开的有效目录 fd；本函数仅在单线程启动路径调用。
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
            // SAFETY: `self.0` 为进入绑定临界区前保存的原进程 umask，且仅在单线程启动路径恢复。
            unsafe {
                libc::umask(self.0);
            }
        }
    }

    let listener = {
        // SAFETY: 仅在单线程启动路径临时设置 umask 为 `0o111` 以保证 socket 创建权限，并由 `UmaskGuard` 立即恢复。
        let _umask = UmaskGuard(unsafe { libc::umask(0o111) });
        options
            .create_tokio()
            .map_err(|_| IpcError::EndpointUnavailable)?
    };
    let cleanup = UnixSocketCleanup {
        directory,
        basename: cleanup_basename,
    };
    if working_directory.restore().is_err() {
        drop(listener);
        drop(cleanup);
        return Err(IpcError::UnsafeRuntimeDirectory);
    }
    Ok((listener, cleanup))
}

#[cfg(all(unix, feature = "server"))]
pub(crate) struct UnixSocketCleanup {
    pub(crate) directory: std::fs::File,
    pub(crate) basename: std::ffi::CString,
}

#[cfg(all(unix, feature = "server"))]
impl Drop for UnixSocketCleanup {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;

        // SAFETY: `self.directory` 是有效目录 fd，`self.basename` 是已校验无 NUL 字节的 CString 指针，调用期间两者均存活。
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

#[cfg(all(unix, feature = "server"))]
pub(crate) fn open_validated_runtime_directory(
    path: &std::path::Path,
) -> Result<std::fs::File, IpcError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    if !path.is_absolute() {
        return Err(IpcError::InvalidEndpoint);
    }
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                IpcError::RuntimeDirectoryUnavailable
            } else {
                IpcError::UnsafeRuntimeDirectory
            }
        })?;
    let metadata = directory
        .metadata()
        .map_err(|_| IpcError::UnsafeRuntimeDirectory)?;
    if metadata.uid() == 0 || metadata.mode() & 0o777 != 0o700 {
        return Err(IpcError::UnsafeRuntimeDirectory);
    }
    Ok(directory)
}

#[cfg(any(feature = "client", feature = "integration-tests"))]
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

#[cfg(all(windows, any(feature = "client", feature = "server")))]
pub(crate) fn current_user_sid() -> Result<crate::WindowsUserSid, SessionArgsError> {
    use std::{mem::size_of, ptr::null_mut};
    use widestring::U16CStr;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE, LocalFree},
        Security::{
            Authorization::ConvertSidToStringSidW, GetTokenInformation, IsValidSid, TOKEN_QUERY,
            TOKEN_USER, TokenUser,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    struct TokenHandle(HANDLE);

    impl Drop for TokenHandle {
        fn drop(&mut self) {
            // SAFETY: `self.0` 是由 `OpenProcessToken` 成功返回的拥有型令牌句柄，仅在 `Drop` 中关闭一次。
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    struct LocalStringGuard(*mut u16);

    impl Drop for LocalStringGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` 是由 `ConvertSidToStringSidW` 通过 `LocalAlloc` 分配的有效缓冲区，仅在 `Drop` 中释放一次。
            unsafe {
                LocalFree(self.0.cast());
            }
        }
    }

    let mut handle = null_mut();
    // SAFETY: `GetCurrentProcess` 返回当前进程伪句柄无需关闭，`handle` 为栈上有效可写输出槽位。
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) };
    if opened == 0 {
        return Err(SessionArgsError::IdentityUnavailable);
    }
    let _handle = TokenHandle(handle);

    let mut required = 0_u32;
    // SAFETY: `handle` 为刚打开的有效令牌句柄，缓冲区传空指针与长度 0 仅查询 `TokenUser` 所需字节数。
    unsafe {
        GetTokenInformation(handle, TokenUser, null_mut(), 0, &mut required);
    }
    if required < size_of::<TOKEN_USER>() as u32 {
        return Err(SessionArgsError::IdentityUnavailable);
    }

    let word_count = (required as usize).div_ceil(size_of::<usize>());
    let mut storage = vec![0_usize; word_count];
    // SAFETY: `storage` 按 `usize` 对齐且字节容量不小于 `required`，`handle` 在当前作用域保持有效。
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
        return Err(SessionArgsError::IdentityUnavailable);
    }

    // SAFETY: `GetTokenInformation` 已成功写入且 `storage` 字节长度 >= `size_of::<TOKEN_USER>()` 并满足对齐要求。
    let user = unsafe { &*storage.as_ptr().cast::<TOKEN_USER>() };
    let sid = user.User.Sid;
    // SAFETY: `sid` 已确认非空且指向 `storage` 中有效存活的 SID 缓冲区。
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return Err(SessionArgsError::IdentityUnavailable);
    }

    let mut sid_ptr = null_mut();
    // SAFETY: `IsValidSid(sid)` 已返回非零且 `storage` 在本函数内保持存活，`sid_ptr` 为栈上有效输出槽位。
    if unsafe { ConvertSidToStringSidW(sid, &mut sid_ptr) } == 0 || sid_ptr.is_null() {
        return Err(SessionArgsError::IdentityUnavailable);
    }
    let _sid_guard = LocalStringGuard(sid_ptr);

    // SAFETY: `ConvertSidToStringSidW` 成功返回以 NUL 结尾的 UTF-16 字符串，且 `_sid_guard` 保障其在本函数内有效。
    let sid_text = unsafe { U16CStr::from_ptr_str(sid_ptr) }
        .to_string()
        .map_err(|_| SessionArgsError::IdentityUnavailable)?;

    Ok(crate::WindowsUserSid::from_verified(sid_text))
}

#[cfg(test)]
#[path = "endpoint_test.rs"]
pub(crate) mod tests;
