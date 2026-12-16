//! 操作系统原生提权检测与启动原语。

use std::ffi::OsString;
use std::fmt;
use std::path::Path;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

/// 提权启动失败的纯平台错误分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElevationError {
    PlatformLauncherUnavailable,
    ExecutableUnavailable,
    ElevationAgentUnavailable,
    AuthorizationFailed,
    UserCancelled,
    TaskFailed(Option<i32>),
    StartFailed,
    WaitFailed,
    InvalidArgument,
}

impl fmt::Display for ElevationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::PlatformLauncherUnavailable => "系统提权启动器不可用",
            Self::ExecutableUnavailable => "待启动程序不可用",
            Self::ElevationAgentUnavailable => "系统授权代理不可用",
            Self::AuthorizationFailed => "管理员授权失败",
            Self::UserCancelled => "用户取消了管理员授权",
            Self::TaskFailed(_) => "提权任务执行失败",
            Self::StartFailed => "启动提权任务失败",
            Self::WaitFailed => "读取提权任务结果失败",
            Self::InvalidArgument => "提权参数无效",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for ElevationError {}

/// 检测当前进程是否已获得提升权限。
pub fn is_elevated() -> bool {
    #[cfg(target_os = "windows")]
    {
        windows::is_elevated()
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        // libc::geteuid 仅读取当前进程的有效用户 ID。
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

/// 使用平台原生授权对话框启动程序并等待其退出。
pub fn run_elevated(executable: &Path, arguments: &[OsString]) -> Result<(), ElevationError> {
    #[cfg(target_os = "windows")]
    {
        windows::run_elevated(executable, arguments)
    }
    #[cfg(target_os = "macos")]
    {
        macos::run_elevated(executable, arguments)
    }
    #[cfg(target_os = "linux")]
    {
        linux::run_elevated(executable, arguments, None)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = (executable, arguments);
        Err(ElevationError::PlatformLauncherUnavailable)
    }
}

/// 使用平台原生授权对话框启动程序，并将字节原样写入其标准输入。
pub fn run_elevated_with_stdin(
    executable: &Path,
    arguments: &[OsString],
    stdin_input: &[u8],
) -> Result<(), ElevationError> {
    #[cfg(target_os = "linux")]
    {
        linux::run_elevated(executable, arguments, Some(stdin_input))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (executable, arguments, stdin_input);
        Err(ElevationError::PlatformLauncherUnavailable)
    }
}
