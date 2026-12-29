use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use vague_ipc::NetworkModuleArgs;
use vague_platform::elevation::ElevationError;

#[cfg(windows)]
const CORE_EXECUTABLE_NAME: &str = "vague-core.exe";
#[cfg(not(windows))]
const CORE_EXECUTABLE_NAME: &str = "vague-core";

#[cfg(windows)]
const HELPER_EXECUTABLE_NAME: &str = "vague-helper.exe";
#[cfg(not(windows))]
const HELPER_EXECUTABLE_NAME: &str = "vague-helper";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LaunchError {
    MissingExecutable,
    SpawnFailed,
    UserCancelled,
    ElevationFailed,
    WaitFailed,
    WorkerFailed,
    TaskFailed(Option<i32>),
    InvalidArguments,
    UnsupportedPlatform,
}

impl LaunchError {
    pub(crate) fn confirms_no_network_module(self) -> bool {
        matches!(
            self,
            Self::MissingExecutable
                | Self::UserCancelled
                | Self::TaskFailed(_)
                | Self::InvalidArguments
                | Self::UnsupportedPlatform
        )
    }
}

impl fmt::Display for LaunchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::MissingExecutable => "未找到配套网络模块或提权 helper 可执行文件",
            Self::SpawnFailed => "启动网络模块进程失败",
            Self::UserCancelled => "用户取消了管理员权限请求",
            Self::ElevationFailed => "请求系统管理员权限失败",
            Self::WaitFailed => "等待提权启动结果失败",
            Self::WorkerFailed => "提权启动线程异常退出",
            Self::TaskFailed(Some(code)) => {
                return write!(formatter, "提权任务执行失败（退出码 {code}）");
            }
            Self::TaskFailed(None) => "提权任务执行失败",
            Self::InvalidArguments => "网络模块启动参数无效",
            Self::UnsupportedPlatform => "当前平台不支持提权启动",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for LaunchError {}

pub(crate) fn map_elevation_error(error: ElevationError) -> LaunchError {
    match error {
        ElevationError::UserCancelled => LaunchError::UserCancelled,
        ElevationError::PlatformLauncherUnavailable => LaunchError::UnsupportedPlatform,
        ElevationError::InvalidArgument => LaunchError::InvalidArguments,
        ElevationError::ExecutableUnavailable => LaunchError::MissingExecutable,
        ElevationError::WaitFailed => LaunchError::WaitFailed,
        ElevationError::TaskFailed(code) => LaunchError::TaskFailed(code),
        ElevationError::ElevationAgentUnavailable
        | ElevationError::AuthorizationFailed
        | ElevationError::StartFailed => LaunchError::ElevationFailed,
    }
}

fn sibling_executable(name: &str) -> Result<PathBuf, LaunchError> {
    crate::desktop::require_sibling_executable(name).map_err(|error| {
        crate::log::warning(format_args!("定位兄弟可执行文件 {name} 失败：{error}"));
        LaunchError::MissingExecutable
    })
}

/// 普通权限直接启动同目录 `vague-core`（无 `--role` 参数）。
pub(crate) fn start_network_module(args: &NetworkModuleArgs) -> Result<Child, LaunchError> {
    let core = sibling_executable(CORE_EXECUTABLE_NAME)?;
    Command::new(core)
        .args(args.to_arguments())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| {
            crate::log::warning(format_args!("启动网络模块进程失败：{error}"));
            LaunchError::SpawnFailed
        })
}

#[cfg(target_os = "linux")]
pub(crate) fn elevated_start_core_arguments(
    args: &NetworkModuleArgs,
) -> Result<Vec<OsString>, LaunchError> {
    let runtime_dir = args.runtime_dir().ok_or(LaunchError::InvalidArguments)?;
    let mut arguments = vec![
        OsString::from("--task"),
        OsString::from("start-core"),
        OsString::from("--runtime-dir"),
        runtime_dir.as_os_str().to_os_string(),
        OsString::from("--basename"),
        OsString::from(args.basename().as_str()),
    ];
    if let Some(data_dir) = args.data_dir() {
        arguments.push(OsString::from("--data-dir"));
        arguments.push(data_dir.as_os_str().to_os_string());
    }
    Ok(arguments)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn elevated_start_core_arguments(
    args: &NetworkModuleArgs,
) -> Result<Vec<OsString>, LaunchError> {
    let mut arguments = vec![OsString::from("--task"), OsString::from("start-core")];
    arguments.extend(args.to_arguments());
    Ok(arguments)
}

/// 经 OS 原生提权器拉起同目录 `vague-helper --task start-core`。
pub(crate) async fn start_elevated_network_module(
    args: &NetworkModuleArgs,
) -> Result<(), LaunchError> {
    let helper = sibling_executable(HELPER_EXECUTABLE_NAME)?;
    let arguments = elevated_start_core_arguments(args)?;
    #[cfg(target_os = "linux")]
    let token_bytes = args.token().to_argument().into_bytes();

    tokio::task::spawn_blocking(move || {
        #[cfg(target_os = "linux")]
        {
            vague_platform::elevation::run_elevated_with_stdin(&helper, &arguments, &token_bytes)
                .map_err(map_elevation_error)
        }
        #[cfg(not(target_os = "linux"))]
        {
            vague_platform::elevation::run_elevated(&helper, &arguments)
                .map_err(map_elevation_error)
        }
    })
    .await
    .map_err(|_| LaunchError::WorkerFailed)?
}

#[cfg(test)]
#[path = "launch_test.rs"]
mod tests;
