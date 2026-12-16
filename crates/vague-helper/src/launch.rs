use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use super::NetworkModuleArgs;

/// 固定 helper 启动失败分类；不保存或格式化命令行参数。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchError {
    HelperUnavailable,
    PlatformLauncherUnavailable,
    ElevationAgentUnavailable,
    AuthorizationFailed,
    UserCancelled,
    TaskFailed(Option<i32>),
    StartFailed,
    WaitFailed,
    WorkerFailed,
    InvalidArgument,
}

impl fmt::Display for LaunchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::HelperUnavailable => "固定 helper 程序不存在",
            Self::PlatformLauncherUnavailable => "系统提权启动器不可用",
            Self::ElevationAgentUnavailable => "系统授权代理不可用",
            Self::AuthorizationFailed => "管理员授权失败",
            Self::UserCancelled => "用户取消了管理员授权",
            Self::TaskFailed(_) => "固定提权任务执行失败",
            Self::StartFailed => "启动固定提权任务失败",
            Self::WaitFailed => "读取固定提权任务结果失败",
            Self::WorkerFailed => "提权启动工作线程失败",
            Self::InvalidArgument => "固定提权参数无效",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for LaunchError {}

///UI模块直接启动同目录中的固定网络模块，并返回可供生命周期调用方等待的进程句柄。
pub fn start_network_module(args: &NetworkModuleArgs) -> Result<Child, LaunchError> {
    let executable = helper_executable_path()?;
    spawn_network_module_at(&executable, args)
}

///UI模块启动固定提权模块的 start-network 任务，并等待授权结果和提权模块退出。
pub async fn start_elevated_network_module(args: &NetworkModuleArgs) -> Result<(), LaunchError> {
    let executable = helper_executable_path()?;
    let arguments = elevation_start_network_module_arguments(args);
    #[cfg(target_os = "linux")]
    let worker = {
        let token = args.token().to_argument().into_bytes();
        tokio::task::spawn_blocking(move || {
            vague_platform::elevation::run_elevated_with_stdin(&executable, &arguments, &token)
                .map_err(map_elevation_error)
        })
    };
    #[cfg(not(target_os = "linux"))]
    let worker = tokio::task::spawn_blocking(move || {
        vague_platform::elevation::run_elevated(&executable, &arguments)
            .map_err(map_elevation_error)
    });
    worker.await.map_err(|_| LaunchError::WorkerFailed)?
}

pub(crate) fn map_elevation_error(error: vague_platform::elevation::ElevationError) -> LaunchError {
    use vague_platform::elevation::ElevationError as E;
    match error {
        E::PlatformLauncherUnavailable => LaunchError::PlatformLauncherUnavailable,
        E::ExecutableUnavailable => LaunchError::HelperUnavailable,
        E::ElevationAgentUnavailable => LaunchError::ElevationAgentUnavailable,
        E::AuthorizationFailed => LaunchError::AuthorizationFailed,
        E::UserCancelled => LaunchError::UserCancelled,
        E::TaskFailed(code) => LaunchError::TaskFailed(code),
        E::StartFailed => LaunchError::StartFailed,
        E::WaitFailed => LaunchError::WaitFailed,
        E::InvalidArgument => LaunchError::InvalidArgument,
    }
}

fn spawn_network_module_at(
    executable: &Path,
    args: &NetworkModuleArgs,
) -> Result<Child, LaunchError> {
    let mut command = Command::new(executable);
    command
        .args(network_module_arguments(args))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    command.spawn().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            LaunchError::HelperUnavailable
        } else {
            LaunchError::StartFailed
        }
    })
}

pub(crate) fn helper_executable_path() -> Result<PathBuf, LaunchError> {
    let current_executable = std::env::current_exe().map_err(|_| LaunchError::StartFailed)?;
    let executable = resolve_helper_executable_path(&current_executable)?;
    if executable.is_file() {
        Ok(executable)
    } else {
        Err(LaunchError::HelperUnavailable)
    }
}

pub(crate) fn resolve_helper_executable_path(
    current_executable: &Path,
) -> Result<PathBuf, LaunchError> {
    let directory = current_executable
        .parent()
        .ok_or(LaunchError::HelperUnavailable)?;
    #[cfg(target_os = "windows")]
    let file_name = "vague-helper.exe";
    #[cfg(not(target_os = "windows"))]
    let file_name = "vague-helper";
    Ok(directory.join(file_name))
}

fn network_module_arguments(args: &NetworkModuleArgs) -> Vec<OsString> {
    let mut arguments = vec![OsString::from("--role"), OsString::from("network")];
    arguments.extend(args.to_arguments());
    arguments
}

fn elevation_start_network_module_arguments(args: &NetworkModuleArgs) -> Vec<OsString> {
    #[cfg(target_os = "linux")]
    {
        linux_elevation_start_network_module_arguments(
            args.runtime_dir()
                .expect("Linux helper 启动参数必须包含运行时目录")
                .as_os_str(),
            args.basename().as_str(),
            args.data_dir().map(Path::as_os_str),
        )
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut arguments = vec![
            OsString::from("--role"),
            OsString::from("elevation"),
            OsString::from("--task"),
            OsString::from("start-network"),
        ];
        arguments.extend(args.to_arguments());
        arguments
    }
}

#[cfg(any(target_os = "linux", test))]
fn linux_elevation_start_network_module_arguments(
    runtime_dir: &std::ffi::OsStr,
    basename: &str,
    data_dir: Option<&std::ffi::OsStr>,
) -> Vec<OsString> {
    let mut arguments = vec![
        OsString::from("--role"),
        OsString::from("elevation"),
        OsString::from("--task"),
        OsString::from("start-network"),
        OsString::from("--runtime-dir"),
        runtime_dir.to_os_string(),
        OsString::from("--basename"),
        OsString::from(basename),
    ];
    if let Some(data_dir) = data_dir {
        arguments.push(OsString::from("--data-dir"));
        arguments.push(data_dir.to_os_string());
    }
    arguments
}

#[cfg(test)]
#[path = "launch_test.rs"]
mod tests;
