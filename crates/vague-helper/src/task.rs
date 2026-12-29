use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(target_os = "linux")]
use crate::args::TokenText;
use crate::args::{ElevationTask, HelperError, StartCoreArgs};

#[cfg(windows)]
const CORE_EXECUTABLE_NAME: &str = "vague-core.exe";
#[cfg(not(windows))]
const CORE_EXECUTABLE_NAME: &str = "vague-core";

pub(crate) fn resolve_core_executable_path(current: &Path) -> std::io::Result<PathBuf> {
    let dir = current.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "无法解析 helper 所在目录")
    })?;
    Ok(dir.join(CORE_EXECUTABLE_NAME))
}

/// 执行已解析的固定提权任务。
pub(crate) fn execute(task: ElevationTask) -> Result<(), HelperError> {
    if !vague_platform::elevation::is_elevated() {
        return Err(HelperError::ElevationRequired);
    }

    #[cfg(windows)]
    match task {
        ElevationTask::StartCore(args) => start_core(&args),
        ElevationTask::Uwp(args) => crate::uwp::run_uwp_helper_task(&args).map_err(|error| {
            HelperError::UwpFailed {
                code: error.code,
                reason: error.message,
            }
        }),
    }

    #[cfg(not(windows))]
    {
        let ElevationTask::StartCore(args) = task;
        start_core(&args)
    }
}

fn start_core(args: &StartCoreArgs) -> Result<(), HelperError> {
    #[cfg(target_os = "linux")]
    let core_argv = {
        let token = TokenText::read_stdin()?;
        args.to_core_arguments(&token)
    };
    #[cfg(not(target_os = "linux"))]
    let core_argv = args.to_core_arguments();

    let current = std::env::current_exe()
        .map_err(|error| HelperError::TaskStartFailed(error.to_string()))?;
    let core_path = resolve_core_executable_path(&current)
        .map_err(|error| HelperError::TaskStartFailed(error.to_string()))?;
    Command::new(core_path)
        .args(core_argv)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| HelperError::TaskStartFailed(error.to_string()))?;
    Ok(())
}

#[cfg(test)]
#[path = "task_test.rs"]
mod tests;
