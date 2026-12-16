#[cfg(target_os = "linux")]
use super::SessionToken;
use super::{ElevationTask, HelperError};

/// 执行已解析的固定提权模块任务。
pub(super) fn execute(task: ElevationTask) -> Result<(), HelperError> {
    match task {
        ElevationTask::StartNetworkModule(args) => {
            if !vague_platform::elevation::is_elevated() {
                return Err(HelperError::ElevationRequired);
            }
            #[cfg(target_os = "linux")]
            let stdin_token = if args.needs_stdin_token() {
                Some(SessionToken::read_stdin()?)
            } else {
                None
            };
            #[cfg(not(target_os = "linux"))]
            let stdin_token = None;
            let args = args.into_bootstrap(stdin_token)?;
            let child = super::launch::start_network_module(&args)
                .map_err(|_| HelperError::TaskStartFailed)?;
            drop(child);
            Ok(())
        }
        ElevationTask::Uwp(args) => {
            if !vague_platform::elevation::is_elevated() {
                return Err(HelperError::ElevationRequired);
            }
            #[cfg(target_os = "windows")]
            {
                super::uwp::run_uwp_helper_task(&args).map_err(|_| HelperError::TaskFailed)
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = args;
                Err(HelperError::UnsupportedPlatform)
            }
        }
    }
}
