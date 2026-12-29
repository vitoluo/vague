#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

mod daemon;

use std::ffi::OsString;
use std::process::ExitCode;

fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let args = match vague_ipc::NetworkModuleArgs::parse_from(arguments) {
        Ok(args) => args,
        Err(error) => {
            vague_common::log::error(format_args!("网络模块启动参数无效：{error}"));
            return ExitCode::FAILURE;
        }
    };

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
        .build();
    #[cfg(windows)]
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build();

    let runtime = match runtime {
        Ok(runtime) => runtime,
        Err(error) => {
            vague_common::log::error(format_args!("创建网络模块异步运行时失败：{error}"));
            return ExitCode::FAILURE;
        }
    };

    let result = runtime.block_on(daemon::serve(args));
    runtime.shutdown_background();

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            vague_common::log::error(format_args!("网络模块控制会话异常结束：{error}"));
            ExitCode::FAILURE
        }
    }
}
