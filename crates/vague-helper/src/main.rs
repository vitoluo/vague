#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

mod args;
mod task;
#[cfg(windows)]
mod uwp;

use std::process::ExitCode;

fn main() -> ExitCode {
    let command = match args::parse_from(std::env::args_os().skip(1)) {
        Ok(command) => command,
        Err(error) => {
            vague_common::log::error(format_args!("helper 参数错误：{error}"));
            return ExitCode::FAILURE;
        }
    };

    match task::execute(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            vague_common::log::error(format_args!("helper 执行失败：{error}"));
            error.exit_code()
        }
    }
}
