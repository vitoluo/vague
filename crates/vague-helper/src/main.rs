#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
use std::process::ExitCode;

use vague_helper as helper;

fn main() -> ExitCode {
    let command = match helper::parse_from(std::env::args_os().skip(1)) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("helper 参数错误：{error}");
            return ExitCode::FAILURE;
        }
    };

    match helper::dispatch(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("helper 执行失败：{error}");
            ExitCode::FAILURE
        }
    }
}
