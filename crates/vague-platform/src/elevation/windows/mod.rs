use std::ffi::OsString;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

use windows_sys::Win32::Foundation::{
    ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, GetLastError, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NO_CONSOLE, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};

use super::ElevationError;

pub(super) fn is_elevated() -> bool {
    let mut token = std::ptr::null_mut();
    // GetCurrentProcess 返回伪句柄；OpenProcessToken 将有效令牌句柄写入 token。
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    // token 是刚由 OpenProcessToken 返回的拥有型句柄，交由 OwnedHandle 释放。
    let token = unsafe { OwnedHandle::from_raw_handle(token) };

    // TOKEN_ELEVATION 是 Windows API 定义的可写输出结构体。
    let mut elevation: TOKEN_ELEVATION = unsafe { zeroed() };
    let mut returned = 0;
    // 输出缓冲区大小与 TOKEN_ELEVATION 一致，并且句柄只请求了 TOKEN_QUERY。
    let succeeded = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    succeeded != 0 && elevation.TokenIsElevated != 0
}

pub(super) fn run_elevated(
    executable: &Path,
    arguments: &[OsString],
) -> Result<(), ElevationError> {
    let verb = wide_null("runas");
    let file = wide_null_os(executable.as_os_str());
    let parameters = wide_null_units(join_quoted_arguments(arguments));
    // SHELLEXECUTEINFOW 的未使用字段必须初始化为零。
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NO_CONSOLE,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: parameters.as_ptr(),
        nShow: 0,
        // ShellExecuteExW 要求其结构体未使用字段初始化为零。
        ..unsafe { zeroed() }
    };

    // 所有传入字符串在调用前都已转换为 NUL 结尾 UTF-16 缓冲区。
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        // ShellExecuteExW 失败后立即读取线程错误码。
        let error = unsafe { GetLastError() };
        if !info.hProcess.is_null() {
            // 失败分支若仍返回进程句柄，则取得其唯一所有权并立即释放。
            drop(unsafe { OwnedHandle::from_raw_handle(info.hProcess) });
        }
        return Err(classify_shell_execute_error(error));
    }
    if info.hProcess.is_null() {
        return Err(ElevationError::WaitFailed);
    }

    // 成功返回的进程句柄由本函数取得所有权并在等待后释放。
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
    wait_for_process(process)
}

fn wait_for_process(process: OwnedHandle) -> Result<(), ElevationError> {
    // 保留进程句柄直到提权模块实际退出，再读取真实退出码。
    // process 是仍然有效的拥有型句柄，等待直到进程退出。
    if unsafe { WaitForSingleObject(process.as_raw_handle(), u32::MAX) } != WAIT_OBJECT_0 {
        return Err(ElevationError::WaitFailed);
    }

    let mut exit_code = 0;
    // exit_code 是可写 u32 输出，process 句柄在当前作用域保持有效。
    if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut exit_code) } == 0 {
        return Err(ElevationError::WaitFailed);
    }
    if exit_code == 0 {
        Ok(())
    } else {
        Err(ElevationError::TaskFailed(Some(exit_code as i32)))
    }
}

fn classify_shell_execute_error(error: u32) -> ElevationError {
    match error {
        ERROR_CANCELLED => ElevationError::UserCancelled,
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => ElevationError::ExecutableUnavailable,
        _ => ElevationError::StartFailed,
    }
}

fn join_quoted_arguments(arguments: &[OsString]) -> Vec<u16> {
    let mut command_line = Vec::new();
    for (index, argument) in arguments.iter().enumerate() {
        if index != 0 {
            command_line.push(b' ' as u16);
        }
        command_line.extend(quote_windows_argument(
            &argument.encode_wide().collect::<Vec<_>>(),
        ));
    }
    command_line
}

fn quote_windows_argument(argument: &[u16]) -> Vec<u16> {
    let mut output = Vec::with_capacity(argument.len() + 2);
    output.push(b'"' as u16);
    let mut backslashes = 0;
    for character in argument {
        if *character == b'\\' as u16 {
            backslashes += 1;
            continue;
        }
        if *character == b'"' as u16 {
            output.extend(std::iter::repeat_n(b'\\' as u16, backslashes * 2 + 1));
            output.push(*character);
        } else {
            output.extend(std::iter::repeat_n(b'\\' as u16, backslashes));
            output.push(*character);
        }
        backslashes = 0;
    }
    output.extend(std::iter::repeat_n(b'\\' as u16, backslashes * 2));
    output.push(b'"' as u16);
    output
}

fn wide_null(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_null_os(value: &std::ffi::OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

fn wide_null_units(mut value: Vec<u16>) -> Vec<u16> {
    value.push(0);
    value
}

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
