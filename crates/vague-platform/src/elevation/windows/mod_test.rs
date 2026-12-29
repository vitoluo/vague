use super::super::ElevationError;
use super::{
    FromRawHandle, OwnedHandle, classify_shell_execute_error, quote_windows_argument,
    wait_for_process,
};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
};

fn quoted_text(value: &str) -> String {
    String::from_utf16(&quote_windows_argument(
        &value.encode_utf16().collect::<Vec<_>>(),
    ))
    .unwrap()
}

#[test]
fn windows_argument_quoting_preserves_spaces_unicode_quotes_and_trailing_slashes() {
    assert_eq!(quoted_text(""), "\"\"");
    assert_eq!(quoted_text("含 空格的路径\\"), "\"含 空格的路径\\\\\"");
    assert_eq!(quoted_text("中文\"引号"), "\"中文\\\"引号\"");
    assert_eq!(quoted_text("末尾\\\\"), "\"末尾\\\\\\\\\"");
}

#[test]
fn shell_execute_errors_separate_cancel_missing_helper_and_start_failure() {
    assert_eq!(
        classify_shell_execute_error(ERROR_CANCELLED),
        ElevationError::UserCancelled
    );
    assert_eq!(
        classify_shell_execute_error(ERROR_FILE_NOT_FOUND),
        ElevationError::ExecutableUnavailable
    );
    assert_eq!(
        classify_shell_execute_error(ERROR_PATH_NOT_FOUND),
        ElevationError::ExecutableUnavailable
    );
    assert_eq!(classify_shell_execute_error(5), ElevationError::StartFailed);
}

#[test]
fn windows_process_handle_waits_for_the_real_exit_code() {
    let executable = std::path::PathBuf::from(
        std::env::var_os("SystemRoot").expect("读取 Windows 系统目录失败"),
    )
    .join("System32")
    .join("WindowsPowerShell")
    .join("v1.0")
    .join("powershell.exe");
    let started = Instant::now();
    let mut child = Command::new(executable)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Milliseconds 700; exit 23",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // SAFETY: 测试打开刚启动的子进程句柄以验证退出码等待逻辑。
    let process = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            child.id(),
        )
    };
    assert!(!process.is_null());

    assert_eq!(
        // SAFETY: `process` 非空且由上方 `OpenProcess` 返回，交由 `OwnedHandle` 唯一关闭。
        wait_for_process(unsafe { OwnedHandle::from_raw_handle(process) }),
        Err(ElevationError::TaskFailed(Some(23)))
    );
    assert!(
        started.elapsed() >= Duration::from_millis(500),
        "子进程总耗时过短：{:?}",
        started.elapsed()
    );
    assert_eq!(child.wait().unwrap().code(), Some(23));
}
