use super::super::ElevationError;
use super::{build_elevation_script, classify_result};
use std::ffi::OsString;
use std::path::Path;

#[test]
fn apple_script_literal_encodes_shell_string_delimiters() {
    assert_eq!(
        super::applescript_string_literal("a\\\"b\nc\rd"),
        "\"a\\\\\\\"b\" & (ASCII character 10) & \"c\" & (ASCII character 13) & \"d\""
    );
}

#[test]
fn apple_script_and_shell_arguments_escape_unicode_quotes_and_backslashes() {
    let script = build_elevation_script(
        Path::new("/Applications/中文目录/Vague\\工具\"版"),
        &[OsString::from("末尾\\"), OsString::from("引号'与空格")],
    )
    .unwrap();
    assert!(script.contains("/Applications/中文目录/Vague\\\\工具\\\"版"));
    assert!(script.contains("'末尾\\\\'"));
    assert!(script.contains("'引号'\\\\''与空格'"));
}

#[test]
fn elevation_result_maps_to_platform_error_without_leaking_output() {
    assert_eq!(classify_result(b"completed\n"), Ok(()));
    assert_eq!(
        classify_result(b"cancelled\n"),
        Err(ElevationError::UserCancelled)
    );
    assert_eq!(
        classify_result(b"task-failed:23\n"),
        Err(ElevationError::TaskFailed(Some(23)))
    );
    assert_eq!(
        classify_result(b"authorization-failed\n"),
        Err(ElevationError::AuthorizationFailed)
    );
    assert_eq!(
        classify_result(b"start-failed\n"),
        Err(ElevationError::StartFailed)
    );
    assert_eq!(
        classify_result(b"task-failed:-60007\n"),
        Err(ElevationError::StartFailed)
    );
    assert_eq!(
        classify_result(b"task-failed:0\n"),
        Err(ElevationError::StartFailed)
    );
    assert_eq!(
        classify_result(b"task-failed:256\n"),
        Err(ElevationError::StartFailed)
    );
    assert_eq!(
        classify_result(b"task-failed:secret-token\n"),
        Err(ElevationError::WaitFailed)
    );
    assert_eq!(
        classify_result(b"osascript-error:secret-token\n"),
        Err(ElevationError::WaitFailed)
    );
    assert_eq!(classify_result(b"completed\r\n"), Ok(()));
    assert_eq!(classify_result(&[0xff]), Err(ElevationError::WaitFailed));

    let error = classify_result(b"osascript-error:secret-token\n").unwrap_err();
    assert_eq!(error.to_string(), "读取提权任务结果失败");
    assert!(!error.to_string().contains("osascript-error"));
    assert!(!error.to_string().contains("secret-token"));
}
