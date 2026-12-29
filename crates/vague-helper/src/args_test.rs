use super::*;

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

#[cfg(target_os = "windows")]
fn valid_start_core_args() -> Vec<OsString> {
    os_args(&[
        "--task",
        "start-core",
        "--basename",
        "ipc_1",
        "--token",
        "AbCdEf0123456789",
        "--ui-user-sid",
        "S-1-5-18",
        "--data-dir",
        r"C:\vague\data",
    ])
}

#[cfg(target_os = "linux")]
fn valid_start_core_args() -> Vec<OsString> {
    os_args(&[
        "--task",
        "start-core",
        "--runtime-dir",
        "/tmp/vague",
        "--basename",
        "ipc_2",
        "--data-dir",
        "/var/lib/vague",
    ])
}

#[cfg(target_os = "macos")]
fn valid_start_core_args() -> Vec<OsString> {
    os_args(&[
        "--task",
        "start-core",
        "--runtime-dir",
        "/tmp/vague",
        "--basename",
        "ipc_3",
        "--token",
        "AbCdEf0123456789",
        "--data-dir",
        "/Users/vito/.config/vague",
    ])
}

#[cfg(target_os = "windows")]
#[test]
fn parses_windows_start_core_and_builds_core_arguments() {
    let parsed = parse_from(valid_start_core_args()).unwrap();
    let ElevationTask::StartCore(args) = parsed else {
        panic!("expected StartCore");
    };
    let argv = args.to_core_arguments();
    assert!(!argv.iter().any(|item| item == "--role"));
    assert_eq!(
        argv,
        os_args(&[
            "--basename",
            "ipc_1",
            "--token",
            "AbCdEf0123456789",
            "--ui-user-sid",
            "S-1-5-18",
            "--data-dir",
            r"C:\vague\data",
        ])
    );
}

#[cfg(target_os = "linux")]
#[test]
fn parses_linux_start_core_and_builds_core_arguments_with_stdin_token() {
    let parsed = parse_from(valid_start_core_args()).unwrap();
    let ElevationTask::StartCore(args) = parsed;
    let stdin_token = TokenText::from_reader("AbCdEf0123456789".as_bytes()).unwrap();
    let argv = args.to_core_arguments(&stdin_token);
    assert_eq!(
        argv,
        os_args(&[
            "--runtime-dir",
            "/tmp/vague",
            "--basename",
            "ipc_2",
            "--token",
            "AbCdEf0123456789",
            "--data-dir",
            "/var/lib/vague",
        ])
    );

    let mut with_cli_token = valid_start_core_args();
    with_cli_token.extend(os_args(&["--token", "AbCdEf0123456789"]));
    assert_eq!(
        parse_from(with_cli_token).err(),
        Some(HelperError::UnknownArgument)
    );
}

#[cfg(target_os = "macos")]
#[test]
fn parses_macos_start_core_and_builds_core_arguments() {
    let parsed = parse_from(valid_start_core_args()).unwrap();
    let ElevationTask::StartCore(args) = parsed;
    let argv = args.to_core_arguments();
    assert_eq!(
        argv,
        os_args(&[
            "--runtime-dir",
            "/tmp/vague",
            "--basename",
            "ipc_3",
            "--token",
            "AbCdEf0123456789",
            "--data-dir",
            "/Users/vito/.config/vague",
        ])
    );
}

#[test]
fn rejects_role_and_legacy_start_network_task() {
    let mut with_role = os_args(&["--role", "elevation"]);
    with_role.extend(valid_start_core_args());
    assert_eq!(
        parse_from(with_role).err(),
        Some(HelperError::UnknownArgument)
    );

    assert_eq!(
        parse_from(os_args(&[
            "--task",
            "start-network",
            "--basename",
            "ipc_1",
        ]))
        .err(),
        Some(HelperError::InvalidTask)
    );
}

#[cfg(windows)]
#[test]
fn windows_uwp_accepts_non_empty_non_hex_payload_and_rejects_empty() {
    let parsed = parse_from(os_args(&[
        "--task",
        "uwp",
        "--payload",
        "not-hex-payload",
    ]))
    .unwrap();
    let ElevationTask::Uwp(uwp) = parsed else {
        panic!("expected Uwp");
    };
    assert_eq!(uwp.payload(), "not-hex-payload");

    assert_eq!(
        parse_from(os_args(&["--task", "uwp", "--payload", ""])).err(),
        Some(HelperError::InvalidArgument)
    );
}

#[cfg(not(windows))]
#[test]
fn non_windows_uwp_returns_unsupported_platform() {
    assert_eq!(
        parse_from(os_args(&["--task", "uwp", "--payload", "5b5d"])).err(),
        Some(HelperError::UnsupportedPlatform)
    );
}

#[test]
fn argument_errors_do_not_echo_sensitive_values() {
    let secret_token = "TopSecretToken99";
    let unknown_flag = "--secret-flag";

    let mut unknown_args = valid_start_core_args();
    unknown_args.extend(os_args(&[unknown_flag, secret_token]));
    let unknown_err = parse_from(unknown_args).err().unwrap().to_string();
    assert!(!unknown_err.contains(unknown_flag));
    assert!(!unknown_err.contains(secret_token));

    let invalid_basename = parse_from(os_args(&[
        "--task",
        "start-core",
        "--basename",
        "../TopSecretToken99",
    ]))
    .err()
    .unwrap()
    .to_string();
    assert!(!invalid_basename.contains(secret_token));
}
