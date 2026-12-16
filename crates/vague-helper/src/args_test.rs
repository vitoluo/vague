use super::{HelperCommand, HelperError, SessionToken, TargetPlatform, parse_for};
use std::ffi::OsString;

fn arguments(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

fn windows_bootstrap() -> Vec<OsString> {
    arguments(&[
        "--role",
        "network",
        "--token",
        "AbCdEf0123456789",
        "--basename",
        "ipc_session-01",
        "--ui-user-sid",
        "S-1-5-21-123-456-789-1001",
    ])
}

#[test]
fn parse_windows_b_fixed_arguments() {
    let parsed = parse_for(windows_bootstrap(), TargetPlatform::Windows).unwrap();
    let HelperCommand::NetworkModule(bootstrap) = parsed else {
        panic!("应解析为网络模块角色");
    };
    assert_eq!(bootstrap.basename().as_str(), "ipc_session-01");
    assert_eq!(
        bootstrap.ui_user_sid().unwrap().as_str(),
        "S-1-5-21-123-456-789-1001"
    );
    assert!(bootstrap.runtime_dir().is_none());
    assert!(bootstrap.data_dir().is_none());
    assert_eq!(bootstrap.token().to_argument(), "AbCdEf0123456789");
}

#[test]
fn explicit_data_directory_round_trips_as_an_optional_fixed_argument() {
    let parsed = parse_for(windows_bootstrap(), TargetPlatform::Windows).unwrap();
    let HelperCommand::NetworkModule(bootstrap) = parsed else {
        panic!("网络模块角色必须解析为固定命令");
    };
    let bootstrap = bootstrap
        .with_data_dir(std::path::PathBuf::from(r"C:\Users\A\vague\data"))
        .unwrap();
    let mut arguments = arguments(&["--role", "network"]);
    arguments.extend(bootstrap.to_arguments());
    let parsed = parse_for(arguments, TargetPlatform::Windows).unwrap();
    let HelperCommand::NetworkModule(bootstrap) = parsed else {
        panic!("网络模块角色必须解析为固定命令");
    };
    assert_eq!(
        bootstrap.data_dir().unwrap(),
        std::path::Path::new(r"C:\Users\A\vague\data")
    );
}

#[test]
fn linux_network_module_role_keeps_token_in_its_fixed_arguments() {
    let parsed = parse_for(
        arguments(&[
            "--role",
            "network",
            "--runtime-dir",
            "/run/user/1000",
            "--basename",
            "ipc_session-01",
            "--token",
            "AbCdEf0123456789",
        ]),
        TargetPlatform::Linux,
    )
    .unwrap();
    let HelperCommand::NetworkModule(bootstrap) = parsed else {
        panic!("网络模块角色必须继续接收固定 argv");
    };
    assert_eq!(bootstrap.token().to_argument(), "AbCdEf0123456789");
}

#[test]
fn reject_missing_duplicate_unknown_and_arbitrary_path() {
    assert_eq!(
        parse_for(arguments(&[]), TargetPlatform::Windows).err(),
        Some(HelperError::MissingArgument)
    );

    let mut missing = arguments(&["--role", "network"]);
    assert_eq!(
        parse_for(std::mem::take(&mut missing), TargetPlatform::Windows).err(),
        Some(HelperError::MissingArgument)
    );

    assert_eq!(
        parse_for(
            arguments(&["--role", "network", "--role", "elevation"]),
            TargetPlatform::Windows
        )
        .err(),
        Some(HelperError::DuplicateArgument)
    );

    let mut extra = windows_bootstrap();
    extra.extend(arguments(&["--executable", "arbitrary.exe"]));
    assert_eq!(
        parse_for(extra, TargetPlatform::Windows).err(),
        Some(HelperError::UnknownArgument)
    );

    let mut malformed = windows_bootstrap();
    malformed[5] = OsString::from("../outside");
    assert_eq!(
        parse_for(malformed, TargetPlatform::Windows).err(),
        Some(HelperError::InvalidArgument)
    );
}

#[test]
fn enforce_platform_runtime_dir_and_reject_non_windows_uwp() {
    let unix = arguments(&[
        "--role",
        "elevation",
        "--task",
        "start-network",
        "--basename",
        "ipc_session-01",
        "--runtime-dir",
        "/run/user/1000",
    ]);
    let parsed = parse_for(unix, TargetPlatform::Linux).unwrap();
    let HelperCommand::Elevation(super::ElevationTask::StartNetworkModule(start_network_module)) =
        parsed
    else {
        panic!("应解析为提权模块启动网络模块任务");
    };
    assert_eq!(
        start_network_module
            .runtime_dir
            .as_deref()
            .unwrap()
            .to_string_lossy(),
        "/run/user/1000"
    );
    assert!(start_network_module.ui_user_sid.is_none());
    assert!(start_network_module.needs_stdin_token());

    let with_data_dir = arguments(&[
        "--role",
        "elevation",
        "--task",
        "start-network",
        "--basename",
        "ipc_session-01",
        "--runtime-dir",
        "/run/user/1000",
        "--data-dir",
        "/home/a/.config/vague/data",
    ]);
    let parsed = parse_for(with_data_dir, TargetPlatform::Linux).unwrap();
    let HelperCommand::Elevation(super::ElevationTask::StartNetworkModule(start_network_module)) =
        parsed
    else {
        panic!("应解析为提权模块启动网络模块任务");
    };
    assert_eq!(
        start_network_module.data_dir.as_deref(),
        Some(std::path::Path::new("/home/a/.config/vague/data"))
    );

    let mut token_argument = arguments(&[
        "--role",
        "elevation",
        "--task",
        "start-network",
        "--basename",
        "ipc_session-01",
        "--runtime-dir",
        "/run/user/1000",
        "--token",
        "AbCdEf0123456789",
    ]);
    assert_eq!(
        parse_for(std::mem::take(&mut token_argument), TargetPlatform::Linux).err(),
        Some(HelperError::UnknownArgument)
    );

    assert_eq!(
        parse_for(
            arguments(&["--role", "elevation", "--task", "uwp"]),
            TargetPlatform::Linux
        )
        .err(),
        Some(HelperError::UnsupportedPlatform)
    );
}

#[test]
fn elevation_start_network_module_rejects_arbitrary_program_and_shell_arguments() {
    let mut fixed = windows_bootstrap();
    fixed[1] = OsString::from("elevation");
    fixed.splice(2..2, arguments(&["--task", "start-network"]));
    assert!(matches!(
        parse_for(fixed.clone(), TargetPlatform::Windows),
        Ok(HelperCommand::Elevation(
            super::ElevationTask::StartNetworkModule(_)
        ))
    ));
    let Ok(HelperCommand::Elevation(super::ElevationTask::StartNetworkModule(
        start_network_module,
    ))) = parse_for(fixed.clone(), TargetPlatform::Windows)
    else {
        panic!("应解析为固定提权模块的 start-network 任务");
    };
    assert!(!start_network_module.needs_stdin_token());

    fixed.extend(arguments(&["--program", "C:\\arbitrary.exe"]));
    assert_eq!(
        parse_for(fixed, TargetPlatform::Windows).err(),
        Some(HelperError::UnknownArgument)
    );
}

#[test]
fn parse_windows_uwp_fixed_payload_and_result_path() {
    let result_path = std::env::temp_dir().join("uwp result 中文.tmp");
    let args = super::UwpTaskArgs::new("5b5d".to_string(), result_path.clone()).unwrap();
    let parsed = parse_for(args.to_arguments(), TargetPlatform::Windows).unwrap();
    let HelperCommand::Elevation(super::ElevationTask::Uwp(parsed)) = parsed else {
        panic!("应解析为固定提权模块的 UWP 任务");
    };
    assert_eq!(parsed.payload(), "5b5d");
    assert_eq!(parsed.result_path(), result_path);

    assert_eq!(
        parse_for(
            arguments(&[
                "--role",
                "elevation",
                "--task",
                "uwp",
                "--payload",
                "5b5",
                "--result-path",
                "result.tmp",
            ]),
            TargetPlatform::Windows
        )
        .err(),
        Some(HelperError::InvalidArgument)
    );
    assert_eq!(
        parse_for(
            arguments(&["--role", "elevation", "--task", "uwp", "--payload", "5b5d"]),
            TargetPlatform::Windows
        )
        .err(),
        Some(HelperError::MissingArgument)
    );
}

#[test]
fn token_generation_has_fixed_length_and_redacts_entropy_errors() {
    let generated = SessionToken::generate_with(|bytes| {
        bytes.copy_from_slice(&[0x5a; 12]);
        Ok::<(), &'static str>(())
    })
    .unwrap();
    let encoded = generated.to_argument();
    assert_eq!(encoded.len(), 16);
    assert!(
        encoded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    );

    let error = match SessionToken::generate_with(|_| Err("敏感测试熵错误")) {
        Ok(_) => panic!("熵源错误必须失败"),
        Err(error) => error,
    };
    assert_eq!(error, HelperError::EntropyUnavailable);
    assert_eq!(error.to_string(), "系统随机源不可用");
}

#[test]
fn stdin_token_parser_requires_exact_base64url_length() {
    let valid = b"AbCdEf0123456789";
    let parsed = SessionToken::from_text(valid).unwrap();
    assert_eq!(parsed.to_argument(), "AbCdEf0123456789");
    assert!(SessionToken::from_reader(std::io::Cursor::new(valid)).is_ok());
    assert_eq!(
        SessionToken::from_text(&valid[..valid.len() - 1]).err(),
        Some(HelperError::InvalidArgument)
    );
    assert_eq!(
        SessionToken::from_reader(std::io::Cursor::new(&valid[..valid.len() - 1])).err(),
        Some(HelperError::InvalidArgument)
    );
    assert_eq!(
        SessionToken::from_text(b"AbCdEf0123456789x").err(),
        Some(HelperError::InvalidArgument)
    );
    assert_eq!(
        SessionToken::from_reader(std::io::Cursor::new(b"AbCdEf0123456789x")).err(),
        Some(HelperError::InvalidArgument)
    );
    assert_eq!(
        SessionToken::from_text(b"AbCdEf012345678=").err(),
        Some(HelperError::InvalidArgument)
    );
    assert_eq!(
        SessionToken::from_text(b"AbCdEf012345678\n").err(),
        Some(HelperError::InvalidArgument)
    );
}
