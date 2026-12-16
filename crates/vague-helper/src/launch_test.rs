use super::{
    LaunchError, elevation_start_network_module_arguments,
    linux_elevation_start_network_module_arguments, network_module_arguments,
};
use std::ffi::{OsStr, OsString};
use std::path::Path;

#[test]
fn helper_executable_path_uses_the_fixed_helper_name() {
    let current = Path::new(if cfg!(windows) {
        r"C:\Clash\vague.exe"
    } else {
        "/opt/vague/vague"
    });
    let expected = Path::new(if cfg!(windows) {
        r"C:\Clash\vague-helper.exe"
    } else {
        "/opt/vague/vague-helper"
    });

    assert_eq!(
        super::resolve_helper_executable_path(current).unwrap(),
        expected
    );
}

#[test]
fn helper_launch_arguments_select_only_fixed_roles_and_tasks() {
    let bootstrap = crate::NetworkModuleArgs::for_client().unwrap();
    let ordinary = network_module_arguments(&bootstrap);
    assert_eq!(&ordinary[..2], ["--role", "network"]);
    assert!(
        !ordinary
            .iter()
            .any(|value| value == "--program" || value == "--pid")
    );

    let elevated = elevation_start_network_module_arguments(&bootstrap);
    assert_eq!(
        &elevated[..4],
        ["--role", "elevation", "--task", "start-network"]
    );
    assert!(
        !elevated
            .iter()
            .any(|value| value == "--program" || value == "--pid" || value == "uwp")
    );
}

#[test]
fn linux_pkexec_elevation_start_network_module_arguments_are_fixed_and_exclude_token() {
    let arguments = linux_elevation_start_network_module_arguments(
        OsStr::new("/run/user/1000"),
        "ipc_session-01",
        None,
    );
    assert_eq!(
        arguments,
        [
            "--role",
            "elevation",
            "--task",
            "start-network",
            "--runtime-dir",
            "/run/user/1000",
            "--basename",
            "ipc_session-01",
        ]
        .map(OsString::from)
    );
    assert!(!arguments.iter().any(|value| value == "--token"));
}

#[test]
fn linux_pkexec_elevation_start_network_module_passes_explicit_data_directory_without_token() {
    let arguments = linux_elevation_start_network_module_arguments(
        OsStr::new("/run/user/1000"),
        "ipc_session-01",
        Some(OsStr::new("/home/user/.config/vague/data")),
    );
    assert_eq!(
        &arguments[8..],
        ["--data-dir", "/home/user/.config/vague/data"].map(OsString::from)
    );
    assert!(!arguments.iter().any(|value| value == "--token"));
}

#[test]
fn launch_error_text_is_chinese_and_contains_no_process_arguments() {
    let error = LaunchError::TaskFailed(Some(31));
    assert_eq!(error.to_string(), "固定提权任务执行失败");
    assert!(!error.to_string().contains("31"));
}

#[test]
fn platform_elevation_errors_map_to_helper_launch_categories() {
    use vague_platform::elevation::ElevationError as PlatformError;

    for (source, expected, message) in [
        (
            PlatformError::PlatformLauncherUnavailable,
            LaunchError::PlatformLauncherUnavailable,
            "系统提权启动器不可用",
        ),
        (
            PlatformError::ExecutableUnavailable,
            LaunchError::HelperUnavailable,
            "固定 helper 程序不存在",
        ),
        (
            PlatformError::ElevationAgentUnavailable,
            LaunchError::ElevationAgentUnavailable,
            "系统授权代理不可用",
        ),
        (
            PlatformError::AuthorizationFailed,
            LaunchError::AuthorizationFailed,
            "管理员授权失败",
        ),
        (
            PlatformError::UserCancelled,
            LaunchError::UserCancelled,
            "用户取消了管理员授权",
        ),
        (
            PlatformError::TaskFailed(Some(9)),
            LaunchError::TaskFailed(Some(9)),
            "固定提权任务执行失败",
        ),
        (
            PlatformError::TaskFailed(None),
            LaunchError::TaskFailed(None),
            "固定提权任务执行失败",
        ),
        (
            PlatformError::StartFailed,
            LaunchError::StartFailed,
            "启动固定提权任务失败",
        ),
        (
            PlatformError::WaitFailed,
            LaunchError::WaitFailed,
            "读取固定提权任务结果失败",
        ),
        (
            PlatformError::InvalidArgument,
            LaunchError::InvalidArgument,
            "固定提权参数无效",
        ),
    ] {
        let actual = super::map_elevation_error(source);
        assert_eq!(actual, expected);
        assert_eq!(actual.to_string(), message);
    }
}
