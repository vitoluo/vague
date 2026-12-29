use super::*;

#[test]
fn resolves_sibling_core_executable_path() {
    let helper = if cfg!(windows) {
        Path::new(r"C:\app\vague-helper.exe")
    } else {
        Path::new("/opt/vague/vague-helper")
    };
    let expected = if cfg!(windows) {
        PathBuf::from(r"C:\app\vague-core.exe")
    } else {
        PathBuf::from("/opt/vague/vague-core")
    };
    assert_eq!(resolve_core_executable_path(helper).unwrap(), expected);
}

#[test]
fn task_error_display_surfaces_underlying_reason() {
    let start_error = HelperError::TaskStartFailed("未找到可执行文件".to_string()).to_string();
    assert!(start_error.contains("启动网络模块进程失败"));
    assert!(start_error.contains("未找到可执行文件"));

    #[cfg(windows)]
    {
        let task_error = HelperError::UwpFailed {
            code: 14,
            reason: "写入回环配置失败".to_string(),
        }
        .to_string();
        assert!(task_error.contains("14"));
        assert!(task_error.contains("写入回环配置失败"));
    }
}
