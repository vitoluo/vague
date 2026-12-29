use super::*;

fn ver(major: u64, minor: u64, patch: u64) -> Version {
    Version {
        major,
        minor,
        patch,
    }
}

#[test]
fn decide_version_action_covers_missing_older_equal_and_newer() {
    let app = ver(3, 0, 0);
    assert_eq!(
        decide_version_action(None, app),
        VersionCheckOutcome::NeedsMigration
    );
    assert_eq!(
        decide_version_action(Some(ver(2, 0, 0)), app),
        VersionCheckOutcome::NeedsMigration
    );
    assert_eq!(
        decide_version_action(Some(ver(3, 0, 0)), app),
        VersionCheckOutcome::UpToDate
    );
    assert_eq!(
        decide_version_action(Some(ver(3, 1, 0)), app),
        VersionCheckOutcome::TooNew
    );
}

#[test]
fn format_migration_exit_error_includes_exit_code_and_abnormal_termination() {
    #[cfg(target_os = "windows")]
    let status = Command::new("cmd").args(["/C", "exit 7"]).status().unwrap();
    #[cfg(not(target_os = "windows"))]
    let status = Command::new("sh").args(["-c", "exit 7"]).status().unwrap();

    let message = format_migration_exit_error(status);
    assert!(message.contains("退出码 7"), "实际消息：{message}");

    let terminated = format_migration_exit_code(None);
    assert!(terminated.contains("异常终止"), "实际消息：{terminated}");
}
