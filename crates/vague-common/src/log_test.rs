use super::*;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[test]
fn writes_one_shared_daily_log_file_with_read_write_access() {
    let root = std::env::temp_dir().join(format!(
        "vague-log-test-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let date = shanghai_now().format("%Y%m%d").to_string();
    let path = root.join(LOG_DIRECTORY).join(format!("{date}.log"));
    let mut logger = FileLogger::new(&root).unwrap();
    logger.write(LogLevel::Info, "共享日志测试").unwrap();

    let contents = fs::read_to_string(&path).unwrap();
    assert!(contents.contains("共享日志测试"));
    assert!(path.exists());
    assert!(!root.join(LOG_DIRECTORY).join("ui").exists());
    assert!(!root.join(LOG_DIRECTORY).join("network").exists());

    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o644
    );

    drop(logger);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn cleanup_removes_daily_logs_older_than_30_days() {
    let directory = std::env::temp_dir().join(format!(
        "vague-log-retention-test-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    fs::create_dir_all(&directory).unwrap();

    let today = NaiveDate::from_ymd_opt(2026, 8, 25).unwrap();
    let expired_date = today - Duration::days(LOG_RETENTION_DAYS + 1);
    let retained_date = today - Duration::days(LOG_RETENTION_DAYS);
    let expired_path = directory.join(format!("{}.log", expired_date.format("%Y%m%d")));
    let retained_path = directory.join(format!("{}.log", retained_date.format("%Y%m%d")));
    fs::write(&expired_path, "").unwrap();
    fs::write(&retained_path, "").unwrap();
    fs::write(directory.join("notes.log"), "").unwrap();

    cleanup_old_log_files(&directory, today).unwrap();

    assert!(!expired_path.exists());
    assert!(retained_path.exists());
    assert!(directory.join("notes.log").exists());
    fs::remove_dir_all(directory).unwrap();
}

static HOOK_TEST_MUTEX: Mutex<()> = Mutex::new(());

struct HookResetGuard;

impl Drop for HookResetGuard {
    fn drop(&mut self) {
        set_hook(None);
    }
}

fn with_hook_test(run: impl FnOnce()) {
    let _guard = HOOK_TEST_MUTEX
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _reset = HookResetGuard;
    set_hook(None);
    run();
}

#[test]
fn debug_and_hook_fire_without_logger_init() {
    with_hook_test(|| {
        let captured = Arc::new(Mutex::new(Vec::<(String, String, String)>::new()));
        let sink = Arc::clone(&captured);
        set_hook(Some(Arc::new(move |time, level, msg| {
            sink.lock()
                .unwrap()
                .push((time.to_owned(), level.to_owned(), msg.to_owned()));
        })));

        debug(format_args!("debug-hook-entry"));
        info(format_args!("info-hook-entry"));

        let items = captured.lock().unwrap();
        assert_eq!(items.len(), 2);
        assert!(!items[0].0.is_empty());
        assert_eq!(items[0].1, "DEBUG");
        assert_eq!(items[0].2, "debug-hook-entry");
        assert_eq!(items[1].1, "INFO");
        assert_eq!(items[1].2, "info-hook-entry");
    });
}

#[test]
fn set_hook_replaces_and_clears_previous_hook() {
    with_hook_test(|| {
        let first = Arc::new(Mutex::new(Vec::<String>::new()));
        let second = Arc::new(Mutex::new(Vec::<String>::new()));

        let first_sink = Arc::clone(&first);
        set_hook(Some(Arc::new(move |_, _, msg| {
            first_sink.lock().unwrap().push(msg.to_owned());
        })));
        warning(format_args!("first-only"));

        let second_sink = Arc::clone(&second);
        set_hook(Some(Arc::new(move |_, _, msg| {
            second_sink.lock().unwrap().push(msg.to_owned());
        })));
        error(format_args!("second-only"));

        set_hook(None);
        info(format_args!("after-clear"));

        assert_eq!(*first.lock().unwrap(), vec!["first-only"]);
        assert_eq!(*second.lock().unwrap(), vec!["second-only"]);
    });
}
