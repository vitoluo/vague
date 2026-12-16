use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::Notify;

use super::*;

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        // 使用短目录名以保证 Unix 默认 runtime/*.sock 路径直接命中 96 字节上限。
        #[cfg(unix)]
        let path = PathBuf::from("/tmp").join(format!("vg_{tag}_{}_{seq}_{nanos}", std::process::id()));
        #[cfg(not(unix))]
        let path = std::env::temp_dir().join(format!("vg_{tag}_{}_{seq}_{nanos}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn disabled_mode_allows_multiple_instances() {
    let dir = TempRoot::new("dbg");
    for _ in 0..3 {
        let outcome = acquire_or_activate_async(false, dir.path()).await.unwrap();
        assert!(matches!(outcome, SingleInstanceOutcome::Primary(None)));
    }
}

#[test]
fn unix_socket_path_falls_back_within_96_bytes_deterministically() {
    let short_root = Path::new("/tmp/vg_s");
    assert_eq!(
        resolve_unix_socket_path_with(short_root, Some(OsStr::new("/run/user/1000")), Path::new("/tmp")),
        short_root.join(RUNTIME_DIR).join(UNIX_SOCK_FILE_NAME)
    );

    let long_root = PathBuf::from(format!("/{}", "a/".repeat(52)));
    let xdg_path = resolve_unix_socket_path_with(
        &long_root,
        Some(OsStr::new("/run/u1000")),
        Path::new("/tmp"),
    );
    assert!(path_byte_len(&xdg_path) <= MAX_UNIX_SOCKET_BYTES);
    assert!(xdg_path.starts_with("/run/u1000"));

    let long_xdg = OsStr::new(
        "/var/run/user/1000/very/deep/runtime/directory/that/definitely/exceeds/ninety/six/bytes",
    );
    let temp_path = resolve_unix_socket_path_with(&long_root, Some(long_xdg), Path::new("/tmp/x"));
    assert!(path_byte_len(&temp_path) <= MAX_UNIX_SOCKET_BYTES);
    assert!(temp_path.starts_with("/tmp/x"));

    let long_temp = PathBuf::from(format!("/{}", "b/".repeat(52)));
    let tmp_fallback = resolve_unix_socket_path_with(&long_root, Some(long_xdg), &long_temp);
    assert!(path_byte_len(&tmp_fallback) <= MAX_UNIX_SOCKET_BYTES);
    assert!(tmp_fallback.starts_with("/tmp"));
}

#[tokio::test]
async fn single_instance_activates_primary_handles_concurrency_and_recovers_after_shutdown() {
    let dir = TempRoot::new("pri");
    let guard = match acquire_or_activate_async(true, dir.path()).await.unwrap() {
        SingleInstanceOutcome::Primary(Some(guard)) => *guard,
        _ => panic!("首次获取单实例应成功为主实例"),
    };

    let activations = Arc::new(AtomicUsize::new(0));
    let activated_notify = Arc::new(Notify::new());
    let handle = start_listener_with(guard, {
        let activations = Arc::clone(&activations);
        let activated_notify = Arc::clone(&activated_notify);
        move || {
            activations.fetch_add(1, Ordering::AcqRel);
            activated_notify.notify_waiters();
        }
    });

    let mut tasks = Vec::new();
    for _ in 0..4 {
        let root = dir.path().to_path_buf();
        tasks.push(tokio::spawn(async move {
            let outcome = acquire_or_activate_async(true, &root).await.unwrap();
            assert!(matches!(outcome, SingleInstanceOutcome::ActivatedExisting));
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }

    tokio::time::timeout(Duration::from_secs(2), async {
        while activations.load(Ordering::Acquire) < 4 {
            activated_notify.notified().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(activations.load(Ordering::Acquire), 4);

    handle.shutdown().await;
    #[cfg(unix)]
    assert!(!resolve_unix_socket_path(dir.path()).exists());

    let next_guard = match acquire_or_activate_async(true, dir.path()).await.unwrap() {
        SingleInstanceOutcome::Primary(Some(guard)) => guard,
        _ => panic!("主实例退出并释锁后应允许重新获取主实例"),
    };
    drop(next_guard);
}

#[tokio::test]
async fn activate_times_out_when_no_listener_responds_and_stale_unix_sock_recovers() {
    let dir = TempRoot::new("stale");
    let runtime_dir = dir.path().join(RUNTIME_DIR);
    fs::create_dir_all(&runtime_dir).unwrap();
    #[cfg(unix)]
    let stale_sock = {
        let sock = resolve_unix_socket_path(dir.path());
        if let Some(parent) = sock.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        sock
    };

    // 验证无监听端时快速退出，以及对端沉默时严格在超时预算内返回 TimedOut。
    let spec = EndpointSpec::for_root(dir.path());
    assert!(activate_existing_async(&spec, Duration::from_millis(60)).await.is_err());

    let silent_listener = ListenerOptions::new()
        .name(spec.to_name().unwrap())
        .reclaim_name(true)
        .create_tokio()
        .unwrap();
    let hold_task = tokio::spawn(async move {
        let _stream = silent_listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let err = activate_existing_async(&spec, Duration::from_millis(80))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    hold_task.abort();
    let _ = hold_task.await;

    // 验证清理遗留节点文件后仍可正常绑定主实例。
    #[cfg(unix)]
    fs::write(&stale_sock, b"stale").unwrap();
    let guard = match acquire_or_activate_async(true, dir.path()).await.unwrap() {
        SingleInstanceOutcome::Primary(Some(guard)) => guard,
        _ => panic!("存在遗留端点文件时持锁主实例应能正常恢复绑定"),
    };
    drop(guard);
    #[cfg(unix)]
    assert!(!stale_sock.exists());
}
