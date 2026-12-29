use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::super::guards::{ProcessOwner, StartOperation, child_wait_status};
use super::super::process::{remove_controlled_environment, spawn_process_owner, write_bootstrap};
use super::super::snapshot::{
    STOP_EPOCH, advance_generation, get_controller_snapshot, publish_runtime_snapshot,
};
use super::super::types::{CoreError, CoreIdentity, SupervisorStatus};
use super::test_support::{SNAPSHOT_TEST_LOCK, test_candidate, test_process_owner};

#[cfg(windows)]
#[test]
fn mihomo_home_argument_normalizes_verbatim_drive_and_unc_paths() {
    use std::path::{Path, PathBuf};
    use super::super::process::mihomo_home_argument;
    assert_eq!(
        mihomo_home_argument(Path::new(r"\\?\C:\data\runtime")),
        PathBuf::from(r"C:\data\runtime")
    );
    assert_eq!(
        mihomo_home_argument(Path::new(r"\\?\UNC\server\share\runtime")),
        PathBuf::from(r"\\server\share\runtime")
    );
    assert_eq!(
        mihomo_home_argument(Path::new(r"C:\data\runtime")),
        PathBuf::from(r"C:\data\runtime")
    );
}

#[test]
fn parser_and_payload_diagnostics_hide_sensitive_input() {
    let sentinels = [
        "new-payload-api-secret-sentinel",
        "remote-node-psk-sentinel",
    ];
    let raw = format!(
        "secret: {}\nnode-password: {}\nlisteners: [",
        sentinels[0], sentinels[1]
    );
    let parse_error = serde_saphyr::from_str::<serde_json::Value>(&raw)
        .map_err(|_| CoreError::Parse("解析配置失败".into()))
        .unwrap_err();
    for error in [parse_error, CoreError::Serialize] {
        let display = error.to_string();
        let debug = format!("{error:?}");
        for sentinel in sentinels {
            assert!(!display.contains(sentinel));
            assert!(!debug.contains(sentinel));
        }
    }
}

#[test]
fn process_status_check_prefers_cached_exit_and_detects_dead_identity() {
    let (owner, status_tx, finished_tx) = test_process_owner(SupervisorStatus::Alive);

    assert_eq!(owner.current_status(), SupervisorStatus::Alive);
    owner.identity.mark_dead();
    assert_eq!(owner.current_status(), SupervisorStatus::CheckError);

    status_tx.send_replace(SupervisorStatus::Exited(Some(23)));
    assert_eq!(owner.current_status(), SupervisorStatus::Exited(Some(23)));
    assert_eq!(
        child_wait_status(SupervisorStatus::CheckError, Some(17)),
        SupervisorStatus::CheckError
    );
    assert_eq!(
        child_wait_status(SupervisorStatus::Alive, Some(0)),
        SupervisorStatus::Exited(Some(0))
    );
    drop(finished_tx);
}

fn spawn_cancelled_test_child(runtime_dir: &std::path::Path) -> Arc<ProcessOwner> {
    let mut command =
        tokio::process::Command::new(std::env::current_exe().expect("读取测试程序路径失败"));
    command
        .arg("-d")
        .arg(runtime_dir)
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    remove_controlled_environment(&mut command);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        command.as_std_mut().creation_flags(0x0800_0000);
    }
    let mut child = crate::runtime::block(async { command.spawn() }).expect("启动测试子进程失败");
    drop(child.stdin.take());
    let core_generation = advance_generation();
    let identity = Arc::new(CoreIdentity {
        core_generation,
        pid: child.id().expect("测试子进程 PID 缺失"),
        alive: Arc::new(AtomicBool::new(true)),
    });
    let guard = vague_platform::ProcessJobGuard::attach(&child).expect("测试子进程监管器挂接失败");
    let operation = StartOperation::new(STOP_EPOCH.load(Ordering::SeqCst));
    // 预先置位 cancel，确保监督器直接进入 terminate_cancelled_child 分支。
    operation.cancel();
    spawn_process_owner(child, guard, identity, &operation)
}

#[test]
fn bootstrap_writer_completes_with_eof_and_partial_drop_closes_pipe() {
    let _lock = SNAPSHOT_TEST_LOCK.lock().unwrap();
    publish_runtime_snapshot(None).unwrap();

    let payload = b"bootstrap-config";
    let (writer, mut reader) = tokio::io::duplex(64);
    crate::runtime::block(write_bootstrap(writer, payload)).expect("完整写入启动配置失败");
    let complete = crate::runtime::block(async {
        use tokio::io::AsyncReadExt as _;
        let mut observed = Vec::new();
        reader.read_to_end(&mut observed).await.unwrap();
        observed
    });
    assert_eq!(complete, payload);

    let payload = vec![b'x'; 64 * 1024];
    let payload_len = payload.len();
    let (writer, mut reader) = tokio::io::duplex(8);
    let write_task =
        crate::runtime::spawn_task(async move { write_bootstrap(writer, &payload).await });
    let mut prefix = [0_u8; 8];
    crate::runtime::block(async {
        use tokio::io::AsyncReadExt as _;
        reader.read_exact(&mut prefix).await.unwrap();
    });
    assert_eq!(prefix, [b'x'; 8]);
    assert!(!write_task.is_finished(), "有限缓冲区中的大配置应停在部分写入");
    write_task.abort();
    assert!(crate::runtime::block(write_task).is_err_and(|error| error.is_cancelled()));
    let trailing = crate::runtime::block(async {
        use tokio::io::AsyncReadExt as _;
        let mut observed = Vec::new();
        reader.read_to_end(&mut observed).await.unwrap();
        observed
    });
    assert!(prefix.len() + trailing.len() < payload_len);
    assert!(trailing.iter().all(|byte| *byte == b'x'));
    assert!(get_controller_snapshot().unwrap().is_none());
}

#[test]
fn cancelled_supervisor_stops_without_status_borrow_deadlock() {
    let _lock = SNAPSHOT_TEST_LOCK.lock().unwrap();
    let (_root, candidate) = test_candidate("cancelled_supervisor_stop");
    let process = spawn_cancelled_test_child(candidate.runtime_dir());

    let cleanup = crate::runtime::block(async {
        tokio::time::timeout(Duration::from_secs(3), process.stop_and_join()).await
    })
    .expect("取消已监督子进程时不应发生状态锁死锁");
    assert!(cleanup.is_ok(), "清理被取消子进程失败：{cleanup:?}");
    assert!(matches!(*process.status.borrow(), SupervisorStatus::Exited(_)));
    assert!(*process.finished.borrow());
}
