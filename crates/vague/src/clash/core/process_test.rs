use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::super::config_merge;
use super::super::discovery::generate_secret;
use super::super::guards::{ProcessOwner, StartOperation, child_wait_status};
use super::super::process::{
    drain_child_output, remove_controlled_environment, spawn_process_owner, write_bootstrap,
};
use super::super::snapshot::{
    MANAGED_SESSION, ManagedCoreSession, START_OPERATION, STOP_EPOCH, advance_generation,
    get_controller_snapshot, publish_runtime_snapshot, published_snapshot,
};
use super::super::types::{
    ControllerBindReceipt, ControllerSnapshot, CoreError, CoreIdentity, ListenerReceipt,
    MissingBootstrapReceipts, OutputEvent, RECEIPT_LINE_LIMIT, SupervisorStatus,
};
use super::super::bootstrap::{
    await_startup_step, bootstrap_status_error, commit_ready_session, wait_for_bootstrap_receipts,
};
use super::test_support::{
    SNAPSHOT_TEST_LOCK, gated_test_drainer, test_candidate, test_process_owner,
};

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
fn closed_bootstrap_output_uses_supervisor_status_and_missing_receipts() {
    assert!(matches!(
        bootstrap_status_error(
            SupervisorStatus::Exited(Some(17)),
            MissingBootstrapReceipts::Both,
        ),
        CoreError::ProcessExited(Some(17))
    ));
    assert!(matches!(
        bootstrap_status_error(SupervisorStatus::Alive, MissingBootstrapReceipts::Listener),
        CoreError::OutputClosedMissingListener
    ));
    assert!(matches!(
        bootstrap_status_error(SupervisorStatus::Alive, MissingBootstrapReceipts::Controller),
        CoreError::OutputClosedMissingController
    ));
    assert!(matches!(
        bootstrap_status_error(SupervisorStatus::Alive, MissingBootstrapReceipts::Both),
        CoreError::OutputClosedMissingBoth
    ));
    assert!(matches!(
        bootstrap_status_error(SupervisorStatus::CheckError, MissingBootstrapReceipts::Both),
        CoreError::ProcessStatus
    ));
    assert_eq!(
        child_wait_status(SupervisorStatus::CheckError, Some(17)),
        SupervisorStatus::CheckError
    );
    assert_eq!(
        child_wait_status(SupervisorStatus::Alive, Some(0)),
        SupervisorStatus::Exited(Some(0))
    );
}

#[test]
fn process_status_check_is_bounded_and_prefers_cached_exit() {
    let (owner, status_tx, finished_tx, checks_rx) = test_process_owner(SupervisorStatus::Alive);

    let started = std::time::Instant::now();
    assert_eq!(
        crate::runtime::block(
            owner.check_status_until(tokio::time::Instant::now() + Duration::from_millis(40))
        ),
        SupervisorStatus::CheckError
    );
    assert!(started.elapsed() < Duration::from_secs(1));

    status_tx.send_replace(SupervisorStatus::Exited(Some(23)));
    assert_eq!(
        crate::runtime::block(
            owner.check_status_until(tokio::time::Instant::now() + Duration::from_millis(40))
        ),
        SupervisorStatus::Exited(Some(23))
    );
    drop((finished_tx, checks_rx));
}

#[allow(clippy::type_complexity)]
fn spawn_gated_exited_child(
    runtime_dir: &std::path::Path,
    pre_cancel: bool,
) -> (
    u64,
    Arc<ProcessOwner>,
    tokio::sync::mpsc::Receiver<OutputEvent>,
    tokio::sync::watch::Receiver<bool>,
    tokio::sync::watch::Sender<bool>,
) {
    let mut command =
        tokio::process::Command::new(std::env::current_exe().expect("读取测试程序路径失败"));
    command
        .arg("-d")
        .arg(runtime_dir)
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    remove_controlled_environment(&mut command);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        command.as_std_mut().creation_flags(0x0800_0000);
    }
    let mut child = crate::runtime::block(async { command.spawn() }).expect("启动测试子进程失败");
    drop(child.stdin.take());
    let stdout = child.stdout.take().expect("测试子进程 stdout 缺失");
    let stderr = child.stderr.take().expect("测试子进程 stderr 缺失");
    let (output_tx, output_rx) = tokio::sync::mpsc::channel(16);
    let (output_failed_tx, output_failed) = tokio::sync::watch::channel(false);
    let (release_tx, _) = tokio::sync::watch::channel(false);
    let stdout_task = gated_test_drainer(stdout, output_tx.clone(), output_failed_tx.clone(), release_tx.subscribe());
    let stderr_task = gated_test_drainer(stderr, output_tx, output_failed_tx, release_tx.subscribe());
    let core_generation = advance_generation();
    let identity = Arc::new(CoreIdentity {
        core_generation,
        pid: child.id().expect("测试子进程 PID 缺失"),
        alive: Arc::new(AtomicBool::new(true)),
    });
    let guard = vague_platform::ProcessJobGuard::attach(&child).expect("测试子进程监管器挂接失败");
    let operation = StartOperation::new(1, STOP_EPOCH.load(Ordering::SeqCst));
    if pre_cancel {
        // 预先置位 cancel，确保监督器直接进入 terminate_cancelled_child 分支。
        operation.cancel();
    }
    let process = spawn_process_owner(child, guard, identity, &operation, stdout_task, stderr_task);
    (core_generation, process, output_rx, output_failed, release_tx)
}

#[test]
fn actual_exited_child_status_survives_output_join_delay() {
    let _lock = SNAPSHOT_TEST_LOCK.lock().unwrap();
    let (_root, candidate) = test_candidate("exited_child_output_join");
    let (core_generation, process, mut output_rx, mut output_failed, release_tx) =
        spawn_gated_exited_child(candidate.runtime_dir(), false);

    let observed = crate::runtime::block(async {
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let status = *process.status.borrow();
                if status != SupervisorStatus::Alive && output_rx.is_closed() {
                    return status;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
    });
    let finished_before_receipt_check = *process.finished.borrow();
    let result = if matches!(observed, Ok(SupervisorStatus::Exited(Some(_))))
        && !finished_before_receipt_check
    {
        let operation = StartOperation::new(2, STOP_EPOCH.load(Ordering::SeqCst));
        crate::runtime::block(wait_for_bootstrap_receipts(
            &mut output_rx,
            &mut output_failed,
            &candidate,
            core_generation,
            core_generation,
            tokio::time::Instant::now() + Duration::from_secs(2),
            &operation,
            &process,
        ))
    } else {
        Err(CoreError::ProcessStatus)
    };
    release_tx.send_replace(true);
    let cleanup = crate::runtime::block(process.stop_and_join());

    assert!(cleanup.is_ok(), "退出状态缓存测试清理失败：{cleanup:?}");
    assert!(matches!(observed, Ok(SupervisorStatus::Exited(Some(_)))));
    assert!(!finished_before_receipt_check);
    assert!(matches!(result, Err(CoreError::ProcessExited(Some(_)))));
}

fn build_receipt_channel(candidate: &config_merge::RuntimeCandidate) -> tokio::sync::mpsc::Receiver<OutputEvent> {
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    sender
        .try_send(OutputEvent::Listener(ListenerReceipt {
            core_generation: 1,
            inbound_generation: 1,
            listener_name: candidate.listener().name().to_owned(),
            endpoint: candidate.listener().endpoint(),
        }))
        .unwrap();
    sender
        .try_send(OutputEvent::Controller(ControllerBindReceipt {
            core_generation: 1,
            endpoint: candidate.controller().address(),
        }))
        .unwrap();
    receiver
}

#[test]
fn output_failure_after_both_receipts_aborts_pending_startup_api() {
    let _lock = SNAPSHOT_TEST_LOCK.lock().unwrap();
    publish_runtime_snapshot(None).unwrap();
    let (_root, candidate) = test_candidate("post_receipt_output_failure");
    let operation = StartOperation::new(1, STOP_EPOCH.load(Ordering::SeqCst));
    let (process, _status_tx, _finished_tx, _checks_rx) = test_process_owner(SupervisorStatus::Alive);
    let mut output_receiver = build_receipt_channel(&candidate);
    let (output_failed_tx, mut output_failed) = tokio::sync::watch::channel(false);
    let receipts = crate::runtime::block(wait_for_bootstrap_receipts(
        &mut output_receiver,
        &mut output_failed,
        &candidate,
        1,
        1,
        tokio::time::Instant::now() + Duration::from_secs(1),
        &operation,
        &process,
    ))
    .unwrap();
    assert_eq!(receipts.0.listener_name, candidate.listener().name());
    assert_eq!(receipts.1.endpoint, candidate.controller().address());

    let api_available = Arc::new(AtomicBool::new(false));
    let api_started = api_available.clone();
    let failure_started = api_available.clone();
    let fail_reader = crate::runtime::spawn_task(async move {
        while !failure_started.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        output_failed_tx.send_replace(true);
    });
    let result = crate::runtime::block(await_startup_step(
        &operation,
        &process,
        &mut output_failed,
        tokio::time::Instant::now() + Duration::from_secs(1),
        "测试API步骤超时",
        async move {
            api_started.store(true, Ordering::Release);
            std::future::pending::<Result<(), CoreError>>().await
        },
    ));
    assert!(api_available.load(Ordering::Acquire));
    assert!(matches!(result, Err(CoreError::Stream(_))));
    assert!(get_controller_snapshot().unwrap().is_none());
    assert!(crate::runtime::block(fail_reader).is_ok());
}

#[test]
fn output_failure_after_final_api_check_blocks_ready_publication() {
    let _lock = SNAPSHOT_TEST_LOCK.lock().unwrap();
    publish_runtime_snapshot(None).unwrap();
    assert!(MANAGED_SESSION.lock().unwrap().is_none());

    let snapshot =
        ControllerSnapshot::test_fixture(20421, "fixture-secret").runtime_snapshot_for_test();
    let operation = StartOperation::new(snapshot.operation_id, STOP_EPOCH.load(Ordering::SeqCst));
    {
        let mut active = START_OPERATION.lock().unwrap();
        assert!(active.is_none());
        *active = Some(operation.clone());
    }

    let (_finished_tx, finished) = tokio::sync::watch::channel(false);
    let (_status_tx, status) = tokio::sync::watch::channel(SupervisorStatus::Alive);
    let (checks, _checks_rx) = tokio::sync::mpsc::unbounded_channel();
    let process = Arc::new(ProcessOwner {
        identity: snapshot.identity.clone(),
        cancel: operation.cancel.clone(),
        finished,
        status,
        checks,
        join: tokio::sync::Mutex::new(None),
    });
    let (output_failed_tx, mut output_failed_rx) = tokio::sync::watch::channel(false);
    let api_result = crate::runtime::block(await_startup_step(
        &operation,
        &process,
        &mut output_failed_rx,
        tokio::time::Instant::now() + Duration::from_secs(1),
        "最终API校验超时",
        async { Ok(()) },
    ));
    assert!(api_result.is_ok());

    output_failed_tx.send_replace(true);
    let session = ManagedCoreSession {
        process,
        identity: snapshot.identity.clone(),
    };
    let result = commit_ready_session(&operation, session, snapshot, &output_failed_rx);
    assert!(matches!(result, Err(CoreError::Stream(_))));
    assert!(published_snapshot().is_none());
    assert!(MANAGED_SESSION.lock().unwrap().is_none());
    START_OPERATION.lock().unwrap().take();
}

fn build_receipt_test_payload(
    listener: &config_merge::ControlledListener,
    controller: std::net::SocketAddr,
) -> String {
    let name = listener.name();
    let ep = listener.endpoint();
    let overlong_x = "x".repeat(RECEIPT_LINE_LIMIT);
    format!(
        "level=info name=listener-old listen={ep} type=ShadowSocks\n\
level=info name={name} listen=127.0.0.1:{}0 type=ShadowSocks\n\
level=debug name={name} listen={ep} type=ShadowSocks\n\
level=info name={name} listen={ep} type=ShadowSocks {overlong_x}\n\
level=info msg=\"RESTful API listening at: 127.0.0.1:{}0\"\n\
level=info name={name} listen={ep} type=ShadowSocks\n\
level=info msg=\"RESTful API listening at: {controller}\"\n",
        ep.port(),
        controller.port()
    )
}

#[test]
fn output_receipts_require_current_identity_and_ignore_overlong_lines() {
    let listener = Arc::new(
        config_merge::ControlledListener::new(
            "listener-current".into(),
            "127.0.0.1:24001".parse().unwrap(),
            generate_secret(16).unwrap(),
        )
        .unwrap(),
    );
    let controller: std::net::SocketAddr = "127.0.0.1:24002".parse().unwrap();
    let payload = build_receipt_test_payload(&listener, controller);
    crate::runtime::block(async move {
        use tokio::io::AsyncWriteExt as _;

        let (mut writer, reader) = tokio::io::duplex(8192);
        let (sender, mut receiver) = tokio::sync::mpsc::channel(16);
        let (output_failed, failed_rx) = tokio::sync::watch::channel(false);
        let drain = tokio::spawn(drain_child_output(
            reader, listener.clone(), controller, 17, 17, sender.clone(), output_failed,
        ));
        for chunk in payload.as_bytes().chunks(13) {
            writer.write_all(chunk).await.unwrap();
        }
        drop(writer);
        drain.await.unwrap().unwrap();
        drop(sender);

        let (mut saw_listener, mut saw_controller) = (false, false);
        while let Some(event) = receiver.recv().await {
            match event {
                OutputEvent::Listener(r) => {
                    assert_eq!((r.core_generation, r.inbound_generation), (17, 17));
                    assert_eq!(r.listener_name, listener.name());
                    assert_eq!(r.endpoint, listener.endpoint());
                    saw_listener = true;
                }
                OutputEvent::Controller(r) => {
                    assert_eq!((r.core_generation, r.endpoint), (17, controller));
                    saw_controller = true;
                }
            }
        }
        assert!(!*failed_rx.borrow() && saw_listener && saw_controller);
    });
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
    let (_core_generation, process, _output_rx, _output_failed, release_tx) =
        spawn_gated_exited_child(candidate.runtime_dir(), true);
    release_tx.send_replace(true);

    let cleanup = crate::runtime::block(async {
        tokio::time::timeout(Duration::from_secs(3), process.stop_and_join()).await
    })
    .expect("取消已监督子进程时不应发生状态锁死锁");
    assert!(cleanup.is_ok(), "清理被取消子进程失败：{cleanup:?}");
    assert!(matches!(*process.status.borrow(), SupervisorStatus::Exited(_)));
    assert!(*process.finished.borrow());
}
