use std::ffi::OsStr;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use tokio::time::{Instant, timeout, timeout_at};

use crate::daemon::tun::tests::{ShutdownTestHarness, shutdown_test_runner};
use vague_ipc::client::{ShutdownOutcome, connect};
use vague_ipc::server::DEFAULT_EXIT_TIMEOUT as NETWORK_MODULE_EXIT_TIMEOUT;
use vague_ipc::{
    ControlMessage, DataPlaneState, ErrorCode, FramedConnection, IpcError, IpcFrame,
    MAX_FRAME_LENGTH, NetworkModuleArgs, SessionToken,
};

use super::super::runner::{module_runner_with_data_plane, run_data_plane_pair_tasks};
use super::super::types::{DataPlaneEntry, ModuleFailure, ModuleFuture};
use super::harness::{
    TEST_CANDIDATE_AUTH_TIMEOUT as CANDIDATE_AUTH_TIMEOUT,
    TEST_FIRST_SESSION_TIMEOUT as FIRST_SESSION_TIMEOUT, module_runner, wait_for_shutdown,
};
use super::{
    assert_endpoint_released, bind, data_plane_control, duplicate_args, length_prefixed,
    pair_test_inputs, raw_connect, serve_bound, start_module_server, start_server,
    start_server_with_auth_timeout, valid_snapshot,
};

fn cleanup_deadline(triggered_at: Instant, exit_timeout: Duration) -> Instant {
    triggered_at + exit_timeout
}

#[tokio::test]
async fn data_plane_pair_starts_both_entries_and_collects_both_failures() {
    let data_plane = pair_test_inputs(valid_snapshot());
    let (_shutdown_sender, mut shutdown) = watch::channel(false);
    let (stop_sender, stop_receiver) = watch::channel(false);
    let barrier = Arc::new(tokio::sync::Barrier::new(3));
    let (tun_barrier, proxy_barrier, mut stop) = (Arc::clone(&barrier), Arc::clone(&barrier), stop_receiver);

    let tun: ModuleFuture = Box::pin(async move {
        tun_barrier.wait().await;
        Err(ModuleFailure::shutdown(io::Error::other("受控 TUN 清理失败")))
    });
    let proxy: ModuleFuture = Box::pin(async move {
        proxy_barrier.wait().await;
        wait_for_shutdown(&mut stop).await;
        Err(ModuleFailure::shutdown(io::Error::other("受控代理清理失败")))
    });

    let cleanup = tokio::spawn(async move {
        run_data_plane_pair_tasks(data_plane, &mut shutdown, stop_sender, tun, proxy).await
    });
    timeout(Duration::from_secs(1), barrier.wait()).await.expect("TUN 与系统代理清理都应在等待结果前启动");
    let error = timeout(Duration::from_secs(1), cleanup).await.unwrap().unwrap().expect_err("两个受控清理都失败时不得报告成功");
    let msg = error.to_string();
    assert!(msg.contains("受控 TUN 清理失败") && msg.contains("受控代理清理失败"));
}

#[tokio::test(start_paused = true)]
async fn b_cleanup_deadline_expires_five_seconds_after_trigger() {
    let deadline = cleanup_deadline(Instant::now(), NETWORK_MODULE_EXIT_TIMEOUT);
    let cleanup = timeout_at(deadline, std::future::pending::<()>());
    tokio::pin!(cleanup);

    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    assert!(cleanup.await.is_err());
}

#[tokio::test]
async fn core_unavailable_and_readiness_revision_tracking() {
    let control = data_plane_control();
    assert!(control.apply_snapshot(valid_snapshot()).is_some());
    let first_rev = control.inputs().snapshot_revision;
    control.set_tun_ready(first_rev, true);
    control.set_system_proxy_ready(first_rev, true);
    assert_eq!(*control.states.borrow(), DataPlaneState::Running);

    assert!(control.apply_snapshot(valid_snapshot()).is_some());
    let second_rev = control.inputs().snapshot_revision;
    assert!(second_rev > first_rev);
    control.set_tun_ready(first_rev, true);
    control.set_system_proxy_ready(first_rev, true);
    assert_eq!(*control.states.borrow(), DataPlaneState::Starting);
    control.set_tun_ready(second_rev, true);
    control.set_system_proxy_ready(second_rev, true);
    assert_eq!(*control.states.borrow(), DataPlaneState::Running);

    let unavail_rev = control.mark_core_unavailable();
    assert_eq!(*control.states.borrow(), DataPlaneState::Starting);
    assert!(timeout(Duration::from_millis(20), control.wait_core_unavailable(unavail_rev)).await.is_err());
    control.acknowledge_core_unavailable(DataPlaneEntry::Tun, unavail_rev);
    assert!(timeout(Duration::from_millis(20), control.wait_core_unavailable(unavail_rev)).await.is_err());
    control.acknowledge_core_unavailable(DataPlaneEntry::SystemProxy, unavail_rev);
    assert!(control.wait_core_unavailable(unavail_rev).await.is_ok());

    assert!(control.apply_snapshot(valid_snapshot()).is_some());
    assert!(control.inputs().core_available);
}

#[tokio::test(start_paused = true)]
async fn b_exits_after_five_seconds_without_first_authenticated_session() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let server = tokio::spawn(serve_bound(
        bind(&args).unwrap(), args.clone(), CANDIDATE_AUTH_TIMEOUT, NETWORK_MODULE_EXIT_TIMEOUT, None, false,
    ));
    tokio::task::yield_now().await;
    tokio::time::advance(FIRST_SESSION_TIMEOUT).await;
    tokio::task::yield_now().await;
    assert!(server.is_finished() && server.await.unwrap() == Ok(()));
    assert_endpoint_released(&args).await;
}

#[tokio::test]
async fn unauthenticated_and_duplicate_candidates_do_not_stop_or_replace_session() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let server = start_server_with_auth_timeout(&args, Duration::from_millis(40));

    let wrong_args = duplicate_args(&args, SessionToken::from_argument(OsStr::new("0123456789AbCdEf")).unwrap());
    let mut wrong_conn = FramedConnection::new(raw_connect(&wrong_args).await.unwrap());
    wrong_conn.send(&IpcFrame::handshake(ControlMessage::auth(wrong_args.token()))).await.unwrap();
    assert!(matches!(timeout(Duration::from_secs(1), wrong_conn.receive()).await.unwrap(), Ok(None)));

    let mut slow_stream = raw_connect(&args).await.unwrap();
    let mut partial = (64_u32).to_be_bytes().to_vec();
    partial.extend_from_slice(b"{\"type\":\"au");
    slow_stream.write_all(&partial).await.unwrap();
    let mut slow_conn = FramedConnection::new(slow_stream);
    assert!(timeout(Duration::from_secs(1), slow_conn.receive()).await.is_ok());

    let mut malformed_stream = raw_connect(&args).await.unwrap();
    malformed_stream.write_all(&length_prefixed(b"{invalid-json")).await.unwrap();
    let mut malformed_conn = FramedConnection::new(malformed_stream);
    assert!(matches!(timeout(Duration::from_secs(1), malformed_conn.receive()).await.unwrap(), Ok(None)));

    let session = connect(&args).await.unwrap();
    assert!(connect(&args).await.is_err());
    assert_eq!(session.shutdown().await, Ok(ShutdownOutcome::Complete { reported_error: None }));
    assert_eq!(server.await.unwrap(), Ok(()));
    assert_endpoint_released(&args).await;
}

async fn receive_non_telemetry(
    connection: &mut FramedConnection,
) -> Result<Option<IpcFrame>, IpcError> {
    loop {
        match connection.receive().await? {
            Some(frame)
                if matches!(
                    frame.message,
                    ControlMessage::Memory { .. } | ControlMessage::Log { .. }
                ) =>
            {
            }
            other => return Ok(other),
        }
    }
}

#[tokio::test]
async fn ready_and_snapshot_lifecycle_protocols_work() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let server = start_server(&args);
    let mut connection = FramedConnection::new(raw_connect(&args).await.unwrap());

    assert!(timeout(Duration::from_millis(30), receive_non_telemetry(&mut connection)).await.is_err());
    connection.send(&IpcFrame::handshake(ControlMessage::auth(args.token()))).await.unwrap();
    assert!(matches!(receive_non_telemetry(&mut connection).await.unwrap().map(|f| f.message), Some(ControlMessage::Ready)));

    let mut invalid = valid_snapshot();
    invalid.ss_proxy.password.clear();
    connection.send(&IpcFrame::request(1, ControlMessage::ApplySnapshot { snapshot: invalid })).await.unwrap();
    assert!(matches!(
        receive_non_telemetry(&mut connection).await.unwrap().map(|f| f.message),
        Some(ControlMessage::Error { code: ErrorCode::InvalidConfiguration })
    ));

    connection.send(&IpcFrame::request(3, ControlMessage::ApplySnapshot { snapshot: valid_snapshot() })).await.unwrap();
    assert!(matches!(receive_non_telemetry(&mut connection).await.unwrap().map(|f| f.message), Some(ControlMessage::DataPlaneState { .. })));
    assert!(matches!(receive_non_telemetry(&mut connection).await.unwrap().map(|f| f.message), Some(ControlMessage::SnapshotApplied)));

    connection.send(&IpcFrame::request(5, ControlMessage::Shutdown)).await.unwrap();
    let _ = connection.send(&IpcFrame::request(7, ControlMessage::Shutdown)).await;
    assert!(matches!(receive_non_telemetry(&mut connection).await.unwrap().map(|f| f.message), Some(ControlMessage::Complete)));
    assert!(receive_non_telemetry(&mut connection).await.unwrap().is_none() && server.await.unwrap() == Ok(()));
    assert_endpoint_released(&args).await;
}

#[tokio::test]
async fn authenticated_eof_closes_without_complete() {
    // 已认证连接直接 EOF 时，服务端正常收尾而不伪造 Complete。
    let eof_args = NetworkModuleArgs::for_client().unwrap();
    let eof_server = start_server(&eof_args);
    let session = connect(&eof_args).await.unwrap();
    drop(session);
    assert_eq!(eof_server.await.unwrap(), Ok(()));
    assert_endpoint_released(&eof_args).await;
}

#[tokio::test]
async fn a_applies_a_snapshot_and_receives_independent_data_plane_states() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let module = module_runner_with_data_plane(|_, mut shutdown, _, mut data_plane| async move {
        data_plane.publish_state(DataPlaneState::Starting);
        while data_plane.snapshot().is_none() {
            data_plane.snapshots_changed().await.map_err(|_| ModuleFailure::runtime(io::Error::other("配置快照通道已关闭")))?;
        }
        data_plane.publish_state(DataPlaneState::Running);
        while !*shutdown.borrow() && shutdown.changed().await.is_ok() {}
        Ok(())
    });
    let server = start_module_server(&args, Duration::from_secs(1), module);
    let session = connect(&args).await.unwrap();

    assert_eq!(session.receive_data_plane_state().await.unwrap(), DataPlaneState::Starting);
    session.apply_snapshot(&valid_snapshot()).await.unwrap();
    while session.data_plane_state() != DataPlaneState::Running {
        session.receive_data_plane_state().await.unwrap();
    }
    assert_eq!(session.data_plane_state(), DataPlaneState::Running);
    assert_eq!(session.shutdown().await, Ok(ShutdownOutcome::Complete { reported_error: None }));
    assert_eq!(server.await.unwrap(), Ok(()));
    assert_endpoint_released(&args).await;
}

#[tokio::test]
async fn module_init_and_shutdown_failures_propagate_accurately() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let module = module_runner(|_| async { Err(ModuleFailure::initialization(io::Error::other("测试设备初始化失败"))) });
    let server = start_module_server(&args, Duration::from_secs(1), module);
    let mut conn = FramedConnection::new(raw_connect(&args).await.unwrap());
    conn.send(&IpcFrame::handshake(ControlMessage::auth(args.token()))).await.unwrap();
    assert!(matches!(receive_non_telemetry(&mut conn).await.unwrap().map(|f| f.message), Some(ControlMessage::Ready)));
    assert!(matches!(receive_non_telemetry(&mut conn).await.unwrap().map(|f| f.message), Some(ControlMessage::Error { code: ErrorCode::InitializationFailed })));
    assert!(receive_non_telemetry(&mut conn).await.unwrap().is_none());
    assert_eq!(server.await.unwrap(), Err(IpcError::RemoteError(ErrorCode::InitializationFailed)));
    assert_endpoint_released(&args).await;

    let fail_args = NetworkModuleArgs::for_client().unwrap();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let fail_module = module_runner(move |mut shutdown| async move {
        let _ = started_tx.send(());
        while !*shutdown.borrow() && shutdown.changed().await.is_ok() {}
        Err(ModuleFailure::shutdown(io::Error::other("测试模块回收失败")))
    });
    let fail_server = start_module_server(&fail_args, Duration::from_secs(1), fail_module);
    let mut fail_conn = FramedConnection::new(raw_connect(&fail_args).await.unwrap());
    fail_conn.send(&IpcFrame::handshake(ControlMessage::auth(fail_args.token()))).await.unwrap();
    assert!(matches!(receive_non_telemetry(&mut fail_conn).await.unwrap().map(|f| f.message), Some(ControlMessage::Ready)));
    timeout(Duration::from_secs(1), started_rx).await.unwrap().unwrap();
    fail_conn.send(&IpcFrame::request(1, ControlMessage::Shutdown)).await.unwrap();
    assert!(matches!(receive_non_telemetry(&mut fail_conn).await.unwrap().map(|f| f.message), Some(ControlMessage::Error { code: ErrorCode::ShutdownFailed })));
    assert!(receive_non_telemetry(&mut fail_conn).await.unwrap().is_none());
    assert_eq!(fail_server.await.unwrap(), Err(IpcError::RemoteError(ErrorCode::ShutdownFailed)));
    assert_endpoint_released(&fail_args).await;
}

#[tokio::test]
async fn module_shutdown_timeout_does_not_send_complete() {
    let to_args = NetworkModuleArgs::for_client().unwrap();
    let to_module = module_runner(|_| async { std::future::pending::<Result<(), _>>().await });
    let to_server = start_module_server(&to_args, Duration::from_millis(60), to_module);
    let mut to_conn = FramedConnection::new(raw_connect(&to_args).await.unwrap());
    to_conn.send(&IpcFrame::handshake(ControlMessage::auth(to_args.token()))).await.unwrap();
    assert!(matches!(receive_non_telemetry(&mut to_conn).await.unwrap().map(|f| f.message), Some(ControlMessage::Ready)));
    to_conn.send(&IpcFrame::request(1, ControlMessage::Shutdown)).await.unwrap();
    assert!(matches!(timeout(Duration::from_secs(1), receive_non_telemetry(&mut to_conn)).await.unwrap(), Ok(None)));
    assert_eq!(to_server.await.unwrap(), Err(IpcError::DeadlineExceeded));
    assert_endpoint_released(&to_args).await;
}

async fn assert_cleanup_signals_started(harness: &mut ShutdownTestHarness) {
    timeout(Duration::from_secs(1), &mut harness.io_stop_started).await.expect("I/O 停止信号未启动").unwrap();
    timeout(Duration::from_secs(1), &mut harness.route_request_started).await.expect("路由停止请求未启动").unwrap();
    timeout(Duration::from_secs(1), &mut harness.takeover_cleanup_started).await.expect("接管路由清理未启动").unwrap();
    timeout(Duration::from_secs(1), &mut harness.dns_cleanup_started).await.expect("接管路由清理受阻时 DNS 清理仍应启动").unwrap();
    timeout(Duration::from_secs(1), &mut harness.route_view_cleanup_started).await.expect("接管路由清理受阻时原始路由视图仍应关闭").unwrap();
    timeout(Duration::from_secs(1), &mut harness.device_close_started).await.expect("设备关闭未与网络清理并行启动").unwrap();
    timeout(Duration::from_secs(1), &mut harness.service_cleanup_started).await.expect("TUN service 未开始处理停止通知").unwrap();
    timeout(Duration::from_secs(1), wait_for_shutdown(&mut harness.service_shutdown)).await.expect("TUN service 未收到停止通知");
    assert!(*harness.service_shutdown.borrow());
}

async fn exercise_tun_cleanup_session(shutdown_message: bool) {
    let args = NetworkModuleArgs::for_client().unwrap();
    let (module, mut harness) = shutdown_test_runner();
    let server = start_module_server(&args, Duration::from_secs(2), module);
    let mut conn = Some(FramedConnection::new(raw_connect(&args).await.unwrap()));
    conn.as_mut().unwrap().send(&IpcFrame::handshake(ControlMessage::auth(args.token()))).await.unwrap();
    assert!(matches!(receive_non_telemetry(conn.as_mut().unwrap()).await.unwrap().map(|f| f.message), Some(ControlMessage::Ready)));
    timeout(Duration::from_secs(1), &mut harness.runner_waiting).await.expect("TUN runner 未进入关闭等待").unwrap();

    if shutdown_message {
        conn.as_mut().unwrap().send(&IpcFrame::request(1, ControlMessage::Shutdown)).await.unwrap();
    } else {
        drop(conn.take());
    }
    assert_cleanup_signals_started(&mut harness).await;
    assert!(!server.is_finished(), "清理未完成前不能报告成功");

    harness.release_io_stop.send(()).unwrap();
    harness.release_service_cleanup.send(()).unwrap();
    harness.release_takeover_cleanup.send(()).unwrap();
    harness.release_device_close.send(()).unwrap();

    if let Some(mut c) = conn {
        assert!(matches!(
            timeout(Duration::from_secs(1), receive_non_telemetry(&mut c)).await.expect("失败清理必须返回错误而不是 Complete").unwrap().map(|f| f.message),
            Some(ControlMessage::Error { code: ErrorCode::ShutdownFailed })
        ));
        assert!(receive_non_telemetry(&mut c).await.unwrap().is_none());
    }
    assert_eq!(timeout(Duration::from_secs(1), server).await.expect("TUN 清理错误未由 server 返回").unwrap(), Err(IpcError::RemoteError(ErrorCode::ShutdownFailed)));
    assert_endpoint_released(&args).await;
}

#[tokio::test]
async fn authenticated_shutdown_and_eof_start_tun_cleanup_jobs_before_failure_is_reported() {
    exercise_tun_cleanup_session(true).await;
    exercise_tun_cleanup_session(false).await;
}

#[tokio::test]
async fn sender_rejects_oversized_snapshot_without_dropping_session() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let server = start_server(&args);
    let mut conn = FramedConnection::new(raw_connect(&args).await.unwrap());
    conn.send(&IpcFrame::handshake(ControlMessage::auth(args.token()))).await.unwrap();
    assert!(matches!(receive_non_telemetry(&mut conn).await.unwrap().map(|f| f.message), Some(ControlMessage::Ready)));

    let mut oversized = valid_snapshot();
    oversized.clash_executable = "x".repeat(MAX_FRAME_LENGTH);
    assert_eq!(conn.send(&IpcFrame::request(1, ControlMessage::ApplySnapshot { snapshot: oversized })).await, Err(IpcError::FrameTooLarge));

    conn.send(&IpcFrame::request(3, ControlMessage::Shutdown)).await.unwrap();
    assert!(matches!(receive_non_telemetry(&mut conn).await.unwrap().map(|f| f.message), Some(ControlMessage::Complete)));
    assert!(receive_non_telemetry(&mut conn).await.unwrap().is_none() && server.await.unwrap() == Ok(()));
    assert_endpoint_released(&args).await;
}

#[test]
fn sanitize_error_redacts_token_password_and_all_user_psks() {
    let mut snapshot = valid_snapshot();
    snapshot.ss_proxy.user_psks.insert("NodeB".to_owned(), "node-b-secret-psk".to_owned());
    let control = data_plane_control();
    let msg = format!(
        "token={} pwd={} psk1={} psk2={}",
        control.session_token.to_argument(),
        snapshot.ss_proxy.password,
        snapshot.ss_proxy.user_psks["GLOBAL"],
        snapshot.ss_proxy.user_psks["NodeB"]
    );
    let sanitized = control.sanitize_error(&msg, Some(&snapshot));
    for secret in [
        control.session_token.to_argument().as_str(),
        "ss-password-marker",
        "user-psk-marker",
        "node-b-secret-psk",
    ] {
        assert!(!sanitized.contains(secret));
    }
    assert!(sanitized.contains("[已脱敏]"));
}

#[tokio::test]
async fn serve_bound_pushes_process_rss_and_truncated_log_hook_stream() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let server = start_server(&args);
    let session = connect(&args).await.unwrap();
    let mut log_rx = session.subscribe_logs();

    // 1. 等待至少 1 次 1 秒周期 RSS 采样推送。
    let rss = timeout(Duration::from_secs(3), async {
        loop {
            let bytes = session.core_memory_bytes();
            if bytes > 0 {
                return bytes;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .expect("服务端应在超时前推送非零进程 RSS");
    assert!(rss > 0);

    // 2. 发送带唯一标记的多字节中文超长日志，验证钩子推送及字符边界安全截断。
    let marker = format!("rss-log-marker-{}-{}", std::process::id(), rss);
    let long_body = "中".repeat(4000);
    vague_common::log::info(format_args!("{marker}:{long_body}"));

    let received = timeout(Duration::from_secs(2), async {
        loop {
            match log_rx.recv().await {
                Ok(line) if line.message.starts_with(&marker) => return line,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    panic!("日志广播通道提前关闭")
                }
            }
        }
    })
    .await
    .expect("应在超时前收到目标日志推送");

    assert_eq!(received.level, "INFO");
    assert!(!received.time.is_empty());
    assert!(received.message.ends_with('…'));
    assert!(received.message.len() <= 8192 + '…'.len_utf8());

    assert_eq!(
        session.shutdown().await,
        Ok(ShutdownOutcome::Complete {
            reported_error: None
        })
    );
    assert_eq!(server.await.unwrap(), Ok(()));
    assert_endpoint_released(&args).await;
}
