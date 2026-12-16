#![cfg(windows)]

use super::*;

#[tokio::test]
async fn session_handle_triggers_unexpected_exit_callback_with_reported_error_on_idle_eof() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let listener = helper::bind(&args).unwrap();
    let server = tokio::spawn(async move {
        let mut connection = listener.accept().await.unwrap();
        let _ = connection.receive().await.unwrap();
        connection
            .send(&helper::IpcFrame::handshake(helper::ControlMessage::Ready))
            .await
            .unwrap();
        connection
            .send(&helper::IpcFrame::handshake(helper::ControlMessage::Error {
                code: helper::ErrorCode::ShutdownFailed,
            }))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(connection);
    });

    let control = helper::connect(&args).await.unwrap();
    let (_exit_tx, exit_rx) = tokio::sync::watch::channel(false);
    let (notify_tx, notify_rx) = tokio::sync::oneshot::channel();
    let notify_tx = Mutex::new(Some(notify_tx));
    let handle = SessionHandle::spawn_with_exit(control, exit_rx, move |error| {
        if let Some(sender) = notify_tx.lock().unwrap().take() {
            let _ = sender.send(error);
        }
    });

    let reported = tokio::time::timeout(Duration::from_secs(2), notify_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reported, Some(helper::ErrorCode::ShutdownFailed));
    assert_eq!(
        handle.shutdown().await,
        Some(Ok(ShutdownOutcome::CurrentSessionDisconnected {
            reported_error: Some(helper::ErrorCode::ShutdownFailed),
        }))
    );
    server.await.unwrap();
}

async fn assert_intentional_shutdown_skips_callback(args: &NetworkModuleArgs) {
    let listener = helper::bind(args).unwrap();
    let server = tokio::spawn(async move {
        let mut conn = listener.accept().await.unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&helper::IpcFrame::handshake(helper::ControlMessage::Ready)).await.unwrap();
        let req = conn.receive().await.unwrap().unwrap();
        assert!(matches!(req.message, helper::ControlMessage::Shutdown));
        conn.send(&helper::IpcFrame::response(req.header.stream_id, helper::ControlMessage::Complete))
            .await
            .unwrap();
    });
    let control = helper::connect(args).await.unwrap();
    let (_exit_tx, exit_rx) = tokio::sync::watch::channel(false);
    let triggered = Arc::new(AtomicBool::new(false));
    let triggered_flag = Arc::clone(&triggered);
    let handle = SessionHandle::spawn_with_exit(control, exit_rx, move |_| {
        triggered_flag.store(true, Ordering::Release);
    });
    assert_eq!(
        handle.shutdown().await,
        Some(Ok(ShutdownOutcome::Complete { reported_error: None }))
    );
    handle.drop_now().await;
    assert!(!triggered.load(Ordering::Acquire));
    server.await.unwrap();
}

#[tokio::test]
async fn session_handle_does_not_trigger_unexpected_exit_on_shutdown_or_drop_now() {
    let args = NetworkModuleArgs::for_client().unwrap();
    assert_intentional_shutdown_skips_callback(&args).await;

    let args = NetworkModuleArgs::for_client().unwrap();
    let listener = helper::bind(&args).unwrap();
    let server = tokio::spawn(async move {
        let mut conn = listener.accept().await.unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&helper::IpcFrame::handshake(helper::ControlMessage::Ready)).await.unwrap();
        let _ = conn.receive().await;
    });
    let control = helper::connect(&args).await.unwrap();
    let (exit_tx, exit_rx) = tokio::sync::watch::channel(false);
    let triggered = Arc::new(AtomicBool::new(false));
    let triggered_flag = Arc::clone(&triggered);
    let handle = SessionHandle::spawn_with_exit(control, exit_rx, move |_| {
        triggered_flag.store(true, Ordering::Release);
    });
    exit_tx.send_replace(true);
    handle.drop_now().await;
    assert!(!triggered.load(Ordering::Acquire));
    server.await.unwrap();
}

fn spawn_mode_and_reload_server(
    listener: helper::Listener,
    events_tx: mpsc::UnboundedSender<String>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut conn = listener.accept().await.unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&helper::IpcFrame::handshake(helper::ControlMessage::Ready)).await.unwrap();
        while let Some(frame) = conn.receive().await.unwrap() {
            let resp = match frame.message {
                helper::ControlMessage::SetMode { mode } => {
                    let _ = events_tx.send(format!("set_mode:{mode:?}"));
                    helper::ControlMessage::ModeApplied { mode }
                }
                helper::ControlMessage::CloseAllConnections => {
                    let _ = events_tx.send("close_all".to_owned());
                    helper::ControlMessage::AllConnectionsClosed { count: 2 }
                }
                helper::ControlMessage::ReloadRules { rulesets } => {
                    let _ = events_tx.send(format!("reload:{rulesets:?}"));
                    helper::ControlMessage::RulesReloaded
                }
                helper::ControlMessage::Shutdown => {
                    conn.send(&helper::IpcFrame::response(frame.header.stream_id, helper::ControlMessage::Complete))
                        .await
                        .unwrap();
                    break;
                }
                _ => continue,
            };
            conn.send(&helper::IpcFrame::response(frame.header.stream_id, resp)).await.unwrap();
        }
    })
}

async fn wait_session_ended_event(
    tracker_events: &mut tokio::sync::broadcast::Receiver<TrackerEvent>,
    session_id: u64,
) -> u64 {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let TrackerEvent::SessionEnded { helper_session_id } = tracker_events.recv().await.unwrap()
                && helper_session_id == session_id
            {
                break helper_session_id;
            }
        }
    })
    .await
    .unwrap()
}

#[test]
fn set_mode_reload_rules_and_session_switch_events_work_over_ipc() {
    let _snapshot_lock = crate::clash::core::tests::SNAPSHOT_TEST_LOCK.lock().unwrap();
    let fixture = crate::clash::core::ControllerSnapshot::test_fixture(20477, "business-ipc-secret");
    crate::clash::core::tests::publish_test_snapshot(&fixture).unwrap();
    let core_state = CoreState { running: true, generation: fixture.core_generation(), config_version: fixture.config_version() };
    crate::event::publish_core_state(true, core_state.generation, core_state.config_version);

    crate::runtime::block(async move {
        let args = NetworkModuleArgs::for_client().unwrap();
        let (events_tx, mut events_rx) = mpsc::unbounded_channel();
        let server = spawn_mode_and_reload_server(helper::bind(&args).unwrap(), events_tx);
        let control = Arc::new(helper::connect(&args).await.unwrap());
        let mut tracker_events = subscribe_tracker_events();
        register_active_session(9001, Arc::clone(&control));

        apply_mode_with_control(&control, RoutingMode::Global, core_state).await.unwrap();
        assert_eq!((outbound_mode(), outbound_mode_str()), (RoutingMode::Global, "global"));
        assert_eq!(events_rx.recv().await.unwrap(), "set_mode:Global");
        assert_eq!(events_rx.recv().await.unwrap(), "close_all");

        reload_rules(None).await.unwrap();
        assert_eq!(events_rx.recv().await.unwrap(), "reload:None");
        let generation = Arc::new(AtomicU64::new(3));
        trigger_ruleset_reload_callback(&tokio::runtime::Handle::current(), &generation, vec!["RemoteSet".to_owned(), "ExtraSet".to_owned()], 3);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), events_rx.recv()).await.unwrap().unwrap(),
            "reload:Some([\"RemoteSet\", \"ExtraSet\"])"
        );
        clear_active_session(9001);
        assert_eq!(wait_session_ended_event(&mut tracker_events, 9001).await, 9001);
        OUTBOUND_MODE.store(RoutingMode::Rule as u8, Ordering::Release);
        let _ = control.shutdown().await;
        server.await.unwrap();
    });
    crate::clash::core::publish_runtime_snapshot(None).unwrap();
    crate::event::publish_core_state(false, core_state.generation.wrapping_add(1), 0);
}

#[test]
fn fatal_ipc_disconnect_marks_disconnected_and_triggers_unexpected_exit() {
    crate::runtime::block(async move {
        let args = NetworkModuleArgs::for_client().unwrap();
        let listener = helper::bind(&args).unwrap();
        let server = tokio::spawn(async move {
            let mut conn = listener.accept().await.unwrap();
            let _ = conn.receive().await.unwrap();
            conn.send(&helper::IpcFrame::handshake(helper::ControlMessage::Ready)).await.unwrap();
            let _ = conn
                .send(&helper::IpcFrame::chunk(
                    2,
                    0,
                    helper::ControlMessage::DataPlaneState { state: helper::DataPlaneState::Running },
                ))
                .await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let control = helper::connect(&args).await.unwrap();
        let (_exit_tx, exit_rx) = tokio::sync::watch::channel(false);
        let (cb_tx, mut cb_rx) = mpsc::unbounded_channel();
        let handle = SessionHandle::spawn_with_exit(control, exit_rx, move |code| {
            let _ = cb_tx.send(code);
        });
        let received = tokio::time::timeout(Duration::from_secs(2), cb_rx.recv())
            .await
            .expect("fatal 断连必须触发意外退出回调")
            .expect("回调通道不应提前关闭");
        assert_eq!(received, None);
        assert!(handle.disconnected.load(Ordering::Acquire));
        server.await.unwrap();
    });
}

fn spawn_close_and_mode_server(
    listener: helper::Listener,
    closed_ids_tx: mpsc::UnboundedSender<u64>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut conn = listener.accept().await.unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&helper::IpcFrame::handshake(helper::ControlMessage::Ready)).await.unwrap();
        while let Some(frame) = conn.receive().await.unwrap() {
            let resp = match frame.message {
                helper::ControlMessage::CloseConnection { id } => {
                    let _ = closed_ids_tx.send(id);
                    helper::ControlMessage::ConnectionClosed { id, closed: true }
                }
                helper::ControlMessage::CloseAllConnections => helper::ControlMessage::AllConnectionsClosed { count: 1 },
                helper::ControlMessage::SetMode { mode } => helper::ControlMessage::ModeApplied { mode },
                helper::ControlMessage::Shutdown => {
                    conn.send(&helper::IpcFrame::response(frame.header.stream_id, helper::ControlMessage::Complete)).await.unwrap();
                    break;
                }
                _ => continue,
            };
            conn.send(&helper::IpcFrame::response(frame.header.stream_id, resp)).await.unwrap();
        }
    })
}

#[test]
fn close_requests_bind_session_id_and_stale_mode_seq_does_not_overwrite_authority() {
    let _snapshot_lock = crate::clash::core::tests::SNAPSHOT_TEST_LOCK.lock().unwrap();
    let fixture = crate::clash::core::ControllerSnapshot::test_fixture(20479, "business-bind-secret");
    crate::clash::core::tests::publish_test_snapshot(&fixture).unwrap();
    let core_state = CoreState { running: true, generation: fixture.core_generation(), config_version: fixture.config_version() };
    crate::event::publish_core_state(true, core_state.generation, core_state.config_version);

    crate::runtime::block(async move {
        let args = NetworkModuleArgs::for_client().unwrap();
        let (closed_ids_tx, mut closed_ids_rx) = mpsc::unbounded_channel();
        let server = spawn_close_and_mode_server(helper::bind(&args).unwrap(), closed_ids_tx);
        let control = Arc::new(helper::connect(&args).await.unwrap());
        let active_id = 9102;
        register_active_session(active_id, Arc::clone(&control));

        assert!(close_connection(active_id - 1, 1).await.is_err());
        assert!(close_all_connections(active_id - 1).await.is_err());
        assert!(closed_ids_rx.try_recv().is_err());
        assert!(close_connection(active_id, 7).await.unwrap());
        assert_eq!(closed_ids_rx.recv().await, Some(7));

        OUTBOUND_MODE.store(RoutingMode::Direct as u8, Ordering::Release);
        let stale_seq = OUTBOUND_MODE_SEQ.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        let _newer_seq = OUTBOUND_MODE_SEQ.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        apply_mode_with_control_seq(&control, RoutingMode::Global, core_state, stale_seq).await.unwrap();
        assert_eq!(outbound_mode(), RoutingMode::Direct, "过期序号不得覆盖最新权威出站模式");

        clear_active_session(active_id);
        OUTBOUND_MODE.store(RoutingMode::Rule as u8, Ordering::Release);
        let _ = control.shutdown().await;
        server.await.unwrap();
    });
    crate::clash::core::publish_runtime_snapshot(None).unwrap();
    crate::event::publish_core_state(false, core_state.generation.wrapping_add(1), 0);
}
