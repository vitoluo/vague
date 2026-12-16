use super::*;

#[test]
fn startup_preserves_persisted_false_block_quic_proxy_in_snapshot() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    reset_block_quic_proxy_state_for_test();

    let proxy = ProxySettings {
        block_quic_proxy: false,
        ..ProxySettings::default()
    };
    assert!(!effective_block_quic_proxy(&proxy));

    BLOCK_QUIC_PROXY_TARGET.store(true, Ordering::Release);
    BLOCK_QUIC_PROXY_SEQ.fetch_add(1, Ordering::AcqRel);
    assert!(effective_block_quic_proxy(&proxy));

    reset_block_quic_proxy_state_for_test();
}

#[cfg(windows)]
fn spawn_block_quic_server(
    listener: helper::Listener,
    events_tx: mpsc::UnboundedSender<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut conn = listener.accept().await.unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&helper::IpcFrame::handshake(helper::ControlMessage::Ready)).await.unwrap();
        let mut first = true;
        while let Some(frame) = conn.receive().await.unwrap() {
            let resp = match frame.message {
                helper::ControlMessage::SetBlockQuicProxy { enabled } => {
                    let _ = events_tx.send(enabled);
                    if first {
                        first = false;
                        helper::ControlMessage::BlockQuicProxyApplied { enabled }
                    } else {
                        helper::ControlMessage::Error { code: helper::ErrorCode::PipelineUnavailable }
                    }
                }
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

#[cfg(windows)]
#[test]
fn set_block_quic_proxy_persists_hot_syncs_and_ignores_pipeline_unavailable() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    reset_block_quic_proxy_state_for_test();
    config::init_test_state(&tmp_business_root("quic_hot_sync"));

    crate::runtime::block(async move {
        let args = NetworkModuleArgs::for_client().unwrap();
        let (events_tx, mut events_rx) = mpsc::unbounded_channel();
        let server = spawn_block_quic_server(helper::bind(&args).unwrap(), events_tx);
        let control = Arc::new(helper::connect(&args).await.unwrap());
        register_active_session(9201, Arc::clone(&control));

        set_block_quic_proxy(false).await.unwrap();
        assert!(!config::get().settings.proxy.block_quic_proxy);
        assert_eq!(events_rx.recv().await, Some(false));
        assert!(!system_proxy_active());

        set_block_quic_proxy(true).await.unwrap();
        assert!(config::get().settings.proxy.block_quic_proxy);
        assert_eq!(events_rx.recv().await, Some(true));

        clear_active_session(9201);
        let _ = control.shutdown().await;
        server.await.unwrap();
    });
    reset_block_quic_proxy_state_for_test();
}

#[test]
fn set_block_quic_proxy_rapid_toggles_converge_and_rollback_on_persist_failure() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    reset_block_quic_proxy_state_for_test();
    let root = tmp_business_root("quic_rapid_and_rollback");
    config::init_test_state(&root);

    crate::runtime::block(async move {
        let (r1, r2, r3) = tokio::join!(
            set_block_quic_proxy(false),
            set_block_quic_proxy(true),
            set_block_quic_proxy(false),
        );
        assert!(r1.is_ok() && r2.is_ok() && r3.is_ok());
        assert!(!config::get().settings.proxy.block_quic_proxy);
        assert!(!BLOCK_QUIC_PROXY_TARGET.load(Ordering::Acquire));

        let app_yaml = root.join(crate::consts::APP_CONFIG_PATH);
        std::fs::remove_file(&app_yaml).unwrap();
        std::fs::create_dir(&app_yaml).unwrap();

        assert!(set_block_quic_proxy(true).await.is_err());
        assert!(!config::get().settings.proxy.block_quic_proxy);
        assert!(!BLOCK_QUIC_PROXY_TARGET.load(Ordering::Acquire));
    });
    reset_block_quic_proxy_state_for_test();
}

#[test]
fn apply_proxy_settings_preserves_concurrent_block_quic_proxy() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    reset_block_quic_proxy_state_for_test();
    let root = tmp_business_root("quic_proxy_preserve");
    config::init_test_state(&root);
    ensure_test_lifecycle(root.clone());

    crate::runtime::block(async move {
        publish_actual_system_proxy(false);
        set_block_quic_proxy(false).await.unwrap();
        assert!(!config::get().settings.proxy.block_quic_proxy);

        let incoming = ProxySettings {
            port: 7895,
            block_quic_proxy: true,
            ..ProxySettings::default()
        };
        apply_proxy_settings(incoming).await.unwrap();

        let saved = config::get().settings.proxy;
        assert_eq!(saved.port, 7895);
        assert!(!saved.block_quic_proxy);
    });
    reset_block_quic_proxy_state_for_test();
}

#[cfg(windows)]
#[test]
fn reconcile_replays_updated_block_quic_proxy_over_ipc() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    reset_block_quic_proxy_state_for_test();

    crate::runtime::block(async move {
        let args = NetworkModuleArgs::for_client().unwrap();
        let (replayed_tx, mut replayed_rx) = mpsc::unbounded_channel();
        let server = spawn_block_quic_server(helper::bind(&args).unwrap(), replayed_tx);
        let control = helper::connect(&args).await.unwrap();
        let seq_before = BLOCK_QUIC_PROXY_SEQ.load(Ordering::Acquire);
        BLOCK_QUIC_PROXY_TARGET.store(true, Ordering::Release);
        BLOCK_QUIC_PROXY_SEQ.fetch_add(1, Ordering::AcqRel);
        assert_ne!(BLOCK_QUIC_PROXY_SEQ.load(Ordering::Acquire), seq_before);
        sync_block_quic_proxy_with_control(&control, BLOCK_QUIC_PROXY_TARGET.load(Ordering::Acquire)).await;
        assert_eq!(replayed_rx.recv().await, Some(true));
        let _ = control.shutdown().await;
        server.await.unwrap();
    });
    reset_block_quic_proxy_state_for_test();
}

#[cfg(windows)]
fn spawn_reload_probe_server(
    listener: helper::Listener,
    mode_rx: tokio::sync::watch::Receiver<u8>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut conn = listener.accept().await.unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&helper::IpcFrame::handshake(helper::ControlMessage::Ready)).await.unwrap();
        while let Some(frame) = conn.receive().await.unwrap() {
            let resp = match frame.message {
                helper::ControlMessage::ReloadProbeConfig => match *mode_rx.borrow() {
                    0 => helper::ControlMessage::ProbeConfigReloaded,
                    1 => helper::ControlMessage::Error { code: helper::ErrorCode::PipelineUnavailable },
                    _ => helper::ControlMessage::Error { code: helper::ErrorCode::ReloadProbeConfigFailed },
                },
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

#[cfg(windows)]
#[test]
fn reload_probe_config_ignores_transient_errors_and_surfaces_remote_error() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    clear_active_session(9101);

    crate::runtime::block(async move {
        reload_probe_config().await.unwrap();
        let args = NetworkModuleArgs::for_client().unwrap();
        let (mode_tx, mode_rx) = tokio::sync::watch::channel(0_u8);
        let server = spawn_reload_probe_server(helper::bind(&args).unwrap(), mode_rx);
        let control = Arc::new(helper::connect(&args).await.unwrap());
        register_active_session(9102, Arc::clone(&control));

        reload_probe_config().await.unwrap();
        let _ = mode_tx.send(1);
        reload_probe_config().await.unwrap();
        let _ = mode_tx.send(2);
        let err = reload_probe_config().await.expect_err("核心重载报错应透传给调用方");
        assert!(err.contains("探测配置重载失败"), "unexpected err: {err}");

        clear_active_session(9102);
        let _ = control.shutdown().await;
        server.await.unwrap();
    });
}
