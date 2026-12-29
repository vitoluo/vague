#[cfg(windows)]
use super::*;

#[cfg(windows)]
fn spawn_reload_probe_server(
    listener: vague_ipc::server::Listener,
    mode_rx: tokio::sync::watch::Receiver<u8>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut conn = listener.accept().await.unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&vague_ipc::IpcFrame::handshake(vague_ipc::ControlMessage::Ready))
            .await
            .unwrap();
        while let Some(frame) = conn.receive().await.unwrap() {
            let resp = match frame.message {
                vague_ipc::ControlMessage::ReloadProbeConfig => match *mode_rx.borrow() {
                    0 => vague_ipc::ControlMessage::ProbeConfigReloaded,
                    1 => vague_ipc::ControlMessage::Error {
                        code: vague_ipc::ErrorCode::PipelineUnavailable,
                    },
                    _ => vague_ipc::ControlMessage::Error {
                        code: vague_ipc::ErrorCode::ReloadProbeConfigFailed,
                    },
                },
                vague_ipc::ControlMessage::Shutdown => {
                    conn.send(&vague_ipc::IpcFrame::response(
                        frame.header.stream_id,
                        vague_ipc::ControlMessage::Complete,
                    ))
                    .await
                    .unwrap();
                    break;
                }
                _ => continue,
            };
            conn.send(&vague_ipc::IpcFrame::response(frame.header.stream_id, resp))
                .await
                .unwrap();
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
        let server = spawn_reload_probe_server(vague_ipc::server::bind(&args).unwrap(), mode_rx);
        let control = Arc::new(vague_ipc::client::connect(&args).await.unwrap());
        register_active_session(9102, Arc::clone(&control));

        reload_probe_config().await.unwrap();
        let _ = mode_tx.send(1);
        reload_probe_config().await.unwrap();
        let _ = mode_tx.send(2);
        let err = reload_probe_config()
            .await
            .expect_err("核心重载报错应透传给调用方");
        assert!(err.contains("探测配置重载失败"), "unexpected err: {err}");

        clear_active_session(9102);
        let _ = control.shutdown().await;
        server.await.unwrap();
    });
}

#[cfg(windows)]
#[test]
fn set_mode_rolls_back_on_error_and_respects_stale_seq_guard() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_business_root("mode_rollback_and_seq");
    proxy_config::init_test_state(&root);
    crate::config::app_config::init_test_state(&root);
    let fixture = crate::clash::core::ControllerSnapshot::test_fixture(20481, "rollback-secret");
    crate::clash::core::tests::publish_test_snapshot(&fixture).unwrap();
    let core_state = CoreState {
        running: true,
        generation: fixture.core_generation(),
        config_version: fixture.config_version(),
    };
    crate::event::publish_core_state(true, core_state.generation, core_state.config_version);

    crate::runtime::block(async move {
        let args = NetworkModuleArgs::for_client().unwrap();
        let listener = vague_ipc::server::bind(&args).unwrap();
        let server = tokio::spawn(async move {
            let mut conn = listener.accept().await.unwrap();
            let _ = conn.receive().await.unwrap();
            conn.send(&vague_ipc::IpcFrame::handshake(vague_ipc::ControlMessage::Ready))
                .await
                .unwrap();
            while let Some(frame) = conn.receive().await.unwrap() {
                let resp = match frame.message {
                    vague_ipc::ControlMessage::ReloadProxyConfig => vague_ipc::ControlMessage::Error {
                        code: vague_ipc::ErrorCode::ReloadProxyConfigFailed,
                    },
                    vague_ipc::ControlMessage::Shutdown => {
                        conn.send(&vague_ipc::IpcFrame::response(
                            frame.header.stream_id,
                            vague_ipc::ControlMessage::Complete,
                        ))
                        .await
                        .unwrap();
                        break;
                    }
                    _ => continue,
                };
                conn.send(&vague_ipc::IpcFrame::response(frame.header.stream_id, resp))
                    .await
                    .unwrap();
            }
        });
        let control = Arc::new(vague_ipc::client::connect(&args).await.unwrap());
        register_active_session(9205, Arc::clone(&control));

        // 1. 当前 seq 的远端失败应回滚磁盘 routing_mode。
        let old_mode = proxy_config::get().routing_mode;
        let seq = business_runtime()
            .mode_setting
            .record_target(RoutingMode::Direct);
        let mode_err = apply_mode_with_optional_control_seq(
            Some(&control),
            RoutingMode::Direct,
            core_state,
            seq,
        )
        .await;
        assert!(mode_err.is_err());
        assert_eq!(proxy_config::get().routing_mode, old_mode);
        assert_eq!(business_runtime().mode_setting.latest_target(), old_mode);

        // 2. 并发切模式时过期 seq（Direct）失败不得回滚覆盖为 prev_mode，也不得覆写新目标 Global。
        let stale_seq = business_runtime()
            .mode_setting
            .record_target(RoutingMode::Direct);
        let _newer_seq = business_runtime()
            .mode_setting
            .record_target(RoutingMode::Global);
        let stale_err = apply_mode_with_optional_control_seq(
            Some(&control),
            RoutingMode::Direct,
            core_state,
            stale_seq,
        )
        .await;
        assert!(stale_err.is_err());
        assert_eq!(proxy_config::get().routing_mode, RoutingMode::Direct);
        assert_eq!(
            business_runtime().mode_setting.latest_target(),
            RoutingMode::Global
        );

        clear_active_session(9205);
        let _ = control.shutdown().await;
        server.await.unwrap();
    });
    crate::clash::core::publish_runtime_snapshot(None).unwrap();
    crate::event::publish_core_state(false, core_state.generation.wrapping_add(1), 0);
    let _ = std::fs::remove_dir_all(&root);
}
