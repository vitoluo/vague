use std::net::{IpAddr, Ipv4Addr};

use super::io::{dispatch_response_frame, fail_all_waiters, handle_incoming_frame};
use super::state::PendingCall;
use super::*;
use crate::{ConnectionSnapshot, InboundType, NetworkType, TrafficSummary};

fn connected_session(fatal: Option<IpcError>, reported: Option<ErrorCode>) -> ControlSession {
    let (data_plane_state, state_events_rx) = watch::channel(DataPlaneState::Stopped);
    let (tracker_tx, _) = broadcast::channel(TRACKER_BROADCAST_CAPACITY);
    let (session_error_tx, _) = watch::channel(reported);
    let (disconnected, _) = watch::channel(false);
    let (stop_tx, _) = watch::channel(false);
    let inner = Arc::new(ClientInner {
        next_stream_id: AtomicU64::new(1),
        outbound: Mutex::new(OutboundState::new()),
        outbound_notify: Notify::new(),
        pending: Mutex::new(HashMap::new()),
        data_plane_state,
        tracker_tx,
        telemetry: ClientTelemetry::new(),
        session_error_tx,
        fatal_error: Mutex::new(fatal),
        disconnected,
        shutdown_outcome: Mutex::new(None),
        shutdown_lock: tokio::sync::Mutex::new(()),
        stop_tx,
    });
    ControlSession {
        inner,
        state_events_rx: tokio::sync::Mutex::new(state_events_rx),
        _io_task: tokio::spawn(async {}),
    }
}

fn disconnected_session(fatal: Option<IpcError>, reported: Option<ErrorCode>) -> ControlSession {
    let session = connected_session(fatal, reported);
    let close_err = fatal.unwrap_or(IpcError::PeerDisconnected);
    fail_all_waiters(&session.inner, close_err, reported);
    session.inner.disconnected.send_replace(true);
    session
}

fn sample_conn(id: u64) -> ConnectionSnapshot {
    ConnectionSnapshot {
        id,
        inbound_type: InboundType::Http,
        network: NetworkType::Tcp,
        host: format!("c{id}.example"),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        destination_port: 443,
        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        source_port: 50000,
        process_name: None,
        process_path: None,
        rule_type: "MATCH".to_owned(),
        rule_payload: String::new(),
        outbound: "DIRECT".to_owned(),
        upload_bytes: 10,
        download_bytes: 20,
        upload_rate: 0,
        download_rate: 0,
        start_time: "2026-12-08T00:00:00+08:00".to_owned(),
    }
}

#[tokio::test]
async fn fail_all_waiters_closes_outbound_atomically_so_new_enqueues_never_hang() {
    let session = connected_session(None, None);

    let (tx, rx) = oneshot::channel();
    session
        .enqueue_simple(
            ControlMessage::CloseConnection { id: 1 },
            PendingCall::CloseConnection(tx),
            None,
        )
        .unwrap();
    fail_all_waiters(&session.inner, IpcError::PeerDisconnected, None);

    assert_eq!(rx.await.unwrap(), Err(IpcError::PeerDisconnected));
    assert_eq!(
        session.close_connection(2).await,
        Err(IpcError::PeerDisconnected)
    );
    assert_eq!(session.get_rules().await, Err(IpcError::PeerDisconnected));
    assert_eq!(
        session.close_all_connections().await,
        Err(IpcError::PeerDisconnected)
    );
}

#[tokio::test]
async fn shutdown_returns_err_on_non_peer_disconnect_fatal_error() {
    let fatal_session = disconnected_session(Some(IpcError::InvalidMessage), None);
    assert_eq!(
        fatal_session.wait_disconnected().await,
        Err(IpcError::InvalidMessage)
    );
    assert_eq!(
        fatal_session.shutdown().await,
        Err(IpcError::InvalidMessage)
    );

    let eof_session = disconnected_session(None, Some(ErrorCode::ProxyListenerFailed));
    assert_eq!(
        eof_session.wait_disconnected().await,
        Ok(Some(ErrorCode::ProxyListenerFailed))
    );
    assert_eq!(
        eof_session.shutdown().await,
        Ok(ShutdownOutcome::CurrentSessionDisconnected {
            reported_error: Some(ErrorCode::ProxyListenerFailed),
        })
    );
}

#[tokio::test]
async fn tracker_assembly_combines_active_and_closed_connections_across_chunks() {
    let session = disconnected_session(None, None);
    let mut rx = session.subscribe_tracker();
    let expected = TrackerSnapshot {
        summary: TrafficSummary {
            upload_rate: 11,
            download_rate: 22,
            total_upload: 33,
            total_download: 44,
        },
        connections: vec![sample_conn(1), sample_conn(2), sample_conn(3)],
        closed_connections: vec![sample_conn(4), sample_conn(5), sample_conn(6)],
    };
    let chunks =
        crate::protocol::encode_tracker_snapshot_chunks_with_limit(2, &expected, 150).unwrap();
    assert!(chunks.len() >= 3);

    let mut assembly = None;
    for chunk in chunks {
        handle_incoming_frame(&session.inner, &mut assembly, chunk).unwrap();
    }
    assert!(assembly.is_none());
    let received = rx.recv().await.unwrap();
    assert_eq!(received, expected);
}

#[tokio::test]
async fn reload_probe_config_dispatches_ok_and_remote_error_and_fails_on_disconnect() {
    let disconnected = disconnected_session(None, None);
    assert_eq!(
        disconnected.reload_probe_config().await,
        Err(IpcError::PeerDisconnected)
    );

    let session = disconnected_session(None, None);
    let (ok_tx, ok_rx) = oneshot::channel();
    let (err_tx, err_rx) = oneshot::channel();
    {
        let mut pending = session.inner.pending.lock().unwrap();
        pending.insert(1, PendingCall::ReloadProbeConfig(ok_tx));
        pending.insert(3, PendingCall::ReloadProbeConfig(err_tx));
    }

    dispatch_response_frame(&session.inner, 1, true, ControlMessage::ProbeConfigReloaded).unwrap();
    dispatch_response_frame(
        &session.inner,
        3,
        true,
        ControlMessage::Error {
            code: ErrorCode::ReloadProbeConfigFailed,
        },
    )
    .unwrap();

    assert_eq!(ok_rx.await.unwrap(), Ok(()));
    assert_eq!(
        err_rx.await.unwrap(),
        Err(IpcError::RemoteError(ErrorCode::ReloadProbeConfigFailed))
    );
}

#[tokio::test]
async fn reload_proxy_config_dispatches_ok_and_remote_error_and_fails_on_disconnect() {
    let disconnected = disconnected_session(None, None);
    assert_eq!(
        disconnected.reload_proxy_config().await,
        Err(IpcError::PeerDisconnected)
    );

    let session = disconnected_session(None, None);
    let (ok_tx, ok_rx) = oneshot::channel();
    let (err_tx, err_rx) = oneshot::channel();
    {
        let mut pending = session.inner.pending.lock().unwrap();
        pending.insert(1, PendingCall::ReloadProxyConfig(ok_tx));
        pending.insert(3, PendingCall::ReloadProxyConfig(err_tx));
    }

    dispatch_response_frame(&session.inner, 1, true, ControlMessage::ProxyConfigReloaded).unwrap();
    dispatch_response_frame(
        &session.inner,
        3,
        true,
        ControlMessage::Error {
            code: ErrorCode::ReloadProxyConfigFailed,
        },
    )
    .unwrap();

    assert_eq!(ok_rx.await.unwrap(), Ok(()));
    assert_eq!(
        err_rx.await.unwrap(),
        Err(IpcError::RemoteError(ErrorCode::ReloadProxyConfigFailed))
    );
}

#[tokio::test]
async fn reload_geodata_dispatches_ok_and_remote_error_and_fails_on_disconnect() {
    let disconnected = disconnected_session(None, None);
    assert_eq!(
        disconnected.reload_geodata().await,
        Err(IpcError::PeerDisconnected)
    );

    let session = disconnected_session(None, None);
    let (ok_tx, ok_rx) = oneshot::channel();
    let (err_tx, err_rx) = oneshot::channel();
    {
        let mut pending = session.inner.pending.lock().unwrap();
        pending.insert(1, PendingCall::ReloadGeoData(ok_tx));
        pending.insert(3, PendingCall::ReloadGeoData(err_tx));
    }

    dispatch_response_frame(&session.inner, 1, true, ControlMessage::GeoDataReloaded).unwrap();
    dispatch_response_frame(
        &session.inner,
        3,
        true,
        ControlMessage::Error {
            code: ErrorCode::ReloadGeoDataFailed,
        },
    )
    .unwrap();

    assert_eq!(ok_rx.await.unwrap(), Ok(()));
    assert_eq!(
        err_rx.await.unwrap(),
        Err(IpcError::RemoteError(ErrorCode::ReloadGeoDataFailed))
    );
}

#[test]
fn apply_snapshot_encoded_frame_len_is_within_limit() {
    let snapshot = DataPlaneSnapshot {
        system_proxy_enabled: true,
        tun_enabled: true,
        ss_proxy: crate::SsProxySnapshot {
            endpoint: "127.0.0.1:8388".parse().unwrap(),
            password: "ss-password".to_owned(),
            user_psks: std::collections::BTreeMap::from([("GLOBAL".to_owned(), "psk".to_owned())]),
        },
        clash_executable: if cfg!(windows) {
            "C:\\app\\clash.exe".to_owned()
        } else {
            "/opt/vague/clash".to_owned()
        },
        probe_group_name: Some("ProbeProxy".to_owned()),
    };
    let encoded_len = crate::protocol::encoded_apply_snapshot_len(&snapshot).unwrap();
    let encoded = crate::encode_frame(&IpcFrame::request(
        1,
        ControlMessage::ApplySnapshot { snapshot },
    ))
    .unwrap();
    assert_eq!(encoded_len, encoded.len());
    assert!(encoded.len() < crate::MAX_FRAME_LENGTH);
}

#[tokio::test]
async fn oversized_apply_snapshot_returns_frame_too_large_without_entering_starting() {
    let session = connected_session(None, None);
    let mut user_psks = std::collections::BTreeMap::new();
    let entry_count = (crate::MAX_FRAME_LENGTH / 64) + 1;
    for index in 0..entry_count {
        user_psks.insert(format!("group-{index:08}"), "psk-0123456789abcdef0123456789abcdef0123456789abcdef".to_owned());
    }
    let oversized = DataPlaneSnapshot {
        system_proxy_enabled: true,
        tun_enabled: true,
        ss_proxy: crate::SsProxySnapshot {
            endpoint: "127.0.0.1:8388".parse().unwrap(),
            password: "ss-password".to_owned(),
            user_psks,
        },
        clash_executable: "clash".to_owned(),
        probe_group_name: None,
    };

    assert_eq!(
        session.apply_snapshot(&oversized).await,
        Err(IpcError::FrameTooLarge)
    );
    assert_eq!(session.data_plane_state(), DataPlaneState::Stopped);
    let outbound = session.inner.outbound.lock().unwrap();
    assert!(outbound.closed.is_none());
    assert!(outbound.queue.is_empty());
}

#[tokio::test]
async fn invalid_apply_snapshot_returns_invalid_snapshot_without_entering_starting() {
    let session = disconnected_session(None, None);
    let invalid = DataPlaneSnapshot {
        system_proxy_enabled: true,
        tun_enabled: true,
        ss_proxy: crate::SsProxySnapshot {
            endpoint: "127.0.0.1:8388".parse().unwrap(),
            password: "ss-password".to_owned(),
            user_psks: std::collections::BTreeMap::from([("GLOBAL".to_owned(), "psk".to_owned())]),
        },
        clash_executable: "relative/clash".to_owned(),
        probe_group_name: None,
    };

    assert_eq!(
        session.apply_snapshot(&invalid).await,
        Err(IpcError::InvalidSnapshot)
    );
    assert_eq!(session.data_plane_state(), DataPlaneState::Stopped);
}
