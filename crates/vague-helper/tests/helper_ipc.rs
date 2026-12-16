#[cfg(unix)]
use std::{io::Write, path::PathBuf};
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, time::timeout};
use vague_core::routing::{RoutingMode, RuleSnapshotEntry};
use vague_core::tracker::{
    ConnectionSnapshot, InboundType, NetworkType, TrackerSnapshot, TrafficSummary,
};
#[cfg(unix)]
#[path = "support/endpoint_test_harness.rs"]
mod endpoint_test_harness;
#[cfg(unix)]
use endpoint_test_harness::bind;
#[cfg(windows)]
use vague_helper::bind;
use vague_helper::endpoint::Endpoint;
use vague_helper::{
    ControlMessage, DataPlaneState, ErrorCode, FLAG_END_STREAM, FRAME_HEADER_LEN, FramePriority,
    FramedConnection, IpcError, IpcFrame, MAX_FRAME_LENGTH, NetworkModuleArgs, SetModeOutcome,
    ShutdownOutcome, connect, encode_frame, encode_rules_chunks, encode_tracker_snapshot_chunks,
    endpoint::connect_endpoint,
};

async fn raw_connect(
    args: &NetworkModuleArgs,
) -> Result<interprocess::local_socket::tokio::Stream, IpcError> {
    let endpoint = Endpoint::from_bootstrap(args)?;
    connect_endpoint(&endpoint).await
}

fn ready_frame_payload() -> Vec<u8> {
    encode_frame(&IpcFrame::handshake(ControlMessage::Ready))
        .unwrap()
        .to_vec()
}

fn length_prefixed(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn sample_rule(index: usize) -> RuleSnapshotEntry {
    RuleSnapshotEntry {
        index,
        rule_type: "DOMAIN-SUFFIX".to_owned(),
        payload: format!("rule-{index:05}.example.com"),
        outbound: "ProxyMain".to_owned(),
        size: -1,
    }
}

fn sample_connection(id: u64) -> ConnectionSnapshot {
    ConnectionSnapshot {
        id,
        inbound_type: InboundType::Tun,
        network: NetworkType::Tcp,
        host: format!("conn-{id:05}.example.com"),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        destination_port: 443,
        source_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        source_port: 40000 + (id % 10000) as u16,
        process_name: Some("worker.exe".to_owned()),
        process_path: Some("C:\\Program Files\\Worker\\worker.exe".to_owned()),
        rule_type: "DOMAIN-SUFFIX".to_owned(),
        rule_payload: "example.com".to_owned(),
        outbound: "ProxyMain".to_owned(),
        upload_bytes: 100 * id,
        download_bytes: 200 * id,
        upload_rate: 50,
        download_rate: 150,
        start_time: "2026-12-07T01:30:00+08:00".to_owned(),
    }
}

#[cfg(unix)]
struct RemoveFileOnDrop(PathBuf);

#[cfg(unix)]
impl Drop for RemoveFileOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(unix)]
fn endpoint_path(args: &NetworkModuleArgs) -> PathBuf {
    args.runtime_dir().unwrap().join(args.basename().as_str())
}

async fn assert_endpoint_released(args: &NetworkModuleArgs) {
    #[cfg(unix)]
    assert!(!endpoint_path(args).exists());
    #[cfg(windows)]
    {
        let listener = timeout(Duration::from_secs(1), async {
            loop {
                match bind(args) {
                    Ok(listener) => break listener,
                    Err(IpcError::EndpointUnavailable) => {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(_) => panic!("命名管道释放后重新绑定出现其他错误"),
                }
            }
        })
        .await
        .expect("命名管道未在会话退出后释放");
        drop(listener);
    }
}

#[tokio::test]
async fn native_endpoint_connects_and_cleans_up_after_drop() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let listener = bind(&args).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(endpoint_path(&args))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o666
        );
    }

    let (accepted, client) = tokio::join!(listener.accept(), raw_connect(&args));
    let mut accepted = accepted.unwrap();
    let mut client = FramedConnection::new(client.unwrap());
    client
        .send(&IpcFrame::handshake(ControlMessage::auth(args.token())))
        .await
        .unwrap();
    let frame = accepted.receive().await.unwrap().unwrap();
    assert!(frame.message.auth_matches(args.token()));

    drop(client);
    drop(accepted);
    drop(listener);
    assert_endpoint_released(&args).await;
}

#[tokio::test]
async fn frame_transport_enforces_boundaries_partial_reads_and_error_redaction() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let listener = bind(&args).unwrap();
    let (accepted, raw_client) = tokio::join!(listener.accept(), raw_connect(&args));
    let mut accepted = accepted.unwrap();
    let mut raw_client = raw_client.unwrap();
    let payload = ready_frame_payload();
    let frame = length_prefixed(&payload);
    let split = 4 + payload.len() / 2;
    raw_client.write_all(&frame[..split]).await.unwrap();
    assert!(
        timeout(Duration::from_millis(50), accepted.receive())
            .await
            .is_err()
    );
    raw_client.write_all(&frame[split..]).await.unwrap();
    assert!(matches!(
        accepted.receive().await.unwrap().map(|f| f.message),
        Some(ControlMessage::Ready)
    ));

    // 帧内存在尾随脏字节时即使总长恰好等于 MAX_FRAME_LENGTH 也必须严格拒绝。
    let mut trailing_payload = ready_frame_payload();
    trailing_payload.resize(MAX_FRAME_LENGTH, 0xAA);
    let max_frame = length_prefixed(&trailing_payload);
    let (write_result, receive_result) =
        tokio::join!(raw_client.write_all(&max_frame), accepted.receive());
    write_result.unwrap();
    assert_eq!(receive_result.err(), Some(IpcError::InvalidMessage));

    // 携带敏感文本的畸形字节流错误文案不得回显载荷。
    let mut bad = vec![1, FramePriority::Control as u8, FLAG_END_STREAM, 0];
    bad.extend_from_slice(&0u64.to_be_bytes());
    bad.extend_from_slice(b"sensitive-token-marker");
    assert!(bad.len() > FRAME_HEADER_LEN);
    raw_client.write_all(&length_prefixed(&bad)).await.unwrap();
    let error = accepted.receive().await.err().unwrap();
    assert_eq!(error, IpcError::InvalidMessage);
    assert!(!error.to_string().contains("sensitive-token-marker"));

    let args2 = NetworkModuleArgs::for_client().unwrap();
    let listener2 = bind(&args2).unwrap();
    let (accepted2, raw_client2) = tokio::join!(listener2.accept(), raw_connect(&args2));
    let mut accepted2 = accepted2.unwrap();
    let oversized = (MAX_FRAME_LENGTH as u32 + 1).to_be_bytes();
    raw_client2.unwrap().write_all(&oversized).await.unwrap();
    assert!(matches!(
        accepted2.receive().await,
        Err(IpcError::InvalidFrame)
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn bind_does_not_replace_an_existing_path() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let path = endpoint_path(&args);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    let _cleanup = RemoveFileOnDrop(path.clone());
    file.write_all(b"existing-path").unwrap();
    drop(file);

    assert_eq!(bind(&args).err(), Some(IpcError::EndpointUnavailable));
    assert_eq!(std::fs::read(&path).unwrap(), b"existing-path");
}

#[cfg(windows)]
#[tokio::test]
async fn bind_does_not_replace_existing_named_pipe_and_releases_on_drop() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let listener = bind(&args).unwrap();
    assert_eq!(bind(&args).err(), Some(IpcError::EndpointUnavailable));

    let (accepted, client) = tokio::join!(listener.accept(), raw_connect(&args));
    assert!(accepted.is_ok());
    assert!(client.is_ok());
    drop(accepted);
    drop(client);
    drop(listener);

    assert_endpoint_released(&args).await;
}

#[tokio::test]
async fn client_shutdown_and_idle_disconnect_semantics() {
    // 1. Complete 不等待 EOF
    let args = NetworkModuleArgs::for_client().unwrap();
    let listener = bind(&args).unwrap();
    let server = tokio::spawn(async move {
        let mut conn = listener.accept().await.unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&IpcFrame::handshake(ControlMessage::Ready))
            .await
            .unwrap();
        let req = conn.receive().await.unwrap().unwrap();
        assert!(matches!(req.message, ControlMessage::Shutdown));
        conn.send(&IpcFrame::response(
            req.header.stream_id,
            ControlMessage::Complete,
        ))
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
    });
    let session = connect(&args).await.unwrap();
    assert_eq!(
        session.shutdown().await,
        Ok(ShutdownOutcome::Complete {
            reported_error: None
        })
    );
    server.await.unwrap();

    // 2. Shutdown 时先 Error 后断连记录 ErrorCode
    let args_err = NetworkModuleArgs::for_client().unwrap();
    let listener_err = bind(&args_err).unwrap();
    let server_err = tokio::spawn(async move {
        let mut conn = listener_err.accept().await.unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&IpcFrame::handshake(ControlMessage::Ready))
            .await
            .unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&IpcFrame::handshake(ControlMessage::Error {
            code: ErrorCode::ShutdownFailed,
        }))
        .await
        .unwrap();
    });
    let session_err = connect(&args_err).await.unwrap();
    assert_eq!(
        session_err.shutdown().await,
        Ok(ShutdownOutcome::CurrentSessionDisconnected {
            reported_error: Some(ErrorCode::ShutdownFailed)
        })
    );
    server_err.await.unwrap();

    // 3. 协议错误不触发退出确认，再次 shutdown 正常收尾
    let args_proto = NetworkModuleArgs::for_client().unwrap();
    let listener_proto = bind(&args_proto).unwrap();
    let server_proto = tokio::spawn(async move {
        let mut conn = listener_proto.accept().await.unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&IpcFrame::handshake(ControlMessage::Ready))
            .await
            .unwrap();
        let req = conn.receive().await.unwrap().unwrap();
        conn.send(&IpcFrame::response(
            req.header.stream_id,
            ControlMessage::SnapshotApplied,
        ))
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
    });
    let session_proto = connect(&args_proto).await.unwrap();
    assert_eq!(
        session_proto.shutdown().await,
        Err(IpcError::InvalidMessage)
    );
    assert!(matches!(
        session_proto.shutdown().await,
        Ok(ShutdownOutcome::CurrentSessionDisconnected {
            reported_error: None
        })
    ));
    server_proto.await.unwrap();

    // 4. core_unavailable 等待双服务确认
    let args_core = NetworkModuleArgs::for_client().unwrap();
    let listener_core = bind(&args_core).unwrap();
    let server_core = tokio::spawn(async move {
        let mut conn = listener_core.accept().await.unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&IpcFrame::handshake(ControlMessage::Ready))
            .await
            .unwrap();
        let req = conn.receive().await.unwrap().unwrap();
        assert!(matches!(req.message, ControlMessage::CoreUnavailable));
        conn.send(&IpcFrame::push(
            2,
            ControlMessage::DataPlaneState {
                state: DataPlaneState::Starting,
            },
        ))
        .await
        .unwrap();
        conn.send(&IpcFrame::response(
            req.header.stream_id,
            ControlMessage::CoreUnavailableApplied,
        ))
        .await
        .unwrap();
        let shut = conn.receive().await.unwrap().unwrap();
        assert!(matches!(shut.message, ControlMessage::Shutdown));
        conn.send(&IpcFrame::response(
            shut.header.stream_id,
            ControlMessage::Complete,
        ))
        .await
        .unwrap();
    });
    let session_core = connect(&args_core).await.unwrap();
    session_core.core_unavailable().await.unwrap();
    assert_eq!(session_core.data_plane_state(), DataPlaneState::Starting);
    assert_eq!(
        session_core.shutdown().await,
        Ok(ShutdownOutcome::Complete {
            reported_error: None
        })
    );
    server_core.await.unwrap();

    // 5. wait_disconnected 记录错误并等待 EOF；被 shutdown 取消时保留 Error
    let args_disc = NetworkModuleArgs::for_client().unwrap();
    let listener_disc = bind(&args_disc).unwrap();
    let server_disc = tokio::spawn(async move {
        let mut conn = listener_disc.accept().await.unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&IpcFrame::handshake(ControlMessage::Ready))
            .await
            .unwrap();
        conn.send(&IpcFrame::push(
            2,
            ControlMessage::DataPlaneState {
                state: DataPlaneState::Failed,
            },
        ))
        .await
        .unwrap();
        conn.send(&IpcFrame::handshake(ControlMessage::Error {
            code: ErrorCode::ShutdownFailed,
        }))
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    });
    let session_disc = connect(&args_disc).await.unwrap();
    assert_eq!(
        session_disc.wait_disconnected().await,
        Ok(Some(ErrorCode::ShutdownFailed))
    );
    assert_eq!(session_disc.data_plane_state(), DataPlaneState::Failed);
    server_disc.await.unwrap();

    let args_cancel = NetworkModuleArgs::for_client().unwrap();
    let listener_cancel = bind(&args_cancel).unwrap();
    let server_cancel = tokio::spawn(async move {
        let mut conn = listener_cancel.accept().await.unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&IpcFrame::handshake(ControlMessage::Ready))
            .await
            .unwrap();
        conn.send(&IpcFrame::handshake(ControlMessage::Error {
            code: ErrorCode::ShutdownFailed,
        }))
        .await
        .unwrap();
        let shut = conn.receive().await.unwrap().unwrap();
        assert!(matches!(shut.message, ControlMessage::Shutdown));
    });
    let session_cancel = connect(&args_cancel).await.unwrap();
    tokio::select! {
        _ = session_cancel.wait_disconnected() => panic!("Error 不得终止空闲断开监听"),
        _ = tokio::time::sleep(Duration::from_millis(25)) => {}
    }
    assert_eq!(
        session_cancel.shutdown().await,
        Ok(ShutdownOutcome::CurrentSessionDisconnected {
            reported_error: Some(ErrorCode::ShutdownFailed)
        })
    );
    server_cancel.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn client_late_complete_after_five_seconds_still_confirms_shutdown() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let listener = bind(&args).unwrap();
    let server = tokio::spawn(async move {
        let mut connection = listener.accept().await.unwrap();
        let _ = connection.receive().await.unwrap();
        connection
            .send(&IpcFrame::handshake(ControlMessage::Ready))
            .await
            .unwrap();
        let req = connection.receive().await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_secs(6)).await;
        connection
            .send(&IpcFrame::response(
                req.header.stream_id,
                ControlMessage::Complete,
            ))
            .await
            .unwrap();
    });

    let session = connect(&args).await.unwrap();
    assert_eq!(
        session.shutdown().await,
        Ok(ShutdownOutcome::Complete {
            reported_error: None
        })
    );
    server.await.unwrap();
}

#[tokio::test]
async fn multiplexed_streaming_chunks_priority_preemption_and_coalescing_work_end_to_end() {
    let huge_rules: Vec<_> = (0..40_000).map(sample_rule).collect();
    let expected_rules = huge_rules.clone();

    let huge_snapshot = TrackerSnapshot {
        summary: TrafficSummary {
            upload_rate: 9_876,
            download_rate: 54_321,
            total_upload: 1_000_000,
            total_download: 9_000_000,
        },
        connections: (1..=12_000).map(sample_connection).collect(),
        closed_connections: (12_001..=12_500).map(sample_connection).collect(),
    };
    let expected_snapshot = huge_snapshot.clone();

    let args = NetworkModuleArgs::for_client().unwrap();
    let listener = bind(&args).unwrap();

    let server = tokio::spawn(async move {
        let mut conn = listener.accept().await.unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&IpcFrame::handshake(ControlMessage::Ready))
            .await
            .unwrap();

        // 1. 接收并发多路请求，乱序并在分片流式响应中间穿插高优先级响应。
        let mut req_rules_stream = None;
        let mut req_set_mode = None;
        let mut req_reload_full = None;
        let mut req_reload_inc = None;
        let mut req_close_all = None;

        while req_rules_stream.is_none()
            || req_set_mode.is_none()
            || req_reload_full.is_none()
            || req_reload_inc.is_none()
            || req_close_all.is_none()
        {
            let frame = conn.receive().await.unwrap().unwrap();
            match frame.message {
                ControlMessage::GetRules => req_rules_stream = Some(frame.header.stream_id),
                ControlMessage::SetMode { mode } => {
                    req_set_mode = Some((frame.header.stream_id, mode))
                }
                ControlMessage::ReloadRules { rulesets: None } => {
                    req_reload_full = Some(frame.header.stream_id);
                }
                ControlMessage::ReloadRules {
                    rulesets: Some(names),
                } => {
                    assert_eq!(names, vec!["ExtraSet".to_owned(), "MoreSet".to_owned()]);
                    req_reload_inc = Some(frame.header.stream_id);
                }
                ControlMessage::CloseAllConnections => {
                    req_close_all = Some(frame.header.stream_id);
                }
                _ => panic!("收到非预期请求"),
            }
        }

        let rules_stream_id = req_rules_stream.unwrap();
        let rules_chunks = encode_rules_chunks(rules_stream_id, &huge_rules).unwrap();
        assert!(rules_chunks.len() >= 2, "超大规则列表必须拆为多片");

        // 先发第一片 RulesChunk，随后插入更高优先级的 Control / Normal 帧，再发剩余 RulesChunk。
        conn.send(&rules_chunks[0]).await.unwrap();
        conn.send(&IpcFrame::push(
            2,
            ControlMessage::DataPlaneState {
                state: DataPlaneState::Running,
            },
        ))
        .await
        .unwrap();
        let (mode_id, mode) = req_set_mode.unwrap();
        conn.send(&IpcFrame::response(
            mode_id,
            ControlMessage::ModeApplied { mode },
        ))
        .await
        .unwrap();
        conn.send(&IpcFrame::response(
            req_reload_full.unwrap(),
            ControlMessage::RulesReloaded,
        ))
        .await
        .unwrap();
        conn.send(&IpcFrame::response(
            req_reload_inc.unwrap(),
            ControlMessage::RulesReloaded,
        ))
        .await
        .unwrap();
        conn.send(&IpcFrame::response(
            req_close_all.unwrap(),
            ControlMessage::AllConnectionsClosed { count: 7 },
        ))
        .await
        .unwrap();
        for chunk in &rules_chunks[1..] {
            conn.send(chunk).await.unwrap();
        }

        // 2. 服务端推送半截旧 TrackerSnapshot（stream 4），随后立即推送更大 stream 6 完整海量快照，验证客户端丢弃旧残流。
        let stale_chunks = encode_tracker_snapshot_chunks(4, &huge_snapshot).unwrap();
        assert!(stale_chunks.len() >= 2);
        conn.send(&stale_chunks[0]).await.unwrap();

        let fresh_chunks = encode_tracker_snapshot_chunks(6, &huge_snapshot).unwrap();
        assert!(fresh_chunks.len() >= 2);
        for chunk in &fresh_chunks {
            conn.send(chunk).await.unwrap();
        }

        // 3. 接收 Shutdown 并完成。
        let shut = conn.receive().await.unwrap().unwrap();
        assert!(matches!(shut.message, ControlMessage::Shutdown));
        conn.send(&IpcFrame::response(
            shut.header.stream_id,
            ControlMessage::Complete,
        ))
        .await
        .unwrap();
    });

    let session = connect(&args).await.unwrap();
    let mut tracker_rx = session.subscribe_tracker();

    // 客户端同时发起并发多路复用请求（合并的 GetRules / CloseAll 与覆盖前的 SetMode 另行单测已在 protocol_test 验证）。
    let (r1, r2, m, rf, ri, ca) = tokio::join!(
        session.get_rules(),
        session.get_rules(),
        session.set_mode(RoutingMode::Global),
        session.reload_rules(None),
        session.reload_rules(Some(vec!["ExtraSet".to_owned(), "MoreSet".to_owned()])),
        session.close_all_connections(),
    );

    assert_eq!(r1.unwrap(), expected_rules);
    assert_eq!(r2.unwrap(), expected_rules);
    assert_eq!(m.unwrap(), SetModeOutcome::Applied(RoutingMode::Global));
    rf.unwrap();
    ri.unwrap();
    assert_eq!(ca.unwrap(), 7);
    assert_eq!(session.data_plane_state(), DataPlaneState::Running);

    let pushed = timeout(Duration::from_secs(3), tracker_rx.recv())
        .await
        .expect("应在超时前收到重组后的海量连接快照")
        .unwrap();
    assert_eq!(pushed.summary, expected_snapshot.summary);
    assert_eq!(
        pushed.connections.len(),
        expected_snapshot.connections.len()
    );
    assert_eq!(pushed.connections[0], expected_snapshot.connections[0]);
    assert_eq!(
        pushed.connections.last(),
        expected_snapshot.connections.last()
    );

    assert_eq!(
        session.shutdown().await,
        Ok(ShutdownOutcome::Complete {
            reported_error: None
        })
    );
    server.await.unwrap();
}

#[tokio::test]
async fn client_set_mode_coalescing_returns_superseded_over_real_transport() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let listener = bind(&args).unwrap();

    let server = tokio::spawn(async move {
        let mut conn = listener.accept().await.unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&IpcFrame::handshake(ControlMessage::Ready))
            .await
            .unwrap();
        // 仅应收到最后覆盖后的 Direct 模式或按序到达的处理。
        while let Some(frame) = conn.receive().await.unwrap() {
            match frame.message {
                ControlMessage::SetMode { mode } => {
                    conn.send(&IpcFrame::response(
                        frame.header.stream_id,
                        ControlMessage::ModeApplied { mode },
                    ))
                    .await
                    .unwrap();
                }
                ControlMessage::Shutdown => {
                    conn.send(&IpcFrame::response(
                        frame.header.stream_id,
                        ControlMessage::Complete,
                    ))
                    .await
                    .unwrap();
                    break;
                }
                _ => {}
            }
        }
    });

    let session = connect(&args).await.unwrap();
    let (res1, res2, res3) = tokio::join!(
        session.set_mode(RoutingMode::Global),
        session.set_mode(RoutingMode::Rule),
        session.set_mode(RoutingMode::Direct),
    );
    let results = [res1.unwrap(), res2.unwrap(), res3.unwrap()];
    assert!(results.contains(&SetModeOutcome::Applied(RoutingMode::Direct)));
    assert!(
        results
            .iter()
            .any(|outcome| matches!(outcome, SetModeOutcome::Superseded))
    );

    assert_eq!(
        session.shutdown().await,
        Ok(ShutdownOutcome::Complete {
            reported_error: None
        })
    );
    server.await.unwrap();
}

#[tokio::test]
async fn client_set_block_quic_proxy_hot_toggles_and_coalesces_over_real_transport() {
    use vague_helper::SetBlockQuicProxyOutcome;

    let args = NetworkModuleArgs::for_client().unwrap();
    let listener = bind(&args).unwrap();

    let server = tokio::spawn(async move {
        let mut conn = listener.accept().await.unwrap();
        let _ = conn.receive().await.unwrap();
        conn.send(&IpcFrame::handshake(ControlMessage::Ready))
            .await
            .unwrap();
        while let Some(frame) = conn.receive().await.unwrap() {
            match frame.message {
                ControlMessage::SetBlockQuicProxy { enabled } => {
                    conn.send(&IpcFrame::response(
                        frame.header.stream_id,
                        ControlMessage::BlockQuicProxyApplied { enabled },
                    ))
                    .await
                    .unwrap();
                }
                ControlMessage::Shutdown => {
                    conn.send(&IpcFrame::response(
                        frame.header.stream_id,
                        ControlMessage::Complete,
                    ))
                    .await
                    .unwrap();
                    break;
                }
                _ => {}
            }
        }
    });

    let session = connect(&args).await.unwrap();
    assert_eq!(
        session.set_block_quic_proxy(false).await.unwrap(),
        SetBlockQuicProxyOutcome::Applied(false)
    );

    let (r1, r2, r3) = tokio::join!(
        session.set_block_quic_proxy(true),
        session.set_block_quic_proxy(false),
        session.set_block_quic_proxy(true),
    );
    let results = [r1.unwrap(), r2.unwrap(), r3.unwrap()];
    assert!(results.contains(&SetBlockQuicProxyOutcome::Applied(true)));
    assert!(
        results
            .iter()
            .any(|outcome| matches!(outcome, SetBlockQuicProxyOutcome::Superseded))
    );

    assert_eq!(
        session.shutdown().await,
        Ok(ShutdownOutcome::Complete {
            reported_error: None
        })
    );
    server.await.unwrap();
}

async fn run_reload_probe_stub_server(mut conn: FramedConnection) {
    let _ = conn.receive().await.unwrap();
    conn.send(&IpcFrame::handshake(ControlMessage::Ready))
        .await
        .unwrap();
    let mut count = 0_u8;
    while let Some(frame) = conn.receive().await.unwrap() {
        match frame.message {
            ControlMessage::ReloadProbeConfig => {
                count += 1;
                let reply = if count == 1 {
                    ControlMessage::ProbeConfigReloaded
                } else {
                    ControlMessage::Error {
                        code: ErrorCode::ReloadProbeConfigFailed,
                    }
                };
                conn.send(&IpcFrame::response(frame.header.stream_id, reply))
                    .await
                    .unwrap();
            }
            ControlMessage::Shutdown => {
                conn.send(&IpcFrame::response(
                    frame.header.stream_id,
                    ControlMessage::Complete,
                ))
                .await
                .unwrap();
                break;
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn client_reload_probe_config_round_trips_ok_and_remote_error_over_ipc() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let listener = bind(&args).unwrap();
    let server = tokio::spawn(async move {
        let conn = listener.accept().await.unwrap();
        run_reload_probe_stub_server(conn).await;
    });

    let session = connect(&args).await.unwrap();
    assert_eq!(session.reload_probe_config().await, Ok(()));
    assert_eq!(
        session.reload_probe_config().await,
        Err(IpcError::RemoteError(ErrorCode::ReloadProbeConfigFailed))
    );
    assert_eq!(
        session.shutdown().await,
        Ok(ShutdownOutcome::Complete {
            reported_error: None
        })
    );
    server.await.unwrap();
}
