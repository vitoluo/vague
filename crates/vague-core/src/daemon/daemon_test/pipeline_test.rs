use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::time::timeout;
use vague_core::pipeline::CorePipeline;
use vague_core::routing::{RoutingMode, RoutingPaths};
use vague_core::tracker::{ConnectionMeta, InboundType, NetworkType};

use vague_ipc::client::{ShutdownOutcome, connect};
use vague_ipc::server::ServerOutbound;
use vague_ipc::{ControlMessage, DataPlaneState, ErrorCode, IpcError, NetworkModuleArgs};

use super::super::dispatch::{handle_reload_join, handle_snapshot};
use super::super::reload_coord::ReloadTaskError;
use super::super::runner::{apply_proxy_snapshot, module_runner_with_data_plane};
use super::super::types::{DataPlaneInputs, EntryReadiness, ReloadKind};
use super::harness::TEST_CANDIDATE_AUTH_TIMEOUT;
use super::{
    bind, data_plane_control, serve_bound, start_module_server, start_server, valid_snapshot,
};

fn register_dummy_connection(
    pipeline: &CorePipeline,
    inbound_type: InboundType,
    network: NetworkType,
    host: &str,
    source_port: u16,
    flag: Arc<AtomicBool>,
) -> vague_core::tracker::ConnectionGuard {
    pipeline.tracker().register(
        ConnectionMeta {
            inbound_type,
            network,
            host: host.to_owned(),
            destination_ip: None,
            destination_port: 443,
            source_ip: "127.0.0.1".parse().unwrap(),
            source_port,
            process_name: None,
            process_path: None,
            rule_type: "MATCH".to_owned(),
            rule_payload: String::new(),
            outbound: "DIRECT".to_owned(),
        },
        Some(Arc::new(move || flag.store(true, Ordering::Release))),
    )
}

fn setup_pipeline_server(
    dir_name: &str,
    ruleset_files: &[(&str, &str)],
    rule_yaml: &str,
) -> (PathBuf, PathBuf, NetworkModuleArgs, CorePipeline, tokio::task::JoinHandle<Result<(), IpcError>>) {
    let temp_dir = std::env::temp_dir().join(format!("{dir_name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let data_dir = temp_dir.join("data");
    std::fs::create_dir_all(data_dir.join("ruleset")).unwrap();
    std::fs::create_dir_all(data_dir.join("runtime")).unwrap();
    for (name, content) in ruleset_files {
        std::fs::write(data_dir.join("ruleset").join(name), content).unwrap();
    }
    std::fs::write(data_dir.join("rule.yaml"), rule_yaml).unwrap();

    let args = NetworkModuleArgs::for_client().unwrap().with_data_dir(data_dir.clone()).unwrap();
    let pipeline = CorePipeline::new(RoutingPaths::from_data_dir(&data_dir), RoutingMode::Rule);
    let test_pipeline = pipeline.clone();
    let module = module_runner_with_data_plane(move |_, mut shutdown, _, data_plane| async move {
        data_plane.register_pipeline(test_pipeline.clone());
        data_plane.publish_state(DataPlaneState::Running);
        while !*shutdown.borrow() && shutdown.changed().await.is_ok() {}
        test_pipeline.shutdown().await;
        Ok(())
    });
    let server = start_module_server(&args, Duration::from_secs(1), module);
    (temp_dir, data_dir, args, pipeline, server)
}

#[tokio::test]
async fn server_core_pipeline_mode_rules_and_reload_commands_work() {
    let unreg_args = NetworkModuleArgs::for_client().unwrap();
    let unreg_server = start_server(&unreg_args);
    let unreg_session = connect(&unreg_args).await.unwrap();
    assert_eq!(unreg_session.get_rules().await.err(), Some(IpcError::RemoteError(ErrorCode::PipelineUnavailable)));
    assert_eq!(unreg_session.shutdown().await, Ok(ShutdownOutcome::Complete { reported_error: None }));
    assert_eq!(unreg_server.await.unwrap(), Ok(()));

    let rule_yaml = "rule-providers:\n  TestSet:\n    type: file\n    behavior: domain\n    path: set.yaml\nrules:\n  - DOMAIN,a.example,DIRECT\n  - RULE-SET,TestSet,ProxyA\n  - FINAL,ProxyFinal\n";
    let (temp_dir, data_dir, args, _pipeline, server) = setup_pipeline_server(
        "vague_helper_server_core_cmd", &[("set.yaml", "payload:\n  - 'one.example'\n")], rule_yaml,
    );
    let session = connect(&args).await.unwrap();

    let mut snap = valid_snapshot();
    session.apply_snapshot(&snap).await.unwrap();
    let rules = session.get_rules().await.unwrap();
    assert_eq!((rules.len(), rules[1].size), (3, 1));
    snap.probe_group_name = None;
    session.apply_snapshot(&snap).await.unwrap();

    std::fs::write(data_dir.join("ruleset").join("set.yaml"), "payload:\n  - 'one.example'\n  - 'two.example'\n").unwrap();
    session.reload_rules(Some(vec!["TestSet".to_owned()])).await.unwrap();
    assert_eq!(session.get_rules().await.unwrap()[1].size, 2);

    std::fs::write(data_dir.join("rule.yaml"), "invalid: [yaml").unwrap();
    assert_eq!(session.reload_rules(None).await.err(), Some(IpcError::RemoteError(ErrorCode::ReloadRulesFailed)));
    assert_eq!(session.get_rules().await.unwrap().len(), 3);

    assert_eq!(session.shutdown().await, Ok(ShutdownOutcome::Complete { reported_error: None }));
    assert_eq!(server.await.unwrap(), Ok(()));
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn server_core_pipeline_tracker_push_and_close_connections_work() {
    let (temp_dir, _, args, pipeline, server) = setup_pipeline_server(
        "vague_helper_server_core_tracker", &[], "rules:\n  - MATCH,DIRECT\n",
    );
    let session = connect(&args).await.unwrap();
    let mut tracker_rx = session.subscribe_tracker();

    let (f1, f2) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let g1 = register_dummy_connection(&pipeline, InboundType::Http, NetworkType::Tcp, "a.example", 10001, Arc::clone(&f1));
    let g2 = register_dummy_connection(&pipeline, InboundType::Tun, NetworkType::Udp, "b.example", 10002, Arc::clone(&f2));

    let pushed = timeout(Duration::from_secs(3), tracker_rx.recv()).await.expect("应在 3 秒内收到每秒 TrackerSnapshot 推送").unwrap();
    assert_eq!(pushed.connections.len(), 2);

    assert!(session.close_connection(g1.id()).await.unwrap());
    assert!(f1.load(Ordering::Acquire));
    assert!(!session.close_connection(g1.id()).await.unwrap());
    assert_eq!(session.close_all_connections().await.unwrap(), 1);
    assert!(f2.load(Ordering::Acquire));
    drop((g1, g2));

    assert_eq!(session.shutdown().await, Ok(ShutdownOutcome::Complete { reported_error: None }));
    assert_eq!(server.await.unwrap(), Ok(()));
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn explicit_set_mode_is_not_reverted_by_subsequent_apply_snapshot() {
    let dir = std::env::temp_dir().join(format!("vague_helper_mode_lock_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let data_plane = data_plane_control();
    let pipeline = CorePipeline::new(RoutingPaths::from_data_dir(&dir), RoutingMode::Rule);
    data_plane.register_pipeline(pipeline.clone());
    pipeline.set_mode(RoutingMode::Global);
    assert!(data_plane.apply_snapshot(valid_snapshot()).is_some());
    assert_eq!(pipeline.routing().mode(), RoutingMode::Global);

    pipeline.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn register_pipeline_and_apply_snapshot_synchronize_probe_group_without_race() {
    let dir = std::env::temp_dir().join(format!("vague_helper_reg_race_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    for _ in 0..32 {
        let data_plane = data_plane_control();
        let pipeline = CorePipeline::new(RoutingPaths::from_data_dir(&dir), RoutingMode::Rule);
        let (dp_a, dp_b, p_a) = (data_plane.clone(), data_plane.clone(), pipeline.clone());
        let t1 = std::thread::spawn(move || dp_a.register_pipeline(p_a));
        let t2 = std::thread::spawn(move || {
            let mut snap = valid_snapshot();
            snap.ss_proxy.user_psks.insert("__p__".to_owned(), "psk".to_owned());
            snap.probe_group_name = Some("__p__".to_owned());
            dp_b.apply_snapshot(snap);
        });
        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(pipeline.probe_group().as_deref(), Some("__p__"));
        pipeline.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn push_varint(buf: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        buf.push(if value == 0 { byte } else { byte | 0x80 });
        if value == 0 { break; }
    }
}

fn encode_geosite_list(domain: &str) -> Vec<u8> {
    let push_bytes = |buf: &mut Vec<u8>, field: u32, payload: &[u8]| {
        push_varint(buf, (u64::from(field) << 3) | 2);
        push_varint(buf, payload.len() as u64);
        buf.extend_from_slice(payload);
    };
    let (mut dom, mut entry, mut list) = (Vec::new(), Vec::new(), Vec::new());
    push_varint(&mut dom, 1 << 3);
    push_varint(&mut dom, 2);
    push_bytes(&mut dom, 2, domain.as_bytes());
    push_bytes(&mut entry, 1, b"TESTGROUP");
    push_bytes(&mut entry, 2, &dom);
    push_bytes(&mut list, 1, &entry);
    list
}

#[tokio::test]
async fn reload_geodata_via_ipc_updates_cache_and_preserves_old_on_corrupted_file() {
    let temp_dir = std::env::temp_dir().join(format!(
        "vague_helper_geo_ipc_reload_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let data_dir = temp_dir.join("data");
    let paths = RoutingPaths::from_data_dir(&data_dir);
    std::fs::create_dir_all(&paths.ruleset_dir).unwrap();
    std::fs::create_dir_all(paths.geosite_dat.parent().unwrap()).unwrap();
    std::fs::write(
        &paths.rule_yaml,
        "rules:\n  - GEOSITE,testgroup,ProxyGeo\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    std::fs::write(&paths.geosite_dat, encode_geosite_list("old.example")).unwrap();

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let captured_pipeline = Arc::new(std::sync::Mutex::new(None::<CorePipeline>));
    let capture_slot = Arc::clone(&captured_pipeline);
    let runner = module_runner_with_data_plane(move |dir, mut shutdown, _, data_plane| async move {
        let pipeline = CorePipeline::new(RoutingPaths::from_data_dir(dir.unwrap()), RoutingMode::Rule);
        *capture_slot.lock().unwrap() = Some(pipeline.clone());
        data_plane.register_pipeline(pipeline.clone());
        let _ = ready_tx.send(());
        let _ = shutdown.wait_for(|s| *s).await;
        pipeline.shutdown().await;
        Ok(())
    });
    let args = NetworkModuleArgs::for_client()
        .unwrap()
        .with_data_dir(data_dir)
        .unwrap();
    let server = tokio::spawn(serve_bound(
        bind(&args).unwrap(),
        args.clone(),
        TEST_CANDIDATE_AUTH_TIMEOUT,
        vague_ipc::server::DEFAULT_EXIT_TIMEOUT,
        Some(runner),
        false,
    ));
    let session = connect(&args).await.unwrap();
    ready_rx.await.unwrap();
    let pipeline = captured_pipeline.lock().unwrap().clone().unwrap();

    let req_updated = vague_core::routing::RouteRequest {
        inbound: vague_core::routing::InboundKind::Http,
        protocol: vague_core::routing::FlowProtocol::Tcp,
        domain: Some("www.updated-long-domain.example".to_owned()),
        dst_ip: None,
        dst_port: 443,
        ip_family_hint: None,
        process_name: None,
        process_path: None,
        udp_payload: None,
    };
    assert_eq!(pipeline.routing().route(&req_updated).await.outbound, "DIRECT");

    std::fs::write(
        &paths.geosite_dat,
        encode_geosite_list("updated-long-domain.example"),
    )
    .unwrap();
    session.reload_geodata().await.unwrap();
    assert_eq!(pipeline.routing().route(&req_updated).await.outbound, "ProxyGeo");

    // 写入损坏文件后触发 IPC ReloadGeoData：事务保旧不抛错、原匹配仍生效。
    std::fs::write(&paths.geosite_dat, [0xff, 0xff, 0x01]).unwrap();
    session.reload_geodata().await.unwrap();
    assert_eq!(pipeline.routing().route(&req_updated).await.outbound, "ProxyGeo");

    let _ = session.shutdown().await;
    assert_eq!(server.await.unwrap(), Ok(()));
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn reload_task_join_error_replies_reload_geodata_failed_to_matching_stream() {
    let data_plane = data_plane_control();
    let outbound = ServerOutbound::new();
    let mut reload_tasks: tokio::task::JoinSet<Result<(), ReloadTaskError>> = tokio::task::JoinSet::new();
    let mut reload_streams = std::collections::HashMap::new();

    let handle = reload_tasks.spawn_blocking(|| -> Result<(), ReloadTaskError> { panic!("模拟阻塞 GeoData 重载任务 panic"); });
    reload_streams.insert(handle.id(), (43, ReloadKind::GeoData));
    let joined = reload_tasks.join_next_with_id().await.unwrap();
    assert!(joined.is_err());
    handle_reload_join(&data_plane, &outbound, &mut reload_streams, joined);
    assert!(reload_streams.is_empty());

    let reply = outbound.pop_next().expect("JoinError 必须回包错误帧");
    assert_eq!(reply.header.stream_id, 43);
    assert!(matches!(reply.message, ControlMessage::Error { code: ErrorCode::ReloadGeoDataFailed }));
}

#[tokio::test]
async fn reload_task_join_error_replies_reload_rules_failed_to_matching_stream() {
    let data_plane = data_plane_control();
    let outbound = ServerOutbound::new();
    let mut reload_tasks: tokio::task::JoinSet<Result<(), ReloadTaskError>> = tokio::task::JoinSet::new();
    let mut reload_streams = std::collections::HashMap::new();

    let handle = reload_tasks.spawn_blocking(|| -> Result<(), ReloadTaskError> { panic!("模拟阻塞规则重载任务 panic"); });
    reload_streams.insert(handle.id(), (42, ReloadKind::Rules));
    let joined = reload_tasks.join_next_with_id().await.unwrap();
    assert!(joined.is_err());
    handle_reload_join(&data_plane, &outbound, &mut reload_streams, joined);
    assert!(reload_streams.is_empty());

    let reply = outbound.pop_next().expect("JoinError 必须回包错误帧");
    assert_eq!(reply.header.stream_id, 42);
    assert!(matches!(reply.message, ControlMessage::Error { code: ErrorCode::ReloadRulesFailed }));
}

#[tokio::test]
async fn occupied_proxy_port_reports_proxy_port_in_use_error_code() {
    let dir = std::env::temp_dir().join(format!("vague_helper_proxy_port_in_use_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();

    let mut data_plane = data_plane_control();
    data_plane.proxy_apply_required = true;
    let pipeline = CorePipeline::new(RoutingPaths::from_data_dir(&dir), RoutingMode::Rule);
    data_plane.register_pipeline(pipeline.clone());

    let mut snapshot = valid_snapshot();
    snapshot.system_proxy_enabled = true;
    snapshot.tun_enabled = false;
    let mut proxy_cfg = vague_rule::proxy_config::ProxyConfig::default();
    proxy_cfg.proxy.allow_lan = false;
    proxy_cfg.proxy.bind_address = "127.0.0.1".to_owned();
    proxy_cfg.proxy.port = occupied.local_addr().unwrap().port();
    data_plane.set_proxy_config(Arc::new(proxy_cfg));

    let mut listener = crate::daemon::proxy::SystemProxyListener::with_pipeline(pipeline.clone());
    let (outbound, mut state_rx) = (ServerOutbound::new(), data_plane.states.subscribe());
    let (dp_apply, snap_apply) = (data_plane.clone(), snapshot.clone());
    let apply_task = tokio::spawn(async move {
        let mut applied_rev = 0;
        let inputs = DataPlaneInputs {
            snapshot: Some(Arc::new(snap_apply)), revision: 1, snapshot_revision: 1,
            core_unavailable_revision: 0, core_available: true, readiness: EntryReadiness::default(),
        };
        assert!(apply_proxy_snapshot(&mut listener, &dp_apply, &inputs, &mut applied_rev).await.is_ok());
    });
    handle_snapshot(&data_plane, &mut state_rx, &outbound, 11, snapshot).await;
    apply_task.await.unwrap();

    let reply = outbound.pop_next().expect("端口占用必须返回 Error 帧");
    assert_eq!(reply.header.stream_id, 11);
    assert!(matches!(reply.message, ControlMessage::Error { code: ErrorCode::ProxyPortInUse }));
    pipeline.shutdown().await;
    drop(occupied);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn batch_reload_rules_via_ipc_reloads_multiple_rulesets_and_disconnects_changed_connections() {
    let rule_yaml = "rule-providers:\n  SetA:\n    type: file\n    behavior: domain\n    path: set_a.yaml\n  SetB:\n    type: file\n    behavior: domain\n    path: set_b.yaml\nrules:\n  - RULE-SET,SetA,ProxyA\n  - RULE-SET,SetB,ProxyB\n  - MATCH,DIRECT\n";
    let (temp_dir, data_dir, args, pipeline, server) = setup_pipeline_server(
        "vague_helper_batch_reload",
        &[("set_a.yaml", "payload:\n  - 'keep-a.example'\n"), ("set_b.yaml", "payload:\n  - 'keep-b.example'\n")],
        rule_yaml,
    );
    let session = connect(&args).await.unwrap();

    let (ca, cb, ck) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let ga = register_dummy_connection(&pipeline, InboundType::Http, NetworkType::Tcp, "move-a.example", 20001, Arc::clone(&ca));
    let gb = register_dummy_connection(&pipeline, InboundType::Tun, NetworkType::Tcp, "move-b.example", 20002, Arc::clone(&cb));
    let gk = register_dummy_connection(&pipeline, InboundType::Http, NetworkType::Tcp, "stay-direct.example", 20003, Arc::clone(&ck));

    std::fs::write(data_dir.join("ruleset").join("set_a.yaml"), "payload:\n  - 'keep-a.example'\n  - 'move-a.example'\n").unwrap();
    std::fs::write(data_dir.join("ruleset").join("set_b.yaml"), "payload:\n  - 'keep-b.example'\n  - 'move-b.example'\n").unwrap();
    session.reload_rules(Some(vec!["SetA".to_owned(), "SetB".to_owned()])).await.unwrap();

    let updated = session.get_rules().await.unwrap();
    assert_eq!((updated[0].size, updated[1].size), (2, 2));
    assert!(ca.load(Ordering::Acquire) && cb.load(Ordering::Acquire) && !ck.load(Ordering::Acquire));
    drop((ga, gb, gk));
    assert_eq!(session.shutdown().await, Ok(ShutdownOutcome::Complete { reported_error: None }));
    assert_eq!(server.await.unwrap(), Ok(()));
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn apply_snapshot_preserves_block_quic_proxy_state() {
    let dir = std::env::temp_dir().join(format!("vague_helper_policy_sync_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("ruleset")).unwrap();
    std::fs::create_dir_all(dir.join("runtime")).unwrap();

    let control = data_plane_control();
    let pipeline = CorePipeline::new(RoutingPaths::from_data_dir(&dir), RoutingMode::Rule);
    control.register_pipeline(pipeline.clone());
    assert!(pipeline.block_quic_proxy());

    pipeline.set_block_quic_proxy(false);
    assert!(control.apply_snapshot(valid_snapshot()).is_some());
    assert!(!pipeline.block_quic_proxy());
    pipeline.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

fn setup_probe_reload_test_dir() -> (PathBuf, PathBuf) {
    let temp_dir = std::env::temp_dir().join(format!("vague_helper_probe_reload_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let data_dir = temp_dir.join("data");
    std::fs::create_dir_all(data_dir.join("ruleset")).unwrap();
    std::fs::create_dir_all(data_dir.join("runtime")).unwrap();
    std::fs::write(data_dir.join("rule.yaml"), "rules:\n  - MATCH,DIRECT\n").unwrap();
    std::fs::write(data_dir.join("probe-config.yaml"), "enabled: true\nprobe_proxy: ProxyInit\nconnect_timeout_seconds: 3\n").unwrap();
    (temp_dir, data_dir)
}

#[tokio::test]
async fn reload_probe_config_dispatches_concurrently_and_handles_unavailable_or_invalid() {
    let (temp_dir, data_dir) = setup_probe_reload_test_dir();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let shared_pipeline = Arc::new(std::sync::Mutex::new(None));
    let sp_clone = Arc::clone(&shared_pipeline);
    let runner = module_runner_with_data_plane(move |dir, mut shutdown, _, data_plane| async move {
        let pipeline = CorePipeline::new(RoutingPaths::from_data_dir(dir.unwrap()), RoutingMode::Rule);
        *sp_clone.lock().unwrap() = Some(pipeline.clone());
        data_plane.register_pipeline(pipeline.clone());
        let _ = ready_tx.send(());
        let _ = shutdown.wait_for(|s| *s).await;
        pipeline.shutdown().await;
        Ok(())
    });
    let args = NetworkModuleArgs::for_client().unwrap().with_data_dir(data_dir.clone()).unwrap();
    let server = tokio::spawn(serve_bound(bind(&args).unwrap(), args.clone(), TEST_CANDIDATE_AUTH_TIMEOUT, vague_ipc::server::DEFAULT_EXIT_TIMEOUT, Some(runner), false));
    let session = connect(&args).await.unwrap();
    ready_rx.await.unwrap();

    std::fs::write(data_dir.join("probe-config.yaml"), "enabled: true\nprobe_proxy: ProxyUpdated\nconnect_timeout_seconds: 7\n").unwrap();
    let (r_rules, r_probe) = tokio::join!(session.reload_rules(None), session.reload_probe_config());
    r_rules.unwrap();
    r_probe.unwrap();
    let pipeline = shared_pipeline.lock().unwrap().clone().unwrap();
    assert_eq!(pipeline.probe().config().probe_proxy.as_deref(), Some("ProxyUpdated"));
    assert_eq!(pipeline.probe().config().connect_timeout_seconds, 7);

    std::fs::write(data_dir.join("probe-config.yaml"), "enabled: true\nprobe_proxy: \"\"\n").unwrap();
    assert_eq!(session.reload_probe_config().await, Err(IpcError::RemoteError(ErrorCode::ReloadProbeConfigFailed)));
    assert_eq!(pipeline.probe().config().probe_proxy.as_deref(), Some("ProxyUpdated"));
    let _ = session.shutdown().await;
    assert_eq!(server.await.unwrap(), Ok(()));
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn reload_probe_config_returns_pipeline_unavailable_when_unregistered() {
    let args = NetworkModuleArgs::for_client().unwrap();
    let server = start_server(&args);
    let session = connect(&args).await.unwrap();
    assert_eq!(session.reload_probe_config().await, Err(IpcError::RemoteError(ErrorCode::PipelineUnavailable)));
    let _ = session.shutdown().await;
    assert_eq!(server.await.unwrap(), Ok(()));
}

#[tokio::test]
async fn register_pipeline_and_apply_snapshot_sync_probe_group_name() {
    let dir = std::env::temp_dir().join(format!("vague_helper_probe_group_sync_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("ruleset")).unwrap();
    std::fs::create_dir_all(dir.join("runtime")).unwrap();

    let control = data_plane_control();
    let mut snap = valid_snapshot();
    snap.ss_proxy.user_psks.insert("__vague_probe__".to_owned(), "probe-psk".to_owned());
    snap.probe_group_name = Some("__vague_probe__".to_owned());
    assert!(control.apply_snapshot(snap.clone()).is_some());

    let pipeline = CorePipeline::new(RoutingPaths::from_data_dir(&dir), RoutingMode::Rule);
    control.register_pipeline(pipeline.clone());
    assert_eq!(pipeline.probe_group().as_deref(), Some("__vague_probe__"));

    snap.probe_group_name = None;
    assert!(control.apply_snapshot(snap).is_some());
    assert_eq!(pipeline.probe_group(), None);
    pipeline.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reload_proxy_config_via_ipc_updates_dns_and_rejects_invalid_or_unavailable() {
    let args_unreg = NetworkModuleArgs::for_client().unwrap();
    let server_unreg = start_server(&args_unreg);
    let session_unreg = connect(&args_unreg).await.unwrap();
    assert_eq!(
        session_unreg.reload_proxy_config().await,
        Err(IpcError::RemoteError(ErrorCode::PipelineUnavailable))
    );
    let _ = session_unreg.shutdown().await;
    assert_eq!(server_unreg.await.unwrap(), Ok(()));

    let temp_dir = std::env::temp_dir().join(format!(
        "vague_helper_proxy_cfg_reload_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let data_dir = temp_dir.join("data");
    std::fs::create_dir_all(data_dir.join("ruleset")).unwrap();
    std::fs::create_dir_all(data_dir.join("runtime")).unwrap();
    std::fs::write(data_dir.join("rule.yaml"), "rules:\n  - MATCH,DIRECT\n").unwrap();
    std::fs::write(
        data_dir.join("proxy-config.yaml"),
        "dns:\n  default_dns:\n    - 119.29.29.29\n  polluted_dns:\n    - 1.1.1.1\n  clash_ech_dns:\n    - tls://dot.pub\n",
    )
    .unwrap();

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let captured_pipeline = Arc::new(std::sync::Mutex::new(None::<CorePipeline>));
    let capture_slot = Arc::clone(&captured_pipeline);
    let runner = module_runner_with_data_plane(move |dir, mut shutdown, _, data_plane| async move {
        let pipeline = CorePipeline::new(RoutingPaths::from_data_dir(dir.unwrap()), RoutingMode::Rule);
        *capture_slot.lock().unwrap() = Some(pipeline.clone());
        data_plane.register_pipeline(pipeline.clone());
        let _ = ready_tx.send(());
        let _ = shutdown.wait_for(|s| *s).await;
        pipeline.shutdown().await;
        Ok(())
    });
    let args = NetworkModuleArgs::for_client()
        .unwrap()
        .with_data_dir(data_dir.clone())
        .unwrap();
    let server = tokio::spawn(serve_bound(
        bind(&args).unwrap(),
        args.clone(),
        TEST_CANDIDATE_AUTH_TIMEOUT,
        vague_ipc::server::DEFAULT_EXIT_TIMEOUT,
        Some(runner),
        false,
    ));
    let session = connect(&args).await.unwrap();
    ready_rx.await.unwrap();
    let pipeline = captured_pipeline.lock().unwrap().clone().unwrap();
    let old_fake_ip = pipeline
        .fake_ips()
        .get_ip("reload.example", vague_core::dns::RecordType::A)
        .unwrap();
    let initial_pool_rev = pipeline.fake_ips().pool_revision();

    // 仅改出站优先级与 DNS 服务器：不递增 pool_revision，不清空 Fake-IP 映射。
    std::fs::write(
        data_dir.join("proxy-config.yaml"),
        "dns:\n  default_dns:\n    - 223.5.5.5\n  polluted_dns:\n    - 8.8.8.8\n  clash_ech_dns:\n    - https://dns.alidns.com/dns-query\n  outbound_priority: prefer_ipv6\n",
    )
    .unwrap();
    session.reload_proxy_config().await.unwrap();
    assert_eq!(
        pipeline.ip_runtime().outbound_priority(),
        vague_rule::OutboundPriority::PreferIpv6
    );
    assert_eq!(pipeline.fake_ips().pool_revision(), initial_pool_rev);
    assert_eq!(
        pipeline.fake_ips().get_domain(old_fake_ip).unwrap(),
        "reload.example"
    );

    // 修改 Fake-IP 地址池：递增 pool_revision 并清空旧映射。
    std::fs::write(
        data_dir.join("proxy-config.yaml"),
        "tun:\n  fake_ipv4_pool: 100.64.0.0/10\n  fake_ipv6_pool: fd00:2::/64\ndns:\n  default_dns:\n    - 223.5.5.5\n  polluted_dns:\n    - 8.8.8.8\n  clash_ech_dns:\n    - https://dns.alidns.com/dns-query\n  outbound_priority: prefer_ipv6\n",
    )
    .unwrap();
    session.reload_proxy_config().await.unwrap();
    assert_eq!(pipeline.fake_ips().pool_revision(), initial_pool_rev + 1);
    assert!(pipeline.fake_ips().get_domain(old_fake_ip).is_err());
    assert_eq!(
        pipeline.fake_ips().pools().v4_cidr(),
        (std::net::Ipv4Addr::new(100, 64, 0, 0), 10)
    );

    std::fs::write(
        data_dir.join("proxy-config.yaml"),
        "dns:\n  default_dns: []\n",
    )
    .unwrap();
    assert_eq!(
        session.reload_proxy_config().await,
        Err(IpcError::RemoteError(ErrorCode::ReloadProxyConfigFailed))
    );

    let _ = session.shutdown().await;
    assert_eq!(server.await.unwrap(), Ok(()));
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn reload_proxy_config_updates_mode_quic_and_closes_connections() {
    let temp_dir = std::env::temp_dir().join(format!(
        "vague_helper_mode_quic_reload_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let data_dir = temp_dir.join("data");
    std::fs::create_dir_all(data_dir.join("ruleset")).unwrap();
    std::fs::create_dir_all(data_dir.join("runtime")).unwrap();
    std::fs::write(data_dir.join("rule.yaml"), "rules:\n  - MATCH,DIRECT\n").unwrap();
    std::fs::write(
        data_dir.join("proxy-config.yaml"),
        "routing_mode: rule\nproxy:\n  block_quic_proxy: true\n",
    )
    .unwrap();

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let captured_pipeline = Arc::new(std::sync::Mutex::new(None::<CorePipeline>));
    let capture_slot = Arc::clone(&captured_pipeline);
    let runner = module_runner_with_data_plane(move |dir, mut shutdown, _, data_plane| async move {
        let paths = RoutingPaths::from_data_dir(dir.unwrap());
        let cfg = Arc::new(vague_rule::proxy_config::load_proxy_config(&paths.proxy_config_yaml).unwrap());
        data_plane.set_proxy_config(Arc::clone(&cfg));
        let pipeline = CorePipeline::new_with_proxy_config(paths, &cfg);
        *capture_slot.lock().unwrap() = Some(pipeline.clone());
        data_plane.register_pipeline(pipeline.clone());
        let _ = ready_tx.send(());
        let _ = shutdown.wait_for(|s| *s).await;
        pipeline.shutdown().await;
        Ok(())
    });
    let args = NetworkModuleArgs::for_client()
        .unwrap()
        .with_data_dir(data_dir.clone())
        .unwrap();
    let server = tokio::spawn(serve_bound(
        bind(&args).unwrap(),
        args.clone(),
        TEST_CANDIDATE_AUTH_TIMEOUT,
        vague_ipc::server::DEFAULT_EXIT_TIMEOUT,
        Some(runner),
        false,
    ));
    let session = connect(&args).await.unwrap();
    ready_rx.await.unwrap();
    let pipeline = captured_pipeline.lock().unwrap().clone().unwrap();
    assert_eq!(pipeline.routing().mode(), RoutingMode::Rule);
    assert!(pipeline.block_quic_proxy());

    std::fs::write(
        data_dir.join("probe-config.yaml"),
        "enabled: true\nprobe_proxy: ProbeA\n",
    )
    .unwrap();
    pipeline.reload_probe_config().await.unwrap();
    pipeline
        .update_ss_proxy(vague_core::SsProxyConfig::with_user_psks(
            "127.0.0.1:18399".parse().unwrap(),
            "EREREREREREREREREREREQ==",
            [("ProbeA".to_owned(), "AAAAAAAAAAAAAAAAAAAAAA==".to_owned())],
        ))
        .unwrap();
    pipeline.set_probe_group(Some("ProbeA".to_owned()));
    pipeline.probe().emit_event(vague_core::probe::ProbeEvent {
        target: vague_core::probe::ProbeTarget::Domain("temp-probe.example".to_owned()),
        protocol: vague_core::probe::ProbeProtocol::Tcp,
        trigger: vague_core::probe::ProbeTrigger::TcpConnectFailed,
        inbound: vague_core::routing::InboundKind::Http,
        flow_id: None,
        destination_port: 443,
        source_ip: "127.0.0.1".parse().unwrap(),
        source_port: 50001,
    });
    let probe_req = vague_core::routing::RouteRequest {
        inbound: vague_core::routing::InboundKind::Http,
        protocol: vague_core::routing::FlowProtocol::Tcp,
        domain: Some("temp-probe.example".to_owned()),
        dst_ip: None,
        dst_port: 443,
        ip_family_hint: None,
        process_name: None,
        process_path: None,
        udp_payload: None,
    };
    assert_eq!(pipeline.routing().route(&probe_req).await.outbound, "ProbeA");

    let closed_flag = Arc::new(AtomicBool::new(false));
    let guard = register_dummy_connection(
        &pipeline,
        InboundType::Http,
        NetworkType::Tcp,
        "mode-switch.example",
        30001,
        Arc::clone(&closed_flag),
    );

    std::fs::write(
        data_dir.join("proxy-config.yaml"),
        "routing_mode: global\nproxy:\n  block_quic_proxy: false\n",
    )
    .unwrap();
    session.reload_proxy_config().await.unwrap();
    assert_eq!(pipeline.routing().mode(), RoutingMode::Global);
    assert!(!pipeline.block_quic_proxy());
    assert!(closed_flag.load(Ordering::Acquire));

    // 切回 Rule 模式后，先前的临时探测路由应已在切至 Global 时被清理。
    std::fs::write(
        data_dir.join("proxy-config.yaml"),
        "routing_mode: rule\nproxy:\n  block_quic_proxy: false\n",
    )
    .unwrap();
    session.reload_proxy_config().await.unwrap();
    assert_eq!(pipeline.routing().route(&probe_req).await.outbound, "DIRECT");

    drop(guard);
    let _ = session.shutdown().await;
    assert_eq!(server.await.unwrap(), Ok(()));
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn reload_proxy_config_preserves_old_state_on_proxy_port_conflict_and_tun_error() {
    let dir = std::env::temp_dir().join(format!(
        "vague_helper_reload_rollback_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("ruleset")).unwrap();
    std::fs::create_dir_all(dir.join("runtime")).unwrap();
    std::fs::write(dir.join("rule.yaml"), "rules:\n  - MATCH,DIRECT\n").unwrap();

    let old_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let old_port = old_reservation.local_addr().unwrap().port();
    drop(old_reservation);
    let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();

    let init_yaml = format!(
        "routing_mode: rule\nproxy:\n  port: {old_port}\ntun:\n  device: vague_old\n"
    );
    std::fs::write(dir.join("proxy-config.yaml"), &init_yaml).unwrap();
    let paths = RoutingPaths::from_data_dir(&dir);
    let init_cfg = Arc::new(vague_rule::proxy_config::load_proxy_config(&paths.proxy_config_yaml).unwrap());
    let control = data_plane_control();
    control.set_proxy_config(Arc::clone(&init_cfg));
    let pipeline = CorePipeline::new_with_proxy_config(paths, &init_cfg);
    control.register_pipeline(pipeline.clone());
    let mut snap = valid_snapshot();
    snap.system_proxy_enabled = true;
    snap.tun_enabled = true;
    control.apply_snapshot(snap);

    let mut proxy_rx = control.take_proxy_reload_rx().unwrap();
    let mut tun_rx = control.take_tun_reload_rx().unwrap();
    let mut proxy_listener = crate::daemon::proxy::SystemProxyListener::with_pipeline(pipeline.clone());
    proxy_listener
        .apply_snapshot(&control.snapshot().unwrap(), &init_cfg.proxy)
        .await
        .unwrap();

    let proxy_task = tokio::spawn(async move {
        while let Some(req) = proxy_rx.recv().await {
            let res = proxy_listener.apply_proxy_config(&req.proxy).await.map(|_| ()).map_err(|e| {
                let code = if e.kind() == std::io::ErrorKind::AddrInUse {
                    ErrorCode::ProxyPortInUse
                } else {
                    ErrorCode::ProxyListenerFailed
                };
                super::super::types::ProxyApplyError { code, message: e.to_string() }
            });
            let _ = req.reply.send(res);
        }
    });
    let tun_reloads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let tun_reloads_bg = Arc::clone(&tun_reloads);
    let tun_task = tokio::spawn(async move {
        while let Some(req) = tun_rx.recv().await {
            tun_reloads_bg.fetch_add(1, Ordering::Relaxed);
            if req.config.tun.device == "vague_conflict" {
                let _ = req.reply.send(Err(ErrorCode::TunDeviceNameConflict));
            } else {
                let _ = req.reply.send(Ok(None));
            }
        }
    });

    // 1. 监听端口冲突：返回 ProxyPortInUse，内存配置与旧端口不变。
    std::fs::write(
        dir.join("proxy-config.yaml"),
        format!("routing_mode: global\nproxy:\n  port: {occupied_port}\ntun:\n  device: vague_old\n"),
    )
    .unwrap();
    let err = super::super::reload_coord::coordinate_proxy_config_reload(control.clone(), pipeline.clone())
        .await
        .unwrap_err();
    assert_eq!(err.0, Some(ErrorCode::ProxyPortInUse));
    assert_eq!(control.proxy_config().proxy.port, old_port);
    assert_eq!(pipeline.routing().mode(), RoutingMode::Rule);

    // 2. TUN 冲突：返回 TunDeviceNameConflict，且已改监听回滚、内存配置保留旧值。
    let new_free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let new_port = new_free.local_addr().unwrap().port();
    drop(new_free);
    std::fs::write(
        dir.join("proxy-config.yaml"),
        format!("routing_mode: direct\nproxy:\n  port: {new_port}\ntun:\n  device: vague_conflict\n"),
    )
    .unwrap();
    let err = super::super::reload_coord::coordinate_proxy_config_reload(control.clone(), pipeline.clone())
        .await
        .unwrap_err();
    assert_eq!(err.0, Some(ErrorCode::TunDeviceNameConflict));
    assert_eq!(control.proxy_config().proxy.port, old_port);
    assert_eq!(control.proxy_config().tun.device, "vague_old");
    assert_eq!(pipeline.routing().mode(), RoutingMode::Rule);
    assert!(tokio::net::TcpStream::connect(("127.0.0.1", old_port)).await.is_ok());

    drop(control);
    let _ = proxy_task.await;
    let _ = tun_task.await;
    assert_eq!(tun_reloads.load(Ordering::Relaxed), 1);
    pipeline.shutdown().await;
    drop(occupied);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reload_proxy_config_fake_ip_change_triggers_single_tun_reload_and_suppresses_double_bump() {
    let dir = std::env::temp_dir().join(format!(
        "vague_helper_single_tun_reload_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("ruleset")).unwrap();
    std::fs::create_dir_all(dir.join("runtime")).unwrap();
    std::fs::write(dir.join("rule.yaml"), "rules:\n  - MATCH,DIRECT\n").unwrap();
    std::fs::write(
        dir.join("proxy-config.yaml"),
        "tun:\n  fake_ipv4_pool: 198.18.0.0/15\n  fake_ipv6_pool: 2001:2::/48\n",
    )
    .unwrap();

    let paths = RoutingPaths::from_data_dir(&dir);
    let init_cfg = Arc::new(vague_rule::proxy_config::load_proxy_config(&paths.proxy_config_yaml).unwrap());
    let control = data_plane_control();
    control.set_proxy_config(Arc::clone(&init_cfg));
    let pipeline = CorePipeline::new_with_proxy_config(paths, &init_cfg);
    control.register_pipeline(pipeline.clone());
    let mut snap = valid_snapshot();
    snap.system_proxy_enabled = false;
    snap.tun_enabled = true;
    control.apply_snapshot(snap);

    let mut tun_rx = control.take_tun_reload_rx().unwrap();
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count_bg = Arc::clone(&count);
    let pipeline_bg = pipeline.clone();
    let tun_task = tokio::spawn(async move {
        while let Some(req) = tun_rx.recv().await {
            count_bg.fetch_add(1, Ordering::Relaxed);
            if req.fake_ip_changed {
                pipeline_bg.fake_ips().reconfigure(req.pools);
                let rev = pipeline_bg.fake_ips().pool_revision();
                let _ = req.reply.send(Ok(Some(rev)));
            } else {
                let _ = req.reply.send(Ok(None));
            }
        }
    });

    let initial_rev = pipeline.fake_ips().pool_revision();
    std::fs::write(
        dir.join("proxy-config.yaml"),
        "tun:\n  fake_ipv4_pool: 100.64.0.0/10\n  fake_ipv6_pool: fd00:2::/64\n",
    )
    .unwrap();
    super::super::reload_coord::coordinate_proxy_config_reload(control.clone(), pipeline.clone())
        .await
        .unwrap();
    assert_eq!(count.load(Ordering::Relaxed), 1);
    assert_eq!(pipeline.fake_ips().pool_revision(), initial_rev + 1);

    drop(control);
    let _ = tun_task.await;
    pipeline.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reload_proxy_config_serializes_with_apply_snapshot_and_waits_core_unavailable() {
    let temp_dir = std::env::temp_dir().join(format!(
        "vague_helper_reload_concurrent_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    let data_dir = temp_dir.join("data");
    std::fs::create_dir_all(data_dir.join("ruleset")).unwrap();
    std::fs::create_dir_all(data_dir.join("runtime")).unwrap();
    std::fs::write(data_dir.join("rule.yaml"), "rules:\n  - MATCH,DIRECT\n").unwrap();
    std::fs::write(data_dir.join("proxy-config.yaml"), "routing_mode: rule\n").unwrap();

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let captured_pipeline = Arc::new(std::sync::Mutex::new(None::<CorePipeline>));
    let capture_slot = Arc::clone(&captured_pipeline);
    let stayed_rule_before_ack = Arc::new(AtomicBool::new(false));
    let stayed_rule_bg = Arc::clone(&stayed_rule_before_ack);
    let runner = module_runner_with_data_plane(move |dir, mut shutdown, _, data_plane| async move {
        let paths = RoutingPaths::from_data_dir(dir.unwrap());
        let cfg = Arc::new(vague_rule::proxy_config::load_proxy_config(&paths.proxy_config_yaml).unwrap());
        data_plane.set_proxy_config(Arc::clone(&cfg));
        let pipeline = CorePipeline::new_with_proxy_config(paths, &cfg);
        *capture_slot.lock().unwrap() = Some(pipeline.clone());
        data_plane.register_pipeline(pipeline.clone());
        let mut dp_ack = data_plane.clone();
        let p_ack = pipeline.clone();
        let ack_task = tokio::spawn(async move {
            loop {
                let rev = dp_ack.inputs().core_unavailable_revision;
                if rev > 0 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    stayed_rule_bg.store(
                        p_ack.routing().mode() == RoutingMode::Rule,
                        Ordering::Release,
                    );
                    dp_ack.acknowledge_core_unavailable(
                        super::super::types::DataPlaneEntry::SystemProxy,
                        rev,
                    );
                    break;
                }
                if dp_ack.snapshots_changed().await.is_err() {
                    break;
                }
            }
        });
        let _ = ready_tx.send(());
        let _ = shutdown.wait_for(|s| *s).await;
        ack_task.abort();
        let _ = ack_task.await;
        pipeline.shutdown().await;
        Ok(())
    });
    let args = NetworkModuleArgs::for_client()
        .unwrap()
        .with_data_dir(data_dir.clone())
        .unwrap();
    let server = tokio::spawn(serve_bound(
        bind(&args).unwrap(),
        args.clone(),
        TEST_CANDIDATE_AUTH_TIMEOUT,
        vague_ipc::server::DEFAULT_EXIT_TIMEOUT,
        Some(runner),
        false,
    ));
    let session = connect(&args).await.unwrap();
    ready_rx.await.unwrap();
    let pipeline = captured_pipeline.lock().unwrap().clone().unwrap();

    let mut snap = valid_snapshot();
    snap.system_proxy_enabled = false;
    snap.tun_enabled = false;
    std::fs::write(data_dir.join("proxy-config.yaml"), "routing_mode: direct\n").unwrap();
    let (r_unavail, r_reload, r_snap) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            session.core_unavailable(),
            session.reload_proxy_config(),
            session.apply_snapshot(&snap),
        )
    })
    .await
    .expect("core_unavailable / reload_proxy_config / apply_snapshot 不应死锁超时");
    r_unavail.unwrap();
    r_reload.unwrap();
    r_snap.unwrap();
    assert!(
        stayed_rule_before_ack.load(Ordering::Acquire),
        "CoreUnavailable 未确认前 ReloadProxyConfig 不得抢跑生效"
    );
    assert_eq!(pipeline.routing().mode(), RoutingMode::Direct);

    let _ = session.shutdown().await;
    assert_eq!(server.await.unwrap(), Ok(()));
    let _ = std::fs::remove_dir_all(&temp_dir);
}
