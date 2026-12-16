use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::timeout;
use vague_core::pipeline::CorePipeline;
use vague_core::routing::{RoutingMode, RoutingPaths};
use vague_core::tracker::{ConnectionMeta, InboundType, NetworkType};

use crate::{
    ControlMessage, DataPlaneState, ErrorCode, IpcError, NetworkModuleArgs, ShutdownOutcome, connect,
};

use super::super::runner::{apply_proxy_snapshot, spawn_geodata_refresh_task};
use super::super::types::{DataPlaneInputs, EntryReadiness, ReloadKind, ServerOutbound};
use super::super::{handle_reload_join, handle_snapshot, module_runner_with_data_plane, serve_bound};
use super::harness::TEST_CANDIDATE_AUTH_TIMEOUT;
use super::{bind, data_plane_control, start_module_server, start_server, valid_snapshot};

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
    let (temp_dir, data_dir, args, pipeline, server) = setup_pipeline_server(
        "vague_helper_server_core_cmd", &[("set.yaml", "payload:\n  - 'one.example'\n")], rule_yaml,
    );
    let session = connect(&args).await.unwrap();

    let mut snap = valid_snapshot();
    snap.routing_mode = RoutingMode::Global;
    session.apply_snapshot(&snap).await.unwrap();
    assert_eq!(pipeline.routing().mode(), RoutingMode::Global);

    let (set_res, rules_res) = tokio::join!(session.set_mode(RoutingMode::Direct), session.get_rules());
    assert_eq!(set_res.unwrap(), crate::SetModeOutcome::Applied(RoutingMode::Direct));
    assert_eq!(pipeline.routing().mode(), RoutingMode::Direct);
    let rules = rules_res.unwrap();
    assert_eq!((rules.len(), rules[1].size), (3, 1));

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

    assert!(data_plane.set_mode(RoutingMode::Global));
    assert_eq!(pipeline.routing().mode(), RoutingMode::Global);

    // 迟到快照携带旧模式 Rule 时不得覆盖本会话已显式设置的 Global 模式。
    let mut old_snapshot = valid_snapshot();
    old_snapshot.routing_mode = RoutingMode::Rule;
    assert!(data_plane.apply_snapshot(old_snapshot).is_some());
    assert_eq!(pipeline.routing().mode(), RoutingMode::Global);

    pipeline.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn register_pipeline_and_apply_snapshot_synchronize_mode_without_race() {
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
            snap.routing_mode = RoutingMode::Direct;
            dp_b.apply_snapshot(snap);
        });
        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(pipeline.routing().mode(), RoutingMode::Direct, "无论并发先后，注册完成后的 pipeline 必须同步到快照模式");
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
async fn geodata_refresh_task_picks_up_updated_geodata_and_stops_cleanly() {
    let dir = std::env::temp_dir().join(format!("vague_helper_geo_poll_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let paths = RoutingPaths::from_data_dir(&dir);
    std::fs::create_dir_all(paths.geosite_dat.parent().unwrap()).unwrap();
    std::fs::write(&paths.rule_yaml, "rules:\n  - GEOSITE,testgroup,ProxyGeo\n  - MATCH,DIRECT\n").unwrap();
    std::fs::write(&paths.geosite_dat, encode_geosite_list("old.example")).unwrap();

    let pipeline = CorePipeline::new(paths.clone(), RoutingMode::Rule);
    let (stop_tx, stop_rx) = watch::channel(false);
    let handle = spawn_geodata_refresh_task(pipeline.clone(), stop_rx, Duration::from_millis(20));
    std::fs::write(&paths.geosite_dat, encode_geosite_list("updated-long-domain.example")).unwrap();

    let mut refreshed = false;
    for _ in 0..50 {
        let decision = pipeline.routing().route(&vague_core::routing::RouteRequest {
            inbound: vague_core::routing::InboundKind::Http,
            protocol: vague_core::routing::FlowProtocol::Tcp,
            domain: Some("www.updated-long-domain.example".to_owned()),
            dst_ip: None, dst_port: 443, ip_family_hint: None, process_name: None, process_path: None, udp_payload: None,
        }).await;
        if decision.outbound == "ProxyGeo" { refreshed = true; break; }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(refreshed, "后台定时轮询应自动感知 geosite.dat 更新");
    stop_tx.send_replace(true);
    timeout(Duration::from_secs(1), handle).await.expect("geodata 轮询任务应在停止信号后退出").unwrap();
    pipeline.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn reload_task_join_error_replies_reload_rules_failed_to_matching_stream() {
    let data_plane = data_plane_control();
    let outbound = ServerOutbound::new();
    let mut reload_tasks: tokio::task::JoinSet<Result<(), String>> = tokio::task::JoinSet::new();
    let mut reload_streams = std::collections::HashMap::new();

    let handle = reload_tasks.spawn_blocking(|| -> Result<(), String> { panic!("模拟阻塞规则重载任务 panic"); });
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
    snapshot.system_proxy.enabled = true;
    snapshot.system_proxy.allow_lan = false;
    snapshot.system_proxy.bind_address = "127.0.0.1".to_owned();
    snapshot.system_proxy.port = occupied.local_addr().unwrap().port();
    snapshot.tun.enabled = false;

    let mut listener = crate::proxy::SystemProxyListener::with_pipeline(pipeline.clone());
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
async fn policy_sync_state_protects_block_quic_proxy_without_locking_when_pipeline_missing() {
    let dir = std::env::temp_dir().join(format!("vague_helper_policy_sync_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("ruleset")).unwrap();
    std::fs::create_dir_all(dir.join("runtime")).unwrap();

    let control = data_plane_control();
    assert!(!control.set_block_quic_proxy(false));
    let mut snap = valid_snapshot();
    snap.block_quic_proxy = false;
    assert!(control.apply_snapshot(snap.clone()).is_some());

    let pipeline = CorePipeline::new(RoutingPaths::from_data_dir(&dir), RoutingMode::Rule);
    control.register_pipeline(pipeline.clone());
    assert!(!pipeline.block_quic_proxy());

    snap.block_quic_proxy = true;
    assert!(control.apply_snapshot(snap.clone()).is_some());
    assert!(pipeline.block_quic_proxy());

    assert!(control.set_block_quic_proxy(false));
    assert!(!pipeline.block_quic_proxy());
    assert!(control.apply_snapshot(snap).is_some());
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
    let server = tokio::spawn(serve_bound(bind(&args).unwrap(), args.clone(), TEST_CANDIDATE_AUTH_TIMEOUT, super::NETWORK_MODULE_EXIT_TIMEOUT, Some(runner), false, false));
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
