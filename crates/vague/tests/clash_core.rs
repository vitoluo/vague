use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vague::app::config;
use vague::clash::core::{
    CoreError, get_controller_snapshot,
    test_harness::{
        CLASH_DIR, CONFIGS_DIR, FIXED_YAML_PATH, RUNTIME_DIR, TestCandidate, TestForwardingLease,
        config_yaml, controller_endpoint, controller_secret, credential_version, expected_ipv6,
        expected_log_level, fetch_rules, is_current, listener_endpoint, listener_password,
        listener_user_psks, merge_and_apply_update, mihomo_binary_path,
        on_config_changed_with_config, prepare_candidate, restart_core_with_config, run_candidate,
        same_identity_and_receipts, same_snapshot, stop_core_supervised, wait_for_ss_client_stop,
    },
};
use vague::clash::stream::test_harness::{stream_revision, stream_task_count};
use vague::core::SsProxyConfig;
use vague::core::outbound::{OutboundError, OutboundTarget, SsOutbound};

const ASSETS_DIR: &str = "resources";
static CORE_INTEGRATION_LOCK: Mutex<()> = Mutex::new(());

struct IsolatedTestDirectory {
    path: PathBuf,
    allowed_root: PathBuf,
}

impl IsolatedTestDirectory {
    fn create(name: &str) -> Self {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir
            .ancestors()
            .nth(2)
            .expect("测试 crate 不在 workspace 结构中");
        let workspace_root = fs::canonicalize(workspace_root).expect("解析测试workspace路径失败");
        let target = workspace_root.join("target");
        fs::create_dir_all(&target).expect("创建测试target目录失败");
        let target = fs::canonicalize(target).expect("校验测试target目录失败");
        let allowed_root = target.join("test-vague-core");
        fs::create_dir_all(&allowed_root).expect("创建测试隔离目录失败");
        let allowed_root = fs::canonicalize(allowed_root).expect("校验测试隔离目录失败");
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default();
        let path = allowed_root.join(format!("core-test-{name}-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).expect("创建测试工作目录失败");
        let path = fs::canonicalize(path).expect("校验测试工作目录失败");
        assert!(path.starts_with(&allowed_root));
        Self { path, allowed_root }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for IsolatedTestDirectory {
    fn drop(&mut self) {
        if let (Ok(path), Ok(root)) = (
            fs::canonicalize(&self.path),
            fs::canonicalize(&self.allowed_root),
        ) && path.starts_with(root)
        {
            let _ = fs::remove_dir_all(path);
        }
    }
}

struct HangingUiServer {
    endpoint: std::net::SocketAddr,
    requests: Arc<AtomicUsize>,
    stopping: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl HangingUiServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("绑定UI回环测试端口失败");
        listener
            .set_nonblocking(true)
            .expect("设置UI测试服务非阻塞失败");
        let endpoint = listener.local_addr().expect("读取UI测试端口失败");
        let requests = Arc::new(AtomicUsize::new(0));
        let stopping = Arc::new(AtomicBool::new(false));
        let worker_requests = requests.clone();
        let worker_stopping = stopping.clone();
        let worker = std::thread::spawn(move || {
            let mut connections = Vec::new();
            while !worker_stopping.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((connection, _)) => {
                        worker_requests.fetch_add(1, Ordering::AcqRel);
                        connections.push(connection);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            endpoint,
            requests,
            stopping,
            worker: Some(worker),
        }
    }

    fn request_count(&self) -> usize {
        self.requests.load(Ordering::Acquire)
    }
}

impl Drop for HangingUiServer {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn test_candidate(name: &str) -> (IsolatedTestDirectory, TestCandidate) {
    let dir = IsolatedTestDirectory::create(name);
    let root = dir.path();
    fs::create_dir_all(root.join(ASSETS_DIR)).unwrap();
    fs::create_dir_all(root.join(RUNTIME_DIR)).unwrap();
    fs::write(
        root.join(FIXED_YAML_PATH),
        "mode: rule\nlog-level: warning\nipv6: true\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    let candidate = prepare_candidate(root, &config::AppConfig::default()).unwrap();
    (dir, candidate)
}

fn test_config_with_enabled_source(root: &Path) -> config::AppConfig {
    let source_path = root.join(CONFIGS_DIR).join("active.yaml");
    fs::create_dir_all(source_path.parent().unwrap()).expect("创建测试源目录失败");
    fs::write(&source_path, "unified-delay: true\n").expect("写入测试源失败");
    config::AppConfig {
        configs: vec![config::ConfigEntry {
            name: "活动源".into(),
            enabled: true,
            source_type: config::SourceType::File,
            source_uri: "file:///test".into(),
            sort: 0,
            path: format!("{CONFIGS_DIR}/active.yaml"),
        }],
        ..config::AppConfig::default()
    }
}

fn install_test_core(root: &Path, core: &Path) {
    let directory = root.join(CLASH_DIR);
    fs::create_dir_all(&directory).expect("创建测试核心目录失败");
    fs::copy(
        core,
        directory.join(format!("clash{}", std::env::consts::EXE_SUFFIX)),
    )
    .expect("复制测试核心失败");
}

fn assert_listener_ports_released(endpoint: std::net::SocketAddr) -> bool {
    let Ok(tcp) = TcpListener::bind(endpoint) else {
        return false;
    };
    let Ok(udp) = std::net::UdpSocket::bind(endpoint) else {
        return false;
    };
    drop(tcp);
    drop(udp);
    true
}

fn assert_controller_port_released(endpoint: std::net::SocketAddr) -> bool {
    let Ok(tcp) = TcpListener::bind(endpoint) else {
        return false;
    };
    drop(tcp);
    true
}

#[test]
fn real_mihomo_empty_ui_does_not_download_during_start_or_full_put() {
    let _lock = CORE_INTEGRATION_LOCK.lock().unwrap();
    const MINIMAL_GEOSITE_DATA: &[u8] = &[
        0x0a, 0x15, 0x0a, 0x02, b'C', b'N', 0x12, 0x0f, 0x08, 0x02, 0x12, 0x0b, b'e', b'x', b'a',
        b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm',
    ];

    let isolated = IsolatedTestDirectory::create("minimal-geosite");
    let root = isolated.path();
    let runtime_dir = root.join(RUNTIME_DIR);
    let ui_server = HangingUiServer::start();
    fs::create_dir_all(root.join(ASSETS_DIR)).expect("创建测试资源目录失败");
    fs::create_dir_all(&runtime_dir).expect("创建测试runtime目录失败");
    fs::create_dir_all(runtime_dir.join("ui")).expect("创建空测试面板目录失败");
    fs::write(
        root.join(FIXED_YAML_PATH),
        format!(
            "mode: rule\nlog-level: warning\nipv6: true\nproxies: []\nproxy-groups: []\nexternal-ui: ui\nexternal-ui-url: \"http://{}/dist-no-fonts.zip\"\ngeo-auto-update: false\ngeox-url:\n  geosite: http://127.0.0.1:1/geosite.dat\nrules:\n  - GEOSITE,cn,DIRECT\n  - MATCH,DIRECT\n",
            ui_server.endpoint
        ),
    )
    .expect("写入最小合成候选源失败");
    fs::write(runtime_dir.join("geosite.dat"), MINIMAL_GEOSITE_DATA)
        .expect("写入最小GeoSite数据失败");

    let candidate =
        prepare_candidate(root, &config::AppConfig::default()).expect("构建最小内存候选失败");
    let listener_addr = candidate.listener_endpoint();
    let controller_addr = candidate.controller_endpoint();
    let core = mihomo_binary_path().expect("缺少隔离测试用Mihomo fixture");
    let started = std::time::Instant::now();
    let start_and_update = vague::runtime::block(async {
        run_candidate(
            core,
            &candidate,
            tokio::time::Instant::now() + Duration::from_secs(12),
            None,
        )
        .await
        .map_err(|error| error.to_string())?;
        let startup_elapsed = started.elapsed();
        let lease = get_controller_snapshot()
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "核心未发布就绪租约".to_string())?;
        merge_and_apply_update(&lease, root, &config::AppConfig::default())
            .await
            .map_err(|error| error.to_string())?;
        let current = get_controller_snapshot()
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "完整配置更新后核心未保持就绪".to_string())?;
        if current.config_version() <= lease.config_version() {
            return Err("完整配置更新未推进配置版本".to_string());
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        Ok::<_, String>(startup_elapsed)
    });
    let cleanup = vague::runtime::block(stop_core_supervised());
    let ui_requests = ui_server.request_count();

    assert!(cleanup.is_ok(), "最小GeoSite核心清理失败");
    let startup_elapsed =
        start_and_update.unwrap_or_else(|error| panic!("空面板核心启动或完整 PUT 失败：{error}"));
    assert!(startup_elapsed < Duration::from_secs(30));
    assert_eq!(ui_requests, 0, "启动或完整 PUT 意外请求了 UI 下载地址");
    assert!(get_controller_snapshot().unwrap().is_none());
    assert!(assert_listener_ports_released(listener_addr));
    assert!(assert_controller_port_released(controller_addr));
}

#[test]
fn real_mihomo_supervisor_publishes_after_receipts_and_full_put_update() {
    let _lock = CORE_INTEGRATION_LOCK.lock().unwrap();
    let core = mihomo_binary_path().expect("动态监督测试需要有效的 Mihomo fixture");
    let (dir, candidate) = test_candidate("supervisor_ready");
    let listener_addr = candidate.listener_endpoint();
    let controller_addr = candidate.controller_endpoint();

    let observation = vague::runtime::block(async {
        run_candidate(
            core,
            &candidate,
            tokio::time::Instant::now() + Duration::from_secs(12),
            None,
        )
        .await
        .map_err(|error| error.to_string())?;
        let old = get_controller_snapshot()
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "管理器未发布完整ready lease".to_string())?;
        let original_psk = listener_password(&old).to_owned();
        let original_api_secret = controller_secret(&old).to_owned();
        let original_core_generation = old.core_generation();
        let original_inbound_generation = old.inbound_generation();
        let original_credential_version = credential_version(&old);
        let forwarding_lease = TestForwardingLease::capture().map_err(|error| error.to_string())?;
        let stale_ss_client = forwarding_lease.ss_client().clone();

        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|error| error.to_string())?;
        let target_endpoint = target_listener
            .local_addr()
            .map_err(|error| error.to_string())?;
        let target_server = tokio::spawn(async move {
            let (mut target, _) = target_listener.accept().await.map_err(|e| e.to_string())?;
            target
                .write_all(b"server-first greeting")
                .await
                .map_err(|e| e.to_string())?;
            let mut request = Vec::new();
            target
                .read_to_end(&mut request)
                .await
                .map_err(|e| e.to_string())?;
            target
                .write_all(b"response after FIN")
                .await
                .map_err(|e| e.to_string())?;
            target.shutdown().await.map_err(|e| e.to_string())?;
            Ok::<_, String>(request)
        });
        let mut upstream = forwarding_lease
            .ss_outbound()
            .connect_tcp("GLOBAL", OutboundTarget::ip(target_endpoint))
            .await
            .map_err(|error| error.to_string())?;
        let mut greeting = vec![0; b"server-first greeting".len()];
        upstream
            .read_exact(&mut greeting)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(greeting, b"server-first greeting");
        upstream
            .write_all(b"request before FIN")
            .await
            .map_err(|e| e.to_string())?;
        upstream.shutdown().await.map_err(|e| e.to_string())?;
        let mut response = Vec::new();
        upstream
            .read_to_end(&mut response)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(response, b"response after FIN");
        assert_eq!(
            target_server.await.map_err(|e| e.to_string())??,
            b"request before FIN"
        );
        upstream.close().await.map_err(|e| e.to_string())?;

        let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .map_err(|error| error.to_string())?;
        let udp_endpoint = udp_echo.local_addr().map_err(|error| error.to_string())?;
        let udp_task = tokio::spawn(async move {
            let mut buf = [0_u8; 2048];
            for _ in 0..2 {
                let (len, peer) = udp_echo
                    .recv_from(&mut buf)
                    .await
                    .map_err(|e| e.to_string())?;
                udp_echo
                    .send_to(&buf[..len], peer)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            Ok::<_, String>(())
        });
        let udp_assoc = forwarding_lease
            .ss_outbound()
            .open_udp("GLOBAL")
            .await
            .map_err(|error| error.to_string())?;
        udp_assoc
            .send(
                vague::core::ss::Target::ip(udp_endpoint),
                b"udp echo payload",
            )
            .await
            .map_err(|e| e.to_string())?;
        let reply = tokio::time::timeout(Duration::from_secs(8), udp_assoc.recv())
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        assert!(reply.source == vague::core::ss::Target::ip(udp_endpoint));
        assert_eq!(reply.payload.as_ref(), b"udp echo payload");
        udp_assoc.close().await.map_err(|e| e.to_string())?;

        let stale_udp = forwarding_lease
            .ss_outbound()
            .open_udp("GLOBAL")
            .await
            .map_err(|error| error.to_string())?;
        stale_udp
            .send(vague::core::ss::Target::ip(udp_endpoint), b"before put")
            .await
            .map_err(|e| e.to_string())?;
        let _ = tokio::time::timeout(Duration::from_secs(8), stale_udp.recv())
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;

        fs::write(
            dir.path().join(FIXED_YAML_PATH),
            "mode: rule\nlog-level: error\nipv6: false\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
        )
        .map_err(|error| error.to_string())?;
        merge_and_apply_update(&old, dir.path(), &config::AppConfig::default())
            .await
            .map_err(|error| error.to_string())?;
        assert!(!forwarding_lease.is_current());
        wait_for_ss_client_stop(&stale_ss_client).await?;
        assert!(stale_ss_client.is_stopped());
        assert_eq!(
            stale_udp
                .send(vague::core::ss::Target::ip(udp_endpoint), b"after put")
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::Interrupted
        );
        stale_udp.close().await.map_err(|e| e.to_string())?;
        udp_task.await.map_err(|e| e.to_string())??;

        let updated = get_controller_snapshot()
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "同代完整 PUT 后 ready lease 消失".to_string())?;
        let stop_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|error| error.to_string())?;
        let stop_endpoint = stop_listener
            .local_addr()
            .map_err(|error| error.to_string())?;
        let stop_target_server = tokio::spawn(async move {
            let (mut stream, _) = stop_listener.accept().await.map_err(|e| e.to_string())?;
            stream.write_all(b"hold").await.map_err(|e| e.to_string())?;
            let mut byte = [0_u8; 1];
            Ok::<_, String>(stream.read(&mut byte).await.map_err(|e| e.kind()))
        });
        let current_forwarding_lease =
            TestForwardingLease::capture().map_err(|error| error.to_string())?;
        let shutdown_ss_client = current_forwarding_lease.ss_client().clone();
        let mut active_forwarder = current_forwarding_lease
            .ss_outbound()
            .connect_tcp("GLOBAL", OutboundTarget::ip(stop_endpoint))
            .await
            .map_err(|error| error.to_string())?;
        let mut hold = [0_u8; 4];
        active_forwarder
            .read_exact(&mut hold)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(&hold, b"hold");

        Ok::<_, String>((
            (
                old.config_version(),
                updated.config_version(),
                same_identity_and_receipts(&old, &updated),
                original_psk == listener_password(&updated),
                original_api_secret == controller_secret(&updated),
                original_core_generation == updated.core_generation(),
                original_inbound_generation == updated.inbound_generation(),
                original_credential_version == credential_version(&updated),
                expected_log_level(&updated) == "error",
                !expected_ipv6(&updated),
            ),
            shutdown_ss_client,
            active_forwarder,
            stop_target_server,
        ))
    });

    let cleanup = vague::runtime::block(stop_core_supervised());
    assert!(cleanup.is_ok(), "核心监督器清理失败：{cleanup:?}");
    assert!(get_controller_snapshot().unwrap().is_none());
    assert!(assert_listener_ports_released(listener_addr));
    assert!(assert_controller_port_released(controller_addr));
    let (observation, shutdown_ss_client, mut active_forwarder, stop_target_server) =
        observation.expect("真实核心受控启动/更新失败");
    vague::runtime::block(wait_for_ss_client_stop(&shutdown_ss_client))
        .expect("核心停止后SS客户端应停止");
    assert!(shutdown_ss_client.is_stopped());
    let (stream_error, target_read) = vague::runtime::block(async move {
        let mut probe = [0_u8; 1];
        let stream_error = active_forwarder.read(&mut probe).await.unwrap_err().kind();
        active_forwarder.close().await.map_err(|e| e.to_string())?;
        let target_read = tokio::time::timeout(Duration::from_secs(5), stop_target_server)
            .await
            .map_err(|_| "核心停机后目标端未收到EOF".to_string())?
            .map_err(|e| e.to_string())??;
        Ok::<_, String>((stream_error, target_read))
    })
    .expect("停机后转发流收束失败");
    assert_eq!(stream_error, std::io::ErrorKind::Interrupted);
    assert!(matches!(
        target_read,
        Ok(0) | Err(std::io::ErrorKind::ConnectionReset)
    ));
    assert_eq!(observation.1, observation.0 + 1);
    assert!(
        observation.2
            && observation.3
            && observation.4
            && observation.5
            && observation.6
            && observation.7
            && observation.8
            && observation.9
    );
    let _ = dir;
}

#[test]
fn on_config_changed_full_merge_keeps_listener_identity_but_restart_rotates_it() {
    let _lock = CORE_INTEGRATION_LOCK.lock().unwrap();
    let core = mihomo_binary_path().expect("动态监督测试需要有效的 Mihomo fixture");
    let (dir, initial_candidate) = test_candidate("supervisor_config_merge");
    let root = dir.path().to_path_buf();
    install_test_core(&root, &core);
    let cfg = test_config_with_enabled_source(&root);
    let initial_listener = initial_candidate.listener_endpoint();
    let initial_controller = initial_candidate.controller_endpoint();

    let observation = vague::runtime::block(async move {
        run_candidate(
            core,
            &initial_candidate,
            tokio::time::Instant::now() + Duration::from_secs(12),
            None,
        )
        .await?;
        let before = get_controller_snapshot()?.ok_or(CoreError::StaleSnapshot)?;
        let before_revision = (before.core_generation(), before.config_version());
        if stream_revision() != before_revision || stream_task_count().await != 2 {
            return Err(CoreError::Stream(
                "真实核心ready后数据流未按当前修订运行".into(),
            ));
        }
        let old_forwarding_lease =
            TestForwardingLease::capture().map_err(|error| CoreError::Stream(error.to_string()))?;

        let invalid_cfg = config::AppConfig {
            configs: vec![config::ConfigEntry {
                name: "缺失源".into(),
                enabled: true,
                source_type: config::SourceType::File,
                source_uri: "file:///missing".into(),
                sort: 0,
                path: format!("{CONFIGS_DIR}/missing.yaml"),
            }],
            ..config::AppConfig::default()
        };
        if on_config_changed_with_config(root.clone(), invalid_cfg)
            .await
            .is_ok()
        {
            return Err(CoreError::StaleSnapshot);
        }
        let preserved = get_controller_snapshot()?.ok_or(CoreError::StaleSnapshot)?;
        if !same_snapshot(&before, &preserved) {
            return Err(CoreError::StaleSnapshot);
        }

        on_config_changed_with_config(root.clone(), cfg.clone()).await?;
        let after = get_controller_snapshot()?.ok_or(CoreError::StaleSnapshot)?;
        let after_revision = (after.core_generation(), after.config_version());
        if !same_identity_and_receipts(&before, &after)
            || listener_password(&before) != listener_password(&after)
            || controller_secret(&before) != controller_secret(&after)
            || before.core_generation() != after.core_generation()
            || before.inbound_generation() != after.inbound_generation()
            || credential_version(&before) != credential_version(&after)
            || before.config_version().checked_add(1) != Some(after.config_version())
            || !config_yaml(&after).contains("unified-delay: true")
            || old_forwarding_lease.is_current()
            || stream_revision() != after_revision
            || stream_task_count().await != 2
        {
            return Err(CoreError::StaleSnapshot);
        }

        restart_core_with_config(root, cfg).await?;
        let restarted = get_controller_snapshot()?.ok_or(CoreError::StaleSnapshot)?;
        if restarted.core_generation() <= after.core_generation()
            || same_identity_and_receipts(&after, &restarted)
            || listener_password(&restarted) == listener_password(&after)
            || controller_secret(&restarted) == controller_secret(&after)
            || listener_endpoint(&restarted) == listener_endpoint(&after)
            || restarted.config_version() != 1
        {
            return Err(CoreError::StaleSnapshot);
        }
        Ok::<_, CoreError>((
            listener_endpoint(&after),
            controller_endpoint(&after),
            listener_endpoint(&restarted),
            controller_endpoint(&restarted),
            before.config_version(),
            after.config_version(),
            is_current(&restarted),
        ))
    });

    let cleanup = vague::runtime::block(stop_core_supervised());
    assert!(cleanup.is_ok(), "配置更新/显式重启后清理失败：{cleanup:?}");
    let observation = observation.expect("on_config_changed同代完整更新失败");
    assert!(observation.6);
    assert_eq!(observation.5, observation.4 + 1);
    assert!(assert_listener_ports_released(initial_listener));
    assert!(assert_controller_port_released(initial_controller));
    assert!(assert_listener_ports_released(observation.0));
    assert!(assert_controller_port_released(observation.1));
    assert!(assert_listener_ports_released(observation.2));
    assert!(assert_controller_port_released(observation.3));
}

#[test]
fn real_mihomo_listener_bind_conflict_never_publishes_and_releases_both_transports() {
    let _lock = CORE_INTEGRATION_LOCK.lock().unwrap();
    let core = mihomo_binary_path().expect("动态监督测试需要有效的 Mihomo fixture");
    let (_dir, candidate) = test_candidate("supervisor_listener_conflict");
    let endpoint = candidate.listener_endpoint();
    let blocker = TcpListener::bind(endpoint).expect("占用受控 TCP 端口失败");

    let result = vague::runtime::block(run_candidate(
        core,
        &candidate,
        tokio::time::Instant::now() + Duration::from_secs(2),
        None,
    ));
    drop(blocker);
    let cleanup = vague::runtime::block(stop_core_supervised());
    assert!(cleanup.is_ok(), "冲突场景清理失败：{cleanup:?}");
    assert!(result.is_err(), "TCP listener bind冲突被误报为ready");
    assert!(get_controller_snapshot().unwrap().is_none());
    assert!(assert_listener_ports_released(endpoint));
}

#[test]
fn real_mihomo_controller_bind_conflict_never_sends_bearer_or_put_to_foreign_api() {
    let _lock = CORE_INTEGRATION_LOCK.lock().unwrap();
    let core = mihomo_binary_path().expect("动态监督测试需要有效的 Mihomo fixture");
    let (_dir, candidate) = test_candidate("supervisor_controller_conflict");
    let listener_addr = candidate.listener_endpoint();
    let controller_addr = candidate.controller_endpoint();

    vague::runtime::block(async move {
        let foreign = tokio::net::TcpListener::bind(controller_addr)
            .await
            .expect("创建API冲突服务失败");
        let request_count = Arc::new(AtomicUsize::new(0));
        let observed = request_count.clone();
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel();
        let foreign_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    accepted = foreign.accept() => {
                        let Ok((mut stream, _)) = accepted else { break; };
                        observed.fetch_add(1, Ordering::SeqCst);
                        let mut request = [0_u8; 2048];
                        let _ = stream.read(&mut request).await;
                        let body = r#"{"meta":true,"version":"foreign"}"#;
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                    }
                }
            }
        });

        let result = run_candidate(
            core,
            &candidate,
            tokio::time::Instant::now() + Duration::from_secs(2),
            None,
        )
        .await;
        let _ = stop_tx.send(());
        let foreign_join = foreign_task.await;
        let cleanup = stop_core_supervised().await;
        assert!(cleanup.is_ok(), "API冲突场景清理失败：{cleanup:?}");
        assert!(foreign_join.is_ok(), "冲突API监听器任务未join");
        assert_eq!(request_count.load(Ordering::SeqCst), 0);
        assert!(result.is_err(), "无受控API bind receipt时仍发布了ready");
        assert!(get_controller_snapshot().unwrap().is_none());
        assert!(assert_listener_ports_released(listener_addr));
        assert!(assert_controller_port_released(controller_addr));
    });
}

#[test]
fn stop_cancels_starting_supervised_child_and_waits_for_cleanup() {
    let _lock = CORE_INTEGRATION_LOCK.lock().unwrap();
    let core = mihomo_binary_path().expect("动态监督测试需要有效的 Mihomo fixture");
    let (_dir, candidate) = test_candidate("supervisor_cancel");
    let endpoint = candidate.listener_endpoint();
    let blocker = TcpListener::bind(endpoint).expect("占用受控 TCP 端口失败");
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let start_task = vague::runtime::spawn_task(async move {
        run_candidate(
            core,
            &candidate,
            tokio::time::Instant::now() + Duration::from_secs(20),
            Some(ready_tx),
        )
        .await
    });
    let stop_result = vague::runtime::block(async {
        tokio::time::timeout(Duration::from_secs(8), ready_rx)
            .await
            .expect("启动过程未及时转入监督器")
            .map_err(|_| "启动未创建进程owner".to_string())?;
        let start = tokio::time::Instant::now();
        stop_core_supervised()
            .await
            .map_err(|error| error.to_string())?;
        Ok::<_, String>(start.elapsed())
    });
    let start_result = vague::runtime::block(start_task);
    drop(blocker);
    assert!(stop_result.is_ok(), "stop未能取消启动：{stop_result:?}");
    assert!(stop_result.unwrap() < Duration::from_secs(8));
    assert!(start_result.unwrap().is_err());
    assert!(get_controller_snapshot().unwrap().is_none());
    assert!(assert_listener_ports_released(endpoint));
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ObservedSsTarget {
    host: String,
    port: u16,
}

struct MockSs2022Server {
    endpoint: std::net::SocketAddr,
    password: String,
    tcp_targets: Arc<Mutex<Vec<ObservedSsTarget>>>,
    udp_targets: Arc<Mutex<Vec<ObservedSsTarget>>>,
    shutdown: tokio::sync::watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl MockSs2022Server {
    async fn start(label: &'static str, password: String) -> Self {
        use shadowsocks::config::{ServerConfig, ServerType};
        use shadowsocks::context::Context;
        use shadowsocks::crypto::CipherKind;
        use shadowsocks::relay::Address;
        use shadowsocks::relay::tcprelay::proxy_stream::ProxyServerStream;
        use shadowsocks::relay::udprelay::options::UdpSocketControlData;
        use shadowsocks::relay::udprelay::proxy_socket::ProxySocket;

        let server_ctx = Context::new_shared(ServerType::Server);
        let mut bound = None;
        for _ in 0..16 {
            let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("绑定 mock SS2022 TCP 端口失败");
            let endpoint = tcp_listener
                .local_addr()
                .expect("读取 mock SS2022 TCP 端口失败");
            let server_config = ServerConfig::new(
                endpoint,
                password.clone(),
                CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            )
            .expect("构造 mock SS2022 ServerConfig 失败");
            if let Ok(udp_socket) = ProxySocket::bind(server_ctx.clone(), &server_config).await {
                bound = Some((tcp_listener, endpoint, server_config, udp_socket));
                break;
            }
        }
        let (tcp_listener, endpoint, server_config, udp_socket) =
            bound.expect("分配 mock SS2022 同端口 TCP/UDP 失败");

        let tcp_targets = Arc::new(Mutex::new(Vec::new()));
        let udp_targets = Arc::new(Mutex::new(Vec::new()));
        let (shutdown, mut shutdown_rx) = tokio::sync::watch::channel(false);

        let tcp_targets_bg = Arc::clone(&tcp_targets);
        let udp_targets_bg = Arc::clone(&udp_targets);
        let mut udp_shutdown = shutdown.subscribe();
        let server_key: Vec<u8> = server_config.key().to_vec();

        let task = tokio::spawn(async move {
            let udp_task = tokio::spawn(async move {
                let mut buf = vec![0_u8; 65_535];
                let mut packet_id = 0_u64;
                loop {
                    tokio::select! {
                        biased;
                        _ = udp_shutdown.changed() => break,
                        received = udp_socket.recv_from_with_ctrl(&mut buf) => {
                            let Ok((len, peer, addr, _, ctrl)) = received else {
                                continue;
                            };
                            let Some(ctrl) = ctrl else {
                                continue;
                            };
                            let (host, port) = match &addr {
                                Address::DomainNameAddress(host, port) => (host.clone(), *port),
                                Address::SocketAddress(sa) => (sa.ip().to_string(), sa.port()),
                            };
                            udp_targets_bg.lock().unwrap().push(ObservedSsTarget { host, port });
                            let mut response = format!("udp-{label}:{port}:").into_bytes();
                            response.extend_from_slice(&buf[..len]);
                            let mut reply_ctrl = UdpSocketControlData::default();
                            reply_ctrl.server_session_id = 1;
                            reply_ctrl.client_session_id = ctrl.client_session_id;
                            reply_ctrl.packet_id = packet_id;
                            reply_ctrl.user = None;
                            packet_id = packet_id.wrapping_add(1);
                            let _ = udp_socket
                                .send_to_with_ctrl(peer, &addr, &reply_ctrl, &response)
                                .await;
                        }
                    }
                }
            });

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    accepted = tcp_listener.accept() => {
                        let Ok((stream, _)) = accepted else { break; };
                        let tcp_targets_conn = Arc::clone(&tcp_targets_bg);
                        let conn_ctx = server_ctx.clone();
                        let conn_key = server_key.clone();
                        tokio::spawn(async move {
                            let mut server_stream = ProxyServerStream::from_stream(
                                conn_ctx,
                                stream,
                                CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
                                &conn_key,
                            );
                            let Ok(addr) = server_stream.handshake().await else {
                                return;
                            };
                            let Address::DomainNameAddress(host, port) = addr else {
                                return;
                            };
                            tcp_targets_conn.lock().unwrap().push(ObservedSsTarget {
                                host: host.clone(),
                                port,
                            });
                            let mut req_payload = Vec::new();
                            if server_stream.read_to_end(&mut req_payload).await.is_err() {
                                return;
                            }
                            let mut reply = format!("tcp-{label}:{host}:{port}:").into_bytes();
                            reply.extend_from_slice(&req_payload);
                            let _ = server_stream.write_all(&reply).await;
                            let _ = server_stream.shutdown().await;
                        });
                    }
                }
            }

            let _ = udp_task.await;
        });

        Self {
            endpoint,
            password,
            tcp_targets,
            udp_targets,
            shutdown,
            task: Some(task),
        }
    }

    fn tcp_targets(&self) -> Vec<ObservedSsTarget> {
        self.tcp_targets.lock().unwrap().clone()
    }

    fn udp_targets(&self) -> Vec<ObservedSsTarget> {
        self.udp_targets.lock().unwrap().clone()
    }

    async fn stop(mut self) {
        self.shutdown.send_replace(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

fn collect_all_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_all_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

#[test]
fn real_mihomo_multi_user_ss2022_routes_by_in_user_and_preserves_domains() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    let _lock = CORE_INTEGRATION_LOCK.lock().unwrap();
    let core = mihomo_binary_path().expect("多用户集成测试需要有效的 Mihomo fixture");
    let isolated = IsolatedTestDirectory::create("multi_user_ss2022");
    let root = isolated.path().to_path_buf();
    fs::create_dir_all(root.join(ASSETS_DIR)).unwrap();
    fs::create_dir_all(root.join(RUNTIME_DIR)).unwrap();
    fs::create_dir_all(root.join(CONFIGS_DIR)).unwrap();
    install_test_core(&root, &core);

    let (ss_a, ss_b) = vague::runtime::block(async {
        (
            MockSs2022Server::start("A", STANDARD.encode([0x21_u8; 16])).await,
            MockSs2022Server::start("B", STANDARD.encode([0x22_u8; 16])).await,
        )
    });

    // 在 fixed.yaml 写入会触发用户配置剥离与覆写的字段，确认代码强制生效。
    fs::write(
        root.join(FIXED_YAML_PATH),
        "external-ui: ui\nmode: global\ngeodata-mode: false\ngeo-auto-update: false\ndns:\n  enable: true\ntun:\n  enable: true\n",
    )
    .unwrap();

    let source_path = root.join(CONFIGS_DIR).join("multi.yaml");
    let initial_yaml = format!(
        "\
proxies:
  - name: NodeA
    type: ss
    server: 127.0.0.1
    port: {}
    cipher: 2022-blake3-aes-128-gcm
    password: {}
    udp: true
  - name: NodeB
    type: ss
    server: 127.0.0.1
    port: {}
    cipher: 2022-blake3-aes-128-gcm
    password: {}
    udp: true
proxy-groups:
  - name: GroupA
    type: select
    proxies:
      - NodeA
  - name: GroupB
    type: select
    proxies:
      - NodeB
rule-providers:
  unused_provider:
    type: file
    behavior: domain
    path: ./unused.yaml
rules:
  - DOMAIN,a.example.test,GroupA
  - DOMAIN,b.example.test,NodeB
  - DOMAIN,missing.example.test,GhostTarget
  - MATCH,GroupA
",
        ss_a.endpoint.port(),
        ss_a.password,
        ss_b.endpoint.port(),
        ss_b.password
    );
    fs::write(&source_path, initial_yaml).unwrap();

    let cfg = config::AppConfig {
        configs: vec![config::ConfigEntry {
            name: "多用户测试源".into(),
            enabled: true,
            source_type: config::SourceType::File,
            source_uri: "file:///multi".into(),
            sort: 0,
            path: format!("{CONFIGS_DIR}/multi.yaml"),
        }],
        ..config::AppConfig::default()
    };

    let candidate = prepare_candidate(&root, &cfg).expect("构造多用户候选失败");
    let mut all_psks: Vec<String> = Vec::new();

    let outcome = vague::runtime::block(async {
        run_candidate(
            core,
            &candidate,
            tokio::time::Instant::now() + Duration::from_secs(12),
            None,
        )
        .await
        .map_err(|e| e.to_string())?;

        let snapshot = get_controller_snapshot()
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "多用户测试核心未发布快照".to_string())?;
        let server_psk = listener_password(&snapshot).to_owned();
        let initial_user_psks = listener_user_psks(&snapshot);
        all_psks.push(server_psk.clone());
        all_psks.extend(initial_user_psks.values().cloned());

        assert!(initial_user_psks.contains_key("GLOBAL"));
        assert!(initial_user_psks.contains_key("GroupA"));
        assert!(initial_user_psks.contains_key("GroupB"));
        assert!(initial_user_psks.contains_key("NodeB"));
        assert!(!initial_user_psks.contains_key("GhostTarget"));

        // 验证生成配置与 GET /rules 均剥离用户规则，仅含 IN-USER 映射与 MATCH,REJECT。
        let generated: serde_json::Value =
            serde_saphyr::from_str(config_yaml(&snapshot)).map_err(|e| e.to_string())?;
        assert_eq!(generated["mode"].as_str(), Some("rule"));
        assert_eq!(generated["geodata-mode"].as_bool(), Some(true));
        assert_eq!(generated["geo-auto-update"].as_bool(), Some(true));
        assert!(generated.get("rule-providers").is_none());
        assert_eq!(
            generated["dns"],
            serde_json::json!({
                "enable": true,
                "nameserver": ["119.29.29.29"],
                "proxy-server-nameserver": ["tls://dot.pub"],
            })
        );
        assert!(generated.get("tun").is_none());
        let generated_rules = generated["rules"].as_array().unwrap();
        assert_eq!(
            generated_rules.last(),
            Some(&serde_json::Value::String("MATCH,REJECT".to_owned()))
        );

        let api_rules = fetch_rules()
            .await
            .map_err(|e| format!("查询 Mihomo /rules 失败：{e}"))?;
        assert!(!api_rules.is_empty());
        assert!(api_rules.iter().all(|(rule_type, _payload, proxy)| {
            rule_type == "InUser" || (rule_type == "Match" && proxy == "REJECT")
        }));
        assert!(api_rules.iter().all(|(_rule_type, payload, _proxy)| {
            payload != "a.example.test" && payload != "b.example.test"
        }));

        // 通过 SsOutbound 使用 GroupA 与 NodeB 的 user_psk 发起 TCP 与 UDP 域名转发。
        let ss_outbound = SsOutbound::new(SsProxyConfig::with_user_psks(
            listener_endpoint(&snapshot),
            server_psk.clone(),
            initial_user_psks.clone(),
        ))
        .map_err(|e| e.to_string())?;

        // TCP -> GroupA -> mock SS2022 A (携带原始域名)
        let mut tcp_a = ss_outbound
            .connect_tcp(
                "GroupA",
                OutboundTarget::domain("tcp-a.example.test", 443).unwrap(),
            )
            .await
            .map_err(|e| e.to_string())?;
        tcp_a
            .write_all(b"hello-a")
            .await
            .map_err(|e| e.to_string())?;
        tcp_a.shutdown().await.map_err(|e| e.to_string())?;
        let mut resp_a = Vec::new();
        tcp_a
            .read_to_end(&mut resp_a)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(resp_a, b"tcp-A:tcp-a.example.test:443:hello-a");
        tcp_a.close().await.map_err(|e| e.to_string())?;

        // UDP 端到端双向转发与隔离验证（GroupA -> ss_a、NodeB -> ss_b）
        let udp_a = ss_outbound
            .open_udp("GroupA")
            .await
            .map_err(|e| e.to_string())?;
        udp_a
            .send(
                vague::core::ss::Target::domain("localhost", 5353).unwrap(),
                b"ping-a",
            )
            .await
            .map_err(|e| e.to_string())?;
        let udp_reply_a = tokio::time::timeout(Duration::from_secs(8), udp_a.recv())
            .await
            .map_err(|e| format!("udp_a 超时：{e}"))?
            .map_err(|e| e.to_string())?;
        let target_port = |t: &vague::core::ss::Target| -> u16 {
            match t {
                vague::core::ss::Target::Domain { port, .. } => *port,
                vague::core::ss::Target::Ip(sa) => sa.port(),
            }
        };
        assert_eq!(target_port(&udp_reply_a.source), 5353);
        assert_eq!(udp_reply_a.payload.as_ref(), b"udp-A:5353:ping-a");
        udp_a.close().await.map_err(|e| e.to_string())?;

        // TCP -> NodeB -> mock SS2022 B (携带原始域名)
        let mut tcp_b = ss_outbound
            .connect_tcp(
                "NodeB",
                OutboundTarget::domain("tcp-b.example.test", 8443).unwrap(),
            )
            .await
            .map_err(|e| e.to_string())?;
        tcp_b
            .write_all(b"hello-b")
            .await
            .map_err(|e| e.to_string())?;
        tcp_b.shutdown().await.map_err(|e| e.to_string())?;
        let mut resp_b = Vec::new();
        tcp_b
            .read_to_end(&mut resp_b)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(resp_b, b"tcp-B:tcp-b.example.test:8443:hello-b");
        tcp_b.close().await.map_err(|e| e.to_string())?;

        // UDP -> NodeB -> mock SS2022 B
        let udp_b = ss_outbound
            .open_udp("NodeB")
            .await
            .map_err(|e| e.to_string())?;
        udp_b
            .send(
                vague::core::ss::Target::domain("localhost", 5354).unwrap(),
                b"ping-b",
            )
            .await
            .map_err(|e| e.to_string())?;
        let udp_reply_b = tokio::time::timeout(Duration::from_secs(8), udp_b.recv())
            .await
            .map_err(|e| format!("udp_b 超时：{e}"))?
            .map_err(|e| e.to_string())?;
        assert_eq!(target_port(&udp_reply_b.source), 5354);
        assert_eq!(udp_reply_b.payload.as_ref(), b"udp-B:5354:ping-b");
        udp_b.close().await.map_err(|e| e.to_string())?;

        // 验证不可解析伪域名在 UDP 转发中保持原始域名送达 Mihomo，且按不同 user_psk 精确命中 IN-USER。
        let log_endpoint = controller_endpoint(&snapshot);
        let log_secret = controller_secret(&snapshot).to_owned();
        let (ws_ready_tx, ws_ready_rx) = tokio::sync::oneshot::channel();
        let log_task = tokio::spawn(async move {
            let mut ws = tokio::net::TcpStream::connect(log_endpoint)
                .await
                .map_err(|e| e.to_string())?;
            let req = format!(
                "GET /logs?level=debug HTTP/1.1\r\nHost: {log_endpoint}\r\nAuthorization: Bearer {log_secret}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            );
            ws.write_all(req.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            let mut raw = Vec::new();
            let mut buf = [0_u8; 4096];
            let mut ready_tx = Some(ws_ready_tx);
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let n = ws.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&raw);
                    if ready_tx.is_some()
                        && text.contains("\r\n\r\n")
                        && let Some(tx) = ready_tx.take()
                    {
                        let _ = tx.send(());
                    }
                    let saw_a = text.lines().any(|line| {
                        line.contains("dial GroupA (match InUser/")
                            && line.contains("udp-a.example.test:5353")
                    });
                    let saw_b = text.lines().any(|line| {
                        line.contains("dial NodeB (match InUser/")
                            && line.contains("udp-b.example.test:5354")
                    });
                    if saw_a && saw_b {
                        break;
                    }
                }
            })
            .await;
            Ok::<String, String>(String::from_utf8_lossy(&raw).into_owned())
        });
        let _ = tokio::time::timeout(Duration::from_secs(3), ws_ready_rx).await;

        let udp_domain_a = ss_outbound
            .open_udp("GroupA")
            .await
            .map_err(|e| e.to_string())?;
        udp_domain_a
            .send(
                vague::core::ss::Target::domain("udp-a.example.test", 5353).unwrap(),
                b"domain-a",
            )
            .await
            .map_err(|e| e.to_string())?;
        udp_domain_a.close().await.map_err(|e| e.to_string())?;

        let udp_domain_b = ss_outbound
            .open_udp("NodeB")
            .await
            .map_err(|e| e.to_string())?;
        udp_domain_b
            .send(
                vague::core::ss::Target::domain("udp-b.example.test", 5354).unwrap(),
                b"domain-b",
            )
            .await
            .map_err(|e| e.to_string())?;
        udp_domain_b.close().await.map_err(|e| e.to_string())?;

        let logs_text = log_task.await.map_err(|e| e.to_string())??;
        assert!(
            logs_text.lines().any(|line| {
                line.contains("dial GroupA (match InUser/")
                    && line.contains("udp-a.example.test:5353")
            }),
            "Mihomo 日志未记录 GroupA IN-USER UDP 原始域名目标：{logs_text}"
        );
        assert!(
            logs_text.lines().any(|line| {
                line.contains("dial NodeB (match InUser/")
                    && line.contains("udp-b.example.test:5354")
            }),
            "Mihomo 日志未记录 NodeB IN-USER UDP 原始域名目标：{logs_text}"
        );

        // 未知目标被 SsOutbound 直接拒绝，不回退 GLOBAL。
        let unknown_err = ss_outbound
            .connect_tcp(
                "GhostTarget",
                OutboundTarget::domain("ghost.example.test", 443).unwrap(),
            )
            .await
            .err()
            .unwrap();
        assert!(
            matches!(unknown_err, OutboundError::UnknownProxyTarget(ref t) if t == "GhostTarget")
        );

        // 未在 Mihomo users 映射中的随机 user_psk 被 Mihomo 拒绝连接。
        let rogue_outbound = SsOutbound::new(SsProxyConfig::with_user_psks(
            listener_endpoint(&snapshot),
            server_psk.clone(),
            [("Rogue".to_owned(), STANDARD.encode([0x5a_u8; 16]))],
        ))
        .map_err(|e| e.to_string())?;
        if let Ok(mut rogue_stream) = rogue_outbound
            .connect_tcp(
                "Rogue",
                OutboundTarget::domain("rogue.example.test", 443).unwrap(),
            )
            .await
        {
            let _ = rogue_stream.write_all(b"rogue").await;
            let _ = rogue_stream.shutdown().await;
            let mut buf = Vec::new();
            let read_res =
                tokio::time::timeout(Duration::from_secs(3), rogue_stream.read_to_end(&mut buf))
                    .await;
            assert!(
                matches!(read_res, Ok(Ok(0)) | Ok(Err(_))),
                "未映射 user_psk 不应成功转发数据：{read_res:?}"
            );
        }

        // 验证两台 mock SS2022 分别精准收到对应 TCP 原始域名与 UDP 端口流量且互不串台。
        assert_eq!(
            ss_a.tcp_targets(),
            vec![ObservedSsTarget {
                host: "tcp-a.example.test".to_owned(),
                port: 443,
            }]
        );
        assert!(ss_a.udp_targets().iter().any(|t| t.port == 5353));
        assert!(ss_a.udp_targets().iter().all(|t| t.port != 5354));
        assert_eq!(
            ss_b.tcp_targets(),
            vec![ObservedSsTarget {
                host: "tcp-b.example.test".to_owned(),
                port: 8443,
            }]
        );
        assert!(ss_b.udp_targets().iter().any(|t| t.port == 5354));
        assert!(ss_b.udp_targets().iter().all(|t| t.port != 5353));

        // 配置热更新：删除 GroupB、新增 GroupC -> NodeB，验证已有目标凭据复用且 GroupC 即时生效。
        let updated_yaml = format!(
            "\
proxies:
  - name: NodeA
    type: ss
    server: 127.0.0.1
    port: {}
    cipher: 2022-blake3-aes-128-gcm
    password: {}
    udp: true
  - name: NodeB
    type: ss
    server: 127.0.0.1
    port: {}
    cipher: 2022-blake3-aes-128-gcm
    password: {}
    udp: true
proxy-groups:
  - name: GroupA
    type: select
    proxies:
      - NodeA
  - name: GroupC
    type: select
    proxies:
      - NodeB
rules:
  - DOMAIN,a.example.test,GroupA
  - DOMAIN,b.example.test,NodeB
  - MATCH,GroupC
",
            ss_a.endpoint.port(),
            ss_a.password,
            ss_b.endpoint.port(),
            ss_b.password
        );
        fs::write(&source_path, updated_yaml).unwrap();
        on_config_changed_with_config(root.clone(), cfg)
            .await
            .map_err(|e| e.to_string())?;

        let updated = get_controller_snapshot()
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "热更新后未发布就绪快照".to_string())?;
        let updated_user_psks = listener_user_psks(&updated);
        all_psks.extend(updated_user_psks.values().cloned());

        assert_eq!(
            updated_user_psks.get("GLOBAL"),
            initial_user_psks.get("GLOBAL")
        );
        assert_eq!(
            updated_user_psks.get("GroupA"),
            initial_user_psks.get("GroupA")
        );
        assert_eq!(
            updated_user_psks.get("NodeB"),
            initial_user_psks.get("NodeB")
        );
        assert!(!updated_user_psks.contains_key("GroupB"));
        assert!(updated_user_psks.contains_key("GroupC"));

        let reloaded_outbound = SsOutbound::new(SsProxyConfig::with_user_psks(
            listener_endpoint(&updated),
            server_psk,
            updated_user_psks,
        ))
        .map_err(|e| e.to_string())?;
        let mut tcp_c = reloaded_outbound
            .connect_tcp(
                "GroupC",
                OutboundTarget::domain("tcp-c.example.test", 9443).unwrap(),
            )
            .await
            .map_err(|e| e.to_string())?;
        tcp_c
            .write_all(b"hello-c")
            .await
            .map_err(|e| e.to_string())?;
        tcp_c.shutdown().await.map_err(|e| e.to_string())?;
        let mut resp_c = Vec::new();
        tcp_c
            .read_to_end(&mut resp_c)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(resp_c, b"tcp-B:tcp-c.example.test:9443:hello-c");
        tcp_c.close().await.map_err(|e| e.to_string())?;

        assert!(ss_b.tcp_targets().contains(&ObservedSsTarget {
            host: "tcp-c.example.test".to_owned(),
            port: 9443,
        }));

        Ok::<_, String>(())
    });

    let cleanup = vague::runtime::block(stop_core_supervised());
    vague::runtime::block(async {
        ss_a.stop().await;
        ss_b.stop().await;
    });
    assert!(cleanup.is_ok(), "多用户集成测试清理失败：{cleanup:?}");
    outcome.expect("真实 Mihomo 多用户 SS2022 集成测试失败");

    // 校验测试工作目录下所有磁盘文件均不含 server_psk 或任何 user_psk 明文。
    let mut disk_files = Vec::new();
    collect_all_files(&root, &mut disk_files);
    assert!(disk_files.iter().any(|p| p.ends_with("rule.yaml")));
    for file in disk_files {
        let content = fs::read(&file).unwrap();
        let text = String::from_utf8_lossy(&content);
        for psk in &all_psks {
            assert!(
                !text.contains(psk.as_str()),
                "磁盘文件 {} 意外包含明文 PSK",
                file.display()
            );
        }
    }
}
