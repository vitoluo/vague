use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::config::app_config as config;
use crate::consts::{CLASH_DATA_DIR, CLASH_DIR, CONFIGS_DIR, FIXED_YAML_PATH, RULE_YAML_PATH};

use super::super::super::api::ControllerClient;
use super::super::super::config_merge;
use super::super::bootstrap::RuleYamlCommit;
use super::super::discovery::find_core;
use super::super::lifecycle::restart_core;
use super::super::snapshot::SUPERVISOR_STATE;
use super::super::update::sync_probe_group_selection;
use super::test_support::{ASSETS_DIR, SNAPSHOT_TEST_LOCK, test_candidate, tmp_root};

#[test]
fn missing_core_returns_none() {
    let root = tmp_root("findcore");
    fs::create_dir_all(root.join(CLASH_DIR)).unwrap();
    assert!(find_core(&root).unwrap().is_none());
}

#[test]
fn no_enabled_config_does_not_start_core() {
    let _lock = SNAPSHOT_TEST_LOCK.lock().unwrap();
    let root = tmp_root("nostart");
    fs::create_dir_all(root.join(ASSETS_DIR)).unwrap();
    fs::create_dir_all(root.join(CLASH_DATA_DIR)).unwrap();
    fs::write(root.join(FIXED_YAML_PATH), "external-ui: ui\n").unwrap();
    config::init(&root).unwrap();
    assert!(!config::get().configs.iter().any(|entry| entry.enabled));
    assert!(restart_core(&root).is_ok());
    assert!(SUPERVISOR_STATE.lock().unwrap().session.is_none());
}

#[test]
fn rule_yaml_commit_rolls_back_on_drop_and_persists_when_committed() {
    let (root, candidate) = test_candidate("rule_commit_guard");
    let rule_path = root.join(RULE_YAML_PATH);

    // 原本不存在 rule.yaml：未提交时 Drop 必须回滚删除新建文件。
    assert!(!rule_path.exists());
    {
        let _guard = RuleYamlCommit::write(&candidate).unwrap();
        assert!(rule_path.is_file());
    }
    assert!(!rule_path.exists(), "未提交时应删除新创建的 rule.yaml");

    // 原本存在旧 rule.yaml：未提交时 Drop 必须恢复原内容。
    let old_content = "rules:\n  - DOMAIN,old.example,DIRECT\n";
    fs::create_dir_all(rule_path.parent().unwrap()).unwrap();
    fs::write(&rule_path, old_content).unwrap();
    {
        let _guard = RuleYamlCommit::write(&candidate).unwrap();
        assert_eq!(fs::read_to_string(&rule_path).unwrap(), candidate.rule_yaml());
    }
    assert_eq!(fs::read_to_string(&rule_path).unwrap(), old_content, "未提交时应恢复旧 rule.yaml");

    // 显式 commit 后保留新内容。
    {
        let mut guard = RuleYamlCommit::write(&candidate).unwrap();
        guard.commit();
    }
    assert_eq!(fs::read_to_string(&rule_path).unwrap(), candidate.rule_yaml());
    let _ = fs::remove_dir_all(&root);
}

fn prepare_probe_sync_fixture() -> (std::path::PathBuf, config::AppConfig) {
    let root = tmp_root("sync_probe_select");
    fs::create_dir_all(root.join(ASSETS_DIR)).unwrap();
    fs::create_dir_all(root.join(CLASH_DATA_DIR)).unwrap();
    fs::create_dir_all(root.join(CONFIGS_DIR)).unwrap();
    fs::write(root.join(FIXED_YAML_PATH), "external-ui: ui\n").unwrap();
    fs::write(
        root.join(CONFIGS_DIR).join("sub.yaml"),
        "proxies:\n  - name: NodeA\n    type: direct\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    let mut cfg = config::AppConfig::default();
    cfg.configs.push(config::ConfigEntry {
        enabled: true,
        sort: 0,
        path: format!("{CONFIGS_DIR}/sub.yaml"),
        ..config::ConfigEntry::default()
    });
    crate::config::probe::init_test_state(&root);
    crate::config::probe::try_update(|p| {
        p.enabled = true;
        p.probe_proxy = Some("NodeA".to_owned());
    })
    .unwrap();
    (root, cfg)
}

async fn spawn_mock_probe_api(
) -> (
    std::net::SocketAddr,
    Arc<std::sync::Mutex<Vec<String>>>,
    Arc<AtomicU8>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp_listener.local_addr().unwrap();
    let seen_requests = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&seen_requests);
    let mode = Arc::new(AtomicU8::new(0));
    let mode_bg = Arc::clone(&mode);
    let server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = tcp_listener.accept().await {
            let seen = Arc::clone(&seen_bg);
            let cur_mode = mode_bg.load(Ordering::Acquire);
            tokio::spawn(async move {
                let mut buf = [0_u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                seen.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).into_owned());
                match cur_mode {
                    0 => { let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await; }
                    1 => { let _ = sock.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n").await; }
                    _ => tokio::time::sleep(Duration::from_millis(500)).await,
                }
            });
        }
    });
    (addr, seen_requests, mode, server)
}

async fn assert_probe_fallback_selects_first(
    client: &ControllerClient,
    candidate: &config_merge::RuntimeCandidate,
    seen: &Arc<std::sync::Mutex<Vec<String>>>,
) {
    crate::config::probe::try_update(|p| p.probe_proxy = Some("MissingNode".to_owned())).unwrap();
    let before = seen.lock().unwrap().len();
    sync_probe_group_selection(client, candidate, Duration::from_secs(2)).await;
    assert_eq!(seen.lock().unwrap().len(), before + 1);
    assert!(seen.lock().unwrap()[before].contains("PUT /proxies/ProbeProxy"));
    assert!(seen.lock().unwrap()[before].contains("\"name\":\"NodeA\""));

    crate::config::probe::try_update(|p| {
        p.enabled = false;
        p.probe_proxy = None;
    })
    .unwrap();
    let before_none = seen.lock().unwrap().len();
    sync_probe_group_selection(client, candidate, Duration::from_secs(2)).await;
    assert_eq!(seen.lock().unwrap().len(), before_none + 1);
    assert!(seen.lock().unwrap()[before_none].contains("\"name\":\"NodeA\""));
}

#[test]
fn sync_probe_group_selection_selects_member_skips_missing_and_tolerates_slow_or_error_api() {
    let _lock = SNAPSHOT_TEST_LOCK.lock().unwrap();
    let (root, cfg) = prepare_probe_sync_fixture();
    let listener = config_merge::ControlledListener::new(
        "vague-managed".into(),
        std::net::SocketAddr::from(([127, 0, 0, 1], 18930)),
        config_merge::SensitiveString::new(STANDARD.encode([3_u8; 16])).unwrap(),
    )
    .unwrap();

    crate::runtime::block(async {
        let (addr, seen, mode, server) = spawn_mock_probe_api().await;
        let controller_ep = config_merge::ControllerEndpoint::new(
            addr,
            config_merge::SensitiveString::new("test-secret".to_owned()).unwrap(),
        )
        .unwrap();
        let candidate = config_merge::merge_config(&root, &cfg, listener, controller_ep.clone()).unwrap();
        let client = ControllerClient::new(controller_ep.address(), controller_ep.secret().clone());

        sync_probe_group_selection(&client, &candidate, Duration::from_secs(2)).await;
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert!(seen.lock().unwrap()[0].contains("PUT /proxies/ProbeProxy"));
        assert!(seen.lock().unwrap()[0].contains("\"name\":\"NodeA\""));

        mode.store(1, Ordering::Release);
        sync_probe_group_selection(&client, &candidate, Duration::from_secs(2)).await;
        mode.store(2, Ordering::Release);
        sync_probe_group_selection(&client, &candidate, Duration::from_millis(80)).await;

        mode.store(0, Ordering::Release);
        assert_probe_fallback_selects_first(&client, &candidate, &seen).await;
        server.abort();
    });
    let _ = fs::remove_dir_all(&root);
}
