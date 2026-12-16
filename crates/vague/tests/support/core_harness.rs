// 主程序和集成测试库共享源码，主程序的该 feature 构建不使用这些测试入口。
#![allow(dead_code)]

use super::*;
use std::time::Duration;

#[path = "forwarding.rs"]
pub(crate) mod forwarding;

pub const CLASH_DIR: &str = crate::consts::CLASH_DIR;
pub const CONFIGS_DIR: &str = crate::consts::CONFIGS_DIR;
pub const FIXED_YAML_PATH: &str = crate::consts::FIXED_YAML_PATH;
pub const RUNTIME_DIR: &str = crate::consts::RUNTIME_DIR;

pub struct TestCandidate(Arc<config_merge::RuntimeCandidate>);

impl TestCandidate {
    pub fn listener_endpoint(&self) -> std::net::SocketAddr {
        self.0.listener().endpoint()
    }

    pub fn controller_endpoint(&self) -> std::net::SocketAddr {
        self.0.controller().address()
    }
}

pub fn mihomo_binary_path() -> Result<PathBuf, &'static str> {
    let path = match std::env::var_os("VAGUE_MIHOMO_FIXTURE_PATH") {
        Some(path) => PathBuf::from(path),
        None => {
            let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            path.pop();
            path.pop();
            path.push(CLASH_DIR);
            #[cfg(windows)]
            path.push("clash.exe");
            #[cfg(not(windows))]
            path.push("clash");
            path
        }
    };
    if !path.is_absolute() {
        return Err("Mihomo fixture 路径必须是绝对路径");
    }
    if !path.is_file() {
        return Err("Mihomo fixture 文件不存在");
    }
    Ok(path)
}

pub fn prepare_candidate(root: &Path, cfg: &config::AppConfig) -> Result<TestCandidate, CoreError> {
    let ports = allocate_core_ports()?;
    prepare_runtime_candidate(root, cfg, ports).map(|candidate| TestCandidate(Arc::new(candidate)))
}

pub async fn run_candidate(
    core: PathBuf,
    candidate: &TestCandidate,
    deadline: tokio::time::Instant,
    process_ready: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<(), CoreError> {
    let stop_epoch = STOP_EPOCH.load(Ordering::SeqCst);
    let (_sequence, _operation) = acquire_lifecycle_operation(stop_epoch).await?;
    reap_abandoned_start_operation().await?;
    let id = OPERATION_ID.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
    let operation = StartOperation::new(id, stop_epoch);
    *START_OPERATION.lock().map_err(|_| CoreError::Lock)? = Some(operation.clone());
    let mut operation_guard = StartOperationGuard::new(operation.clone());
    let watcher = process_ready.map(|ready_tx| {
        let watched = operation.clone();
        crate::runtime::spawn_task(async move {
            loop {
                if watched
                    .process_owner
                    .lock()
                    .ok()
                    .is_some_and(|owner| owner.is_some())
                {
                    let _ = ready_tx.send(());
                    break;
                }
                if *watched.done.borrow() {
                    break;
                }
                watched.process_owner_ready.notified().await;
            }
        })
    });
    let result = async {
        if let Some(process) = operation.previous_process.as_ref() {
            revoke_process_owner(process);
        }
        publish_runtime_snapshot(None)?;
        crate::clash::stream::reset()
            .await
            .map_err(|error| CoreError::Stream(error.to_string()))?;
        stop_managed_session().await?;
        ensure_not_cancelled(&operation)?;
        run_candidate_with_executable(core, Arc::clone(&candidate.0), &operation, deadline).await
    }
    .await;
    if result.is_err() {
        let _ = publish_runtime_snapshot(None);
        crate::event::publish_core_state(false, generation(), 0);
    }
    clear_start_operation(&operation);
    operation.done.send_replace(true);
    operation.process_owner_ready.notify_waiters();
    operation_guard.finish();
    if let Some(watcher) = watcher {
        let _ = watcher.await;
    }
    result
}

pub async fn merge_and_apply_update(
    lease: &ControllerSnapshot,
    root: &Path,
    cfg: &config::AppConfig,
) -> Result<(), CoreError> {
    let updated = Arc::new(config_merge::merge_config(
        root,
        cfg,
        lease.candidate().listener().as_ref().clone(),
        lease.candidate().controller().as_ref().clone(),
    )?);
    let _operation = lock_operation().await;
    apply_candidate_update_locked(lease, updated).await
}

pub async fn on_config_changed_with_config(
    root: PathBuf,
    cfg: config::AppConfig,
) -> Result<(), CoreError> {
    let epoch = STOP_EPOCH.load(Ordering::SeqCst);
    on_config_changed_supervised(root, epoch, || cfg).await
}

pub async fn restart_core_with_config(
    root: PathBuf,
    cfg: config::AppConfig,
) -> Result<(), CoreError> {
    let stop_epoch = STOP_EPOCH.load(Ordering::SeqCst);
    let (_sequence, _operation) = acquire_lifecycle_operation(stop_epoch).await?;
    start_core_with_config_locked(root, cfg, stop_epoch).await
}

pub async fn stop_core_supervised() -> Result<(), CoreError> {
    super::stop_core_supervised().await
}

pub fn same_identity_and_receipts(a: &ControllerSnapshot, b: &ControllerSnapshot) -> bool {
    Arc::ptr_eq(a.core_identity(), b.core_identity())
        && a.0
            .receipt
            .as_ref()
            .zip(b.0.receipt.as_ref())
            .is_some_and(|(left, right)| Arc::ptr_eq(left, right))
        && a.0
            .controller_receipt
            .as_ref()
            .zip(b.0.controller_receipt.as_ref())
            .is_some_and(|(left, right)| Arc::ptr_eq(left, right))
}

pub fn same_snapshot(a: &ControllerSnapshot, b: &ControllerSnapshot) -> bool {
    Arc::ptr_eq(&a.0, &b.0)
}

pub fn is_current(snapshot: &ControllerSnapshot) -> bool {
    snapshot.is_current()
}

pub fn listener_endpoint(snapshot: &ControllerSnapshot) -> std::net::SocketAddr {
    snapshot.listener_endpoint()
}

pub fn controller_endpoint(snapshot: &ControllerSnapshot) -> std::net::SocketAddr {
    snapshot.0.controller.endpoint()
}

pub fn listener_password(snapshot: &ControllerSnapshot) -> &str {
    snapshot.listener_password()
}

pub fn listener_user_psks(
    snapshot: &ControllerSnapshot,
) -> std::collections::BTreeMap<String, String> {
    snapshot.listener_user_psks()
}

pub fn controller_secret(snapshot: &ControllerSnapshot) -> &str {
    snapshot.controller_secret_for_ui()
}

pub fn credential_version(snapshot: &ControllerSnapshot) -> u64 {
    snapshot.credential_version()
}

pub fn expected_log_level(snapshot: &ControllerSnapshot) -> &str {
    snapshot.candidate().expected_log_level()
}

pub fn expected_ipv6(snapshot: &ControllerSnapshot) -> bool {
    snapshot.candidate().expected_ipv6()
}

pub fn config_yaml(snapshot: &ControllerSnapshot) -> &str {
    snapshot.config_yaml()
}

pub async fn fetch_rules() -> Result<Vec<(String, String, String)>, CoreError> {
    #[derive(serde::Deserialize)]
    struct RuleEntry {
        #[serde(rename = "type")]
        type_: String,
        payload: String,
        proxy: String,
    }
    #[derive(serde::Deserialize)]
    struct RulesResponse {
        rules: Vec<RuleEntry>,
    }

    let snapshot = super::get_controller_snapshot()?.ok_or(CoreError::StaleSnapshot)?;
    let client = snapshot.controller_client();
    let response: RulesResponse = crate::network::http::get_json(
        &format!("http://{}/rules", client.endpoint()),
        Some(client.authorization()),
        None,
        Duration::from_secs(5),
    )
    .await
    .map_err(|error| CoreError::Controller(error.to_string()))?;
    Ok(response
        .rules
        .into_iter()
        .map(|entry| (entry.type_, entry.payload, entry.proxy))
        .collect())
}
