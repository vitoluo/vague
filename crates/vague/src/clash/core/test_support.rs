use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::super::super::api::ControllerClient;
use super::super::super::config_merge;
use super::super::discovery::{allocate_core_ports, prepare_runtime_candidate};
use super::super::guards::ProcessOwner;
use super::super::snapshot::publish_runtime_snapshot;
use super::super::types::{
    ControllerSnapshot, CoreAvailability, CoreError, CoreIdentity, RuntimeSnapshot,
    SupervisorStatus,
};

pub(super) use super::super::super::config_merge::test_support::ASSETS_DIR;
pub(crate) static SNAPSHOT_TEST_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn publish_test_snapshot(snapshot: &ControllerSnapshot) -> Result<(), CoreError> {
    publish_runtime_snapshot(Some(snapshot.0.clone()))
}

fn build_test_listener_and_endpoint(
    port: u16,
    listener_password: &str,
    controller_secret: &str,
) -> (
    Arc<config_merge::ControlledListener>,
    Arc<config_merge::ControllerEndpoint>,
) {
    let password = config_merge::SensitiveString::new(listener_password.to_owned()).unwrap();
    let mut user_seed = [8_u8; 16];
    let mut user_psk = STANDARD.encode(user_seed);
    if user_psk == controller_secret {
        user_seed[0] ^= 0xff;
        user_psk = STANDARD.encode(user_seed);
    }
    let global_user = config_merge::ControlledUser::new(
        "GLOBAL".into(),
        "u0".into(),
        config_merge::SensitiveString::new(user_psk).unwrap(),
    )
    .unwrap();
    let listener = Arc::new(
        config_merge::ControlledListener::with_users(
            "test-listener".into(),
            std::net::SocketAddr::from(([127, 0, 0, 1], port.saturating_add(1))),
            password,
            vec![global_user],
        )
        .unwrap(),
    );
    let endpoint = Arc::new(
        config_merge::ControllerEndpoint::new(
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            config_merge::SensitiveString::new(controller_secret.into()).unwrap(),
        )
        .unwrap(),
    );
    (listener, endpoint)
}

impl ControllerSnapshot {
    pub(crate) fn test_lock() -> std::sync::MutexGuard<'static, ()> {
        SNAPSHOT_TEST_LOCK.lock().unwrap()
    }

    pub(crate) fn test_fixture(port: u16, secret: &str) -> Self {
        Self::test_fixture_with_credentials(port, &STANDARD.encode([7_u8; 16]), secret, 1, 1)
    }

    pub(crate) fn test_fixture_with_credentials(
        port: u16,
        listener_password: &str,
        controller_secret: &str,
        core_generation: u64,
        config_version: u64,
    ) -> Self {
        let (listener, controller_endpoint) =
            build_test_listener_and_endpoint(port, listener_password, controller_secret);
        let controller = Arc::new(ControllerClient::new(
            controller_endpoint.address(),
            controller_endpoint.secret().clone(),
        ));
        let identity = Arc::new(CoreIdentity {
            core_generation,
            pid: 1,
            alive: Arc::new(AtomicBool::new(true)),
        });
        Self(Arc::new(RuntimeSnapshot {
            identity,
            core_executable: Arc::from(std::env::current_exe().expect("测试进程可执行文件路径可用")),
            core_generation,
            config_version,
            availability: CoreAvailability::Ready,
            listener: listener.clone(),
            controller,
            candidate: Arc::new(config_merge::RuntimeCandidate::test_fixture(
                listener.clone(),
                controller_endpoint.clone(),
            )),
        }))
    }
}

pub(super) fn tmp_root(name: &str) -> PathBuf {
    super::super::super::config_merge::test_support::tmp_root("vague_core_test", name)
}

pub(super) fn test_candidate(name: &str) -> (PathBuf, Arc<config_merge::RuntimeCandidate>) {
    let root = tmp_root(name);
    fs::create_dir_all(root.join(ASSETS_DIR)).unwrap();
    fs::create_dir_all(root.join(crate::consts::CLASH_DATA_DIR)).unwrap();
    fs::write(
        root.join(crate::consts::FIXED_YAML_PATH),
        "mode: rule\nlog-level: warning\nipv6: true\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    let candidate = prepare_runtime_candidate(
        &root,
        &crate::config::app_config::AppConfig::default(),
        allocate_core_ports().unwrap().ports,
    )
    .unwrap();
    (root, Arc::new(candidate))
}

pub(super) fn test_process_owner(
    initial_status: SupervisorStatus,
) -> (
    ProcessOwner,
    tokio::sync::watch::Sender<SupervisorStatus>,
    tokio::sync::watch::Sender<bool>,
) {
    let identity = Arc::new(CoreIdentity {
        core_generation: 1,
        pid: 1,
        alive: Arc::new(AtomicBool::new(true)),
    });
    let (cancel, _) = tokio::sync::watch::channel(false);
    let (finished_tx, finished) = tokio::sync::watch::channel(false);
    let (status_tx, status) = tokio::sync::watch::channel(initial_status);
    (
        ProcessOwner {
            identity,
            cancel,
            finished,
            status,
            join: tokio::sync::Mutex::new(None),
        },
        status_tx,
        finished_tx,
    )
}
