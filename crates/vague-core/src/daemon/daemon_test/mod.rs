use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
#[cfg(windows)]
use tokio::time::timeout;
#[cfg(windows)]
use vague_ipc::WindowsUserSid;
use vague_ipc::endpoint::{Endpoint, LocalSocketStream, connect_endpoint};
use vague_ipc::server::{Listener, SessionConfig, serve_session};
use vague_ipc::{
    DataPlaneSnapshot, DataPlaneState, EndpointBasename, IpcError, NetworkModuleArgs,
    SessionToken, SsProxySnapshot,
};
use vague_rule::proxy_config::ProxyConfig;

use super::CoreSessionController;
use super::types::{
    CoreUnavailableAcks, DataPlaneControl, DataPlaneInputs, EntryReadiness, ModuleFailure,
    ModuleRunner, ProxyApplyStatus,
};

mod pipeline_test;
mod session_test;

pub(super) mod harness {
    use super::*;
    use std::future::Future;

    pub const TEST_CANDIDATE_AUTH_TIMEOUT: Duration = vague_ipc::server::DEFAULT_CANDIDATE_AUTH_TIMEOUT;
    pub const TEST_FIRST_SESSION_TIMEOUT: Duration = vague_ipc::server::DEFAULT_FIRST_SESSION_TIMEOUT;
    pub type TestModuleRunner = ModuleRunner;

    pub fn module_runner<F, Fut>(run: F) -> TestModuleRunner
    where
        F: FnOnce(watch::Receiver<bool>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), ModuleFailure>> + Send + 'static,
    {
        Box::new(move |_, shutdown, _, _| Box::pin(run(shutdown)))
    }

    pub async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
        super::super::runner::wait_for_shutdown(shutdown).await;
    }
}

#[cfg(unix)]
pub(super) fn bind(args: &NetworkModuleArgs) -> Result<Listener, IpcError> {
    vague_ipc::server::bind_for_test(args)
}

#[cfg(windows)]
pub(super) fn bind(args: &NetworkModuleArgs) -> Result<Listener, IpcError> {
    vague_ipc::server::bind(args)
}

pub(super) async fn raw_connect(args: &NetworkModuleArgs) -> Result<LocalSocketStream, IpcError> {
    let endpoint = Endpoint::from_bootstrap(args)?;
    connect_endpoint(&endpoint).await
}

pub(super) fn duplicate_args(args: &NetworkModuleArgs, token: SessionToken) -> NetworkModuleArgs {
    #[cfg(unix)]
    let (runtime_dir, ui_user_sid) = (args.runtime_dir().map(ToOwned::to_owned), None);
    #[cfg(windows)]
    let (runtime_dir, ui_user_sid) = (
        None,
        Some(WindowsUserSid::new(args.ui_user_sid().unwrap().as_str().to_owned()).unwrap()),
    );

    let duplicate = NetworkModuleArgs::new(
        runtime_dir,
        EndpointBasename::new(args.basename().as_str().to_owned()).unwrap(),
        token,
        ui_user_sid,
    )
    .unwrap();
    match args.data_dir() {
        Some(data_dir) => duplicate.with_data_dir(data_dir.to_path_buf()).unwrap(),
        None => duplicate,
    }
}

pub(super) fn serve_bound(
    listener: Listener,
    args: NetworkModuleArgs,
    candidate_auth_timeout: Duration,
    exit_timeout: Duration,
    module_runner: Option<ModuleRunner>,
    proxy_apply_required: bool,
) -> impl std::future::Future<Output = Result<(), IpcError>> + Send + 'static {
    let controller = Box::new(CoreSessionController::new(
        &args,
        module_runner,
        proxy_apply_required,
    ));
    let config = SessionConfig {
        candidate_auth_timeout,
        first_session_timeout: vague_ipc::server::DEFAULT_FIRST_SESSION_TIMEOUT,
        exit_timeout,
    };
    let token = args.token().clone();
    serve_session(listener, token, config, controller)
}

pub(super) fn start_server(
    args: &NetworkModuleArgs,
) -> tokio::task::JoinHandle<Result<(), IpcError>> {
    start_server_with_auth_timeout(args, harness::TEST_CANDIDATE_AUTH_TIMEOUT)
}

pub(super) fn start_server_with_auth_timeout(
    args: &NetworkModuleArgs,
    candidate_auth_timeout: Duration,
) -> tokio::task::JoinHandle<Result<(), IpcError>> {
    let listener = bind(args).unwrap();
    let server_args = duplicate_args(args, args.token().clone());
    tokio::spawn(serve_bound(
        listener,
        server_args,
        candidate_auth_timeout,
        vague_ipc::server::DEFAULT_EXIT_TIMEOUT,
        None,
        false,
    ))
}

pub(super) fn start_module_server(
    args: &NetworkModuleArgs,
    exit_timeout: Duration,
    module: harness::TestModuleRunner,
) -> tokio::task::JoinHandle<Result<(), IpcError>> {
    let listener = bind(args).unwrap();
    let server_args = duplicate_args(args, args.token().clone());
    tokio::spawn(serve_bound(
        listener,
        server_args,
        harness::TEST_CANDIDATE_AUTH_TIMEOUT,
        exit_timeout,
        Some(module),
        false,
    ))
}

pub(super) async fn assert_endpoint_released(args: &NetworkModuleArgs) {
    #[cfg(unix)]
    assert!(
        !args
            .runtime_dir()
            .unwrap()
            .join(args.basename().as_str())
            .exists()
    );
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

pub(super) fn length_prefixed(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

pub(super) fn valid_snapshot() -> DataPlaneSnapshot {
    DataPlaneSnapshot {
        system_proxy_enabled: true,
        tun_enabled: true,
        ss_proxy: SsProxySnapshot {
            endpoint: "127.0.0.1:8388".parse().unwrap(),
            password: "ss-password-marker".to_owned(),
            user_psks: std::collections::BTreeMap::from([(
                "GLOBAL".to_owned(),
                "user-psk-marker".to_owned(),
            )]),
        },
        clash_executable: if cfg!(windows) {
            "C:\\app\\mihomo.exe".to_owned()
        } else {
            "/opt/vague/mihomo".to_owned()
        },
        probe_group_name: None,
    }
}

pub(super) fn data_plane_control() -> DataPlaneControl {
    let (input_sender, inputs) = watch::channel(DataPlaneInputs {
        snapshot: None,
        revision: 0,
        snapshot_revision: 0,
        core_unavailable_revision: 0,
        core_available: true,
        readiness: EntryReadiness::default(),
    });
    let (states, _) = watch::channel(DataPlaneState::Stopped);
    let (unavailable_acks, _) = watch::channel(CoreUnavailableAcks::default());
    let (proxy_apply, _) = watch::channel(ProxyApplyStatus::default());
    let (pipeline, _) = watch::channel(None);
    let (proxy_reload_tx, proxy_reload_rx) = mpsc::channel(8);
    let (tun_reload_tx, tun_reload_rx) = mpsc::channel(8);
    DataPlaneControl {
        inputs,
        input_sender,
        states,
        unavailable_acks,
        proxy_apply,
        pipeline,
        pipeline_sync: Arc::new(std::sync::Mutex::new(())),
        proxy_config: Arc::new(std::sync::Mutex::new(Arc::new(ProxyConfig::default()))),
        control_op_lock: Arc::new(tokio::sync::Mutex::new(())),
        proxy_reload_tx,
        proxy_reload_rx: Arc::new(std::sync::Mutex::new(Some(proxy_reload_rx))),
        tun_reload_tx,
        tun_reload_rx: Arc::new(std::sync::Mutex::new(Some(tun_reload_rx))),
        proxy_stop_handle: Arc::new(std::sync::Mutex::new(None)),
        proxy_apply_required: false,
        session_token: SessionToken::generate().unwrap(),
    }
}

pub(super) fn pair_test_inputs(snapshot: DataPlaneSnapshot) -> DataPlaneControl {
    let mut control = data_plane_control();
    let (input_sender, inputs) = watch::channel(DataPlaneInputs {
        snapshot: Some(Arc::new(snapshot)),
        revision: 1,
        snapshot_revision: 1,
        core_unavailable_revision: 0,
        core_available: true,
        readiness: EntryReadiness::default(),
    });
    let (states, _) = watch::channel(DataPlaneState::Starting);
    control.inputs = inputs;
    control.input_sender = input_sender;
    control.states = states;
    control
}
