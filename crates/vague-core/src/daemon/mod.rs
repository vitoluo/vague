mod control;
mod dispatch;
mod proxy;
mod reload_coord;
mod runner;
mod tun;
mod types;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use tokio::sync::{broadcast, mpsc, watch};
use vague_ipc::server::{
    Listener, ServerFrameReader, ServerOutbound, SessionConfig, SessionController, SessionStop,
    serve_session,
};
use vague_ipc::{DataPlaneState, ErrorCode, IpcError, NetworkModuleArgs};
use vague_rule::proxy_config::ProxyConfig;

use dispatch::{module_task_failure, record_module_failure, run_server_control};
use runner::data_plane_runner;
use types::{
    CoreUnavailableAcks, DataPlaneControl, DataPlaneInputs, EntryReadiness, ModuleFailure,
    ModuleRunner, ModuleTask, ProxyApplyStatus,
};

const LOG_BROADCAST_CAPACITY: usize = 1024;

#[derive(Clone)]
pub(super) struct ServerLogLine {
    pub(super) time: String,
    pub(super) level: String,
    pub(super) message: String,
}

static LOG_BROADCAST: OnceLock<broadcast::Sender<ServerLogLine>> = OnceLock::new();

fn ensure_log_broadcast() -> &'static broadcast::Sender<ServerLogLine> {
    LOG_BROADCAST.get_or_init(|| {
        let (tx, _) = broadcast::channel(LOG_BROADCAST_CAPACITY);
        let hook_tx = tx.clone();
        vague_common::log::set_hook(Some(Arc::new(move |time, level, message| {
            let _ = hook_tx.send(ServerLogLine {
                time: time.to_owned(),
                level: level.to_owned(),
                message: message.to_owned(),
            });
        })));
        tx
    })
}

pub(super) struct CoreSessionController {
    data_plane: DataPlaneControl,
    state_receiver: watch::Receiver<DataPlaneState>,
    module: Option<ModuleTask>,
    log_rx: Option<broadcast::Receiver<ServerLogLine>>,
}

impl CoreSessionController {
    fn new(
        args: &NetworkModuleArgs,
        module_runner: Option<ModuleRunner>,
        proxy_apply_required: bool,
    ) -> Self {
        let (data_plane, state_receiver, module) =
            create_data_plane_and_module(args, module_runner, proxy_apply_required);
        let log_rx = ensure_log_broadcast().subscribe();
        Self {
            data_plane,
            state_receiver,
            module,
            log_rx: Some(log_rx),
        }
    }
}

impl SessionController for CoreSessionController {
    fn run<'a>(
        &'a mut self,
        listener: &'a Listener,
        reader: &'a mut ServerFrameReader,
        outbound: Arc<ServerOutbound>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = SessionStop> + Send + 'a>> {
        Box::pin(async move {
            let log_rx = self
                .log_rx
                .take()
                .unwrap_or_else(|| ensure_log_broadcast().subscribe());
            run_server_control(
                listener,
                &self.data_plane,
                &mut self.state_receiver,
                &mut self.module,
                reader,
                &outbound,
                log_rx,
            )
            .await
        })
    }

    fn abort_now(&self) {
        self.data_plane.stop_active_proxy_now();
    }

    fn finish(
        mut self: Box<Self>,
        stop: SessionStop,
        exit_deadline: tokio::time::Instant,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), ErrorCode>> + Send>> {
        Box::pin(async move {
            let mut module_error_code = match stop {
                SessionStop::Failed(code) => Some(code),
                SessionStop::ProtocolError(_) => Some(ErrorCode::InvalidMessage),
                SessionStop::Shutdown(_) | SessionStop::Eof => None,
            };
            let exit_deadline_std = exit_deadline.into_std();
            if let Some(module) = self.module.as_ref() {
                module.exit_deadline.get_or_init(|| exit_deadline_std);
                module.shutdown.send_replace(true);
            }
            if let Some(mut module) = self.module.take() {
                let module_result = (&mut module.task).await;
                if let Err(err) = module_result_to_err(module_result) {
                    record_module_failure(err, &self.data_plane, &mut module_error_code);
                }
            }
            module_error_code.map_or(Ok(()), Err)
        })
    }
}

fn module_result_to_err(
    result: Result<Result<(), ModuleFailure>, tokio::task::JoinError>,
) -> Result<(), ModuleFailure> {
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error),
        Err(error) => Err(module_task_failure(Err(error))),
    }
}

fn create_data_plane_and_module(
    args: &NetworkModuleArgs,
    module_runner: Option<ModuleRunner>,
    proxy_apply_required: bool,
) -> (
    DataPlaneControl,
    watch::Receiver<DataPlaneState>,
    Option<ModuleTask>,
) {
    let (input_sender, inputs) = watch::channel(DataPlaneInputs {
        snapshot: None,
        revision: 0,
        snapshot_revision: 0,
        core_unavailable_revision: 0,
        core_available: true,
        readiness: EntryReadiness::default(),
    });
    let (state_sender, state_receiver) = watch::channel(DataPlaneState::Stopped);
    let (unavailable_acks, _) = watch::channel(CoreUnavailableAcks::default());
    let (proxy_apply, _) = watch::channel(ProxyApplyStatus::default());
    let (pipeline_sender, _) = watch::channel(None);
    let (proxy_reload_tx, proxy_reload_rx) = mpsc::channel(8);
    let (tun_reload_tx, tun_reload_rx) = mpsc::channel(8);
    let data_plane = DataPlaneControl {
        inputs,
        input_sender,
        states: state_sender,
        unavailable_acks,
        proxy_apply,
        pipeline: pipeline_sender,
        pipeline_sync: Arc::new(Mutex::new(())),
        proxy_config: Arc::new(Mutex::new(Arc::new(ProxyConfig::default()))),
        control_op_lock: Arc::new(tokio::sync::Mutex::new(())),
        proxy_reload_tx,
        proxy_reload_rx: Arc::new(Mutex::new(Some(proxy_reload_rx))),
        tun_reload_tx,
        tun_reload_rx: Arc::new(Mutex::new(Some(tun_reload_rx))),
        proxy_stop_handle: Arc::new(Mutex::new(None)),
        proxy_apply_required,
        session_token: args.token().clone(),
    };
    let module = module_runner.map(|run| {
        let (shutdown, receiver) = watch::channel(false);
        let data_dir = args.data_dir().map(PathBuf::from);
        let exit_deadline = Arc::new(OnceLock::new());
        ModuleTask {
            shutdown,
            exit_deadline: Arc::clone(&exit_deadline),
            task: tokio::spawn(run(data_dir, receiver, exit_deadline, data_plane.clone())),
        }
    });
    (data_plane, state_receiver, module)
}

/// 启动网络模块控制服务，直到收到 Shutdown 或当前认证会话断开。
pub(super) async fn serve(args: NetworkModuleArgs) -> Result<(), IpcError> {
    #[cfg(windows)]
    let listener = vague_ipc::server::bind(&args)?;
    #[cfg(unix)]
    let listener = vague_ipc::server::bind_unix_server(&args)?;

    let controller = Box::new(CoreSessionController::new(
        &args,
        Some(data_plane_runner()),
        true,
    ));
    let config = SessionConfig::default();
    let result = serve_session(listener, args.token().clone(), config, controller).await;
    if result == Err(IpcError::DeadlineExceeded) {
        #[expect(clippy::exit, reason = "退出期限已到，守护进程需强制终止避免悬挂")]
        std::process::exit(1);
    }
    result
}

#[cfg(test)]
#[path = "daemon_test/mod.rs"]
mod tests;
