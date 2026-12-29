use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Instant as StdInstant;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinError;
use vague_core::pipeline::CorePipeline;
use vague_core::routing::RoutingPaths;
use vague_ipc::{DataPlaneState, ErrorCode};
use vague_rule::proxy_config::{ProxyConfig, load_proxy_config};

use super::proxy;
use super::types::{
    DataPlaneControl, DataPlaneEntry, DataPlaneInputs, ModuleFailure, ModuleFuture, ModuleRunner,
    ProxyApplyError, ProxyReloadRequest,
};

pub(super) fn module_runner_with_data_plane<F, Fut>(run: F) -> ModuleRunner
where
    F: FnOnce(
            Option<PathBuf>,
            watch::Receiver<bool>,
            Arc<OnceLock<StdInstant>>,
            DataPlaneControl,
        ) -> Fut
        + Send
        + 'static,
    Fut: Future<Output = Result<(), ModuleFailure>> + Send + 'static,
{
    Box::new(move |data_dir, shutdown, exit_deadline, data_plane| {
        Box::pin(run(data_dir, shutdown, exit_deadline, data_plane))
    })
}

pub(super) fn data_plane_runner() -> ModuleRunner {
    module_runner_with_data_plane(
        move |data_dir, shutdown, exit_deadline, data_plane| async move {
            run_data_plane_pair(data_dir, shutdown, exit_deadline, data_plane).await
        },
    )
}

async fn run_data_plane_pair(
    data_dir: Option<PathBuf>,
    mut shutdown: watch::Receiver<bool>,
    exit_deadline: Arc<OnceLock<StdInstant>>,
    data_plane: DataPlaneControl,
) -> Result<(), ModuleFailure> {
    let routing_root = data_dir.clone().unwrap_or_else(std::env::temp_dir);
    let paths = RoutingPaths::from_data_dir(&routing_root);
    let initial_proxy_cfg = match load_proxy_config(&paths.proxy_config_yaml) {
        Ok(cfg) => Arc::new(cfg),
        Err(error) => {
            vague_common::log::warning(format_args!(
                "启动加载代理配置失败（{}），已回退默认值：{error}",
                paths.proxy_config_yaml.display()
            ));
            Arc::new(ProxyConfig::default())
        }
    };
    data_plane.set_proxy_config(Arc::clone(&initial_proxy_cfg));
    let pipeline = CorePipeline::new_with_proxy_config(paths, &initial_proxy_cfg);
    data_plane.register_pipeline(pipeline.clone());
    let (stop_sender, stop_receiver) = watch::channel(*shutdown.borrow());
    let tun_runner = super::tun::data_plane_runner_with_pipeline(pipeline.clone());
    let tun = tun_runner(data_dir, stop_receiver.clone(), exit_deadline, data_plane.clone());
    let proxy_future = Box::pin(run_system_proxy(data_plane.clone(), stop_receiver, pipeline.clone()));
    let outcome =
        run_data_plane_pair_tasks(data_plane, &mut shutdown, stop_sender.clone(), tun, proxy_future)
            .await;
    stop_sender.send_replace(true);
    pipeline.shutdown().await;
    outcome
}

fn handle_pair_entry_result(
    label: &str,
    eof_message: &'static str,
    result: Result<Result<(), ModuleFailure>, JoinError>,
    shutdown: &watch::Receiver<bool>,
    failure: &mut Option<ModuleFailure>,
    stop_sender: &watch::Sender<bool>,
) {
    match result {
        Ok(Ok(())) if *shutdown.borrow() || failure.is_some() => {}
        Ok(Ok(())) => {
            append_module_failure(
                failure,
                ModuleFailure::runtime(io::Error::new(io::ErrorKind::UnexpectedEof, eof_message)),
            );
            stop_sender.send_replace(true);
        }
        Ok(Err(error)) => {
            append_module_failure(failure, error);
            stop_sender.send_replace(true);
        }
        Err(error) => {
            append_module_failure(
                failure,
                ModuleFailure::runtime(io::Error::other(format!("{label}任务异常结束：{error}"))),
            );
            stop_sender.send_replace(true);
        }
    }
}

pub(super) async fn run_data_plane_pair_tasks(
    data_plane: DataPlaneControl,
    shutdown: &mut watch::Receiver<bool>,
    stop_sender: watch::Sender<bool>,
    tun: ModuleFuture,
    proxy: ModuleFuture,
) -> Result<(), ModuleFailure> {
    // 独立 Tokio task 使当前线程 runtime 在任一同步清理让出前也能调度另一个入口。
    let (mut tun, mut proxy) = (tokio::spawn(tun), tokio::spawn(proxy));
    let stop_receiver = stop_sender.subscribe();
    let (mut tun_done, mut proxy_done) = (false, false);
    let mut failure = None;

    while !(tun_done && proxy_done) {
        let stop_requested = *stop_receiver.borrow();
        tokio::select! {
            biased;
            res = &mut tun, if !tun_done => {
                tun_done = true;
                handle_pair_entry_result("TUN 数据面", "TUN 数据面在停止请求前结束", res, shutdown, &mut failure, &stop_sender);
            }
            res = &mut proxy, if !proxy_done => {
                proxy_done = true;
                handle_pair_entry_result("系统代理入口", "系统代理入口在停止请求前结束", res, shutdown, &mut failure, &stop_sender);
            }
            _ = wait_for_shutdown(shutdown), if !stop_requested => {
                stop_sender.send_replace(true);
            }
        }
    }
    if let Some(error) = failure {
        data_plane.publish_state(DataPlaneState::Failed);
        return Err(error);
    }
    data_plane.publish_state(DataPlaneState::Stopped);
    Ok(())
}

fn append_module_failure(failure: &mut Option<ModuleFailure>, next: ModuleFailure) {
    let Some(previous) = failure.take() else {
        *failure = Some(next);
        return;
    };
    let error = io::Error::other(format!("{previous}；{next}"));
    *failure = Some(match previous {
        ModuleFailure::Initialization(_) => ModuleFailure::initialization(error),
        ModuleFailure::TunDeviceNameConflict(_) => ModuleFailure::tun_device_name_conflict(error),
        ModuleFailure::Runtime(_) => ModuleFailure::runtime(error),
        ModuleFailure::Shutdown(_) => ModuleFailure::shutdown(error),
    });
}

async fn process_proxy_inputs(
    listener: &mut proxy::SystemProxyListener,
    data_plane: &DataPlaneControl,
    inputs: &DataPlaneInputs,
    snapshot_revision: &mut u64,
    core_unavailable_revision: &mut u64,
) -> Result<(), ModuleFailure> {
    let has_new_snapshot = inputs.snapshot_revision > *snapshot_revision;
    let has_new_core_event = inputs.core_unavailable_revision > *core_unavailable_revision;
    if has_new_snapshot && has_new_core_event {
        if inputs.snapshot_revision < inputs.core_unavailable_revision {
            apply_proxy_snapshot(listener, data_plane, inputs, snapshot_revision).await?;
            handle_proxy_core_unavailable(
                listener,
                data_plane,
                inputs.core_unavailable_revision,
                *snapshot_revision,
                core_unavailable_revision,
            );
        } else {
            handle_proxy_core_unavailable(
                listener,
                data_plane,
                inputs.core_unavailable_revision,
                *snapshot_revision,
                core_unavailable_revision,
            );
            apply_proxy_snapshot(listener, data_plane, inputs, snapshot_revision).await?;
        }
    } else if has_new_core_event {
        handle_proxy_core_unavailable(
            listener,
            data_plane,
            inputs.core_unavailable_revision,
            *snapshot_revision,
            core_unavailable_revision,
        );
    } else if has_new_snapshot {
        apply_proxy_snapshot(listener, data_plane, inputs, snapshot_revision).await?;
    }
    Ok(())
}

async fn run_system_proxy(
    mut data_plane: DataPlaneControl,
    mut shutdown: watch::Receiver<bool>,
    pipeline: CorePipeline,
) -> Result<(), ModuleFailure> {
    let mut listener = proxy::SystemProxyListener::with_pipeline(pipeline);
    let mut reload_rx = data_plane.take_proxy_reload_rx();
    let (mut snapshot_revision, mut core_unavailable_revision) = (0, 0);

    loop {
        if *shutdown.borrow() {
            data_plane.set_system_proxy_ready(snapshot_revision, false);
            data_plane.set_proxy_stop_handle(None);
            listener.shutdown();
            return Ok(());
        }
        let inputs = data_plane.inputs();
        process_proxy_inputs(
            &mut listener,
            &data_plane,
            &inputs,
            &mut snapshot_revision,
            &mut core_unavailable_revision,
        )
        .await?;
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => {}
            req = recv_proxy_reload(&mut reload_rx), if reload_rx.is_some() => {
                if let Some(req) = req {
                    handle_proxy_reload(&mut listener, &data_plane, snapshot_revision, req).await;
                } else {
                    reload_rx = None;
                }
            }
            changed = data_plane.snapshots_changed() => {
                changed.map_err(|_| ModuleFailure::runtime(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "等待系统代理数据面配置时控制通道已关闭",
                )))?;
            }
        }
    }
}

async fn recv_proxy_reload(
    rx: &mut Option<mpsc::Receiver<ProxyReloadRequest>>,
) -> Option<ProxyReloadRequest> {
    match rx.as_mut() {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn handle_proxy_reload(
    listener: &mut proxy::SystemProxyListener,
    data_plane: &DataPlaneControl,
    snapshot_revision: u64,
    request: ProxyReloadRequest,
) {
    let result = match listener.apply_proxy_config(&request.proxy).await {
        Ok(_) => {
            data_plane.set_proxy_stop_handle(listener.active_stop_handle());
            data_plane.set_system_proxy_ready(snapshot_revision, listener.is_ready());
            Ok(())
        }
        Err(error) => {
            let code = if error.kind() == io::ErrorKind::AddrInUse {
                ErrorCode::ProxyPortInUse
            } else {
                ErrorCode::ProxyListenerFailed
            };
            data_plane.set_proxy_stop_handle(listener.active_stop_handle());
            let message = data_plane.sanitize_error(&error.to_string(), None);
            vague_common::log::error(format_args!(
                "热重载系统代理监听失败，保留原监听器：{message}"
            ));
            Err(ProxyApplyError { code, message })
        }
    };
    let _ = request.reply.send(result);
}

pub(super) async fn apply_proxy_snapshot(
    listener: &mut proxy::SystemProxyListener,
    data_plane: &DataPlaneControl,
    inputs: &DataPlaneInputs,
    snapshot_revision: &mut u64,
) -> Result<(), ModuleFailure> {
    let snapshot = inputs.snapshot.as_ref().ok_or_else(|| {
        ModuleFailure::runtime(io::Error::new(
            io::ErrorKind::InvalidData,
            "系统代理数据面快照缺失",
        ))
    })?;
    let proxy_cfg = data_plane.proxy_config();
    *snapshot_revision = inputs.snapshot_revision;
    match listener.apply_snapshot(snapshot, &proxy_cfg.proxy).await {
        Ok(_) => {
            data_plane.set_proxy_stop_handle(listener.active_stop_handle());
            data_plane.set_system_proxy_ready(*snapshot_revision, listener.is_ready());
            data_plane.report_system_proxy_apply(*snapshot_revision, None);
        }
        Err(error) => {
            let code = if error.kind() == io::ErrorKind::AddrInUse {
                ErrorCode::ProxyPortInUse
            } else {
                ErrorCode::ProxyListenerFailed
            };
            data_plane.set_proxy_stop_handle(listener.active_stop_handle());
            let message = data_plane.sanitize_error(&error.to_string(), Some(snapshot));
            vague_common::log::error(format_args!(
                "系统代理入口应用失败，TUN 数据面继续运行：{message}"
            ));
            data_plane.set_system_proxy_ready(*snapshot_revision, false);
            data_plane.report_system_proxy_apply(
                *snapshot_revision,
                Some(ProxyApplyError { code, message }),
            );
        }
    }
    Ok(())
}

fn handle_proxy_core_unavailable(
    listener: &mut proxy::SystemProxyListener,
    data_plane: &DataPlaneControl,
    revision: u64,
    snapshot_revision: u64,
    core_unavailable_revision: &mut u64,
) {
    listener.core_unavailable();
    data_plane.set_proxy_stop_handle(listener.active_stop_handle());
    data_plane.set_system_proxy_ready(snapshot_revision, listener.is_ready());
    data_plane.acknowledge_core_unavailable(DataPlaneEntry::SystemProxy, revision);
    *core_unavailable_revision = revision;
}

pub(super) async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stopped| *stopped).await;
}
