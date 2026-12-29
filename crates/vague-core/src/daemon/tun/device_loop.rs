use std::{future::Future, io, net::SocketAddr, pin::Pin, sync::Arc};

use tokio::{
    sync::{mpsc, watch},
    task::{JoinError, JoinHandle},
};
use vague_core::{
    dns::system_takeover::SystemDnsTakeover,
    tun::{self, TcpStack, TunDevice, UdpStack},
};
use vague_ipc::{DataPlaneSnapshot, DataPlaneState};

use super::close_after_initialization_failure;
use super::live_snapshot::{
    LiveSnapshot, preflight_tun_reload, recv_tun_reload, wait_for_live_snapshot,
    wait_for_pool_change,
};
use super::resources::{
    TunResources, append_cleanup_error, apply_system_dns, cleanup_device_and_resources,
    spawn_existing_connection_reset,
};
use crate::daemon::runner::wait_for_shutdown;
use crate::daemon::types::{ModuleFailure, TunReloadRequest};

pub(super) type ReadyFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'static>>;

pub(super) enum DeviceLoopOutcome {
    Shutdown,
    Reconfigure {
        snapshot: Arc<DataPlaneSnapshot>,
        snapshot_revision: u64,
    },
    Reload {
        request: TunReloadRequest,
        preopened: Option<Box<TunDevice>>,
    },
}

enum RuntimeEvent {
    Shutdown,
    Bridge(io::Result<()>),
    Runner(Result<io::Result<()>, JoinError>),
    Service(io::Result<()>),
    Failure(io::Error),
    InitializationFailure {
        stage: &'static str,
        error: io::Error,
    },
    Reconfigure,
    Reload {
        request: TunReloadRequest,
        preopened: Option<Box<TunDevice>>,
    },
}

struct EventResolution {
    failure: Option<io::Error>,
    initialization_stage: Option<&'static str>,
    next_reload: Option<(TunReloadRequest, Option<Box<TunDevice>>)>,
    reconfigure: bool,
}

struct LoopWaiters<'a, B, S> {
    shutdown: &'a mut watch::Receiver<bool>,
    bridge: &'a mut B,
    runner_task: &'a mut JoinHandle<io::Result<()>>,
    service_task: &'a mut S,
}

struct LoopRuntime<'a> {
    resources: &'a mut Option<TunResources>,
    live: &'a mut Option<LiveSnapshot>,
    ready: &'a mut Option<ReadyFuture>,
    system_dns: Option<&'a SystemDnsTakeover>,
    reload_rx: &'a mut Option<mpsc::Receiver<TunReloadRequest>>,
    pool_watcher: Option<(watch::Receiver<u64>, u64)>,
}

impl<'a> LoopRuntime<'a> {
    fn new(
        resources: &'a mut Option<TunResources>,
        live: &'a mut Option<LiveSnapshot>,
        ready: &'a mut Option<ReadyFuture>,
        system_dns: Option<&'a SystemDnsTakeover>,
        reload_rx: &'a mut Option<mpsc::Receiver<TunReloadRequest>>,
    ) -> Self {
        let pool_watcher = live
            .as_ref()
            .map(|l| (l.pool_rev_rx.clone(), l.initial_pool_rev));
        Self {
            resources,
            live,
            ready,
            system_dns,
            reload_rx,
            pool_watcher,
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "数据面循环显式持有任务与状态")]
pub(super) async fn run_device<F, Fut>(
    device: TunDevice,
    mut shutdown: watch::Receiver<bool>,
    service: F,
    mut resources: Option<TunResources>,
    mut live: Option<LiveSnapshot>,
    mut ready: Option<ReadyFuture>,
    system_dns: Option<SystemDnsTakeover>,
    icmp_unreachable: Option<mpsc::Sender<SocketAddr>>,
    icmp_inject: Option<mpsc::Receiver<Vec<u8>>>,
    reload_rx: &mut Option<mpsc::Receiver<TunReloadRequest>>,
) -> Result<DeviceLoopOutcome, ModuleFailure>
where
    F: FnOnce(TcpStack, UdpStack, watch::Receiver<bool>) -> Fut + Send + 'static,
    Fut: Future<Output = io::Result<()>> + Send + 'static,
{
    let parts = match tun::build_netstack(device.mtu()) {
        Ok(parts) => parts,
        Err(error) => {
            log_tun_failure_if_live(live.as_ref(), "netstack 初始化", &error);
            return Err(close_after_initialization_failure(device, resources.take(), error).await);
        }
    };
    if let Some(live) = live.as_ref() {
        live.control.set_tun_active(live.tun_active_revision, true);
    }
    let bridge_fut = device.bridge_with_icmp(parts.stack, shutdown.clone(), icmp_unreachable, icmp_inject);
    let mut bridge = Box::pin(bridge_fut);
    let mut runner_task = tokio::spawn(parts.runner);
    let (service_shutdown, service_shutdown_rx) = watch::channel(false);
    let mut service_task = Box::pin(service(parts.tcp, parts.udp, service_shutdown_rx));
    let dns_ref = system_dns.as_ref();
    let mut runtime = LoopRuntime::new(&mut resources, &mut live, &mut ready, dns_ref, reload_rx);
    let mut waiters = LoopWaiters {
        shutdown: &mut shutdown, bridge: &mut bridge,
        runner_task: &mut runner_task, service_task: &mut service_task,
    };
    let event = poll_device_events(&mut waiters, &mut runtime).await;
    let runner_finished = matches!(&event, RuntimeEvent::Runner(_));
    let shutting_down = *shutdown.borrow();
    let resolution = classify_runtime_event(event, shutting_down);
    if !runner_finished {
        runner_task.abort();
    }
    drop(bridge);
    drop(service_task);
    let cleanup = (device, resources.take(), &service_shutdown);
    finalize_device_cleanup(cleanup, live.as_ref(), shutting_down, resolution).await
}

async fn poll_device_events<B, S>(
    waiters: &mut LoopWaiters<'_, B, S>,
    runtime: &mut LoopRuntime<'_>,
) -> RuntimeEvent
where
    B: Future<Output = io::Result<()>> + Unpin,
    S: Future<Output = io::Result<()>> + Unpin,
{
    loop {
        let has_live = runtime.live.is_some();
        let has_ready = runtime.ready.is_some();
        let next = tokio::select! {
            biased;
            _ = wait_for_shutdown(waiters.shutdown) => Some(RuntimeEvent::Shutdown),
            res = &mut *waiters.bridge => Some(RuntimeEvent::Bridge(res)),
            res = &mut *waiters.runner_task => Some(RuntimeEvent::Runner(res)),
            res = &mut *waiters.service_task => Some(RuntimeEvent::Service(res)),
            req = recv_tun_reload(runtime.reload_rx), if runtime.reload_rx.is_some() => {
                handle_reload_event(runtime.reload_rx, runtime.live.as_ref(), req).await
            }
            changed = wait_for_pool_change(&mut runtime.pool_watcher),
                if runtime.pool_watcher.is_some() =>
            {
                handle_pool_change(changed, runtime.live.as_ref(), &mut runtime.pool_watcher)
            }
            changed = wait_for_live_snapshot(runtime.live), if has_live => {
                handle_live_snapshot_change(changed, waiters, runtime.live).await
            }
            res = wait_for_service_ready(runtime.ready), if has_ready => {
                handle_service_ready(res, runtime.system_dns, runtime.resources, runtime.live.as_ref()).await
            }
        };
        if let Some(event) = next {
            return event;
        }
    }
}

async fn handle_reload_event(
    reload_rx: &mut Option<mpsc::Receiver<TunReloadRequest>>,
    live: Option<&LiveSnapshot>,
    req: Option<TunReloadRequest>,
) -> Option<RuntimeEvent> {
    let Some(req) = req else {
        *reload_rx = None;
        return None;
    };
    let Some(active_live) = live else {
        // 调用方取消时 oneshot 接收端已关闭，丢弃回执属预期行为。
        let _ = req
            .reply
            .send(Err(vague_ipc::ErrorCode::InitializationFailed));
        return None;
    };
    let (req, preopened) = preflight_tun_reload(
        &active_live.current_cfg,
        &active_live.control,
        &active_live.current,
        active_live.ipv6_stack_available,
        req,
    )
    .await?;
    active_live
        .control
        .set_tun_ready(active_live.snapshot_revision, false);
    active_live.control.publish_state(DataPlaneState::Starting);
    Some(RuntimeEvent::Reload {
        request: req,
        preopened,
    })
}

fn handle_pool_change(
    changed: Result<(), watch::error::RecvError>,
    live: Option<&LiveSnapshot>,
    pool_watcher: &mut Option<(watch::Receiver<u64>, u64)>,
) -> Option<RuntimeEvent> {
    match changed {
        Ok(()) => {
            if let Some(active_live) = live {
                active_live
                    .control
                    .set_tun_ready(active_live.snapshot_revision, false);
                active_live.control.publish_state(DataPlaneState::Starting);
            }
            Some(RuntimeEvent::Reconfigure)
        }
        Err(error) => {
            vague_common::log::warning(format_args!(
                "Fake-IP 池变更通知通道已关闭，停止监听：{error}"
            ));
            // 发送端已关闭，停止轮询该分支防止忙循环。
            *pool_watcher = None;
            None
        }
    }
}

async fn handle_live_snapshot_change<B, S>(
    changed: Result<(), watch::error::RecvError>,
    waiters: &mut LoopWaiters<'_, B, S>,
    live: &mut Option<LiveSnapshot>,
) -> Option<RuntimeEvent>
where
    B: Future<Output = io::Result<()>> + Unpin,
    S: Future<Output = io::Result<()>> + Unpin,
{
    if let Err(error) = changed {
        return Some(RuntimeEvent::Failure(io::Error::new(
            io::ErrorKind::BrokenPipe,
            format!("等待网络模块数据面更新失败：{error}"),
        )));
    }
    let active_live = live.as_mut()?;
    let apply = active_live.apply();
    tokio::select! {
        biased;
        _ = wait_for_shutdown(waiters.shutdown) => Some(RuntimeEvent::Shutdown),
        res = &mut *waiters.bridge => Some(RuntimeEvent::Bridge(res)),
        res = &mut *waiters.runner_task => Some(RuntimeEvent::Runner(res)),
        res = &mut *waiters.service_task => Some(RuntimeEvent::Service(res)),
        res = apply => match res {
            Ok(true) => Some(RuntimeEvent::Reconfigure),
            Ok(false) => None,
            Err(error) => Some(RuntimeEvent::Failure(error)),
        },
    }
}

async fn handle_service_ready(
    result: io::Result<()>,
    system_dns: Option<&SystemDnsTakeover>,
    resources: &mut Option<TunResources>,
    live: Option<&LiveSnapshot>,
) -> Option<RuntimeEvent> {
    if let Err(error) = result {
        return Some(RuntimeEvent::Failure(error));
    }
    if let Some(system_dns) = system_dns
        && let Err(error) = apply_system_dns(system_dns, resources).await
    {
        return Some(RuntimeEvent::InitializationFailure {
            stage: "系统 DNS 接管",
            error,
        });
    }
    if let Some(live) = live {
        live.control.set_tun_ready(live.snapshot_revision, true);
        spawn_existing_connection_reset(
            live.current.as_ref(),
            &live.network_exclusions,
            live.tun_v4_pool,
        );
    }
    None
}

fn classify_runtime_event(event: RuntimeEvent, shutting_down: bool) -> EventResolution {
    let mut initialization_stage = None;
    let mut next_reload = None;
    let mut reconfigure = false;
    let failure = match event {
        RuntimeEvent::Shutdown => None,
        RuntimeEvent::Reconfigure => {
            reconfigure = true;
            None
        }
        RuntimeEvent::Reload { request, preopened } => {
            next_reload = Some((request, preopened));
            None
        }
        RuntimeEvent::Bridge(Ok(())) => Some(unexpected_runtime_exit("TUN IP 包桥接")),
        RuntimeEvent::Bridge(Err(error))
            if shutting_down && error.kind() == io::ErrorKind::Interrupted =>
        {
            None
        }
        RuntimeEvent::Bridge(Err(error)) | RuntimeEvent::Failure(error) => Some(error),
        RuntimeEvent::Runner(Ok(Ok(()))) | RuntimeEvent::Service(Ok(())) if shutting_down => None,
        RuntimeEvent::Runner(Ok(Err(error)))
            if shutting_down && error.kind() == io::ErrorKind::Interrupted =>
        {
            None
        }
        RuntimeEvent::Runner(Ok(result)) => Some(runtime_task_error("官方 netstack", result)),
        RuntimeEvent::Runner(Err(error)) if error.is_cancelled() && shutting_down => None,
        RuntimeEvent::Runner(Err(error)) => {
            Some(io::Error::other(format!("官方 netstack 任务失败：{error}")))
        }
        RuntimeEvent::Service(Err(error))
            if shutting_down && error.kind() == io::ErrorKind::Interrupted =>
        {
            None
        }
        RuntimeEvent::Service(result) => Some(runtime_task_error("服务模块", result)),
        RuntimeEvent::InitializationFailure { stage, error } => {
            initialization_stage = Some(stage);
            Some(error)
        }
    };
    EventResolution {
        failure,
        initialization_stage,
        next_reload,
        reconfigure,
    }
}

async fn finalize_device_cleanup(
    (device, resources, service_shutdown): (TunDevice, Option<TunResources>, &watch::Sender<bool>),
    live: Option<&LiveSnapshot>,
    shutting_down: bool,
    resolution: EventResolution,
) -> Result<DeviceLoopOutcome, ModuleFailure> {
    if !shutting_down && let Some(error) = resolution.failure.as_ref() {
        let stage = resolution.initialization_stage.unwrap_or("数据面服务运行");
        log_tun_failure_if_live(live, stage, error);
    }
    let (close_result, parallel_cleanup_error) =
        cleanup_device_and_resources(device, resources, Some(service_shutdown)).await;
    let mut cleanup_failure = close_result.err();
    if let Some(error) = parallel_cleanup_error {
        append_cleanup_error(
            &mut cleanup_failure,
            "网络模块数据面资源并行回收失败",
            error,
        );
    }
    if let Some(live) = live {
        live.control.set_tun_active(live.tun_active_revision, false);
    }
    if let Some(error) = cleanup_failure {
        fail_pending_reload(resolution.next_reload).await;
        return Err(ModuleFailure::shutdown(error));
    }
    map_device_outcome(live, shutting_down, resolution)
}

async fn fail_pending_reload(next_reload: Option<(TunReloadRequest, Option<Box<TunDevice>>)>) {
    let Some((request, preopened)) = next_reload else {
        return;
    };
    if let Some(dev) = preopened
        && let Err(close_err) = dev.close().await
    {
        vague_common::log::warning(format_args!(
            "清理失败后关闭预开 TUN 设备失败：{close_err}"
        ));
    }
    // 调用方取消时 oneshot 接收端已关闭，丢弃回执属预期行为。
    let _ = request
        .reply
        .send(Err(vague_ipc::ErrorCode::InitializationFailed));
}

fn map_device_outcome(
    live: Option<&LiveSnapshot>,
    shutting_down: bool,
    resolution: EventResolution,
) -> Result<DeviceLoopOutcome, ModuleFailure> {
    match resolution.failure {
        None if let Some((request, preopened)) = resolution.next_reload => {
            Ok(DeviceLoopOutcome::Reload { request, preopened })
        }
        None if resolution.reconfigure
            && let Some(live) = live =>
        {
            Ok(DeviceLoopOutcome::Reconfigure {
                snapshot: Arc::clone(&live.current),
                snapshot_revision: live.snapshot_revision,
            })
        }
        None => Ok(DeviceLoopOutcome::Shutdown),
        Some(error) if shutting_down => Err(ModuleFailure::shutdown(error)),
        Some(error) if resolution.initialization_stage.is_some() => {
            Err(ModuleFailure::initialization(error))
        }
        Some(error) => Err(ModuleFailure::runtime(error)),
    }
}

fn log_tun_failure_if_live(live: Option<&LiveSnapshot>, stage: &'static str, error: &io::Error) {
    if let Some(live) = live {
        live.control
            .log_tun_failure(stage, error, Some(live.current.as_ref()));
    }
}

async fn wait_for_service_ready(ready: &mut Option<ReadyFuture>) -> io::Result<()> {
    let Some(waiter) = ready.as_mut() else {
        return std::future::pending().await;
    };
    waiter.as_mut().await?;
    *ready = None;
    Ok(())
}

fn runtime_task_error(name: &str, result: io::Result<()>) -> io::Error {
    match result {
        Ok(()) => unexpected_runtime_exit(name),
        Err(error) => error,
    }
}

fn unexpected_runtime_exit(name: &str) -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, format!("{name}意外结束"))
}
