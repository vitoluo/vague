mod device_loop;
mod flow_prep;
mod live_snapshot;
mod prepare;
mod resources;

use std::{io, net::IpAddr, sync::Arc};

use tokio::sync::{mpsc, watch};
use vague_core::{
    inbound::tun::run_tun_inbound_with_icmp,
    pipeline::CorePipeline,
    tun::TunDevice,
    tun_flow::{SsProxyConfig, TunSessionContext},
};
use vague_ipc::{DataPlaneSnapshot, DataPlaneState};
use vague_rule::FakeIpPools;
use vague_rule::proxy_config::ProxyConfig;

use crate::daemon::runner::{module_runner_with_data_plane, wait_for_shutdown};
use crate::daemon::types::{DataPlaneControl, ModuleFailure, ModuleRunner, TunReloadRequest};
use device_loop::{DeviceLoopOutcome, run_device};
use live_snapshot::recv_tun_reload;
use prepare::{
    PreparedTunRuntime, TunPrepareParams, handle_tun_reload_transition, open_and_prepare_tun,
};
use resources::{TunResources, cleanup_device_and_resources};

const ICMP_UNREACHABLE_CHANNEL_CAPACITY: usize = 256;
const ICMP_INJECT_CHANNEL_CAPACITY: usize = 256;

struct TunLoopState {
    snapshot: Arc<DataPlaneSnapshot>,
    snapshot_revision: u64,
    active_cfg: Arc<ProxyConfig>,
    active_pools: FakeIpPools,
    pending_tun: Option<PreparedTunRuntime>,
    reload_rx: Option<mpsc::Receiver<TunReloadRequest>>,
}

/// 创建共享 `CorePipeline` 的 TUN 数据面模块运行器。
pub(crate) fn data_plane_runner_with_pipeline(pipeline: CorePipeline) -> ModuleRunner {
    module_runner_with_data_plane(
        move |_data_dir, shutdown, _exit_deadline, data_plane| async move {
            run_data_plane(shutdown, data_plane, pipeline).await
        },
    )
}

async fn run_data_plane(
    mut shutdown: watch::Receiver<bool>,
    mut data_plane: DataPlaneControl,
    pipeline: CorePipeline,
) -> Result<(), ModuleFailure> {
    data_plane.publish_state(DataPlaneState::Starting);
    let mut reload_rx = data_plane.take_tun_reload_rx();
    let Some((snapshot, snapshot_revision)) =
        load_initial_snapshot(&mut data_plane, &mut shutdown, &mut reload_rx).await?
    else {
        return Ok(());
    };
    let mut state = TunLoopState {
        snapshot,
        snapshot_revision,
        active_cfg: data_plane.proxy_config(),
        active_pools: pipeline.fake_ips().pools(),
        pending_tun: None,
        reload_rx,
    };
    loop {
        if *shutdown.borrow() {
            cleanup_pending_tun(state.pending_tun.take()).await;
            data_plane.set_tun_ready(state.snapshot_revision, false);
            return Ok(());
        }
        if !step_tun_loop(&mut state, &mut data_plane, &pipeline, &mut shutdown).await? {
            return Ok(());
        }
    }
}

async fn load_initial_snapshot(
    data_plane: &mut DataPlaneControl,
    shutdown: &mut watch::Receiver<bool>,
    reload_rx: &mut Option<mpsc::Receiver<TunReloadRequest>>,
) -> Result<Option<(Arc<DataPlaneSnapshot>, u64)>, ModuleFailure> {
    match wait_for_initial_snapshot(data_plane, shutdown, reload_rx).await {
        Ok(Some(pair)) => Ok(Some(pair)),
        Ok(None) => {
            data_plane.set_tun_ready(data_plane.inputs().snapshot_revision, false);
            Ok(None)
        }
        Err(error) => {
            let snapshot = data_plane.snapshot();
            data_plane.log_tun_failure("初始运行快照等待", &error, snapshot.as_deref());
            data_plane.publish_state(DataPlaneState::Failed);
            Err(error)
        }
    }
}

async fn step_tun_loop(
    state: &mut TunLoopState,
    data_plane: &mut DataPlaneControl,
    pipeline: &CorePipeline,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<bool, ModuleFailure> {
    if !state.snapshot.tun_enabled {
        return wait_disabled_tun(state, data_plane, shutdown).await;
    }
    data_plane.set_tun_ready(state.snapshot_revision, false);
    data_plane.publish_state(DataPlaneState::Starting);
    let prepared = match state.pending_tun.take() {
        Some(tun) => tun,
        None => {
            prepare_active_tun(
                &state.snapshot,
                state.snapshot_revision,
                &state.active_cfg,
                state.active_pools,
                data_plane,
                pipeline,
            )
            .await?
        }
    };
    let outcome = run_prepared_tun(prepared, shutdown.clone(), &mut state.reload_rx).await;
    handle_tun_outcome(state, data_plane, pipeline, outcome).await
}

async fn wait_disabled_tun(
    state: &mut TunLoopState,
    data_plane: &mut DataPlaneControl,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<bool, ModuleFailure> {
    data_plane.set_tun_ready(state.snapshot_revision, false);
    let updated = wait_for_snapshot_update(
        data_plane,
        shutdown,
        &state.snapshot,
        &mut state.reload_rx,
        &mut state.active_cfg,
        &mut state.active_pools,
    )
    .await;
    match updated {
        Ok(Some((next, revision))) => {
            state.snapshot = next;
            state.snapshot_revision = revision;
            Ok(true)
        }
        Ok(None) => {
            data_plane.set_tun_ready(state.snapshot_revision, false);
            Ok(false)
        }
        Err(error) => {
            data_plane.log_tun_failure("运行快照更新等待", &error, Some(state.snapshot.as_ref()));
            data_plane.publish_state(DataPlaneState::Failed);
            Err(error)
        }
    }
}

async fn prepare_active_tun(
    snapshot: &Arc<DataPlaneSnapshot>,
    snapshot_revision: u64,
    cfg: &Arc<ProxyConfig>,
    pools: FakeIpPools,
    data_plane: &DataPlaneControl,
    pipeline: &CorePipeline,
) -> Result<PreparedTunRuntime, ModuleFailure> {
    open_and_prepare_tun(TunPrepareParams {
        snapshot,
        snapshot_revision,
        data_plane,
        pipeline,
        cfg,
        pools,
        preopened: None,
        initial_pool_rev_override: None,
    })
    .await
    .inspect_err(|_| data_plane.publish_state(DataPlaneState::Failed))
}

async fn handle_tun_outcome(
    state: &mut TunLoopState,
    data_plane: &DataPlaneControl,
    pipeline: &CorePipeline,
    outcome: Result<DeviceLoopOutcome, ModuleFailure>,
) -> Result<bool, ModuleFailure> {
    match outcome {
        Ok(DeviceLoopOutcome::Shutdown) => {
            data_plane.set_tun_ready(state.snapshot_revision, false);
            Ok(false)
        }
        Ok(DeviceLoopOutcome::Reconfigure {
            snapshot: next_snapshot,
            snapshot_revision: next_revision,
        }) => {
            state.snapshot = next_snapshot;
            state.snapshot_revision = next_revision;
            state.active_cfg = data_plane.proxy_config();
            state.active_pools = pipeline.fake_ips().pools();
            Ok(true)
        }
        Ok(DeviceLoopOutcome::Reload { request, preopened }) => {
            let tun = handle_tun_reload_transition(
                &state.snapshot,
                state.snapshot_revision,
                data_plane,
                pipeline,
                &mut state.active_cfg,
                &mut state.active_pools,
                request,
                preopened.map(|dev| *dev),
            )
            .await
            .inspect_err(|_| data_plane.publish_state(DataPlaneState::Failed))?;
            state.pending_tun = Some(tun);
            Ok(true)
        }
        Err(error) => {
            data_plane.publish_state(DataPlaneState::Failed);
            Err(error)
        }
    }
}

async fn cleanup_pending_tun(pending: Option<PreparedTunRuntime>) {
    if let Some(tun) = pending {
        let failure = close_after_initialization_failure(
            tun.device,
            Some(tun.resources),
            io::Error::new(io::ErrorKind::Interrupted, "收到停止信号"),
        )
        .await;
        vague_common::log::warning(format_args!(
            "停止阶段回收待启动 TUN 设备：{failure}"
        ));
    }
}

async fn wait_for_initial_snapshot(
    data_plane: &mut DataPlaneControl,
    shutdown: &mut watch::Receiver<bool>,
    reload_rx: &mut Option<mpsc::Receiver<TunReloadRequest>>,
) -> Result<Option<(Arc<DataPlaneSnapshot>, u64)>, ModuleFailure> {
    loop {
        if *shutdown.borrow() {
            return Ok(None);
        }
        let inputs = data_plane.inputs();
        if let Some(snapshot) = inputs.snapshot {
            return Ok(Some((snapshot, inputs.snapshot_revision)));
        }

        tokio::select! {
            biased;
            _ = wait_for_shutdown(shutdown) => return Ok(None),
            req = recv_tun_reload(reload_rx), if reload_rx.is_some() => {
                match req {
                    // 调用方取消时 oneshot 接收端已关闭，丢弃回执属预期行为。
                    Some(req) => { let _ = req.reply.send(Ok(None)); }
                    None => *reload_rx = None,
                }
            }
            changed = data_plane.snapshots_changed() => {
                changed.map_err(|_| ModuleFailure::runtime(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "等待 TUN 数据面快照时控制通道已关闭",
                )))?;
            }
        }
    }
}

async fn wait_for_snapshot_update(
    data_plane: &mut DataPlaneControl,
    shutdown: &mut watch::Receiver<bool>,
    current: &Arc<DataPlaneSnapshot>,
    reload_rx: &mut Option<mpsc::Receiver<TunReloadRequest>>,
    active_cfg: &mut Arc<ProxyConfig>,
    active_pools: &mut FakeIpPools,
) -> Result<Option<(Arc<DataPlaneSnapshot>, u64)>, ModuleFailure> {
    loop {
        if *shutdown.borrow() {
            return Ok(None);
        }
        let inputs = data_plane.inputs();
        if let Some(snapshot) = inputs.snapshot
            && !Arc::ptr_eq(current, &snapshot)
        {
            return Ok(Some((snapshot, inputs.snapshot_revision)));
        }

        tokio::select! {
            biased;
            _ = wait_for_shutdown(shutdown) => return Ok(None),
            req = recv_tun_reload(reload_rx), if reload_rx.is_some() => {
                match req {
                    Some(req) => {
                        *active_cfg = req.config;
                        *active_pools = req.pools;
                        // 调用方取消时 oneshot 接收端已关闭，丢弃回执属预期行为。
                        let _ = req.reply.send(Ok(None));
                    }
                    None => *reload_rx = None,
                }
            }
            changed = data_plane.snapshots_changed() => {
                changed.map_err(|_| ModuleFailure::runtime(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "等待 TUN 数据面更新时控制通道已关闭",
                )))?;
            }
        }
    }
}

async fn run_prepared_tun(
    tun: PreparedTunRuntime,
    shutdown: watch::Receiver<bool>,
    reload_rx: &mut Option<mpsc::Receiver<TunReloadRequest>>,
) -> Result<DeviceLoopOutcome, ModuleFailure> {
    let (icmp_tx, icmp_rx) = mpsc::channel(ICMP_UNREACHABLE_CHANNEL_CAPACITY);
    let (icmp_inject_tx, icmp_inject_rx) = mpsc::channel(ICMP_INJECT_CHANNEL_CAPACITY);
    let service = move |tcp, udp, service_shutdown| async move {
        run_tun_inbound_with_icmp(
            tcp,
            udp,
            tun.pipeline,
            TunSessionContext::new(service_shutdown),
            tun.core_control,
            None,
            Some(icmp_rx),
            Some(icmp_inject_tx),
        )
        .await
    };
    run_device(
        tun.device,
        shutdown,
        service,
        Some(tun.resources),
        Some(tun.live),
        Some(tun.ready),
        Some(tun.system_dns),
        Some(icmp_tx),
        Some(icmp_inject_rx),
        reload_rx,
    )
    .await
}

pub(super) fn parse_network_exclusions(values: &[String]) -> io::Result<Arc<[smoltcp::wire::IpCidr]>> {
    values
        .iter()
        .map(|value| {
            let (address, prefix) =
                vague_rule::proxy_config::parse_ip_cidr(value).ok_or_else(invalid_snapshot_error)?;
            let address = match address {
                IpAddr::V4(address) => smoltcp::wire::IpAddress::Ipv4(address),
                IpAddr::V6(address) => smoltcp::wire::IpAddress::Ipv6(address),
            };
            Ok(smoltcp::wire::IpCidr::new(address, prefix))
        })
        .collect::<io::Result<Vec<_>>>()
        .map(Into::into)
}

pub(super) fn ss_proxy_config(snapshot: &DataPlaneSnapshot) -> SsProxyConfig {
    SsProxyConfig::with_user_psks(
        snapshot.ss_proxy.endpoint,
        snapshot.ss_proxy.password.clone(),
        snapshot.ss_proxy.user_psks.clone(),
    )
}

// ProxyConfig.tun 字段热更新由 reload_coord.rs 走独立 TunReloadRequest 通道协调，此处仅判定快照侧可执行文件变化。
pub(super) fn needs_tun_restart(current: &DataPlaneSnapshot, next: &DataPlaneSnapshot) -> bool {
    current.clash_executable != next.clash_executable
}

fn invalid_snapshot_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "TUN 数据面快照字段无效")
}

pub(in crate::daemon::tun) async fn close_after_initialization_failure(
    device: TunDevice,
    resources: Option<TunResources>,
    cause: io::Error,
) -> ModuleFailure {
    let (close_result, cleanup_error) = cleanup_device_and_resources(device, resources, None).await;
    let mut failures = vec![cause.to_string()];
    if let Some(error) = cleanup_error {
        failures.push(format!("网络模块数据面资源回收未完成：{error}"));
    }
    if let Err(error) = close_result {
        failures.push(format!("TUN 设备回收未完成：{error}"));
    }
    ModuleFailure::initialization(io::Error::other(failures.join("；")))
}

#[cfg(test)]
#[path = "tun_test.rs"]
pub(crate) mod tests;
