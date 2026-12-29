use std::{io, sync::Arc};

use tokio::sync::watch;
use vague_core::{
    dns::system_takeover::SystemDnsTakeover,
    pipeline::CorePipeline,
    routing::{RouteSnapshot, RouteTable},
    tun::{self, TunConfig, TunCoreFlowControl, TunDevice},
};
use vague_ipc::DataPlaneSnapshot;
use vague_rule::FakeIpPools;
use vague_rule::proxy_config::ProxyConfig;

use super::{
    close_after_initialization_failure,
    device_loop::ReadyFuture,
    flow_prep::{FlowInputs, FlowPrepContext, run_prepare_flow_inputs},
    live_snapshot::LiveSnapshot,
    resources::TunResources,
};
use crate::daemon::types::{DataPlaneControl, DataPlaneEntry, ModuleFailure, TunReloadRequest};

pub(super) struct PreparedTunRuntime {
    pub(super) device: TunDevice,
    pub(super) resources: TunResources,
    pub(super) live: LiveSnapshot,
    pub(super) ready: ReadyFuture,
    pub(super) system_dns: SystemDnsTakeover,
    pub(super) pipeline: CorePipeline,
    pub(super) core_control: TunCoreFlowControl,
}

/// 候选 TUN 准备参数集合，供启动与重载切换共享。
pub(super) struct TunPrepareParams<'a> {
    pub(super) snapshot: &'a Arc<DataPlaneSnapshot>,
    pub(super) snapshot_revision: u64,
    pub(super) data_plane: &'a DataPlaneControl,
    pub(super) pipeline: &'a CorePipeline,
    pub(super) cfg: &'a Arc<ProxyConfig>,
    pub(super) pools: FakeIpPools,
    pub(super) preopened: Option<TunDevice>,
    pub(super) initial_pool_rev_override: Option<u64>,
}

/// 执行候选 TUN 配置重载切换；失败时先回传错误码再尝试按旧配置恢复原 TUN。
#[expect(
    clippy::too_many_arguments,
    reason = "TUN 候选重载切换需显式传递快照、控制面、管线、旧配置与预开设备"
)]
pub(super) async fn handle_tun_reload_transition(
    snapshot: &Arc<DataPlaneSnapshot>,
    snapshot_revision: u64,
    data_plane: &DataPlaneControl,
    pipeline: &CorePipeline,
    active_cfg: &mut Arc<ProxyConfig>,
    active_pools: &mut FakeIpPools,
    request: TunReloadRequest,
    preopened: Option<TunDevice>,
) -> Result<PreparedTunRuntime, ModuleFailure> {
    let next_pool_rev = request
        .fake_ip_changed
        .then(|| pipeline.fake_ips().pool_revision().wrapping_add(1));
    let candidate = open_and_prepare_tun(TunPrepareParams {
        snapshot,
        snapshot_revision,
        data_plane,
        pipeline,
        cfg: &request.config,
        pools: request.pools,
        preopened,
        initial_pool_rev_override: next_pool_rev,
    })
    .await;
    match candidate {
        Ok(tun) => {
            Ok(commit_tun_reload_candidate(pipeline, active_cfg, active_pools, request, tun))
        }
        Err(error) => {
            // 调用方取消时 oneshot 接收端已关闭，丢弃回执属预期行为。
            let _ = request.reply.send(Err(error.error_code()));
            vague_common::log::warning(format_args!(
                "TUN 候选配置重建失败，尝试恢复旧 TUN：{error}"
            ));
            open_and_prepare_tun(TunPrepareParams {
                snapshot,
                snapshot_revision,
                data_plane,
                pipeline,
                cfg: active_cfg,
                pools: *active_pools,
                preopened: None,
                initial_pool_rev_override: None,
            })
            .await
        }
    }
}

fn commit_tun_reload_candidate(
    pipeline: &CorePipeline,
    active_cfg: &mut Arc<ProxyConfig>,
    active_pools: &mut FakeIpPools,
    request: TunReloadRequest,
    mut tun: PreparedTunRuntime,
) -> PreparedTunRuntime {
    let committed_rev = if request.fake_ip_changed {
        let reconfigured = pipeline.fake_ips().reconfigure(request.pools);
        // 准备阶段已跳过即时刷新，无论地址池是否实际变更均在此补调。
        pipeline.refresh_ipv6_outbound();
        if reconfigured {
            let rev = pipeline.fake_ips().pool_revision();
            tun.live.initial_pool_rev = rev;
            let _ = tun.live.pool_rev_rx.borrow_and_update();
            Some(rev)
        } else {
            None
        }
    } else {
        None
    };
    *active_cfg = request.config;
    *active_pools = request.pools;
    // 调用方取消时 oneshot 接收端已关闭，丢弃回执属预期行为。
    let _ = request.reply.send(Ok(committed_rev));
    tun
}

/// 打开或复用 TUN 设备并完成路由基线、DNS 防泄漏规则与核心流控准备。
pub(super) async fn open_and_prepare_tun(
    mut params: TunPrepareParams<'_>,
) -> Result<PreparedTunRuntime, ModuleFailure> {
    // 先订阅池变更版本号再读取，避免初始化窗口漏掉重载信号。
    let mut pool_rev_rx = params.pipeline.fake_ips().subscribe_pool_revision();
    let defer_ipv6_refresh = params.initial_pool_rev_override.is_some();
    let initial_pool_rev = params
        .initial_pool_rev_override
        .unwrap_or_else(|| *pool_rev_rx.borrow_and_update());
    let ipv6_stack_available = params.pipeline.ip_runtime().ipv6_stack_available();
    let preopened = params.preopened.take();

    let route_baseline = match capture_route_baseline(params.snapshot, params.data_plane).await {
        Ok(baseline) => baseline,
        Err(error) => {
            close_preopened_quietly(preopened).await;
            return Err(error);
        }
    };
    let device = open_or_reuse_device(
        params.snapshot,
        params.data_plane,
        params.cfg,
        params.pools,
        ipv6_stack_available,
        preopened,
    )
    .await?;
    let mut resources = TunResources::new(Some(params.pipeline.clone()));
    let routes = match init_device_routes(&params, &device, &mut resources) {
        Ok(routes) => routes,
        Err(error) => {
            return Err(close_after_initialization_failure(device, Some(resources), error).await);
        }
    };
    let ctx = build_flow_prep_context(&params, &device, route_baseline, routes, ipv6_stack_available, defer_ipv6_refresh);
    let flow_inputs = match run_prepare_flow_inputs(ctx, &mut resources).await {
        Ok(inputs) => inputs,
        Err(error) => {
            return Err(close_after_initialization_failure(device, Some(resources), error).await);
        }
    };
    let core_unavailable_revision = match sync_core_unavailable_if_needed(params.snapshot, params.data_plane, &flow_inputs).await {
        Ok(rev) => rev,
        Err(error) => {
            drop(flow_inputs);
            return Err(close_after_initialization_failure(device, Some(resources), error).await);
        }
    };
    Ok(build_prepared_runtime(params, device, resources, flow_inputs, pool_rev_rx, initial_pool_rev, core_unavailable_revision, ipv6_stack_available))
}

fn init_device_routes(
    params: &TunPrepareParams<'_>,
    device: &TunDevice,
    resources: &mut TunResources,
) -> Result<Arc<RouteTable>, io::Error> {
    match RouteTable::new(device) {
        Ok(routes) => {
            let routes = Arc::new(routes);
            resources.routes = Some(Arc::clone(&routes));
            Ok(routes)
        }
        Err(error) => {
            params.data_plane.log_tun_failure("路由准备", &error, Some(params.snapshot.as_ref()));
            Err(error)
        }
    }
}

fn build_flow_prep_context(
    params: &TunPrepareParams<'_>,
    device: &TunDevice,
    route_baseline: RouteSnapshot,
    routes: Arc<RouteTable>,
    ipv6_stack_available: bool,
    defer_ipv6_refresh: bool,
) -> FlowPrepContext {
    FlowPrepContext {
        snapshot: Arc::clone(params.snapshot),
        cfg: Arc::clone(params.cfg),
        device_name: device.name().to_owned(),
        device_identity: device.routing_identity().clone(),
        route_baseline,
        routes,
        data_plane: params.data_plane.clone(),
        pipeline: params.pipeline.clone(),
        pools: params.pools,
        ipv6_stack_available,
        defer_ipv6_refresh,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "汇总准备阶段各独立产物构建 PreparedTunRuntime"
)]
fn build_prepared_runtime(
    params: TunPrepareParams<'_>,
    device: TunDevice,
    resources: TunResources,
    flow_inputs: FlowInputs,
    pool_rev_rx: watch::Receiver<u64>,
    initial_pool_rev: u64,
    core_unavailable_revision: u64,
    ipv6_stack_available: bool,
) -> PreparedTunRuntime {
    let ready_control = flow_inputs.core_control.clone();
    let ready: ReadyFuture = Box::pin(async move { ready_control.wait_ready().await });
    let live = LiveSnapshot {
        control: params.data_plane.clone(),
        current: Arc::clone(params.snapshot),
        current_cfg: Arc::clone(params.cfg),
        core_control: flow_inputs.core_control.clone(),
        network_exclusions: flow_inputs.network_exclusions,
        snapshot_revision: params.snapshot_revision,
        tun_active_revision: params.snapshot_revision,
        core_unavailable_revision,
        pool_rev_rx,
        initial_pool_rev,
        tun_v4_pool: params.pools.v4_cidr(),
        ipv6_stack_available,
    };
    PreparedTunRuntime {
        device,
        resources,
        live,
        ready,
        system_dns: flow_inputs.system_dns,
        pipeline: flow_inputs.pipeline,
        core_control: flow_inputs.core_control,
    }
}

async fn capture_route_baseline(
    snapshot: &Arc<DataPlaneSnapshot>,
    data_plane: &DataPlaneControl,
) -> Result<RouteSnapshot, ModuleFailure> {
    tokio::task::spawn_blocking(RouteSnapshot::capture_system)
        .await
        .map_err(|error| io::Error::other(format!("读取 TUN 创建前路由冲突快照任务失败：{error}")))
        .and_then(|s| s)
        .map_err(|error| {
            data_plane.log_tun_failure("路由准备", &error, Some(snapshot.as_ref()));
            ModuleFailure::initialization(error)
        })
}

async fn close_preopened_quietly(preopened: Option<TunDevice>) {
    if let Some(dev) = preopened
        && let Err(close_err) = dev.close().await
    {
        vague_common::log::warning(format_args!(
            "路由基线准备失败后关闭预开 TUN 设备失败：{close_err}"
        ));
    }
}

async fn open_or_reuse_device(
    snapshot: &Arc<DataPlaneSnapshot>,
    data_plane: &DataPlaneControl,
    cfg: &Arc<ProxyConfig>,
    pools: FakeIpPools,
    ipv6_stack_available: bool,
    preopened: Option<TunDevice>,
) -> Result<TunDevice, ModuleFailure> {
    if let Some(dev) = preopened {
        return Ok(dev);
    }
    let prepared_tun = tun::prepare(TunConfig {
        device: &cfg.tun.device,
        mtu: cfg.tun.mtu,
        fake_ip_pools: pools,
        ipv6_stack_available,
    })
    .await
    .map_err(|error| {
        data_plane.log_tun_failure("TUN 设备准备", &error, Some(snapshot.as_ref()));
        ModuleFailure::initialization(error)
    })?;
    tun::open_prepared(prepared_tun).await.map_err(|error| {
        data_plane.log_tun_failure("TUN 设备创建", &error, Some(snapshot.as_ref()));
        if tun::is_named_device_conflict(&error) {
            ModuleFailure::tun_device_name_conflict(error)
        } else {
            ModuleFailure::initialization(error)
        }
    })
}

async fn sync_core_unavailable_if_needed(
    snapshot: &Arc<DataPlaneSnapshot>,
    data_plane: &DataPlaneControl,
    flow_inputs: &FlowInputs,
) -> Result<u64, io::Error> {
    let inputs = data_plane.inputs();
    let core_unavailable_revision = inputs.core_unavailable_revision;
    if !inputs.core_available {
        let revision = flow_inputs.core_control.mark_unavailable();
        if let Err(error) = flow_inputs.core_control.wait_unavailable(revision).await {
            data_plane.log_tun_failure("核心停止确认", &error, Some(snapshot.as_ref()));
            return Err(error);
        }
        data_plane
            .acknowledge_core_unavailable(DataPlaneEntry::Tun, inputs.core_unavailable_revision);
    }
    Ok(core_unavailable_revision)
}
