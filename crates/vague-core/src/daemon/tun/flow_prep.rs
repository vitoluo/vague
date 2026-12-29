use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use vague_core::{
    dns::{
        leak_filter::{DnsLeakFilter, DnsLeakFilterConfig},
        system_takeover::SystemDnsTakeover,
    },
    pipeline::CorePipeline,
    routing::{
        RouteSnapshot, RouteTable, TunExclusions, process_exclusion::ExclusionRules,
        takeover::RouteTakeover,
    },
    tun::TunCoreFlowControl,
};
use vague_ipc::DataPlaneSnapshot;
use vague_rule::FakeIpPools;
use vague_rule::proxy_config::ProxyConfig;

use super::{parse_network_exclusions, resources::TunResources, ss_proxy_config};
use crate::daemon::types::DataPlaneControl;

pub(super) struct TunInitializationFailure {
    pub(super) stage: &'static str,
    pub(super) error: io::Error,
    pub(super) logged: bool,
}

impl TunInitializationFailure {
    pub(super) fn new(stage: &'static str, error: io::Error) -> Self {
        Self { stage, error, logged: false }
    }

    pub(super) fn logged(stage: &'static str, error: io::Error) -> Self {
        Self { stage, error, logged: true }
    }
}

pub(super) struct FlowInputs {
    pub(super) pipeline: CorePipeline,
    pub(super) core_control: TunCoreFlowControl,
    pub(super) system_dns: SystemDnsTakeover,
    pub(super) network_exclusions: Arc<[smoltcp::wire::IpCidr]>,
}

pub(super) struct FlowPrepContext {
    pub(super) snapshot: Arc<DataPlaneSnapshot>,
    pub(super) cfg: Arc<ProxyConfig>,
    pub(super) device_name: String,
    pub(super) device_identity: vague_platform::tun::Identity,
    pub(super) route_baseline: RouteSnapshot,
    pub(super) routes: Arc<RouteTable>,
    pub(super) data_plane: DataPlaneControl,
    pub(super) pipeline: CorePipeline,
    pub(super) pools: FakeIpPools,
    pub(super) ipv6_stack_available: bool,
    pub(super) defer_ipv6_refresh: bool,
}

type PrepareFlowError = (
    Option<RouteTakeover>,
    Option<DnsLeakFilter>,
    TunInitializationFailure,
);

/// 在阻塞线程池中准备系统 DNS 接管、路由接管、排除规则与 DNS 防泄漏规则。
pub(super) async fn run_prepare_flow_inputs(
    ctx: FlowPrepContext,
    resources: &mut TunResources,
) -> Result<FlowInputs, io::Error> {
    let snapshot = Arc::clone(&ctx.snapshot);
    let data_plane = ctx.data_plane.clone();
    let prepared = tokio::task::spawn_blocking(move || prepare_flow_inputs(&ctx)).await;
    match prepared {
        Ok(Ok((inputs, takeover, dns_filter))) => {
            resources.takeover = Some(takeover);
            resources.dns_filter = Some(dns_filter);
            Ok(inputs)
        }
        Ok(Err((takeover, dns_filter, failure))) => {
            resources.takeover = takeover;
            resources.dns_filter = dns_filter;
            if !failure.logged {
                data_plane.log_tun_failure(failure.stage, &failure.error, Some(snapshot.as_ref()));
            }
            Err(failure.error)
        }
        Err(join_error) => {
            let error = io::Error::other(format!("TUN 路由准备任务异常结束：{join_error}"));
            data_plane.log_tun_failure("路由准备", &error, Some(snapshot.as_ref()));
            Err(error)
        }
    }
}

fn prepare_flow_inputs(
    ctx: &FlowPrepContext,
) -> Result<(FlowInputs, RouteTakeover, DnsLeakFilter), PrepareFlowError> {
    let device_if_index = ctx.device_identity.if_index;
    let (system_dns, network_exclusions, takeover) = build_dns_and_takeover(ctx)?;
    let ss_proxy = ss_proxy_config(&ctx.snapshot);
    apply_pipeline_routing(ctx, &network_exclusions)?;
    let (takeover, dns_filter, takeover_result) =
        install_dns_filter_and_takeover(ctx, device_if_index, takeover)?;
    if let Err(error) = takeover_result {
        return Err((
            Some(takeover),
            Some(dns_filter),
            TunInitializationFailure::new("路由提交", error),
        ));
    }
    let inputs = FlowInputs {
        pipeline: ctx.pipeline.clone(),
        core_control: TunCoreFlowControl::new(ss_proxy),
        system_dns,
        network_exclusions,
    };
    Ok((inputs, takeover, dns_filter))
}

fn build_dns_and_takeover(
    ctx: &FlowPrepContext,
) -> Result<(SystemDnsTakeover, Arc<[smoltcp::wire::IpCidr]>, RouteTakeover), PrepareFlowError> {
    let system_dns = SystemDnsTakeover::prepare(
        ctx.device_identity.if_index,
        &ctx.device_name,
        ctx.pools.tun_ipv4_dns(),
        ctx.ipv6_stack_available.then(|| ctx.pools.tun_ipv6_dns()),
    )
    .map_err(|error| (None, None, TunInitializationFailure::new("系统 DNS 配置校验", error)))?;
    let network_exclusions = parse_network_exclusions(&ctx.cfg.tun.exclude_address)
        .map_err(|error| (None, None, TunInitializationFailure::new("运行配置准备", error)))?;
    let takeover = RouteTakeover::prepare_with_identity(
        ctx.device_identity.clone(),
        &ctx.route_baseline,
        &network_exclusions,
        ctx.pools,
        ctx.ipv6_stack_available,
    )
    .map_err(|error| (None, None, TunInitializationFailure::new("路由准备", error)))?;
    Ok((system_dns, network_exclusions, takeover))
}

fn apply_pipeline_routing(
    ctx: &FlowPrepContext,
    network_exclusions: &[smoltcp::wire::IpCidr],
) -> Result<(), PrepareFlowError> {
    let exclusion_rules = Arc::new(
        ExclusionRules::from_clash_and_self(&[], Path::new(&ctx.snapshot.clash_executable))
            .map_err(|error| (None, None, TunInitializationFailure::new("程序排除规则准备", error)))?,
    );
    if ctx.defer_ipv6_refresh {
        ctx.pipeline.set_active_route_table_without_refresh(Some(Arc::clone(&ctx.routes)));
    } else {
        ctx.pipeline.set_active_route_table(Some(Arc::clone(&ctx.routes)));
    }
    ctx.pipeline.update_tun_exclusions(TunExclusions::with_cidr_exclusions(
        exclusion_rules,
        network_exclusions,
    ));
    Ok(())
}

fn install_dns_filter_and_takeover(
    ctx: &FlowPrepContext,
    device_if_index: u32,
    mut takeover: RouteTakeover,
) -> Result<(RouteTakeover, DnsLeakFilter, io::Result<()>), PrepareFlowError> {
    let helper_executable = match std::env::current_exe() {
        Ok(path) => path,
        Err(error) => {
            return Err((Some(takeover), None, TunInitializationFailure::new("防泄漏规则输入准备", error)));
        }
    };
    let filter_config = DnsLeakFilterConfig {
        tun_name: ctx.device_name.clone(),
        route_interface_index: device_if_index,
        app_paths: vec![PathBuf::from(&ctx.snapshot.clash_executable), helper_executable],
        v4_target: ctx.pools.tun_ipv4_dns(),
        v6_target: ctx.ipv6_stack_available.then(|| ctx.pools.tun_ipv6_dns()),
    };
    // DNS 防泄漏规则与接管路由无前后依赖，并行提交以缩短 TUN 启动耗时。
    let (filter_result, takeover_result) = std::thread::scope(|scope| {
        let filter_task = scope.spawn(|| DnsLeakFilter::install(&filter_config));
        let takeover_result = takeover.commit();
        let filter_result = filter_task
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("DNS 防泄漏规则安装线程异常结束")));
        (filter_result, takeover_result)
    });
    match filter_result {
        Ok(filter) => Ok((takeover, filter, takeover_result)),
        Err(error) => {
            ctx.data_plane.log_tun_failure("DNS 防泄漏规则安装", &error, Some(&ctx.snapshot));
            Err((Some(takeover), None, TunInitializationFailure::logged("DNS 防泄漏规则安装", error)))
        }
    }
}
