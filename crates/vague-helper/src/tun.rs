use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use tokio::{
    sync::{mpsc, watch},
    task::{JoinError, JoinHandle},
    time::Instant,
};

use vague_core::{
    dns::{
        leak_filter::{DnsLeakFilter, DnsLeakFilterConfig},
        system_takeover::{SystemDnsLease, SystemDnsTakeover},
    },
    inbound::tun::run_tun_inbound_with_icmp,
    pipeline::CorePipeline,
    routing::{
        RouteSnapshot, RouteTable, TunExclusions, process_exclusion::ExclusionRules,
        takeover::RouteTakeover,
    },
    tun::{self, TcpStack, TunConfig, TunCoreFlowControl, TunDevice, UdpStack},
    tun_flow::{SsProxyConfig, TunSessionContext, TunSessionId},
};
use vague_platform::connection_reset::{ConnectionResetFilter, reset_existing_connections};

use super::{
    protocol::{DataPlaneSnapshot, DataPlaneState},
    server::{DataPlaneControl, ModuleFailure, ModuleRunner, module_runner_with_data_plane},
};

const HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(1);
const ICMP_UNREACHABLE_CHANNEL_CAPACITY: usize = 256;
const ICMP_INJECT_CHANNEL_CAPACITY: usize = 256;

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
}

struct TunInitializationFailure {
    stage: &'static str,
    error: io::Error,
    logged: bool,
}

impl TunInitializationFailure {
    fn new(stage: &'static str, error: io::Error) -> Self {
        Self {
            stage,
            error,
            logged: false,
        }
    }

    fn logged(stage: &'static str, error: io::Error) -> Self {
        Self {
            stage,
            error,
            logged: true,
        }
    }
}

struct TunResources {
    pipeline: Option<CorePipeline>,
    routes: Option<Arc<RouteTable>>,
    takeover: Option<RouteTakeover>,
    dns_filter: Option<DnsLeakFilter>,
    system_dns: Option<SystemDnsLease>,
    system_dns_manager: Option<SystemDnsTakeover>,
    cleanup_attempted: bool,
}

impl TunResources {
    fn new(pipeline: Option<CorePipeline>) -> Self {
        Self {
            pipeline,
            routes: None,
            takeover: None,
            dns_filter: None,
            system_dns: None,
            system_dns_manager: None,
            cleanup_attempted: false,
        }
    }

    fn has_pending_resources(&self) -> bool {
        self.routes.is_some()
            || self.takeover.is_some()
            || self.dns_filter.is_some()
            || self.system_dns.is_some()
    }

    fn cleanup_all(&mut self) -> io::Result<()> {
        self.cleanup_attempted = true;
        if let Some(pipeline) = self.pipeline.take() {
            pipeline.set_active_route_table(None);
        }
        let system_dns_manager = self.system_dns_manager.clone();
        cleanup_four_resources(
            &mut self.takeover,
            RouteTakeover::cleanup,
            &mut self.dns_filter,
            DnsLeakFilter::cleanup,
            &mut self.routes,
            shutdown_route_table,
            &mut self.system_dns,
            move |lease| {
                if let Some(manager) = system_dns_manager {
                    manager.restore(lease)
                } else if lease.is_some() {
                    Err(io::Error::other("系统 DNS 租约缺少管理器"))
                } else {
                    Ok(())
                }
            },
        )
    }
}

impl Drop for TunResources {
    fn drop(&mut self) {
        if !self.cleanup_attempted
            && let Err(error) = self.cleanup_all()
        {
            vague_common::log::error(format_args!("回收网络模块TUN 数据面资源失败：{error}"));
        }
    }
}

fn start_resource_cleanup(
    resources: Option<TunResources>,
) -> JoinHandle<(Option<TunResources>, io::Result<()>)> {
    spawn_cleanup_task(move || {
        let mut resources = resources;
        let cleanup_result = resources.as_mut().map_or(Ok(()), TunResources::cleanup_all);
        (resources, cleanup_result)
    })
}

fn start_route_shutdown(routes: Option<Arc<RouteTable>>) -> JoinHandle<io::Result<()>> {
    spawn_cleanup_task(move || routes.map_or(Ok(()), |routes| routes.request_shutdown()))
}

fn unpack_cleanup_result(
    result: Result<(Option<TunResources>, io::Result<()>), JoinError>,
) -> (Option<TunResources>, io::Result<()>) {
    match result {
        Ok(result) => result,
        Err(error) => (
            None,
            Err(io::Error::other(format!(
                "网络模块数据面清理线程失败：{error}"
            ))),
        ),
    }
}

async fn cleanup_device_and_resources(
    device: TunDevice,
    resources: Option<TunResources>,
    service_shutdown: Option<&watch::Sender<bool>>,
) -> (io::Result<()>, Option<io::Error>) {
    if let Some(shutdown) = service_shutdown {
        shutdown.send_replace(true);
    }
    device.io_stop_handle().send_replace(true);
    let route_shutdown_task = start_route_shutdown(
        resources
            .as_ref()
            .and_then(|resources| resources.routes.as_ref().cloned()),
    );
    let cleanup_task = start_resource_cleanup(resources);
    let (close_result, route_shutdown_result, cleanup_task_result) =
        tokio::join!(device.close(), route_shutdown_task, cleanup_task);

    let mut parallel_error = unpack_route_shutdown_result(route_shutdown_result).err();
    let (mut resources, initial_cleanup_result) = unpack_cleanup_result(cleanup_task_result);
    let mut resource_cleanup_error = initial_cleanup_result.err();
    if resources
        .as_ref()
        .is_some_and(TunResources::has_pending_resources)
    {
        let (remaining, retry_result) =
            unpack_cleanup_result(start_resource_cleanup(resources.take()).await);
        resources = remaining;
        match retry_result {
            Ok(()) => resource_cleanup_error = None,
            Err(error) => {
                append_cleanup_error(&mut resource_cleanup_error, "复核回收失败", error);
            }
        }
    }
    drop(resources);
    if let Some(error) = resource_cleanup_error {
        append_cleanup_error(&mut parallel_error, "资源回收失败", error);
    }
    (close_result, parallel_error)
}

struct FlowInputs {
    pipeline: CorePipeline,
    core_control: TunCoreFlowControl,
    system_dns: SystemDnsTakeover,
}

struct LiveSnapshot {
    control: DataPlaneControl,
    current: Arc<DataPlaneSnapshot>,
    core_control: TunCoreFlowControl,
    snapshot_revision: u64,
    tun_active_revision: u64,
    core_unavailable_revision: u64,
}

impl LiveSnapshot {
    async fn apply(&mut self) -> io::Result<bool> {
        let inputs = self.control.inputs();
        if inputs.core_unavailable_revision > self.core_unavailable_revision {
            self.stop_core_flows(inputs.core_unavailable_revision)
                .await?;
            self.core_unavailable_revision = inputs.core_unavailable_revision;
        }

        let Some(snapshot) = inputs.snapshot else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TUN 数据面快照在运行时被清空",
            ));
        };
        if inputs.snapshot_revision <= self.snapshot_revision {
            return Ok(false);
        }
        snapshot
            .validate()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TUN 数据面快照校验失败"))?;

        if needs_tun_restart(&self.current, &snapshot) {
            self.current = snapshot;
            self.snapshot_revision = inputs.snapshot_revision;
            self.control.set_tun_ready(self.snapshot_revision, false);
            self.control.publish_state(DataPlaneState::Starting);
            return Ok(true);
        }

        let ss_proxy = ss_proxy_config(&snapshot);
        let input_revision = self.core_control.publish(ss_proxy);
        self.core_control.wait_applied(input_revision).await?;
        self.current = snapshot;
        self.snapshot_revision = inputs.snapshot_revision;
        self.tun_active_revision = inputs.snapshot_revision;
        self.control.set_tun_active(self.tun_active_revision, true);

        if inputs.core_unavailable_revision > inputs.snapshot_revision {
            self.stop_core_flows(inputs.core_unavailable_revision)
                .await?;
            self.core_unavailable_revision = inputs.core_unavailable_revision;
        } else {
            self.control.set_tun_ready(self.snapshot_revision, true);
        }
        Ok(false)
    }

    async fn stop_core_flows(&self, event_revision: u64) -> io::Result<()> {
        stop_core_flows_with_callbacks(
            &self.core_control,
            event_revision,
            || self.control.set_tun_ready(self.snapshot_revision, false),
            |entry, revision| self.control.acknowledge_core_unavailable(entry, revision),
        )
        .await
    }
}

async fn stop_core_flows_with_callbacks(
    core_control: &TunCoreFlowControl,
    event_revision: u64,
    mark_tun_not_ready: impl FnOnce(),
    acknowledge: impl FnOnce(super::server::DataPlaneEntry, u64),
) -> io::Result<()> {
    mark_tun_not_ready();
    let flow_revision = core_control.mark_unavailable();
    core_control.wait_unavailable(flow_revision).await?;
    acknowledge(super::server::DataPlaneEntry::Tun, event_revision);
    Ok(())
}

type ReadyFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'static>>;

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
    let (mut snapshot, mut snapshot_revision) =
        match wait_for_initial_snapshot(&mut data_plane, &mut shutdown).await {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => {
                data_plane.set_tun_ready(data_plane.inputs().snapshot_revision, false);
                return Ok(());
            }
            Err(error) => {
                let snapshot = data_plane.snapshot();
                data_plane.log_tun_failure("初始运行快照等待", &error, snapshot.as_deref());
                data_plane.publish_state(DataPlaneState::Failed);
                return Err(sanitize_module_failure(
                    &data_plane,
                    error,
                    snapshot.as_deref(),
                ));
            }
        };

    loop {
        if *shutdown.borrow() {
            data_plane.set_tun_ready(snapshot_revision, false);
            return Ok(());
        }

        if !snapshot.tun.enabled {
            data_plane.set_tun_ready(snapshot_revision, false);
            snapshot = match wait_for_snapshot_update(&mut data_plane, &mut shutdown, &snapshot)
                .await
            {
                Ok(Some((snapshot, revision))) => {
                    snapshot_revision = revision;
                    snapshot
                }
                Ok(None) => {
                    data_plane.set_tun_ready(snapshot_revision, false);
                    return Ok(());
                }
                Err(error) => {
                    data_plane.log_tun_failure("运行快照更新等待", &error, Some(snapshot.as_ref()));
                    data_plane.publish_state(DataPlaneState::Failed);
                    return Err(sanitize_module_failure(
                        &data_plane,
                        error,
                        Some(snapshot.as_ref()),
                    ));
                }
            };
            continue;
        }

        data_plane.set_tun_ready(snapshot_revision, false);
        data_plane.publish_state(DataPlaneState::Starting);
        match run_tun_snapshot(
            &snapshot,
            snapshot_revision,
            shutdown.clone(),
            data_plane.clone(),
            pipeline.clone(),
        )
        .await
        {
            Ok(Some((next_snapshot, next_revision))) => {
                snapshot = next_snapshot;
                snapshot_revision = next_revision;
            }
            Ok(None) => {
                data_plane.set_tun_ready(snapshot_revision, false);
                return Ok(());
            }
            Err(error) => {
                data_plane.publish_state(DataPlaneState::Failed);
                return Err(sanitize_module_failure(
                    &data_plane,
                    error,
                    Some(snapshot.as_ref()),
                ));
            }
        }
    }
}

async fn wait_for_initial_snapshot(
    data_plane: &mut DataPlaneControl,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<Option<(Arc<DataPlaneSnapshot>, u64)>, ModuleFailure> {
    loop {
        if *shutdown.borrow() {
            return Ok(None);
        }
        let inputs = data_plane.inputs();
        if let Some(snapshot) = inputs.snapshot {
            snapshot
                .validate()
                .map_err(|_| ModuleFailure::initialization(invalid_snapshot_error()))?;
            return Ok(Some((snapshot, inputs.snapshot_revision)));
        }

        tokio::select! {
            biased;
            _ = wait_for_shutdown(shutdown) => return Ok(None),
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
) -> Result<Option<(Arc<DataPlaneSnapshot>, u64)>, ModuleFailure> {
    loop {
        if *shutdown.borrow() {
            return Ok(None);
        }
        let inputs = data_plane.inputs();
        if let Some(snapshot) = inputs.snapshot
            && !Arc::ptr_eq(current, &snapshot)
        {
            snapshot
                .validate()
                .map_err(|_| ModuleFailure::runtime(invalid_snapshot_error()))?;
            return Ok(Some((snapshot, inputs.snapshot_revision)));
        }

        tokio::select! {
            biased;
            _ = wait_for_shutdown(shutdown) => return Ok(None),
            changed = data_plane.snapshots_changed() => {
                changed.map_err(|_| ModuleFailure::runtime(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "等待 TUN 数据面更新时控制通道已关闭",
                )))?;
            }
        }
    }
}

async fn run_tun_snapshot(
    snapshot: &Arc<DataPlaneSnapshot>,
    snapshot_revision: u64,
    shutdown: watch::Receiver<bool>,
    data_plane: DataPlaneControl,
    pipeline: CorePipeline,
) -> Result<Option<(Arc<DataPlaneSnapshot>, u64)>, ModuleFailure> {
    if *shutdown.borrow() {
        return Ok(None);
    }
    if !snapshot.tun.enabled {
        return Ok(Some((Arc::clone(snapshot), snapshot_revision)));
    }

    let prepared_tun = tun::prepare(TunConfig {
        device: &snapshot.tun.device,
        mtu: snapshot.tun.mtu,
    })
    .await
    .map_err(|error| {
        data_plane.log_tun_failure("TUN 设备准备", &error, Some(snapshot.as_ref()));
        ModuleFailure::initialization(sanitize_io_error(
            &data_plane,
            error,
            Some(snapshot.as_ref()),
        ))
    })?;

    let route_baseline = tokio::task::spawn_blocking(RouteSnapshot::capture_system)
        .await
        .map_err(|error| io::Error::other(format!("读取 TUN 创建前路由冲突快照任务失败：{error}")))
        .and_then(|snapshot| snapshot)
        .map_err(|error| {
            data_plane.log_tun_failure("路由准备", &error, Some(snapshot.as_ref()));
            ModuleFailure::initialization(sanitize_io_error(
                &data_plane,
                error,
                Some(snapshot.as_ref()),
            ))
        })?;

    let device = tun::open_prepared(prepared_tun).await.map_err(|error| {
        data_plane.log_tun_failure("TUN 设备创建", &error, Some(snapshot.as_ref()));
        let is_name_conflict = tun::is_named_device_conflict(&error);
        let error = sanitize_io_error(&data_plane, error, Some(snapshot.as_ref()));
        if is_name_conflict {
            ModuleFailure::tun_device_name_conflict(error)
        } else {
            ModuleFailure::initialization(error)
        }
    })?;

    let mut resources = TunResources::new(Some(pipeline.clone()));
    let flow_inputs = match prepare_flow_inputs(
        snapshot,
        &device,
        &route_baseline,
        &mut resources,
        &data_plane,
        &pipeline,
    ) {
        Ok(inputs) => inputs,
        Err(failure) => {
            if !failure.logged {
                data_plane.log_tun_failure(failure.stage, &failure.error, Some(snapshot.as_ref()));
            }
            let result = close_after_initialization_failure(
                device,
                Some(resources),
                sanitize_io_error(&data_plane, failure.error, Some(snapshot.as_ref())),
            )
            .await;
            return Err(sanitize_module_failure(
                &data_plane,
                result,
                Some(snapshot.as_ref()),
            ));
        }
    };

    let inputs = data_plane.inputs();
    let core_unavailable_revision = inputs.core_unavailable_revision;
    if !inputs.core_available {
        let revision = flow_inputs.core_control.mark_unavailable();
        if let Err(error) = flow_inputs.core_control.wait_unavailable(revision).await {
            data_plane.log_tun_failure("核心停止确认", &error, Some(snapshot.as_ref()));
            drop(flow_inputs);
            let result = close_after_initialization_failure(
                device,
                Some(resources),
                sanitize_io_error(&data_plane, error, Some(snapshot.as_ref())),
            )
            .await;
            return Err(sanitize_module_failure(
                &data_plane,
                result,
                Some(snapshot.as_ref()),
            ));
        }
        data_plane.acknowledge_core_unavailable(
            super::server::DataPlaneEntry::Tun,
            inputs.core_unavailable_revision,
        );
    }

    let ready_control = flow_inputs.core_control.clone();
    let ready: ReadyFuture = Box::pin(async move { ready_control.wait_ready().await });
    let system_dns = flow_inputs.system_dns;
    let live = LiveSnapshot {
        control: data_plane.clone(),
        current: Arc::clone(snapshot),
        core_control: flow_inputs.core_control.clone(),
        snapshot_revision,
        tun_active_revision: snapshot_revision,
        core_unavailable_revision,
    };
    let (icmp_tx, icmp_rx) = mpsc::channel(ICMP_UNREACHABLE_CHANNEL_CAPACITY);
    let (icmp_inject_tx, icmp_inject_rx) = mpsc::channel(ICMP_INJECT_CHANNEL_CAPACITY);
    let service = move |tcp, udp, service_shutdown| async move {
        run_tun_inbound_with_icmp(
            tcp,
            udp,
            flow_inputs.pipeline,
            TunSessionContext::new(TunSessionId::new(), service_shutdown),
            flow_inputs.core_control,
            None,
            Some(icmp_rx),
            Some(icmp_inject_tx),
        )
        .await
    };

    run_device(
        device,
        shutdown,
        service,
        Some(resources),
        Some(live),
        Some(ready),
        Some(system_dns),
        Some(icmp_tx),
        Some(icmp_inject_rx),
    )
    .await
}

fn prepare_flow_inputs(
    snapshot: &DataPlaneSnapshot,
    device: &TunDevice,
    route_baseline: &RouteSnapshot,
    resources: &mut TunResources,
    data_plane: &DataPlaneControl,
    pipeline: &CorePipeline,
) -> Result<FlowInputs, TunInitializationFailure> {
    let routes = Arc::new(
        RouteTable::new(device)
            .map_err(|error| TunInitializationFailure::new("路由准备", error))?,
    );
    resources.routes = Some(Arc::clone(&routes));

    let system_dns = SystemDnsTakeover::prepare(
        device.routing_identity().if_index,
        device.name(),
        std::net::Ipv4Addr::new(198, 18, 0, 2),
        std::net::Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 2),
    )
    .map_err(|error| TunInitializationFailure::new("系统 DNS 配置校验", error))?;

    let network_exclusions = parse_network_exclusions(&snapshot.tun.exclude_addresses)
        .map_err(|error| TunInitializationFailure::new("运行配置准备", error))?;
    let takeover = RouteTakeover::prepare(device, &routes, route_baseline, &network_exclusions)
        .map_err(|error| TunInitializationFailure::new("路由准备", error))?;
    resources.takeover = Some(takeover);

    let ss_proxy = ss_proxy_config(snapshot);
    let exclusion_rules = Arc::new(
        ExclusionRules::from_clash_and_self(&[], Path::new(&snapshot.clash_executable))
            .map_err(|error| TunInitializationFailure::new("程序排除规则准备", error))?,
    );
    pipeline.set_active_route_table(Some(Arc::clone(&routes)));
    pipeline.update_tun_exclusions(TunExclusions::with_cidr_exclusions(
        Arc::clone(&exclusion_rules),
        &network_exclusions,
    ));

    let helper_executable = std::env::current_exe()
        .map_err(|error| TunInitializationFailure::new("防泄漏规则输入准备", error))?;
    let filter_config = DnsLeakFilterConfig {
        tun_name: device.name().to_owned(),
        route_interface_index: device.routing_identity().if_index,
        app_paths: vec![PathBuf::from(&snapshot.clash_executable), helper_executable],
    };
    let mut takeover = resources.takeover.take();
    // DNS 防泄漏规则与接管路由无前后依赖，并行提交以缩短 TUN 启动耗时。
    let (filter_result, takeover_result) = std::thread::scope(|scope| {
        let filter_task = scope.spawn(|| DnsLeakFilter::install(&filter_config));
        let takeover_result = match takeover.as_mut() {
            Some(takeover) => takeover.commit(),
            None => Err(io::Error::other("接管路由初始化状态丢失")),
        };
        let filter_result = filter_task
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("DNS 防泄漏规则安装线程异常结束")));
        (filter_result, takeover_result)
    });
    // 无论哪一步失败都先写回已创建/修改的资源句柄，保证失败清理完整回滚。
    resources.takeover = takeover;
    match filter_result {
        Ok(filter) => resources.dns_filter = Some(filter),
        Err(error) => {
            data_plane.log_tun_failure("DNS 防泄漏规则安装", &error, Some(snapshot));
            return Err(TunInitializationFailure::logged(
                "DNS 防泄漏规则安装",
                error,
            ));
        }
    }
    takeover_result.map_err(|error| TunInitializationFailure::new("路由提交", error))?;

    let core_control = TunCoreFlowControl::new(ss_proxy);
    Ok(FlowInputs {
        pipeline: pipeline.clone(),
        core_control,
        system_dns,
    })
}

fn parse_network_exclusions(values: &[String]) -> io::Result<Arc<[smoltcp::wire::IpCidr]>> {
    values
        .iter()
        .map(|value| {
            let (address, prefix) =
                super::protocol::parse_ip_cidr(value).ok_or_else(invalid_snapshot_error)?;
            let address = match address {
                IpAddr::V4(address) => smoltcp::wire::IpAddress::Ipv4(address),
                IpAddr::V6(address) => smoltcp::wire::IpAddress::Ipv6(address),
            };
            Ok(smoltcp::wire::IpCidr::new(address, prefix))
        })
        .collect::<io::Result<Vec<_>>>()
        .map(Into::into)
}

fn ss_proxy_config(snapshot: &DataPlaneSnapshot) -> SsProxyConfig {
    SsProxyConfig::with_user_psks(
        snapshot.ss_proxy.endpoint,
        snapshot.ss_proxy.password.clone(),
        snapshot.ss_proxy.user_psks.clone(),
    )
}

fn needs_tun_restart(current: &DataPlaneSnapshot, next: &DataPlaneSnapshot) -> bool {
    current.tun != next.tun || current.clash_executable != next.clash_executable
}

fn invalid_snapshot_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "TUN 数据面快照字段无效")
}

fn sanitize_io_error(
    data_plane: &DataPlaneControl,
    error: io::Error,
    snapshot: Option<&DataPlaneSnapshot>,
) -> io::Error {
    io::Error::new(
        error.kind(),
        data_plane.sanitize_error(&error.to_string(), snapshot),
    )
}

fn sanitize_module_failure(
    data_plane: &DataPlaneControl,
    failure: ModuleFailure,
    snapshot: Option<&DataPlaneSnapshot>,
) -> ModuleFailure {
    match failure {
        ModuleFailure::Initialization(error) => {
            ModuleFailure::initialization(sanitize_io_error(data_plane, error, snapshot))
        }
        ModuleFailure::TunDeviceNameConflict(error) => {
            ModuleFailure::tun_device_name_conflict(sanitize_io_error(data_plane, error, snapshot))
        }
        ModuleFailure::Runtime(error) => {
            ModuleFailure::runtime(sanitize_io_error(data_plane, error, snapshot))
        }
        ModuleFailure::Shutdown(error) => {
            ModuleFailure::shutdown(sanitize_io_error(data_plane, error, snapshot))
        }
    }
}

async fn close_after_initialization_failure(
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

fn combine_cleanup_results(first: io::Result<()>, second: io::Result<()>) -> io::Result<()> {
    match (first, second) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(first), Err(second)) => Err(io::Error::other(format!("{first}；{second}"))),
    }
}

fn build_connection_reset_filter(snapshot: &DataPlaneSnapshot) -> ConnectionResetFilter {
    let mut filter = ConnectionResetFilter::new();
    filter.exclude_pid(std::process::id());
    filter.exclude_executable(Path::new(&snapshot.clash_executable));
    filter.exclude_ip(snapshot.ss_proxy.endpoint.ip());
    for value in &snapshot.tun.exclude_addresses {
        if let Some((IpAddr::V4(addr), prefix)) = super::protocol::parse_ip_cidr(value) {
            filter.exclude_ipv4_cidr(addr, prefix);
        }
    }
    filter
}

fn spawn_existing_connection_reset(snapshot: &DataPlaneSnapshot) {
    let filter = build_connection_reset_filter(snapshot);
    tokio::spawn(async move {
        match tokio::task::spawn_blocking(move || reset_existing_connections(&filter)).await {
            Ok(Ok(_summary)) => {}
            Ok(Err(error)) => {
                vague_common::log::error(format_args!("TUN 就绪后重置存量连接失败：{error}"));
            }
            Err(error) => {
                vague_common::log::error(format_args!("TUN 存量连接重置任务异常结束：{error}"));
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_device<F, Fut>(
    device: TunDevice,
    mut shutdown: watch::Receiver<bool>,
    service: F,
    mut resources: Option<TunResources>,
    mut live: Option<LiveSnapshot>,
    mut ready: Option<ReadyFuture>,
    system_dns: Option<SystemDnsTakeover>,
    icmp_unreachable: Option<mpsc::Sender<SocketAddr>>,
    icmp_inject: Option<mpsc::Receiver<Vec<u8>>>,
) -> Result<Option<(Arc<DataPlaneSnapshot>, u64)>, ModuleFailure>
where
    F: FnOnce(TcpStack, UdpStack, watch::Receiver<bool>) -> Fut + Send + 'static,
    Fut: Future<Output = io::Result<()>> + Send + 'static,
{
    let tun::NetstackParts {
        stack,
        runner,
        tcp,
        udp,
    } = match tun::build_netstack(device.mtu()) {
        Ok(parts) => parts,
        Err(error) => {
            let failure_context = live
                .as_ref()
                .map(|live| (live.control.clone(), Arc::clone(&live.current)));
            if let Some((control, snapshot)) = failure_context.as_ref() {
                control.log_tun_failure("netstack 初始化", &error, Some(snapshot.as_ref()));
            }
            let result = close_after_initialization_failure(device, resources.take(), error).await;
            return Err(match failure_context {
                Some((control, snapshot)) => {
                    sanitize_module_failure(&control, result, Some(snapshot.as_ref()))
                }
                None => result,
            });
        }
    };
    if let Some(live) = live.as_ref() {
        live.control.set_tun_active(live.tun_active_revision, true);
    }
    let health_probe = device.health_probe();
    let mut bridge =
        Box::pin(device.bridge_with_icmp(stack, shutdown.clone(), icmp_unreachable, icmp_inject));
    let mut runner_task = tokio::spawn(runner);
    let (service_shutdown, service_shutdown_rx) = watch::channel(false);
    let mut service_task = Box::pin(service(tcp, udp, service_shutdown_rx));
    let mut health_task = Some(health_probe());
    let mut next_health_check = Instant::now() + HEALTH_CHECK_INTERVAL;

    let event = loop {
        let has_health_task = health_task.is_some();
        let has_live_snapshot = live.is_some();
        let has_ready = ready.is_some();
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => break RuntimeEvent::Shutdown,
            result = &mut bridge => break RuntimeEvent::Bridge(result),
            result = &mut runner_task => break RuntimeEvent::Runner(result),
            result = &mut service_task => break RuntimeEvent::Service(result),
            changed = wait_for_live_snapshot(&mut live), if has_live_snapshot => {
                match changed {
                    Ok(()) => {
                        let apply = live
                            .as_mut()
                            .expect("活动 TUN 快照必须存在")
                            .apply();
                        tokio::select! {
                            biased;
                            _ = wait_for_shutdown(&mut shutdown) => break RuntimeEvent::Shutdown,
                            result = &mut bridge => break RuntimeEvent::Bridge(result),
                            result = &mut runner_task => break RuntimeEvent::Runner(result),
                            result = &mut service_task => break RuntimeEvent::Service(result),
                            result = apply => match result {
                                Ok(true) => break RuntimeEvent::Reconfigure,
                                Ok(false) => continue,
                                Err(error) => break RuntimeEvent::Failure(error),
                            },
                        }
                    }
                    Err(error) => break RuntimeEvent::Failure(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("等待网络模块数据面更新失败：{error}"),
                    )),
                }
            }
            result = wait_for_service_ready(&mut ready), if has_ready => {
                match result {
                    Ok(()) => {
                        // 先完整取得并保存租约，再回到事件选择以处理可能到达的关闭信号。
                        if let Some(system_dns) = system_dns.as_ref()
                            && let Err(error) = apply_system_dns(system_dns, &mut resources).await {
                                break RuntimeEvent::InitializationFailure {
                                    stage: "系统 DNS 接管",
                                    error,
                                };
                            }
                        if let Some(live) = live.as_ref() {
                            live.control
                                .set_tun_ready(live.snapshot_revision, true);
                            spawn_existing_connection_reset(live.current.as_ref());
                        }
                        continue;
                    }
                    Err(error) => break RuntimeEvent::Failure(error),
                }
            }
            result = wait_for_health_task(&mut health_task), if has_health_task => {
                match result {
                    Ok(Ok(())) => {
                        health_task = None;
                        next_health_check = Instant::now() + HEALTH_CHECK_INTERVAL;
                    }
                    Ok(Err(error)) => {
                        health_task = None;
                        break RuntimeEvent::Failure(error);
                    }
                    Err(error) => {
                        health_task = None;
                        break RuntimeEvent::Failure(health_task_join_error(error));
                    }
                }
            }
            _ = tokio::time::sleep_until(next_health_check), if !has_health_task => {
                health_task = Some(health_probe());
                next_health_check = Instant::now() + HEALTH_CHECK_INTERVAL;
            }
        }
    };

    let runner_finished = matches!(&event, RuntimeEvent::Runner(_));
    let reconfigure = matches!(&event, RuntimeEvent::Reconfigure);
    let next_snapshot = if reconfigure {
        live.as_ref()
            .map(|live| (Arc::clone(&live.current), live.snapshot_revision))
    } else {
        None
    };
    let mut initialization_stage = None;
    let mut failure = match event {
        RuntimeEvent::Shutdown | RuntimeEvent::Reconfigure => None,
        RuntimeEvent::Bridge(Ok(())) => Some(unexpected_runtime_exit("TUN IP 包桥接")),
        RuntimeEvent::Bridge(Err(error))
            if *shutdown.borrow() && error.kind() == io::ErrorKind::Interrupted =>
        {
            None
        }
        RuntimeEvent::Bridge(Err(error)) => Some(error),
        RuntimeEvent::Runner(Ok(Ok(()))) if *shutdown.borrow() => None,
        RuntimeEvent::Runner(Ok(Err(error)))
            if *shutdown.borrow() && error.kind() == io::ErrorKind::Interrupted =>
        {
            None
        }
        RuntimeEvent::Runner(Ok(result)) => Some(runtime_task_error("官方 netstack", result)),
        RuntimeEvent::Runner(Err(error)) if error.is_cancelled() && *shutdown.borrow() => None,
        RuntimeEvent::Runner(Err(error)) => {
            Some(io::Error::other(format!("官方 netstack 任务失败：{error}")))
        }
        RuntimeEvent::Service(Ok(())) if *shutdown.borrow() => None,
        RuntimeEvent::Service(Err(error))
            if *shutdown.borrow() && error.kind() == io::ErrorKind::Interrupted =>
        {
            None
        }
        RuntimeEvent::Service(result) => Some(runtime_task_error("服务模块", result)),
        RuntimeEvent::Failure(error) => Some(error),
        RuntimeEvent::InitializationFailure { stage, error } => {
            initialization_stage = Some(stage);
            Some(error)
        }
    };
    if !*shutdown.borrow() {
        if let (Some(error), Some(live)) = (failure.as_ref(), live.as_ref()) {
            live.control.log_tun_failure(
                initialization_stage.unwrap_or("数据面服务运行"),
                error,
                Some(live.current.as_ref()),
            );
        }
        if let Some(live) = live.as_ref() {
            failure = failure
                .map(|error| sanitize_io_error(&live.control, error, Some(live.current.as_ref())));
        }
    }

    if !runner_finished {
        runner_task.abort();
    }
    drop(bridge);
    drop(service_task);
    if let Some(health_task) = health_task.take() {
        health_task.abort();
    }
    let (close_result, parallel_cleanup_error) =
        cleanup_device_and_resources(device, resources.take(), Some(&service_shutdown)).await;
    let mut cleanup_failure = close_result.err();
    if let Some(error) = parallel_cleanup_error {
        append_cleanup_error(
            &mut cleanup_failure,
            "网络模块数据面资源并行回收失败",
            error,
        );
    }
    if let Some(live) = live.as_ref() {
        live.control.set_tun_active(live.tun_active_revision, false);
    }

    if let Some(error) = cleanup_failure {
        return Err(ModuleFailure::shutdown(error));
    }
    match failure {
        None => Ok(next_snapshot),
        Some(error) if *shutdown.borrow() => Err(ModuleFailure::shutdown(error)),
        Some(error) if initialization_stage.is_some() => Err(ModuleFailure::initialization(error)),
        Some(error) => Err(ModuleFailure::runtime(error)),
    }
}

async fn wait_for_live_snapshot(
    live: &mut Option<LiveSnapshot>,
) -> Result<(), watch::error::RecvError> {
    match live.as_mut() {
        Some(live) => {
            let inputs = live.control.inputs();
            if inputs.snapshot_revision > live.snapshot_revision
                || inputs.core_unavailable_revision > live.core_unavailable_revision
            {
                return Ok(());
            }
            live.control.snapshots_changed().await
        }
        None => std::future::pending().await,
    }
}

async fn apply_system_dns(
    system_dns: &SystemDnsTakeover,
    resources: &mut Option<TunResources>,
) -> io::Result<()> {
    let Some(resources) = resources.as_mut() else {
        return Err(io::Error::other("TUN 系统 DNS 租约缺少资源所有者"));
    };
    if resources.system_dns.is_some() {
        return Err(io::Error::other("TUN 系统 DNS 租约已存在"));
    }

    resources.system_dns_manager = Some(system_dns.clone());
    let takeover = system_dns.clone();
    let lease = tokio::task::spawn_blocking(move || takeover.apply())
        .await
        .map_err(|error| io::Error::other(format!("系统 DNS 接管任务失败：{error}")))??;
    resources.system_dns = Some(lease);
    Ok(())
}

async fn wait_for_service_ready(ready: &mut Option<ReadyFuture>) -> io::Result<()> {
    let Some(waiter) = ready.as_mut() else {
        return std::future::pending().await;
    };
    waiter.as_mut().await?;
    *ready = None;
    Ok(())
}

fn unpack_route_shutdown_result(result: Result<io::Result<()>, JoinError>) -> io::Result<()> {
    match result {
        Ok(result) => result,
        Err(error) => Err(io::Error::other(format!(
            "网络模块路由停止信号线程失败：{error}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn cleanup_four_resources<T, U, V, W, F, G, H, I>(
    first: &mut Option<T>,
    cleanup_first: F,
    second: &mut Option<U>,
    cleanup_second: G,
    third: &mut Option<V>,
    cleanup_third: H,
    fourth: &mut Option<W>,
    cleanup_fourth: I,
) -> io::Result<()>
where
    T: Send,
    U: Send,
    V: Send,
    W: Send,
    F: FnOnce(&mut T) -> io::Result<()> + Send,
    G: FnOnce(&mut U) -> io::Result<()> + Send,
    H: FnOnce(&mut Option<V>) -> io::Result<()> + Send,
    I: FnOnce(&mut Option<W>) -> io::Result<()> + Send,
{
    std::thread::scope(|scope| {
        let first = first
            .is_some()
            .then(|| scope.spawn(move || cleanup_optional_resource(first, cleanup_first)));
        let second = second
            .is_some()
            .then(|| scope.spawn(move || cleanup_optional_resource(second, cleanup_second)));
        let third = third
            .is_some()
            .then(|| scope.spawn(move || cleanup_third(third)));
        let fourth = fourth
            .is_some()
            .then(|| scope.spawn(move || cleanup_fourth(fourth)));
        let first_result = first.map_or(Ok(()), |task| {
            collect_cleanup_thread(task.join(), "接管路由")
        });
        let second_result = second.map_or(Ok(()), |task| {
            collect_cleanup_thread(task.join(), "DNS 防泄漏规则")
        });
        let third_result = third.map_or(Ok(()), |task| {
            collect_cleanup_thread(task.join(), "原始路由视图")
        });
        let fourth_result = fourth.map_or(Ok(()), |task| {
            collect_cleanup_thread(task.join(), "系统 DNS 租约")
        });
        combine_cleanup_results(
            combine_cleanup_results(
                combine_cleanup_results(first_result, second_result),
                third_result,
            ),
            fourth_result,
        )
    })
}

fn spawn_cleanup_task<T>(cleanup: impl FnOnce() -> T + Send + 'static) -> JoinHandle<T>
where
    T: Send + 'static,
{
    tokio::task::spawn_blocking(cleanup)
}

fn collect_cleanup_thread(
    result: std::thread::Result<io::Result<()>>,
    name: &str,
) -> io::Result<()> {
    result.map_err(|_| io::Error::other(format!("{name}清理线程异常结束")))?
}

fn shutdown_route_table(routes: &mut Option<Arc<RouteTable>>) -> io::Result<()> {
    let result = routes
        .as_ref()
        .map_or(Ok(()), |routes| routes.shutdown_shared());
    if result.is_ok() {
        *routes = None;
    }
    result
}

fn cleanup_optional_resource<T>(
    resource: &mut Option<T>,
    cleanup: impl FnOnce(&mut T) -> io::Result<()>,
) -> io::Result<()> {
    let Some(value) = resource.as_mut() else {
        return Ok(());
    };
    cleanup(value)?;
    *resource = None;
    Ok(())
}

fn append_cleanup_error(first: &mut Option<io::Error>, context: &str, error: io::Error) {
    let next = io::Error::other(format!("{context}：{error}"));
    *first = Some(match first.take() {
        Some(previous) => io::Error::other(format!("{previous}；{next}")),
        None => next,
    });
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stopped| *stopped).await;
}

async fn wait_for_health_task(
    task: &mut Option<JoinHandle<io::Result<()>>>,
) -> Result<io::Result<()>, JoinError> {
    match task {
        Some(task) => (&mut *task).await,
        None => std::future::pending().await,
    }
}

fn runtime_task_error(name: &str, result: io::Result<()>) -> io::Error {
    match result {
        Ok(()) => unexpected_runtime_exit(name),
        Err(error) => error,
    }
}

fn health_task_join_error(error: JoinError) -> io::Error {
    io::Error::other(format!("TUN 设备状态检查任务失败：{error}"))
}

fn unexpected_runtime_exit(name: &str) -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, format!("{name}意外结束"))
}

#[cfg(test)]
#[path = "tun_test.rs"]
pub(crate) mod tests;
