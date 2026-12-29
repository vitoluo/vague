use std::{io, path::Path, sync::Arc};

use tokio::task::{JoinError, JoinHandle};
use vague_core::{
    dns::{
        leak_filter::DnsLeakFilter,
        system_takeover::{SystemDnsLease, SystemDnsTakeover},
    },
    pipeline::CorePipeline,
    routing::{RouteTable, takeover::RouteTakeover},
    tun::TunDevice,
};
use vague_ipc::DataPlaneSnapshot;
use vague_platform::connection_reset::{ConnectionResetFilter, reset_existing_connections};

pub(in crate::daemon::tun) struct TunResources {
    pub(super) pipeline: Option<CorePipeline>,
    pub(super) routes: Option<Arc<RouteTable>>,
    pub(super) takeover: Option<RouteTakeover>,
    pub(super) dns_filter: Option<DnsLeakFilter>,
    pub(super) system_dns: Option<(SystemDnsTakeover, SystemDnsLease)>,
    cleanup_attempted: bool,
}

impl TunResources {
    pub(super) fn new(pipeline: Option<CorePipeline>) -> Self {
        Self {
            pipeline,
            routes: None,
            takeover: None,
            dns_filter: None,
            system_dns: None,
            cleanup_attempted: false,
        }
    }

    pub(super) fn cleanup_all(&mut self) -> io::Result<()> {
        self.cleanup_attempted = true;
        if let Some(pipeline) = self.pipeline.take() {
            pipeline.set_active_route_table(None);
        }
        cleanup_four_resources(
            &mut self.takeover,
            RouteTakeover::cleanup,
            &mut self.dns_filter,
            DnsLeakFilter::cleanup,
            &mut self.routes,
            shutdown_route_table,
            &mut self.system_dns,
            |entry| {
                let Some((manager, lease)) = entry.take() else {
                    return Ok(());
                };
                let mut lease = Some(lease);
                let result = manager.restore(&mut lease);
                if let Some(remaining) = lease {
                    *entry = Some((manager, remaining));
                }
                result
            },
        )
    }
}

impl Drop for TunResources {
    fn drop(&mut self) {
        if !self.cleanup_attempted
            && let Err(error) = self.cleanup_all()
        {
            vague_common::log::error(format_args!("回收网络模块 TUN 数据面资源失败：{error}"));
        }
    }
}

fn start_resource_cleanup(resources: Option<TunResources>) -> JoinHandle<io::Result<()>> {
    tokio::task::spawn_blocking(move || {
        let mut resources = resources;
        let cleanup_result = resources.as_mut().map_or(Ok(()), TunResources::cleanup_all);
        drop(resources);
        cleanup_result
    })
}

fn start_route_shutdown(routes: Option<Arc<RouteTable>>) -> JoinHandle<io::Result<()>> {
    tokio::task::spawn_blocking(move || routes.map_or(Ok(()), |routes| routes.request_shutdown()))
}

fn unpack_blocking_result(result: Result<io::Result<()>, JoinError>, label: &str) -> io::Result<()> {
    match result {
        Ok(result) => result,
        Err(error) => Err(io::Error::other(format!("{label}：{error}"))),
    }
}

pub(super) fn unpack_route_shutdown_result(result: Result<io::Result<()>, JoinError>) -> io::Result<()> {
    unpack_blocking_result(result, "网络模块路由停止信号线程失败")
}

pub(super) async fn cleanup_device_and_resources(
    device: TunDevice,
    resources: Option<TunResources>,
    service_shutdown: Option<&tokio::sync::watch::Sender<bool>>,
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
    if let Err(error) = unpack_blocking_result(cleanup_task_result, "网络模块数据面清理线程失败")
    {
        append_cleanup_error(&mut parallel_error, "资源回收失败", error);
    }
    (close_result, parallel_error)
}

pub(super) async fn apply_system_dns(
    system_dns: &SystemDnsTakeover,
    resources: &mut Option<TunResources>,
) -> io::Result<()> {
    let Some(resources) = resources.as_mut() else {
        return Err(io::Error::other("TUN 系统 DNS 租约缺少资源所有者"));
    };
    if resources.system_dns.is_some() {
        return Err(io::Error::other("TUN 系统 DNS 租约已存在"));
    }

    let takeover = system_dns.clone();
    let lease = tokio::task::spawn_blocking(move || takeover.apply())
        .await
        .map_err(|error| io::Error::other(format!("系统 DNS 接管任务失败：{error}")))??;
    resources.system_dns = Some((system_dns.clone(), lease));
    Ok(())
}

pub(super) fn build_connection_reset_filter(
    snapshot: &DataPlaneSnapshot,
    exclusions: &[smoltcp::wire::IpCidr],
    fake_ipv4_pool: (std::net::Ipv4Addr, u8),
) -> ConnectionResetFilter {
    let mut filter = ConnectionResetFilter::new();
    filter.exclude_pid(std::process::id());
    filter.exclude_executable(Path::new(&snapshot.clash_executable));
    filter.exclude_ip(snapshot.ss_proxy.endpoint.ip());
    filter.exclude_tun_ipv4_cidr(fake_ipv4_pool.0, fake_ipv4_pool.1);
    for cidr in exclusions {
        if let smoltcp::wire::IpCidr::Ipv4(v4) = cidr {
            filter.exclude_ipv4_cidr(v4.address(), v4.prefix_len());
        }
    }
    filter
}

pub(super) fn spawn_existing_connection_reset(
    snapshot: &DataPlaneSnapshot,
    exclusions: &[smoltcp::wire::IpCidr],
    fake_ipv4_pool: (std::net::Ipv4Addr, u8),
) {
    let filter = build_connection_reset_filter(snapshot, exclusions, fake_ipv4_pool);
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

#[expect(
    clippy::too_many_arguments,
    reason = "TUN 资源装配需显式接收网卡、DNS、路由与提权守卫各独立组件"
)]
pub(super) fn cleanup_four_resources<T, U, V, W, F, G, H, I>(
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

pub(super) fn combine_cleanup_results(first: io::Result<()>, second: io::Result<()>) -> io::Result<()> {
    match (first, second) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(first), Err(second)) => Err(io::Error::other(format!("{first}；{second}"))),
    }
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

pub(super) fn append_cleanup_error(first: &mut Option<io::Error>, context: &str, error: io::Error) {
    let next = io::Error::other(format!("{context}：{error}"));
    *first = Some(match first.take() {
        Some(previous) => io::Error::other(format!("{previous}；{next}")),
        None => next,
    });
}
