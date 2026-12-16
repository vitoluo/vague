#[cfg(target_os = "linux")]
mod linux;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use route_manager::{Route, RouteManager};
use smoltcp::wire::{IpAddress, IpCidr};

use super::{RouteSnapshot, RouteTable};
use crate::platform;
use crate::tun::TunDevice;

#[cfg(target_os = "linux")]
const LINUX_ROUTE_TABLE: u8 = 240;
#[cfg(target_os = "linux")]
const LINUX_ROUTE_METRIC: u32 = 40_040;
#[cfg(target_os = "linux")]
const LINUX_BYPASS_TABLE: u32 = 254;
#[cfg(target_os = "linux")]
const LINUX_NETWORK_BYPASS_PRIORITY: u32 = 10;
#[cfg(target_os = "linux")]
const LINUX_RULE_PRIORITY: u32 = 32_765;

#[derive(Clone, Debug)]
struct ManagedRoute {
    destination: IpAddr,
    prefix: u8,
    gateway: Option<IpAddr>,
    if_index: u32,
    #[cfg(target_os = "macos")]
    if_scope: bool,
    #[cfg(target_os = "windows")]
    luid: Option<u64>,
    #[cfg(target_os = "linux")]
    table: u8,
    #[cfg(target_os = "linux")]
    pref_source: Option<IpAddr>,
    #[cfg(not(target_os = "macos"))]
    metric: Option<u32>,
    managed: bool,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
struct ManagedRule {
    ipv4: bool,
    table: u32,
    priority: u32,
    destination: Option<(IpAddr, u8)>,
    install: bool,
    managed: bool,
}

#[derive(Clone, Debug)]
struct TakeoverPlan {
    routes: Vec<ManagedRoute>,
    #[cfg(target_os = "linux")]
    rules: Vec<ManagedRule>,
}

/// 接管路由计划与生命周期句柄；提交前不写入系统路由。
pub struct RouteTakeover {
    plan: TakeoverPlan,
    commit_started: bool,
    finished: bool,
}

impl RouteTakeover {
    /// 基于 TUN 创建前的路由快照检查 Fake-IP 冲突并准备路由；本函数不安装路由。
    pub fn prepare(
        device: &TunDevice,
        routes: &RouteTable,
        pre_tun_routes: &RouteSnapshot,
        network_exclusions: &[IpCidr],
    ) -> io::Result<Self> {
        let identity = device.routing_identity();
        if routes.identity() != &identity {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN 设备与原始路由快照的会话身份不一致",
            ));
        }

        let addresses = platform::tun::non_session_addresses(&identity)?;
        check_fake_ip_conflicts(pre_tun_routes, &addresses)?;

        #[cfg(target_os = "macos")]
        let mut planned_routes = scoped_default_routes(pre_tun_routes);
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        let mut planned_routes = Vec::new();
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        planned_routes.extend(platform_network_bypass_routes(
            pre_tun_routes,
            network_exclusions,
        )?);
        planned_routes.extend(route_plan(&identity, network_exclusions));

        let plan = TakeoverPlan {
            routes: planned_routes,
            #[cfg(target_os = "linux")]
            rules: rule_plan(network_exclusions),
        };

        Ok(Self {
            plan,
            commit_started: false,
            finished: false,
        })
    }

    /// 写入接管路由，并在 Linux 上安装策略规则。
    pub fn commit(&mut self) -> io::Result<()> {
        if self.finished || self.commit_started {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "接管路由提交已开始或资源已回收",
            ));
        }
        self.commit_started = true;
        let existing_routes = list_routes()?;
        let mut manager = RouteManager::new()?;

        for index in 0..self.plan.routes.len() {
            if let Err(error) = self.add_route(index, &existing_routes, &mut manager) {
                return Err(self.fail_and_cleanup(error));
            }
        }

        #[cfg(target_os = "linux")]
        if let Err(error) =
            cleanup_stale_linux_routes(&self.plan.routes, &existing_routes, &mut manager)
        {
            return Err(self.fail_and_cleanup(error));
        }

        #[cfg(target_os = "linux")]
        {
            let rule_slots = self.plan.rules.iter().map(policy_rule).collect::<Vec<_>>();
            for rule in &mut self.plan.rules {
                rule.managed = rule.install;
            }
            if let Err(error) = linux::replace_add_rules(&rule_slots) {
                return Err(self.fail_and_cleanup(error));
            }
        }

        Ok(())
    }

    /// 回收本次运行安装的规则和路由。
    pub fn cleanup(&mut self) -> io::Result<()> {
        let result = cleanup_plan(&mut self.plan);
        if result.is_ok() {
            self.finished = true;
        }
        result
    }

    fn add_route(
        &mut self,
        index: usize,
        existing_routes: &[Route],
        manager: &mut RouteManager,
    ) -> io::Result<()> {
        let plan_entry = &self.plan.routes[index];
        let route = route_from_plan(plan_entry)?;
        #[cfg(target_os = "macos")]
        if plan_entry.if_scope {
            if scoped_route_exists_in(existing_routes, plan_entry)? {
                self.plan.routes[index].managed = false;
                return Ok(());
            }
        } else {
            replace_route_slot(manager, existing_routes, plan_entry)?;
        }
        #[cfg(not(target_os = "macos"))]
        replace_route_slot(manager, existing_routes, plan_entry)?;

        self.plan.routes[index].managed = true;
        manager.add(&route)
    }

    fn fail_and_cleanup(&mut self, cause: io::Error) -> io::Error {
        match self.cleanup() {
            Ok(()) => cause,
            Err(cleanup_error) => io::Error::other(format!(
                "接管路由提交失败：{cause}；本模块资源回收未完成：{cleanup_error}"
            )),
        }
    }
}

impl Drop for RouteTakeover {
    fn drop(&mut self) {
        if !self.finished
            && let Err(error) = self.cleanup()
        {
            crate::log::error(format_args!("回收本模块接管路由失败：{error}"));
        }
    }
}

fn check_fake_ip_conflicts(
    snapshot: &RouteSnapshot,
    interface_addresses: &[(IpAddr, u8)],
) -> io::Result<()> {
    let pools = [
        IpCidr::new(IpAddress::Ipv4(Ipv4Addr::new(198, 18, 0, 0)), 15),
        IpCidr::new(
            IpAddress::Ipv6(Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0)),
            48,
        ),
    ];

    for &(address, prefix) in interface_addresses {
        let cidr = ip_cidr(address, prefix).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("接口地址 {address} 的前缀长度 {prefix} 无效"),
            )
        })?;
        if pools
            .iter()
            .any(|pool| pool.contains_subnet(&cidr) || cidr.contains_subnet(pool))
        {
            return Err(fake_ip_conflict(format!(
                "接口地址/网段 {address}/{prefix}"
            )));
        }
    }

    for route in snapshot.ipv4().iter().chain(snapshot.ipv6()) {
        let Some(route_cidr) = ip_cidr(route.network(), route.prefix()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "原始路由快照包含无效前缀，无法安全检查 Fake-IP 冲突",
            ));
        };
        if pools.iter().any(|pool| pool.contains_subnet(&route_cidr)) {
            return Err(fake_ip_conflict(format!(
                "定向路由 {}/{}",
                route.network(),
                route.prefix()
            )));
        }
    }
    Ok(())
}

fn fake_ip_conflict(resource: String) -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrInUse,
        format!("Fake-IP 地址池与本机网络资源冲突，拒绝启动：{resource}"),
    )
}

fn ip_cidr(address: IpAddr, prefix: u8) -> Option<IpCidr> {
    let max_prefix = if address.is_ipv4() { 32 } else { 128 };
    (prefix <= max_prefix).then(|| IpCidr::new(IpAddress::from(address), prefix))
}

fn cidr_network(cidr: IpCidr) -> (IpAddr, u8) {
    match cidr {
        IpCidr::Ipv4(cidr) => (IpAddr::V4(cidr.network().address()), cidr.prefix_len()),
        IpCidr::Ipv6(cidr) => {
            let prefix = cidr.prefix_len();
            let masked = if prefix == 0 {
                0
            } else {
                u128::from(cidr.address()) & (u128::MAX << (128 - prefix))
            };
            (IpAddr::V6(Ipv6Addr::from(masked)), prefix)
        }
    }
}

fn route_plan(
    identity: &platform::tun::Identity,
    network_exclusions: &[IpCidr],
) -> Vec<ManagedRoute> {
    // Fake-IP 池路由比半默认路由更具体，确保池内目标进入 TUN。
    let prefixes = [
        (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1),
        (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1),
        (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1),
        (IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), 1),
        (IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15),
        (IpAddr::V6(Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0)), 48),
    ];
    prefixes
        .into_iter()
        .filter(|(destination, prefix)| {
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            {
                let target = IpCidr::new(IpAddress::from(*destination), *prefix);
                !network_exclusions
                    .iter()
                    .any(|cidr| cidr.contains_subnet(&target))
            }
            #[cfg(target_os = "linux")]
            {
                let _ = (destination, prefix, network_exclusions);
                true
            }
        })
        .map(|(destination, prefix)| ManagedRoute {
            destination,
            prefix,
            gateway: None,
            if_index: if cfg!(target_os = "windows") && destination.is_ipv6() {
                0
            } else {
                identity.if_index
            },
            #[cfg(target_os = "macos")]
            if_scope: false,
            #[cfg(target_os = "windows")]
            luid: Some(identity.luid),
            #[cfg(target_os = "linux")]
            table: LINUX_ROUTE_TABLE,
            #[cfg(target_os = "linux")]
            pref_source: None,
            #[cfg(target_os = "linux")]
            metric: Some(LINUX_ROUTE_METRIC),
            #[cfg(target_os = "windows")]
            metric: Some(0),
            managed: false,
        })
        .collect()
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn platform_network_bypass_routes(
    snapshot: &RouteSnapshot,
    network_exclusions: &[IpCidr],
) -> io::Result<Vec<ManagedRoute>> {
    let routes = snapshot
        .ipv4()
        .iter()
        .chain(snapshot.ipv6())
        .collect::<Vec<_>>();
    let mut planned = Vec::new();

    for cidr in network_exclusions {
        let (destination, prefix) = cidr_network(*cidr);
        if prefix == 0 {
            continue;
        }

        let exact_route_exists = routes.iter().any(|route| {
            route.network() == destination
                && route.prefix() == prefix
                && route_is_system_forwarding_candidate(route)
                && {
                    #[cfg(target_os = "macos")]
                    {
                        !route.if_scope()
                    }
                    #[cfg(target_os = "windows")]
                    {
                        true
                    }
                }
        });
        if exact_route_exists
            || planned.iter().any(|route: &ManagedRoute| {
                route.destination == destination && route.prefix == prefix
            })
        {
            continue;
        }

        let mut covering_routes = routes
            .iter()
            .copied()
            .filter(|route| {
                route.prefix() <= prefix
                    && route.contains(&destination)
                    && route_is_system_forwarding_candidate(route)
            })
            .collect::<Vec<_>>();
        #[cfg(target_os = "windows")]
        covering_routes.sort_by(|left, right| {
            right
                .prefix()
                .cmp(&left.prefix())
                .then_with(|| left.metric().unwrap_or(0).cmp(&right.metric().unwrap_or(0)))
        });
        #[cfg(target_os = "macos")]
        covering_routes.sort_by(|left, right| {
            right
                .prefix()
                .cmp(&left.prefix())
                .then_with(|| left.if_scope().cmp(&right.if_scope()))
        });
        let Some(route) = covering_routes.first().copied() else {
            continue;
        };
        let if_index = route
            .if_index()
            .filter(|index| *index != 0)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("系统级旁路网段 {destination}/{prefix} 的原始出口缺少接口索引"),
                )
            })?;

        #[cfg(target_os = "windows")]
        let luid = Some(route.luid().filter(|luid| *luid != 0).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("系统级旁路网段 {destination}/{prefix} 的原始出口缺少 LUID"),
            )
        })?);

        planned.push(ManagedRoute {
            destination,
            prefix,
            gateway: route.gateway().filter(|gateway| !gateway.is_unspecified()),
            if_index,
            #[cfg(target_os = "macos")]
            if_scope: false,
            #[cfg(target_os = "windows")]
            luid,
            #[cfg(target_os = "linux")]
            table: 0,
            #[cfg(target_os = "linux")]
            pref_source: None,
            #[cfg(target_os = "windows")]
            metric: Some(route.metric().unwrap_or(0)),
            managed: false,
        });
    }

    Ok(planned)
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn route_is_system_forwarding_candidate(route: &Route) -> bool {
    #[cfg(target_os = "macos")]
    if route.kind() != route_manager::RouteKind::Unicast {
        return false;
    }

    route.if_index().is_some_and(|index| index != 0)
}

#[cfg(target_os = "linux")]
fn cleanup_stale_linux_routes(
    plan: &[ManagedRoute],
    existing_routes: &[Route],
    manager: &mut RouteManager,
) -> io::Result<()> {
    let mut errors = Vec::new();
    for route in existing_routes.iter().filter(|route| {
        route.table() == LINUX_ROUTE_TABLE
            && !plan
                .iter()
                .any(|plan_entry| route_matches_plan(plan_entry, route))
    }) {
        if let Err(error) = manager.delete(route)
            && !is_route_not_found(&error)
        {
            errors.push(format!(
                "删除固定 Linux 路由表 {} 路由 {}/{} 失败：{error}",
                LINUX_ROUTE_TABLE,
                route.network(),
                route.prefix(),
            ));
        }
    }
    combine_cleanup_errors(errors)
}

#[cfg(target_os = "macos")]
/// 为接口绑定的 macOS socket 保留 TUN 接管前的默认出口。
fn scoped_default_routes(snapshot: &RouteSnapshot) -> Vec<ManagedRoute> {
    let routes: Vec<&Route> = snapshot.ipv4().iter().chain(snapshot.ipv6()).collect();
    let mut scoped_interfaces: Vec<(bool, u32)> = routes
        .iter()
        .filter(|route| {
            route.if_scope()
                && route.prefix() == 0
                && route.destination().is_unspecified()
                && route.kind() == route_manager::RouteKind::Unicast
        })
        .filter_map(|route| {
            route
                .if_index()
                .filter(|if_index| *if_index != 0)
                .map(|if_index| (route.destination().is_ipv4(), if_index))
        })
        .collect();
    let mut planned = Vec::new();

    for route in routes {
        if route.if_scope()
            || route.prefix() != 0
            || !route.destination().is_unspecified()
            || route.kind() != route_manager::RouteKind::Unicast
        {
            continue;
        }
        let Some(if_index) = route.if_index().filter(|if_index| *if_index != 0) else {
            continue;
        };
        let key = (route.destination().is_ipv4(), if_index);
        if scoped_interfaces.contains(&key) {
            continue;
        }
        scoped_interfaces.push(key);

        planned.push(ManagedRoute {
            destination: route.destination(),
            prefix: 0,
            gateway: route.gateway().filter(|gateway| !gateway.is_unspecified()),
            if_index,
            if_scope: true,
            managed: false,
        });
    }

    planned
}

#[cfg(target_os = "linux")]
fn rule_plan(network_exclusions: &[IpCidr]) -> Vec<ManagedRule> {
    let mut rules = Vec::with_capacity(network_exclusions.len() + 4);
    for ipv4 in [true, false] {
        rules.push(ManagedRule {
            ipv4,
            table: u32::from(LINUX_ROUTE_TABLE),
            priority: LINUX_RULE_PRIORITY,
            destination: None,
            install: true,
            managed: false,
        });
    }

    for cidr in network_exclusions {
        let (destination, prefix) = cidr_network(*cidr);
        let ipv4 = destination.is_ipv4();
        if rules.iter().any(|rule| {
            rule.install && rule.ipv4 == ipv4 && rule.destination == Some((destination, prefix))
        }) {
            continue;
        }
        rules.push(ManagedRule {
            ipv4,
            table: LINUX_BYPASS_TABLE,
            priority: LINUX_NETWORK_BYPASS_PRIORITY,
            destination: Some((destination, prefix)),
            install: true,
            managed: false,
        });
    }

    for ipv4 in [true, false] {
        if !rules.iter().any(|rule| {
            rule.ipv4 == ipv4
                && rule.table == LINUX_BYPASS_TABLE
                && rule.priority == LINUX_NETWORK_BYPASS_PRIORITY
                && rule.destination.is_some()
        }) {
            rules.push(ManagedRule {
                ipv4,
                table: LINUX_BYPASS_TABLE,
                priority: LINUX_NETWORK_BYPASS_PRIORITY,
                destination: None,
                install: false,
                managed: false,
            });
        }
    }

    rules
}

fn route_from_plan(plan_entry: &ManagedRoute) -> io::Result<Route> {
    let mut route = Route::new(plan_entry.destination, plan_entry.prefix);
    if let Some(gateway) = plan_entry.gateway {
        #[cfg(target_os = "macos")]
        let gateway = scoped_gateway(gateway, plan_entry.if_index)?;
        route = route.with_gateway(gateway);
    }
    if plan_entry.if_index != 0 {
        route = route.with_if_index(plan_entry.if_index);
    }
    #[cfg(target_os = "linux")]
    {
        route = route
            .with_table(plan_entry.table)
            .with_metric(plan_entry.metric.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Linux 接管路由缺少 metric")
            })?);
        if let Some(pref_source) = plan_entry.pref_source {
            route = route.with_pref_source(pref_source);
        }
    }
    #[cfg(target_os = "windows")]
    {
        route = route
            .with_luid(plan_entry.luid.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Windows 接管路由缺少 LUID")
            })?)
            .with_metric(plan_entry.metric.ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Windows 接管路由缺少 metric")
            })?);
    }
    #[cfg(target_os = "macos")]
    {
        route = route.with_if_scope(plan_entry.if_scope);
    }
    Ok(route)
}

#[cfg(target_os = "macos")]
fn scoped_gateway(gateway: IpAddr, if_index: u32) -> io::Result<IpAddr> {
    let IpAddr::V6(mut address) = gateway else {
        return Ok(gateway);
    };
    if !address.is_unicast_link_local() {
        return Ok(gateway);
    }
    let scope = u16::try_from(if_index).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "macOS 链路本地网关接口索引超出 KAME scope ID 范围",
        )
    })?;
    let mut octets = address.octets();
    octets[2..4].copy_from_slice(&scope.to_be_bytes());
    address = Ipv6Addr::from(octets);
    Ok(IpAddr::V6(address))
}

#[cfg(target_os = "macos")]
fn scoped_route_exists_in(
    existing_routes: &[Route],
    plan_entry: &ManagedRoute,
) -> io::Result<bool> {
    let mut exists = false;
    for route in existing_routes {
        if !route.if_scope()
            || route.destination() != plan_entry.destination
            || route.prefix() != plan_entry.prefix
            || route.if_index() != Some(plan_entry.if_index)
        {
            continue;
        }
        if !route_matches_plan(plan_entry, route) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "macOS 作用域默认路由 {}/{} 在接口 {} 上已指向其他网关",
                    plan_entry.destination, plan_entry.prefix, plan_entry.if_index
                ),
            ));
        }
        exists = true;
    }
    Ok(exists)
}

fn list_routes() -> io::Result<Vec<Route>> {
    super::read_routes()
}

fn replace_route_slot(
    manager: &mut RouteManager,
    existing_routes: &[Route],
    plan_entry: &ManagedRoute,
) -> io::Result<()> {
    for route in existing_routes.iter().filter(|route| {
        #[cfg(target_os = "linux")]
        let same_slot = route.table() == plan_entry.table
            && route.destination() == plan_entry.destination
            && route.prefix() == plan_entry.prefix;
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        let same_slot = {
            #[cfg(target_os = "windows")]
            {
                route.destination() == plan_entry.destination && route.prefix() == plan_entry.prefix
            }
            #[cfg(target_os = "macos")]
            {
                route.destination() == plan_entry.destination
                    && route.prefix() == plan_entry.prefix
                    && route.if_scope() == plan_entry.if_scope
                    && (!plan_entry.if_scope || route.if_index() == Some(plan_entry.if_index))
            }
        };
        same_slot
    }) {
        if let Err(error) = manager.delete(route)
            && !is_route_not_found(&error)
        {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn policy_rule(rule: &ManagedRule) -> linux::PolicyRule {
    linux::PolicyRule {
        ipv4: rule.ipv4,
        table: rule.table,
        priority: rule.priority,
        destination: rule.destination,
        install: rule.install,
    }
}

fn cleanup_plan(plan: &mut TakeoverPlan) -> io::Result<()> {
    let routes = &mut plan.routes;

    #[cfg(target_os = "linux")]
    let (route_result, rule_result) = run_parallel_cleanup(
        || cleanup_system_routes(routes),
        || cleanup_rule_group(&mut plan.rules),
    );

    #[cfg(not(target_os = "linux"))]
    let route_result = cleanup_system_routes(routes);

    let mut errors = Vec::new();
    if let Err(error) = route_result {
        errors.push(format!("接管路由清理失败：{error}"));
    }
    #[cfg(target_os = "linux")]
    if let Err(error) = rule_result {
        errors.push(format!("Linux 策略规则清理失败：{error}"));
    }
    if !errors.is_empty() {
        return Err(io::Error::other(format!(
            "规则清理未完成：{}",
            errors.join("；")
        )));
    }
    Ok(())
}

fn cleanup_system_routes(routes: &mut [ManagedRoute]) -> io::Result<()> {
    if !routes.iter().any(|route| route.managed) {
        return Ok(());
    }
    let mut operations = SystemCleanup(RouteManager::new()?);
    cleanup_route_group(routes, &mut operations)
}

#[cfg(target_os = "linux")]
fn run_parallel_cleanup<T>(
    route_cleanup: impl FnOnce() -> io::Result<()> + Send,
    rule_cleanup: impl FnOnce() -> io::Result<T> + Send,
) -> (io::Result<()>, io::Result<T>)
where
    T: Send,
{
    std::thread::scope(|scope| {
        let routes = std::thread::Builder::new().spawn_scoped(scope, route_cleanup);
        let rules = std::thread::Builder::new().spawn_scoped(scope, rule_cleanup);
        (join_group(routes), join_group(rules))
    })
}

#[cfg(target_os = "linux")]
fn join_group<T>(
    result: io::Result<std::thread::ScopedJoinHandle<'_, io::Result<T>>>,
) -> io::Result<T> {
    match result {
        Ok(handle) => handle
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("接管规则清理工作线程异常退出"))),
        Err(error) => Err(io::Error::other(format!(
            "接管规则清理任务启动失败：{error}"
        ))),
    }
}

trait CleanupOperations {
    fn delete_route(&mut self, route: &Route) -> io::Result<()>;
    fn list_routes(&mut self) -> io::Result<Vec<Route>>;
}

struct SystemCleanup(RouteManager);

impl CleanupOperations for SystemCleanup {
    fn delete_route(&mut self, route: &Route) -> io::Result<()> {
        self.0.delete(route)
    }

    fn list_routes(&mut self) -> io::Result<Vec<Route>> {
        super::read_routes()
    }
}

fn is_route_not_found(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::NotFound {
        return true;
    }
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ESRCH) {
        return true;
    }
    #[cfg(windows)]
    if error.raw_os_error() == Some(1168) {
        return true;
    }
    false
}

fn cleanup_route_group(
    routes: &mut [ManagedRoute],
    operations: &mut impl CleanupOperations,
) -> io::Result<()> {
    let mut failed = Vec::new();
    for (index, route) in routes.iter_mut().enumerate().rev() {
        if !route.managed {
            continue;
        }
        let expected = match route_from_plan(route) {
            Ok(expected) => expected,
            Err(error) => {
                failed.push((index, error));
                continue;
            }
        };
        // 路由计划保存了创建时的平台参数；按完全匹配项删除不依赖 TUN 设备仍存在。
        match operations.delete_route(&expected) {
            Ok(()) => route.managed = false,
            Err(error) if is_route_not_found(&error) => route.managed = false,
            Err(error) => failed.push((index, error)),
        }
    }
    if failed.is_empty() {
        return Ok(());
    }

    let mut errors = Vec::new();
    match operations.list_routes() {
        Ok(existing) => {
            for (index, error) in failed {
                if existing
                    .iter()
                    .any(|route| route_matches_plan(&routes[index], route))
                {
                    errors.push(format!("路由[{index}]：{error}"));
                } else {
                    // 并行销毁 TUN 设备时内核可能已自动回收该路由并使删除返回 ENXIO/ENODEV。
                    routes[index].managed = false;
                }
            }
        }
        Err(list_error) => {
            for (index, error) in failed {
                errors.push(format!("路由[{index}]：{error}"));
            }
            errors.push(format!("核对路由状态失败：{list_error}"));
        }
    }
    combine_cleanup_errors(errors)
}

#[cfg(target_os = "linux")]
fn cleanup_rule_group(rules: &mut [ManagedRule]) -> io::Result<()> {
    let policies = rules
        .iter()
        .filter(|rule| rule.managed)
        .map(policy_rule)
        .collect::<Vec<_>>();
    if policies.is_empty() {
        return Ok(());
    }

    linux::replace_slots(&policies)?;
    for rule in rules.iter_mut().filter(|rule| rule.managed) {
        rule.managed = false;
    }
    Ok(())
}

fn combine_cleanup_errors(errors: Vec<String>) -> io::Result<()> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(errors.join("；")))
    }
}

fn route_matches_plan(plan_entry: &ManagedRoute, route: &Route) -> bool {
    if route.destination() != plan_entry.destination || route.prefix() != plan_entry.prefix {
        return false;
    }
    match plan_entry.gateway {
        Some(gateway) if route.gateway() != Some(gateway) => return false,
        None if route
            .gateway()
            .is_some_and(|gateway| !gateway.is_unspecified()) =>
        {
            return false;
        }
        _ => {}
    }

    #[cfg(target_os = "windows")]
    if route.luid() != plan_entry.luid
        || (plan_entry.if_index != 0 && route.if_index() != Some(plan_entry.if_index))
    {
        return false;
    }
    #[cfg(not(target_os = "windows"))]
    if route.if_index() != Some(plan_entry.if_index) {
        return false;
    }

    #[cfg(target_os = "linux")]
    if route.table() != plan_entry.table || route.metric() != plan_entry.metric {
        return false;
    }
    #[cfg(target_os = "linux")]
    if route.pref_source() != plan_entry.pref_source {
        return false;
    }
    #[cfg(target_os = "windows")]
    if route.metric() != plan_entry.metric {
        return false;
    }
    #[cfg(target_os = "macos")]
    if route.if_scope() != plan_entry.if_scope {
        return false;
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if route.kind() != route_manager::RouteKind::Unicast {
        return false;
    }
    true
}

#[cfg(test)]
#[path = "takeover_test.rs"]
mod tests;
