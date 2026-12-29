//! 三端接管路由计划、提交与回滚实现（不含 `Drop`，由上层 `RouteTakeover` 统一托底）。

#[cfg(target_os = "linux")]
mod linux;
mod plan;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use route_manager::{Route, RouteManager};

use self::plan::{ManagedRoute, route_from_plan};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use self::plan::route_matches_plan;
#[cfg(target_os = "linux")]
use self::plan::{ManagedRule, policy_rule};
use crate::tun;

#[cfg(target_os = "linux")]
pub(super) const LINUX_ROUTE_TABLE: u8 = 240;
#[cfg(target_os = "linux")]
pub(super) const LINUX_ROUTE_METRIC: u32 = 40_040;
#[cfg(target_os = "linux")]
pub(super) const LINUX_BYPASS_TABLE: u32 = 254;
#[cfg(target_os = "linux")]
pub(super) const LINUX_NETWORK_BYPASS_PRIORITY: u32 = 10;
#[cfg(target_os = "linux")]
pub(super) const LINUX_RULE_PRIORITY: u32 = 32_765;

/// 三端接管路由计划数据与系统提交/清理入口。
#[derive(Clone, Debug)]
pub struct TakeoverPlan {
    routes: Vec<ManagedRoute>,
    #[cfg(target_os = "linux")]
    rules: Vec<ManagedRule>,
}

impl TakeoverPlan {
    /// 按 TUN 创建前的双栈路由快照、排除网段与 Fake-IP 池生成接管路由计划（不写入系统）。
    pub fn prepare(
        identity: &tun::Identity,
        pre_tun_ipv4: &[Route],
        pre_tun_ipv6: &[Route],
        exclusions: &[(IpAddr, u8)],
        v4_pool: (Ipv4Addr, u8),
        v6_pool: (Ipv6Addr, u8),
        ipv6_stack_available: bool,
    ) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let _ = (pre_tun_ipv4, pre_tun_ipv6);
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        let effective_ipv6 = if ipv6_stack_available {
            pre_tun_ipv6
        } else {
            &[]
        };
        let filtered_exclusions: Vec<(IpAddr, u8)> = exclusions
            .iter()
            .copied()
            .filter(|(addr, _)| ipv6_stack_available || addr.is_ipv4())
            .collect();

        #[cfg(target_os = "macos")]
        let mut planned_routes = plan::scoped_default_routes(pre_tun_ipv4, effective_ipv6)?;
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        let mut planned_routes = Vec::new();
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        planned_routes.extend(plan::platform_network_bypass_routes(
            pre_tun_ipv4,
            effective_ipv6,
            &filtered_exclusions,
        )?);
        planned_routes.extend(plan::route_plan(
            identity,
            &filtered_exclusions,
            v4_pool,
            v6_pool,
            ipv6_stack_available,
        ));

        Ok(Self {
            routes: planned_routes,
            #[cfg(target_os = "linux")]
            rules: plan::rule_plan(&filtered_exclusions, ipv6_stack_available),
        })
    }

    /// 写入接管路由，并在 Linux 上安装策略规则；任意步骤失败立即回收已安装项。
    pub fn commit(&mut self) -> io::Result<()> {
        let existing_routes = super::list_routes()?;
        let mut manager = RouteManager::new()?;

        if let Err(error) = self
            .routes
            .iter_mut()
            .try_for_each(|entry| add_route_entry(entry, &existing_routes, &mut manager))
        {
            return Err(self.fail_and_cleanup(error));
        }

        #[cfg(target_os = "linux")]
        {
            if let Err(error) =
                cleanup_stale_linux_routes(&self.routes, &existing_routes, &mut manager)
            {
                return Err(self.fail_and_cleanup(error));
            }
            let rule_slots = self.rules.iter().map(policy_rule).collect::<Vec<_>>();
            for rule in &mut self.rules {
                rule.managed = rule.install;
            }
            if let Err(error) = linux::replace_add_rules(&rule_slots) {
                return Err(self.fail_and_cleanup(error));
            }
        }

        Ok(())
    }

    /// 回收本次计划已安装的规则和路由。
    pub fn cleanup(&mut self) -> io::Result<()> {
        let routes = &mut self.routes;

        #[cfg(target_os = "linux")]
        let (route_result, rule_result) = run_parallel_cleanup(
            || cleanup_system_routes(routes),
            || cleanup_rule_group(&mut self.rules),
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

    fn fail_and_cleanup(&mut self, cause: io::Error) -> io::Error {
        match self.cleanup() {
            Ok(()) => cause,
            Err(cleanup_error) => io::Error::other(format!(
                "接管路由提交失败：{cause}；本模块资源回收未完成：{cleanup_error}"
            )),
        }
    }
}

fn add_route_entry(
    plan_entry: &mut ManagedRoute,
    existing_routes: &[Route],
    manager: &mut RouteManager,
) -> io::Result<()> {
    let route = route_from_plan(plan_entry);
    #[cfg(target_os = "macos")]
    if plan_entry.if_scope {
        if scoped_route_exists_in(existing_routes, plan_entry)? {
            plan_entry.managed = false;
            return Ok(());
        }
    } else {
        replace_route_slot(manager, existing_routes, plan_entry)?;
    }
    #[cfg(not(target_os = "macos"))]
    replace_route_slot(manager, existing_routes, plan_entry)?;

    plan_entry.managed = true;
    manager.add(&route)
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
        #[cfg(target_os = "windows")]
        let same_slot =
            route.destination() == plan_entry.destination && route.prefix() == plan_entry.prefix;
        #[cfg(target_os = "macos")]
        let same_slot = route.destination() == plan_entry.destination
            && route.prefix() == plan_entry.prefix
            && route.if_scope() == plan_entry.if_scope
            && (!plan_entry.if_scope || route.if_index() == Some(plan_entry.if_index));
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
}

struct SystemCleanup(RouteManager);

impl CleanupOperations for SystemCleanup {
    fn delete_route(&mut self, route: &Route) -> io::Result<()> {
        self.0.delete(route)
    }
}

fn is_route_not_found(error: &io::Error) -> bool {
    #[cfg(windows)]
    if error.raw_os_error() == Some(67) {
        // Rust stdlib 将 ERROR_BAD_NET_NAME (67) 映射为 NotFound，该错误仅应在销毁路径忽略。
        return false;
    }
    if error.kind() == io::ErrorKind::NotFound {
        return true;
    }
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ESRCH) {
        return true;
    }
    #[cfg(windows)]
    if error.raw_os_error() == Some(1168) {
        // ERROR_NOT_FOUND
        return true;
    }
    false
}

/// 销毁路径专用：除路由不存在外，也吞掉设备已摘除导致的错误码。
fn is_route_gone_on_cleanup(error: &io::Error) -> bool {
    if is_route_not_found(error) {
        return true;
    }
    #[cfg(unix)]
    if matches!(error.raw_os_error(), Some(libc::ENXIO | libc::ENODEV)) {
        return true;
    }
    #[cfg(windows)]
    if error.raw_os_error() == Some(67) {
        // ERROR_BAD_NET_NAME
        return true;
    }
    false
}

fn cleanup_route_group(
    routes: &mut [ManagedRoute],
    operations: &mut impl CleanupOperations,
) -> io::Result<()> {
    let mut errors = Vec::new();
    for (index, route) in routes.iter_mut().enumerate().rev() {
        if !route.managed {
            continue;
        }
        let expected = route_from_plan(route);
        // 路由计划保存了创建时的平台参数；按完全匹配项删除不依赖 TUN 设备仍存在。
        match operations.delete_route(&expected) {
            Ok(()) => route.managed = false,
            Err(error) if is_route_gone_on_cleanup(&error) => route.managed = false,
            Err(error) => errors.push(format!("路由[{index}]：{error}")),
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

#[cfg(test)]
#[path = "takeover_test.rs"]
mod tests;
