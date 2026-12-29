#[cfg(any(target_os = "windows", target_os = "macos"))]
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use route_manager::Route;

#[cfg(target_os = "linux")]
use super::{
    LINUX_BYPASS_TABLE, LINUX_NETWORK_BYPASS_PRIORITY, LINUX_ROUTE_METRIC, LINUX_ROUTE_TABLE,
    LINUX_RULE_PRIORITY, linux,
};
use crate::tun;

#[derive(Clone, Debug)]
pub(super) struct ManagedRoute {
    pub(super) destination: IpAddr,
    pub(super) prefix: u8,
    pub(super) gateway: Option<IpAddr>,
    #[cfg(target_os = "macos")]
    pub(super) encoded_gateway: Option<IpAddr>,
    pub(super) if_index: u32,
    #[cfg(target_os = "macos")]
    pub(super) if_scope: bool,
    #[cfg(target_os = "windows")]
    pub(super) luid: u64,
    #[cfg(target_os = "linux")]
    pub(super) table: u8,
    #[cfg(target_os = "linux")]
    pub(super) pref_source: Option<IpAddr>,
    #[cfg(not(target_os = "macos"))]
    pub(super) metric: u32,
    pub(super) managed: bool,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub(super) struct ManagedRule {
    pub(super) ipv4: bool,
    pub(super) table: u32,
    pub(super) priority: u32,
    pub(super) destination: Option<(IpAddr, u8)>,
    pub(super) install: bool,
    pub(super) managed: bool,
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
pub(super) fn cidr_contains_subnet(outer: (IpAddr, u8), inner: (IpAddr, u8)) -> bool {
    let (outer_ip, outer_prefix) = outer;
    let (inner_ip, inner_prefix) = inner;
    if outer_prefix > inner_prefix {
        return false;
    }
    match (outer_ip, inner_ip) {
        (IpAddr::V4(o), IpAddr::V4(i)) if outer_prefix <= 32 && inner_prefix <= 32 => {
            let mask = if outer_prefix == 0 {
                0
            } else {
                u32::MAX << (32 - outer_prefix)
            };
            (u32::from(o) & mask) == (u32::from(i) & mask)
        }
        (IpAddr::V6(o), IpAddr::V6(i)) if outer_prefix <= 128 && inner_prefix <= 128 => {
            let mask = if outer_prefix == 0 {
                0
            } else {
                u128::MAX << (128 - outer_prefix)
            };
            (u128::from(o) & mask) == (u128::from(i) & mask)
        }
        _ => false,
    }
}

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
pub(super) fn route_plan(
    identity: &tun::Identity,
    exclusions: &[(IpAddr, u8)],
    v4_pool: (Ipv4Addr, u8),
    v6_pool: (Ipv6Addr, u8),
    ipv6_stack_available: bool,
) -> Vec<ManagedRoute> {
    // Fake-IP 池路由比半默认路由更具体，确保池内目标进入 TUN。
    let mut prefixes = vec![
        (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1),
        (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1),
    ];
    if ipv6_stack_available {
        prefixes.push((IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1));
        prefixes.push((IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), 1));
    }
    prefixes.push((IpAddr::V4(v4_pool.0), v4_pool.1));
    if ipv6_stack_available {
        prefixes.push((IpAddr::V6(v6_pool.0), v6_pool.1));
    }
    prefixes
        .into_iter()
        .filter(|target| {
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            {
                !exclusions
                    .iter()
                    .any(|&cidr| cidr_contains_subnet(cidr, *target))
            }
            #[cfg(target_os = "linux")]
            {
                let _ = (target, exclusions);
                true
            }
        })
        .map(|(destination, prefix)| ManagedRoute {
            destination,
            prefix,
            gateway: None,
            #[cfg(target_os = "macos")]
            encoded_gateway: None,
            if_index: if cfg!(target_os = "windows") && destination.is_ipv6() {
                0
            } else {
                identity.if_index
            },
            #[cfg(target_os = "macos")]
            if_scope: false,
            #[cfg(target_os = "windows")]
            luid: identity.luid,
            #[cfg(target_os = "linux")]
            table: LINUX_ROUTE_TABLE,
            #[cfg(target_os = "linux")]
            pref_source: None,
            #[cfg(target_os = "linux")]
            metric: LINUX_ROUTE_METRIC,
            #[cfg(target_os = "windows")]
            metric: 0,
            managed: false,
        })
        .collect()
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
pub(super) fn platform_network_bypass_routes(
    pre_tun_ipv4: &[Route],
    pre_tun_ipv6: &[Route],
    exclusions: &[(IpAddr, u8)],
) -> io::Result<Vec<ManagedRoute>> {
    let routes = pre_tun_ipv4
        .iter()
        .chain(pre_tun_ipv6)
        .collect::<Vec<_>>();
    let mut planned = Vec::new();

    for &(destination, prefix) in exclusions {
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
        let luid = route.luid().filter(|luid| *luid != 0).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("系统级旁路网段 {destination}/{prefix} 的原始出口缺少 LUID"),
            )
        })?;

        let gateway = route.gateway().filter(|gateway| !gateway.is_unspecified());
        #[cfg(target_os = "macos")]
        let encoded_gateway = gateway
            .map(|gw| scoped_gateway(gw, if_index))
            .transpose()?;

        planned.push(ManagedRoute {
            destination,
            prefix,
            gateway,
            #[cfg(target_os = "macos")]
            encoded_gateway,
            if_index,
            #[cfg(target_os = "macos")]
            if_scope: false,
            #[cfg(target_os = "windows")]
            luid,
            #[cfg(target_os = "windows")]
            metric: route.metric().unwrap_or(0),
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

#[cfg(target_os = "macos")]
/// 为接口绑定的 macOS socket 保留 TUN 接管前的默认出口。
pub(super) fn scoped_default_routes(
    pre_tun_ipv4: &[Route],
    pre_tun_ipv6: &[Route],
) -> io::Result<Vec<ManagedRoute>> {
    let routes: Vec<&Route> = pre_tun_ipv4.iter().chain(pre_tun_ipv6).collect();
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

        let gateway = route.gateway().filter(|gateway| !gateway.is_unspecified());
        let encoded_gateway = gateway
            .map(|gw| scoped_gateway(gw, if_index))
            .transpose()?;

        planned.push(ManagedRoute {
            destination: route.destination(),
            prefix: 0,
            gateway,
            encoded_gateway,
            if_index,
            if_scope: true,
            managed: false,
        });
    }

    Ok(planned)
}

#[cfg(target_os = "linux")]
pub(super) fn rule_plan(exclusions: &[(IpAddr, u8)], ipv6_stack_available: bool) -> Vec<ManagedRule> {
    let families: &[bool] = if ipv6_stack_available { &[true, false] } else { &[true] };
    let mut rules = Vec::with_capacity(exclusions.len() + 4);
    for &ipv4 in families {
        rules.push(ManagedRule {
            ipv4,
            table: u32::from(LINUX_ROUTE_TABLE),
            priority: LINUX_RULE_PRIORITY,
            destination: None,
            install: true,
            managed: false,
        });
    }
    for &(destination, prefix) in exclusions {
        let ipv4 = destination.is_ipv4();
        if !ipv4 && !ipv6_stack_available {
            continue;
        }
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
    for &ipv4 in families {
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

#[cfg(target_os = "linux")]
pub(super) fn policy_rule(rule: &ManagedRule) -> linux::PolicyRule {
    linux::PolicyRule {
        ipv4: rule.ipv4,
        table: rule.table,
        priority: rule.priority,
        destination: rule.destination,
        install: rule.install,
    }
}

pub(super) fn route_from_plan(plan_entry: &ManagedRoute) -> Route {
    let mut route = Route::new(plan_entry.destination, plan_entry.prefix);
    #[cfg(target_os = "macos")]
    if let Some(gateway) = plan_entry.encoded_gateway {
        route = route.with_gateway(gateway);
    }
    #[cfg(not(target_os = "macos"))]
    if let Some(gateway) = plan_entry.gateway {
        route = route.with_gateway(gateway);
    }
    if plan_entry.if_index != 0 {
        route = route.with_if_index(plan_entry.if_index);
    }
    #[cfg(target_os = "linux")]
    {
        route = route
            .with_table(plan_entry.table)
            .with_metric(plan_entry.metric);
        if let Some(pref_source) = plan_entry.pref_source {
            route = route.with_pref_source(pref_source);
        }
    }
    #[cfg(target_os = "windows")]
    {
        route = route
            .with_luid(plan_entry.luid)
            .with_metric(plan_entry.metric);
    }
    #[cfg(target_os = "macos")]
    {
        route = route.with_if_scope(plan_entry.if_scope);
    }
    route
}

#[cfg(target_os = "macos")]
pub(super) fn scoped_gateway(gateway: IpAddr, if_index: u32) -> io::Result<IpAddr> {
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

#[cfg(any(target_os = "linux", target_os = "macos", test))]
pub(super) fn route_matches_plan(plan_entry: &ManagedRoute, route: &Route) -> bool {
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
    if route.luid() != Some(plan_entry.luid)
        || (plan_entry.if_index != 0 && route.if_index() != Some(plan_entry.if_index))
    {
        return false;
    }
    #[cfg(not(target_os = "windows"))]
    if route.if_index() != Some(plan_entry.if_index) {
        return false;
    }

    #[cfg(target_os = "linux")]
    if route.table() != plan_entry.table || route.metric() != Some(plan_entry.metric) {
        return false;
    }
    #[cfg(target_os = "linux")]
    if route.pref_source() != plan_entry.pref_source {
        return false;
    }
    #[cfg(target_os = "windows")]
    if route.metric() != Some(plan_entry.metric) {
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
