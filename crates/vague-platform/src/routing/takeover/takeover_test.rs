use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use super::plan::{ManagedRoute, route_matches_plan, route_plan};
use super::*;

struct MemoryCleanup {
    routes: Mutex<Vec<ManagedRoute>>,
    deletions: Mutex<usize>,
    delete_error: Option<i32>,
}

impl MemoryCleanup {
    fn new(routes: Vec<ManagedRoute>) -> Self {
        Self {
            routes: Mutex::new(routes),
            deletions: Mutex::new(0),
            delete_error: None,
        }
    }

    fn with_delete_error(routes: Vec<ManagedRoute>, os_error: i32) -> Self {
        Self {
            routes: Mutex::new(routes),
            deletions: Mutex::new(0),
            delete_error: Some(os_error),
        }
    }
}

impl CleanupOperations for MemoryCleanup {
    fn delete_route(&mut self, route: &Route) -> io::Result<()> {
        if let Some(code) = self.delete_error {
            return Err(io::Error::from_raw_os_error(code));
        }
        let mut current = self
            .routes
            .lock()
            .map_err(|_| io::Error::other("测试路由状态锁中毒"))?;
        let Some(pos) = current
            .iter()
            .position(|managed| route_matches_plan(managed, route))
        else {
            return Err(io::Error::new(io::ErrorKind::NotFound, "测试路由不匹配"));
        };
        current.remove(pos);
        *self
            .deletions
            .lock()
            .map_err(|_| io::Error::other("测试删除计数锁中毒"))? += 1;
        Ok(())
    }
}

fn test_identity() -> crate::tun::Identity {
    #[cfg(target_os = "linux")]
    {
        crate::tun::Identity {
            name: "tun-test".to_owned(),
            if_index: 9,
        }
    }
    #[cfg(target_os = "macos")]
    {
        crate::tun::Identity {
            name: "utun9".to_owned(),
            if_index: 9,
        }
    }
    #[cfg(target_os = "windows")]
    {
        crate::tun::Identity {
            guid: 1,
            luid: 3,
            if_index: 9,
        }
    }
}

const TEST_FAKE_IPV4_POOL_CIDR: (Ipv4Addr, u8) = (Ipv4Addr::new(198, 18, 0, 0), 15);
const TEST_FAKE_IPV6_POOL_CIDR: (Ipv6Addr, u8) =
    (Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0), 48);

fn default_routes(ipv6_stack_available: bool) -> Vec<ManagedRoute> {
    route_plan(
        &test_identity(),
        &[],
        TEST_FAKE_IPV4_POOL_CIDR,
        TEST_FAKE_IPV6_POOL_CIDR,
        ipv6_stack_available,
    )
}

#[test]
fn cleanup_deletes_exact_managed_route_without_listing_system_routes() {
    let mut managed_routes = default_routes(true);
    for route in &mut managed_routes {
        route.managed = true;
    }
    let mut operations = MemoryCleanup::new(managed_routes.clone());

    cleanup_route_group(&mut managed_routes, &mut operations).unwrap();
    assert!(managed_routes.iter().all(|route| !route.managed));
    assert_eq!(*operations.deletions.lock().unwrap(), managed_routes.len());
    assert!(operations.routes.lock().unwrap().is_empty());

    // 路由不在系统表中且 delete 返回 NotFound 时同样直接成功。
    for route in &mut managed_routes {
        route.managed = true;
    }
    let mut different_route = managed_routes[0].clone();
    different_route.if_index += 1;
    let mut operations = MemoryCleanup::new(vec![different_route]);

    cleanup_route_group(&mut managed_routes, &mut operations).unwrap();
    assert!(managed_routes.iter().all(|route| !route.managed));
    assert_eq!(*operations.deletions.lock().unwrap(), 0);
    assert_eq!(operations.routes.lock().unwrap().len(), 1);
}

#[test]
fn cleanup_ignores_device_gone_error_without_rescanning() {
    let mut managed_routes = default_routes(true);
    for route in &mut managed_routes {
        route.managed = true;
    }
    // 模拟 Linux/macOS 的 ENXIO (os error 6) 或 Windows ERROR_BAD_NET_NAME (67)，覆盖 cleanup 专属忽略路径。
    let gone_code = if cfg!(windows) { 67 } else { 6 };
    let mut operations = MemoryCleanup::with_delete_error(Vec::new(), gone_code);

    cleanup_route_group(&mut managed_routes, &mut operations).unwrap();
    assert!(managed_routes.iter().all(|route| !route.managed));
}

#[test]
fn cleanup_reports_error_on_unexpected_delete_failure() {
    let mut managed_routes = default_routes(true);
    for route in &mut managed_routes {
        route.managed = true;
    }
    let mut operations = MemoryCleanup::with_delete_error(managed_routes.clone(), 13);

    let error = cleanup_route_group(&mut managed_routes, &mut operations).unwrap_err();
    assert!(error.to_string().contains("路由["));
    assert!(managed_routes.iter().all(|route| route.managed));
}

#[cfg(unix)]
#[test]
fn is_route_not_found_and_cleanup_error_codes() {
    assert!(is_route_not_found(&io::Error::from_raw_os_error(libc::ESRCH)));
    assert!(!is_route_not_found(&io::Error::from_raw_os_error(libc::ENXIO)));
    assert!(!is_route_not_found(&io::Error::from_raw_os_error(libc::ENODEV)));
    assert!(is_route_gone_on_cleanup(&io::Error::from_raw_os_error(libc::ESRCH)));
    assert!(is_route_gone_on_cleanup(&io::Error::from_raw_os_error(libc::ENXIO)));
    assert!(is_route_gone_on_cleanup(&io::Error::from_raw_os_error(libc::ENODEV)));
    assert!(!is_route_gone_on_cleanup(&io::Error::from_raw_os_error(libc::EACCES)));
}

#[cfg(windows)]
#[test]
fn is_route_not_found_and_cleanup_error_codes_windows() {
    assert!(is_route_not_found(&io::Error::from_raw_os_error(1168)));
    assert!(!is_route_not_found(&io::Error::from_raw_os_error(67)));
    assert!(is_route_gone_on_cleanup(&io::Error::from_raw_os_error(1168)));
    assert!(is_route_gone_on_cleanup(&io::Error::from_raw_os_error(67)));
    assert!(!is_route_gone_on_cleanup(&io::Error::from_raw_os_error(5)));
}

#[test]
fn takeover_plan_contains_fake_ip_and_half_routes() {
    let routes = route_plan(
        &test_identity(),
        &[],
        (Ipv4Addr::new(198, 18, 0, 0), 15),
        (Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0), 48),
        true,
    );
    assert_eq!(routes.len(), 6);
    assert_eq!(routes[0].destination, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    assert_eq!(
        routes[1].destination,
        IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0))
    );
    assert_eq!(routes[2].destination, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    assert_eq!(
        routes[3].destination,
        IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0))
    );
    assert!(routes[..4].iter().all(|route| route.prefix == 1));
    assert_eq!(
        routes[4].destination,
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0))
    );
    assert_eq!(routes[4].prefix, 15);
    assert_eq!(
        routes[5].destination,
        IpAddr::V6(Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0))
    );
    assert_eq!(routes[5].prefix, 48);

    let v4_only = route_plan(
        &test_identity(),
        &[],
        (Ipv4Addr::new(100, 64, 0, 0), 10),
        (Ipv6Addr::new(0xfd00, 1, 0, 0, 0, 0, 0, 0), 64),
        false,
    );
    assert_eq!(v4_only.len(), 3);
    assert!(v4_only.iter().all(|route| route.destination.is_ipv4()));
    assert_eq!(
        v4_only[2].destination,
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0))
    );
    assert_eq!(v4_only[2].prefix, 10);
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
#[test]
fn cidr_contains_subnet_matches_expected_ranges() {
    use super::plan::cidr_contains_subnet;
    assert!(cidr_contains_subnet(
        (IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15),
        (IpAddr::V4(Ipv4Addr::new(198, 19, 128, 0)), 17),
    ));
    assert!(!cidr_contains_subnet(
        (IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15),
        (IpAddr::V4(Ipv4Addr::new(198, 0, 0, 0)), 8),
    ));
    assert!(cidr_contains_subnet(
        (IpAddr::V6(Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0)), 48),
        (IpAddr::V6(Ipv6Addr::new(0x2001, 2, 0, 1, 0, 0, 0, 0)), 64),
    ));
}

#[cfg(target_os = "macos")]
#[test]
fn link_local_scoped_gateway_encodes_on_add_and_matches_unencoded_on_list() {
    let raw_gateway: IpAddr = "fe80::1".parse().unwrap();
    let encoded = super::plan::scoped_gateway(raw_gateway, 9).unwrap();
    let plan_entry = ManagedRoute {
        destination: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        prefix: 0,
        gateway: Some(raw_gateway),
        encoded_gateway: Some(encoded),
        if_index: 9,
        if_scope: true,
        managed: false,
    };

    let added = route_from_plan(&plan_entry);
    let Some(IpAddr::V6(added_gw)) = added.gateway() else {
        panic!("IPv6 网关应保留接口作用域");
    };
    assert_eq!(&added_gw.octets()[2..4], &[0, 9]);

    let listed = Route::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        .with_gateway(raw_gateway)
        .with_if_index(9)
        .with_if_scope(true);
    assert!(route_matches_plan(&plan_entry, &listed));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_policy_routes_use_an_unmarked_fallback_and_clear_exclusion_slots() {
    let rules = super::plan::rule_plan(&[], true);
    assert_eq!(rules.len(), 4);
    assert!(rules[..2].iter().all(|rule| {
        rule.table == u32::from(LINUX_ROUTE_TABLE)
            && rule.priority == LINUX_RULE_PRIORITY
            && rule.install
    }));
    assert!(rules[2..].iter().all(|rule| {
        rule.table == LINUX_BYPASS_TABLE
            && rule.priority == LINUX_NETWORK_BYPASS_PRIORITY
            && !rule.install
    }));

    let v4_only = super::plan::rule_plan(
        &[(IpAddr::V6("fd00::".parse().unwrap()), 8)],
        false,
    );
    assert_eq!(v4_only.len(), 2);
    assert!(v4_only.iter().all(|rule| rule.ipv4));
}
