use super::*;
use std::sync::Mutex;

struct MemoryCleanup {
    routes: Mutex<Vec<ManagedRoute>>,
    deletions: Mutex<usize>,
    list_calls: Mutex<usize>,
    delete_error: Option<i32>,
}

impl MemoryCleanup {
    fn new(routes: Vec<ManagedRoute>) -> Self {
        Self {
            routes: Mutex::new(routes),
            deletions: Mutex::new(0),
            list_calls: Mutex::new(0),
            delete_error: None,
        }
    }

    fn with_delete_error(routes: Vec<ManagedRoute>, os_error: i32) -> Self {
        Self {
            routes: Mutex::new(routes),
            deletions: Mutex::new(0),
            list_calls: Mutex::new(0),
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

    fn list_routes(&mut self) -> io::Result<Vec<Route>> {
        *self
            .list_calls
            .lock()
            .map_err(|_| io::Error::other("测试查询计数锁中毒"))? += 1;
        let current = self
            .routes
            .lock()
            .map_err(|_| io::Error::other("测试路由状态锁中毒"))?;
        current.iter().map(route_from_plan).collect()
    }
}

fn test_identity() -> crate::platform::tun::Identity {
    #[cfg(target_os = "linux")]
    {
        crate::platform::tun::Identity {
            name: "tun-test".to_owned(),
            if_index: 9,
        }
    }
    #[cfg(target_os = "macos")]
    {
        crate::platform::tun::Identity {
            name: "utun9".to_owned(),
            if_index: 9,
        }
    }
    #[cfg(target_os = "windows")]
    {
        crate::platform::tun::Identity {
            guid: 1,
            luid: 3,
            if_index: 9,
        }
    }
}

fn snapshot(routes: Vec<Route>) -> RouteSnapshot {
    RouteSnapshot::from_routes(routes)
}

#[test]
fn cleanup_deletes_exact_managed_route_without_listing_system_routes() {
    let mut managed_routes = route_plan(&test_identity(), &[]);
    for route in &mut managed_routes {
        route.managed = true;
    }
    let mut operations = MemoryCleanup::new(managed_routes.clone());

    cleanup_route_group(&mut managed_routes, &mut operations).unwrap();
    assert!(managed_routes.iter().all(|route| !route.managed));
    assert_eq!(*operations.deletions.lock().unwrap(), managed_routes.len());
    assert_eq!(*operations.list_calls.lock().unwrap(), 0);
    assert!(operations.routes.lock().unwrap().is_empty());

    // 路由不在系统表中且 delete 返回 NotFound 时同样直接成功且不读表。
    for route in &mut managed_routes {
        route.managed = true;
    }
    let mut different_route = managed_routes[0].clone();
    different_route.if_index += 1;
    let mut operations = MemoryCleanup::new(vec![different_route]);

    cleanup_route_group(&mut managed_routes, &mut operations).unwrap();
    assert!(managed_routes.iter().all(|route| !route.managed));
    assert_eq!(*operations.deletions.lock().unwrap(), 0);
    assert_eq!(*operations.list_calls.lock().unwrap(), 0);
    assert_eq!(operations.routes.lock().unwrap().len(), 1);
}

#[test]
fn cleanup_ignores_device_gone_error_when_route_is_already_absent() {
    let mut managed_routes = route_plan(&test_identity(), &[]);
    for route in &mut managed_routes {
        route.managed = true;
    }
    // 模拟 Linux/macOS 的 ENXIO (os error 6)，且系统路由表中该接口路由已被内核清除。
    let mut operations = MemoryCleanup::with_delete_error(Vec::new(), 6);

    cleanup_route_group(&mut managed_routes, &mut operations).unwrap();
    assert!(managed_routes.iter().all(|route| !route.managed));
    assert_eq!(*operations.list_calls.lock().unwrap(), 1);
}

#[test]
fn cleanup_reports_error_when_route_still_present_after_delete_failure() {
    let mut managed_routes = route_plan(&test_identity(), &[]);
    for route in &mut managed_routes {
        route.managed = true;
    }
    let mut operations = MemoryCleanup::with_delete_error(managed_routes.clone(), 6);

    let error = cleanup_route_group(&mut managed_routes, &mut operations).unwrap_err();
    assert!(error.to_string().contains("路由[0]"));
    assert!(managed_routes.iter().all(|route| route.managed));
    assert_eq!(*operations.list_calls.lock().unwrap(), 1);
}

#[cfg(unix)]
#[test]
fn is_route_not_found_recognizes_unix_esrch() {
    assert!(is_route_not_found(&io::Error::from_raw_os_error(
        libc::ESRCH
    )));
    assert!(!is_route_not_found(&io::Error::from_raw_os_error(
        libc::ENXIO
    )));
}

#[test]
fn rejects_fake_ip_interface_address_and_overlapping_subnet() {
    for (address, prefix) in [
        (IpAddr::V4(Ipv4Addr::new(198, 18, 4, 10)), 32),
        (IpAddr::V4(Ipv4Addr::new(198, 19, 0, 1)), 16),
        (IpAddr::V4(Ipv4Addr::new(198, 0, 0, 1)), 8),
        (IpAddr::V6("2001:2::5".parse().unwrap()), 128),
    ] {
        let error =
            check_fake_ip_conflicts(&snapshot(Vec::new()), &[(address, prefix)]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    }
}

#[test]
fn ignores_non_overlapping_interfaces_and_rejects_invalid_prefixes() {
    let routes = snapshot(Vec::new());
    assert!(
        check_fake_ip_conflicts(
            &routes,
            &[
                (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 24),
                (IpAddr::V6("2001:db8::1".parse().unwrap()), 64),
            ],
        )
        .is_ok()
    );
    assert_eq!(
        check_fake_ip_conflicts(&routes, &[(IpAddr::V4(Ipv4Addr::LOCALHOST), 33)],)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn rejects_pool_and_pool_subroutes_but_ignores_default_and_wider_routes() {
    let pool_route = Route::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15);
    let subnet_route = Route::new(IpAddr::V4(Ipv4Addr::new(198, 19, 0, 0)), 16);
    let default_route = Route::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let wider_route = Route::new(IpAddr::V4(Ipv4Addr::new(198, 0, 0, 0)), 8);
    for route in [pool_route, subnet_route] {
        assert_eq!(
            check_fake_ip_conflicts(&snapshot(vec![route]), &[])
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrInUse
        );
    }
    assert!(check_fake_ip_conflicts(&snapshot(vec![default_route, wider_route]), &[]).is_ok());
}

#[test]
fn checks_ipv6_fake_ip_routes_and_ignores_a_wider_route() {
    let pool_route = Route::new(IpAddr::V6("2001:2::".parse().unwrap()), 48);
    let subnet_route = Route::new(IpAddr::V6("2001:2:0:1::".parse().unwrap()), 64);
    let wider_route = Route::new(IpAddr::V6("2001::".parse().unwrap()), 16);
    for route in [pool_route, subnet_route] {
        assert_eq!(
            check_fake_ip_conflicts(&snapshot(vec![route]), &[])
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrInUse
        );
    }
    assert!(check_fake_ip_conflicts(&snapshot(vec![wider_route]), &[]).is_ok());
}

#[test]
fn takeover_plan_contains_fake_ip_and_half_routes() {
    #[cfg(target_os = "linux")]
    let identity = crate::platform::tun::Identity {
        name: "tun-test".to_string(),
        if_index: 9,
    };
    #[cfg(target_os = "macos")]
    let identity = crate::platform::tun::Identity {
        name: "utun9".to_string(),
        if_index: 9,
    };
    #[cfg(target_os = "windows")]
    let identity = crate::platform::tun::Identity {
        guid: 1,
        luid: 3,
        if_index: 9,
    };

    let routes = route_plan(&identity, &[]);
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
}

#[test]
fn route_conflict_requires_a_route_contained_by_fake_ip_pool() {
    let pool = IpCidr::new(IpAddress::Ipv4(Ipv4Addr::new(198, 18, 0, 0)), 15);
    assert!(pool.contains_subnet(&IpCidr::new(
        IpAddress::Ipv4(Ipv4Addr::new(198, 19, 128, 0)),
        17
    )));
    assert!(!pool.contains_subnet(&IpCidr::new(
        IpAddress::Ipv4(Ipv4Addr::new(198, 0, 0, 0)),
        8
    )));
}

#[cfg(target_os = "macos")]
#[test]
fn link_local_scoped_gateway_contains_kame_interface_scope() {
    let route = ManagedRoute {
        destination: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        prefix: 0,
        gateway: Some("fe80::1".parse().unwrap()),
        if_index: 9,
        if_scope: true,
        managed: false,
    };

    let route = route_from_plan(&route).unwrap();
    let Some(IpAddr::V6(gateway)) = route.gateway() else {
        panic!("IPv6 网关应保留接口作用域");
    };
    assert_eq!(&gateway.octets()[2..4], &[0, 9]);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_policy_routes_use_an_unmarked_fallback_and_clear_exclusion_slots() {
    let rules = rule_plan(&[]);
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
}
