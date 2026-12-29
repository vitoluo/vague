use route_manager::Route;

use std::net::Ipv4Addr;
use super::*;

fn snapshot(routes: Vec<Route>) -> RouteSnapshot {
    RouteSnapshot::from_routes(routes)
}

fn check_default(snapshot: &RouteSnapshot, addrs: &[(IpAddr, u8)]) -> io::Result<()> {
    check_fake_ip_conflicts(snapshot, addrs, &FakeIpPools::default(), true)
}

#[test]
fn rejects_fake_ip_interface_address_and_overlapping_subnet() {
    for (address, prefix) in [
        (IpAddr::V4(Ipv4Addr::new(198, 18, 4, 10)), 32),
        (IpAddr::V4(Ipv4Addr::new(198, 19, 0, 1)), 16),
        (IpAddr::V4(Ipv4Addr::new(198, 0, 0, 1)), 8),
        (IpAddr::V6("2001:2::5".parse().unwrap()), 128),
    ] {
        let error = check_default(&snapshot(Vec::new()), &[(address, prefix)]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    }
    // IPv6 协议栈不可用时跳过 IPv6 冲突检查。
    assert!(
        check_fake_ip_conflicts(
            &snapshot(vec![Route::new(
                IpAddr::V6("2001:2::".parse().unwrap()),
                48
            )]),
            &[(IpAddr::V6("2001:2::5".parse().unwrap()), 128)],
            &FakeIpPools::default(),
            false,
        )
        .is_ok()
    );
}

#[test]
fn ignores_non_overlapping_interfaces_and_rejects_invalid_prefixes() {
    let routes = snapshot(Vec::new());
    assert!(
        check_default(
            &routes,
            &[
                (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 24),
                (IpAddr::V6("2001:db8::1".parse().unwrap()), 64),
            ],
        )
        .is_ok()
    );
    assert_eq!(
        check_default(&routes, &[(IpAddr::V4(Ipv4Addr::LOCALHOST), 33)],)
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
            check_default(&snapshot(vec![route]), &[])
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrInUse
        );
    }
    assert!(check_default(&snapshot(vec![default_route, wider_route]), &[]).is_ok());
}

#[test]
fn checks_ipv6_fake_ip_routes_and_ignores_a_wider_route() {
    let pool_route = Route::new(IpAddr::V6("2001:2::".parse().unwrap()), 48);
    let subnet_route = Route::new(IpAddr::V6("2001:2:0:1::".parse().unwrap()), 64);
    let wider_route = Route::new(IpAddr::V6("2001::".parse().unwrap()), 16);
    for route in [pool_route, subnet_route] {
        assert_eq!(
            check_default(&snapshot(vec![route]), &[])
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrInUse
        );
    }
    assert!(check_default(&snapshot(vec![wider_route]), &[]).is_ok());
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
