use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use super::*;

#[test]
fn excludes_system_and_configured_pids() {
    let mut filter = ConnectionResetFilter::new();
    filter.exclude_pid(1234);

    let local = Ipv4Addr::new(192, 168, 1, 20);
    let remote = Ipv4Addr::new(1, 1, 1, 1);

    assert!(!should_reset_ipv4_tcp(local, remote, 0, None, &filter));
    assert!(!should_reset_ipv4_tcp(local, remote, 4, None, &filter));
    assert!(!should_reset_ipv4_tcp(local, remote, 1234, None, &filter));
    assert!(should_reset_ipv4_tcp(local, remote, 5678, None, &filter));
}

#[test]
fn excludes_loopback_link_local_multicast_and_tun_ranges() {
    let mut filter = ConnectionResetFilter::new();
    filter.exclude_tun_ipv4_cidr(Ipv4Addr::new(198, 18, 0, 0), 15);
    let normal_local = Ipv4Addr::new(192, 168, 1, 20);
    let normal_remote = Ipv4Addr::new(93, 184, 216, 34);

    assert!(!should_reset_ipv4_tcp(
        Ipv4Addr::LOCALHOST,
        normal_remote,
        5000,
        None,
        &filter
    ));
    assert!(!should_reset_ipv4_tcp(
        normal_local,
        Ipv4Addr::LOCALHOST,
        5000,
        None,
        &filter
    ));
    assert!(!should_reset_ipv4_tcp(
        normal_local,
        Ipv4Addr::new(169, 254, 1, 10),
        5000,
        None,
        &filter
    ));
    assert!(!should_reset_ipv4_tcp(
        normal_local,
        Ipv4Addr::new(224, 0, 0, 251),
        5000,
        None,
        &filter
    ));
    assert!(!should_reset_ipv4_tcp(
        Ipv4Addr::new(198, 18, 0, 1),
        normal_remote,
        5000,
        None,
        &filter
    ));
    assert!(!should_reset_ipv4_tcp(
        normal_local,
        Ipv4Addr::new(198, 19, 255, 254),
        5000,
        None,
        &filter
    ));
    assert!(should_reset_ipv4_tcp(
        normal_local,
        normal_remote,
        5000,
        None,
        &filter
    ));

    let mut custom_filter = ConnectionResetFilter::new();
    custom_filter.exclude_tun_ipv4_cidr(Ipv4Addr::new(100, 64, 0, 0), 10);
    assert!(!should_reset_ipv4_tcp(
        Ipv4Addr::new(100, 64, 0, 1),
        normal_remote,
        5000,
        None,
        &custom_filter
    ));
    assert!(!should_reset_ipv4_tcp(
        normal_local,
        Ipv4Addr::new(100, 64, 2, 10),
        5000,
        None,
        &custom_filter
    ));
    // 默认池未被配置为排除时不受影响。
    assert!(should_reset_ipv4_tcp(
        Ipv4Addr::new(198, 18, 0, 1),
        normal_remote,
        5000,
        None,
        &custom_filter
    ));
}

#[test]
fn excludes_proxy_endpoint_cidrs_and_clash_executable() {
    let mut filter = ConnectionResetFilter::new();
    filter.exclude_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));
    filter.exclude_ip("::ffff:203.0.113.11".parse().unwrap());
    filter.exclude_ipv4_cidr(Ipv4Addr::new(10, 20, 0, 0), 16);

    #[cfg(windows)]
    let clash_path = Path::new(r"C:\Program Files\Vague\mihomo.exe");
    #[cfg(not(windows))]
    let clash_path = Path::new("/opt/vague/mihomo");
    filter.exclude_executable(clash_path);

    let local = Ipv4Addr::new(192, 168, 1, 20);
    let normal_remote = Ipv4Addr::new(1, 1, 1, 1);

    assert!(!should_reset_ipv4_tcp(
        local,
        Ipv4Addr::new(203, 0, 113, 10),
        5000,
        None,
        &filter
    ));
    assert!(!should_reset_ipv4_tcp(
        local,
        Ipv4Addr::new(203, 0, 113, 11),
        5000,
        None,
        &filter
    ));
    assert!(!should_reset_ipv4_tcp(
        local,
        Ipv4Addr::new(10, 20, 3, 4),
        5000,
        None,
        &filter
    ));

    #[cfg(windows)]
    assert!(!should_reset_ipv4_tcp(
        local,
        normal_remote,
        5000,
        Some(Path::new(r"\\?\c:\Program Files\Vague\MIHOMO.EXE")),
        &filter
    ));
    #[cfg(not(windows))]
    assert!(!should_reset_ipv4_tcp(
        local,
        normal_remote,
        5000,
        Some(clash_path),
        &filter
    ));

    // 本地地址恰好落在某旁路网段时，只要远端为公网目标仍应重置。
    let mut lan_filter = ConnectionResetFilter::new();
    lan_filter.exclude_ipv4_cidr(Ipv4Addr::new(192, 168, 1, 0), 24);
    assert!(should_reset_ipv4_tcp(
        local,
        normal_remote,
        5000,
        None,
        &lan_filter
    ));
    assert!(!should_reset_ipv4_tcp(
        local,
        Ipv4Addr::new(192, 168, 1, 1),
        5000,
        None,
        &lan_filter
    ));
}
