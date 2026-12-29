#[cfg(target_os = "macos")]
use super::DnsLeakFilter;
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
use super::DnsLeakFilterConfig;

#[cfg(target_os = "linux")]
#[test]
fn linux_firewall_policy_uses_expected_dns_filter_rules() {
    let config = DnsLeakFilterConfig {
        tun_name: "tun-test".to_owned(),
        route_interface_index: 0,
        app_paths: Vec::new(),
        v4_target: std::net::Ipv4Addr::new(100, 64, 0, 2),
        v6_target: Some("fd00::2".parse().unwrap()),
    };
    let firewall = super::linux_firewall_config(&config);

    assert_eq!(firewall.table_name, "vague_dns");
    assert_eq!(firewall.chain_name, "dns_guard");
    assert_eq!(firewall.comment_prefix, "vague:dns-filter:vague_dns");
    assert_eq!(firewall.port, 53);
    assert_eq!(firewall.v4_target, "100.64.0.2");
    assert_eq!(firewall.v6_target.as_deref(), Some("fd00::2"));
    assert_eq!(firewall.allow_interfaces, ["lo", "tun-test"]);
    assert_eq!(
        firewall.bypass_mark,
        Some(crate::platform::firewall::linux::DNS_BYPASS_MARK)
    );
}

#[cfg(target_os = "windows")]
#[test]
fn windows_firewall_policy_uses_expected_dns_filter_rules() {
    use std::path::PathBuf;

    let config = DnsLeakFilterConfig {
        tun_name: "tun-test".to_owned(),
        route_interface_index: 42,
        app_paths: vec![PathBuf::from("C:/Vague/vague.exe")],
        v4_target: std::net::Ipv4Addr::new(198, 18, 0, 2),
        v6_target: Some("2001:2::2".parse().unwrap()),
    };
    let firewall = super::windows_firewall_config(&config);

    assert_eq!(firewall.sublayer_name, "vague DNS 防泄漏");
    assert_eq!(
        firewall.description,
        "仅限制绕过 TUN 的 TCP/UDP 53 端口流量"
    );
    assert_eq!(firewall.port, 53);
    assert_eq!(firewall.allow_app_paths, config.app_paths);
    assert_eq!(firewall.next_hop_if_index, 42);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_dns_leak_filter_install_and_cleanup_are_noops() {
    let config = DnsLeakFilterConfig {
        tun_name: "utun-test".to_owned(),
        route_interface_index: 0,
        app_paths: Vec::new(),
        v4_target: std::net::Ipv4Addr::new(198, 18, 0, 2),
        v6_target: Some("2001:2::2".parse().unwrap()),
    };
    let mut filter = DnsLeakFilter::install(&config).unwrap();
    filter.cleanup().unwrap();
}
