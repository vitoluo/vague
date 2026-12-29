use crate::ui::pages::settings::validation::{
    dns_server_count_warning, is_valid_bypass_entry, is_valid_ip_cidr, parse_clash_ech_input,
    parse_dns_server_input,
};

#[test]
fn ip_cidr_validation_uses_ipnet() {
    assert!(is_valid_ip_cidr("192.168.0.0/16"));
    assert!(is_valid_ip_cidr("fc00::/7"));
    assert!(!is_valid_ip_cidr("192.168.0.1"));
    assert!(!is_valid_ip_cidr("999.0.0.0/8"));
    assert!(!is_valid_ip_cidr("10.0.0.0/33"));
}

#[test]
fn bypass_entry_checks_platform_cidr() {
    assert!(is_valid_bypass_entry("localhost", true));
    assert!(is_valid_bypass_entry("10.0.0.0/8", false));
    assert!(!is_valid_bypass_entry("10.0.0.0/8", true));
}

#[test]
fn dns_input_helpers_parse_validate_and_warn_above_two() {
    assert_eq!(
        parse_dns_server_input("默认 DNS", "119.29.29.29, [2402:4e00::]:5353, 119.29.29.29")
            .unwrap(),
        vec!["119.29.29.29", "[2402:4e00::]:5353"]
    );
    assert!(parse_dns_server_input("默认 DNS", " , ").is_err());
    assert!(parse_dns_server_input("防污染 DNS", "[127.0.0.1]").is_err());
    assert!(!dns_server_count_warning("119.29.29.29, 223.5.5.5"));
    assert!(dns_server_count_warning("119.29.29.29, 223.5.5.5, 114.114.114.114"));

    assert_eq!(
        parse_clash_ech_input("tls://dot.pub, https://dns.alidns.com/dns-query").unwrap(),
        vec!["tls://dot.pub", "https://dns.alidns.com/dns-query"]
    );
    assert!(parse_clash_ech_input("udp://1.1.1.1").is_err());
    assert!(parse_clash_ech_input("").is_err());
}

#[test]
fn fake_ip_pool_validation_rejects_invalid_and_reserved_cidrs() {
    assert!(vague_rule::proxy_config::parse_fake_ipv4_pool("198.18.0.0/15").is_ok());
    assert!(vague_rule::proxy_config::parse_fake_ipv4_pool("127.0.0.0/16").is_err());
    assert!(vague_rule::proxy_config::parse_fake_ipv4_pool("198.18.0.0/21").is_err());
    assert!(vague_rule::proxy_config::parse_fake_ipv6_pool("2001:2::/48").is_ok());
    assert!(vague_rule::proxy_config::parse_fake_ipv6_pool("fe80::/64").is_err());
    assert!(vague_rule::proxy_config::parse_fake_ipv6_pool("2001:2::/117").is_err());
}
