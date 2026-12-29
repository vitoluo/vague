use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::*;

#[test]
fn default_proxy_config_has_expected_values() {
    let cfg = ProxyConfig::default();
    assert_eq!(cfg.proxy.bind_address, "127.0.0.1");
    assert_eq!(cfg.proxy.port, 7890);
    assert!(cfg.proxy.block_quic_proxy);
    assert_eq!(cfg.tun.device, "vague");
    assert_eq!(cfg.tun.mtu, 9000);
    assert_eq!(cfg.tun.fake_ipv4_pool, DEFAULT_FAKE_IPV4_POOL);
    assert_eq!(cfg.tun.fake_ipv6_pool, DEFAULT_FAKE_IPV6_POOL);
    assert_eq!(cfg.dns.default_dns, vec!["119.29.29.29"]);
    assert_eq!(cfg.dns.polluted_dns, vec!["1.1.1.1"]);
    assert_eq!(cfg.dns.clash_ech_dns, vec!["tls://dot.pub"]);
    assert_eq!(cfg.dns.direct_domains, vec!["GEOSITE,cn"]);
    assert!(cfg.dns.polluted_domains.is_empty());
    assert_eq!(cfg.dns.outbound_priority, OutboundPriority::PreferIpv4);
    assert_eq!(cfg.geodata.geoip_url, DEFAULT_GEOIP_URL);
    assert_eq!(cfg.geodata.geosite_url, DEFAULT_GEOSITE_URL);
    assert_eq!(
        cfg.geodata.update_interval_days,
        DEFAULT_GEODATA_UPDATE_INTERVAL_DAYS
    );
}

#[test]
fn parse_dns_server_addr_accepts_ipv4_and_ipv6_forms() {
    assert_eq!(parse_dns_server_addr("119.29.29.29").unwrap(), "119.29.29.29");
    assert_eq!(
        parse_dns_server_addr(" 1.1.1.1:5353 ").unwrap(),
        "1.1.1.1:5353"
    );
    assert_eq!(parse_dns_server_addr("2402:4e00::").unwrap(), "[2402:4e00::]");
    assert_eq!(
        parse_dns_server_addr("[2402:4e00::]").unwrap(),
        "[2402:4e00::]"
    );
    assert_eq!(
        parse_dns_server_addr("[2402:4e00::]:5353").unwrap(),
        "[2402:4e00::]:5353"
    );
    assert_eq!(
        parse_dns_server_socket_addr("119.29.29.29").unwrap(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29)), 53)
    );
    assert_eq!(
        parse_dns_server_socket_addr("[::1]:8053").unwrap(),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8053)
    );
}

#[test]
fn parse_dns_server_addr_rejects_invalid_inputs() {
    for raw in [
        "",
        "   ",
        "1.1.1.1:0",
        "1.1.1.1:65536",
        "1.1.1.1:abc",
        "1.1.1.1:+53",
        "[127.0.0.1]",
        "[127.0.0.1]:53",
        "[::1",
        "example.com",
        "1.1.1.1\n",
        "https://dns.alidns.com/dns-query",
    ] {
        assert!(parse_dns_server_addr(raw).is_err(), "应当拒绝: {raw:?}");
    }
}

#[test]
fn parse_clash_ech_dns_validates_scheme_and_body() {
    assert_eq!(
        parse_clash_ech_dns("https://dns.alidns.com/dns-query").unwrap(),
        "https://dns.alidns.com/dns-query"
    );
    assert_eq!(
        parse_clash_ech_dns(" tls://dot.pub ").unwrap(),
        "tls://dot.pub"
    );
    assert_eq!(
        parse_clash_ech_dns("quic://dns.adguard.com").unwrap(),
        "quic://dns.adguard.com"
    );
    for raw in [
        "",
        "udp://1.1.1.1",
        "119.29.29.29",
        "https://",
        "tls://",
        "quic://",
        "https://bad host/path",
        "tls://dot.pub\t",
    ] {
        assert!(parse_clash_ech_dns(raw).is_err(), "应当拒绝: {raw:?}");
    }
}

#[test]
fn parse_dns_domain_rule_and_normalize_follow_whitelist() {
    for raw in [
        "domain,Example.COM.",
        "DOMAIN-SUFFIX,baidu.com.",
        "domain-keyword,google",
        "domain-regex,^a[0-9]{1,3}\\.example\\.com$",
        "geosite,cn",
        "GEOSITE,category-ads-all@cn",
    ] {
        assert!(parse_dns_domain_rule(raw).is_ok(), "应当放行: {raw:?}");
    }
    for raw in [
        "",
        "GEOIP,cn",
        "IP-CIDR,1.1.1.1/32",
        "PROCESS-NAME,curl",
        "RULE-SET,direct",
        "MATCH,DIRECT",
        "AND,((DOMAIN,a.com),(DOMAIN,b.com))",
        "DOMAIN,...",
        "DOMAIN-SUFFIX,bad domain.com",
        "DOMAIN,a,b",
        "DOMAIN-KEYWORD,a,b",
        "GEOSITE,cn extra",
        "DOMAIN,bad\n.com",
    ] {
        assert!(parse_dns_domain_rule(raw).is_err(), "应当拒绝: {raw:?}");
    }

    let normalized = normalize_dns_domain_list(&[
        "domain,Example.COM.".to_owned(),
        "DOMAIN,example.com".to_owned(),
        "domain-suffix,Baidu.com..".to_owned(),
        "geosite,cn".to_owned(),
        "domain-regex,^a{1,3}\\.com$".to_owned(),
    ]);
    assert_eq!(
        normalized,
        vec![
            "DOMAIN,example.com",
            "DOMAIN-SUFFIX,baidu.com",
            "GEOSITE,cn",
            "DOMAIN-REGEX,^a{1,3}\\.com$",
        ]
    );
}

#[test]
fn validate_and_server_count_hint() {
    let mut cfg = ProxyConfig::default();
    assert!(validate_proxy_config(&cfg).is_ok());
    assert!(!has_too_many_dns_servers(&cfg.dns.default_dns));

    cfg.dns.default_dns = vec![
        "119.29.29.29".to_owned(),
        "223.5.5.5".to_owned(),
        "114.114.114.114".to_owned(),
    ];
    assert!(validate_proxy_config(&cfg).is_ok());
    assert!(has_too_many_dns_servers(&cfg.dns.default_dns));

    cfg.dns.polluted_dns.clear();
    assert!(validate_proxy_config(&cfg).is_err());

    cfg.dns.polluted_dns = vec!["1.1.1.1".to_owned()];
    cfg.dns.clash_ech_dns.clear();
    assert!(validate_proxy_config(&cfg).is_err());
}

#[test]
fn load_proxy_config_handles_missing_and_partial_yaml() {
    let dir = std::env::temp_dir().join(format!("vague-rule-proxy-cfg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("proxy-config.yaml");

    let missing = load_proxy_config(&path).unwrap();
    assert_eq!(missing, ProxyConfig::default());
    assert!(!path.exists());

    fs::write(
        &path,
        "proxy:\n  port: 7891\ndns:\n  default_dns:\n    - 223.5.5.5\n  direct_domains:\n    - domain-suffix,Example.COM.\n",
    )
    .unwrap();
    let loaded = load_proxy_config(&path).unwrap();
    assert_eq!(loaded.proxy.port, 7891);
    assert!(loaded.proxy.block_quic_proxy);
    assert_eq!(loaded.tun.mtu, 9000);
    assert_eq!(loaded.tun.fake_ipv4_pool, DEFAULT_FAKE_IPV4_POOL);
    assert_eq!(loaded.tun.fake_ipv6_pool, DEFAULT_FAKE_IPV6_POOL);
    assert_eq!(loaded.dns.outbound_priority, OutboundPriority::PreferIpv4);
    assert_eq!(loaded.dns.default_dns, vec!["223.5.5.5"]);
    assert_eq!(loaded.dns.polluted_dns, vec!["1.1.1.1"]);
    assert_eq!(loaded.dns.clash_ech_dns, vec!["tls://dot.pub"]);
    assert_eq!(loaded.dns.direct_domains, vec!["DOMAIN-SUFFIX,example.com"]);
    assert_eq!(loaded.geodata, GeoDataConfig::default());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn geodata_config_validates_urls_interval_and_normalizes() {
    let mut cfg = ProxyConfig::default();
    cfg.geodata.geoip_url = "  https://example.com/geoip.dat  ".to_owned();
    cfg.geodata.geosite_url = " http://example.com:8080/geosite.dat ".to_owned();
    cfg.geodata.update_interval_days = 0;
    normalize_proxy_config(&mut cfg);
    assert_eq!(cfg.geodata.geoip_url, "https://example.com/geoip.dat");
    assert_eq!(
        cfg.geodata.geosite_url,
        "http://example.com:8080/geosite.dat"
    );
    assert!(validate_proxy_config(&cfg).is_ok());

    cfg.geodata.update_interval_days = GEODATA_MAX_UPDATE_INTERVAL_DAYS;
    assert!(validate_proxy_config(&cfg).is_ok());

    cfg.geodata.update_interval_days = GEODATA_MAX_UPDATE_INTERVAL_DAYS + 1;
    assert!(validate_proxy_config(&cfg).is_err());

    assert!(serde_saphyr::from_str::<GeoDataConfig>("update_interval_days: -1\n").is_err());

    for bad_url in [
        "",
        "   ",
        "ftp://example.com/geoip.dat",
        "example.com/geoip.dat",
        "https://",
        "http://",
        "https:///path",
        "https://?q=1",
        "https://:443/geoip.dat",
        "https://[foo/bar",
        "https://bad host/geoip.dat",
        "https://example.com/geoip.dat\n",
        "https://example.com/geoip.dat\t",
    ] {
        assert!(
            validate_geodata_url(bad_url).is_err(),
            "应当拒绝非法 GeoData URL: {bad_url:?}"
        );
    }
}

#[test]
fn fake_ipv4_pool_validates_bounds_reserved_and_normalizes() {
    assert_eq!(
        parse_fake_ipv4_pool(" 198.18.1.5/15 ").unwrap().to_string(),
        "198.18.0.0/15"
    );
    assert_eq!(
        parse_fake_ipv4_pool("100.64.0.0/10").unwrap().to_string(),
        "100.64.0.0/10"
    );
    assert!(parse_fake_ipv4_pool("10.0.0.0/8").is_ok());
    assert!(parse_fake_ipv4_pool("198.18.0.0/20").is_ok());

    for raw in [
        "",
        "   ",
        "198.18.0.0",
        "198.18.0.0/7",
        "198.18.0.0/21",
        "198.18.0.0/32",
        "0.0.0.0/15",
        "0.128.0.0/16",
        "127.0.0.0/16",
        "126.0.0.0/8",
        "224.0.0.0/12",
        "240.0.0.0/12",
        "198.18.0.0/15\n",
    ] {
        let should_fail = raw != "126.0.0.0/8";
        if should_fail {
            assert!(parse_fake_ipv4_pool(raw).is_err(), "应当拒绝: {raw:?}");
        } else {
            assert!(parse_fake_ipv4_pool(raw).is_ok(), "应当放行: {raw:?}");
        }
    }
}

#[test]
fn fake_ipv6_pool_validates_bounds_reserved_and_normalizes() {
    assert_eq!(
        parse_fake_ipv6_pool(" 2001:2::abcd/48 ")
            .unwrap()
            .to_string(),
        "2001:2::/48"
    );
    assert!(parse_fake_ipv6_pool("2001:db8::/32").is_ok());
    assert!(parse_fake_ipv6_pool("fd00:1234::/116").is_ok());

    for raw in [
        "",
        "2001:2::",
        "2001::/31",
        "2001:2::/117",
        "::/32",
        "::1/116",
        "fe80::/64",
        "ff02::/64",
        "2001:2::/48\t",
    ] {
        assert!(parse_fake_ipv6_pool(raw).is_err(), "应当拒绝: {raw:?}");
    }
}

#[test]
fn fake_ip_pools_derives_addresses_and_caps_ipv6_span() {
    let default_pools = FakeIpPools::default();
    assert_eq!(default_pools.v4_cidr(), (Ipv4Addr::new(198, 18, 0, 0), 15));
    assert_eq!(default_pools.tun_ipv4_addr(), Ipv4Addr::new(198, 18, 0, 1));
    assert_eq!(default_pools.tun_ipv4_dns(), Ipv4Addr::new(198, 18, 0, 2));
    assert_eq!(
        default_pools.alloc_v4_start(),
        Ipv4Addr::new(198, 18, 0, 10)
    );
    assert_eq!(
        default_pools.alloc_v4_end(),
        Ipv4Addr::new(198, 19, 255, 254)
    );
    assert_eq!(
        default_pools.tun_ipv6_addr(),
        "2001:2::1".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(
        default_pools.tun_ipv6_dns(),
        "2001:2::2".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(
        default_pools.alloc_v6_start(),
        "2001:2::a".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(
        default_pools.alloc_v6_end(),
        "2001:2:0:ffff:ffff:ffff:ffff:ffff"
            .parse::<Ipv6Addr>()
            .unwrap()
    );
    assert!(default_pools.contains(IpAddr::V4(Ipv4Addr::new(198, 19, 10, 20))));
    assert!(default_pools.contains(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))));
    assert!(!default_pools.contains_allocatable(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2))));
    assert!(default_pools.contains_allocatable(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10))));
    assert!(!default_pools.contains(IpAddr::V4(Ipv4Addr::new(198, 20, 0, 1))));
    assert!(default_pools.contains(IpAddr::V6("2001:2::99".parse().unwrap())));
    assert!(!default_pools.contains_allocatable(IpAddr::V6("2001:2::2".parse().unwrap())));
    assert!(default_pools.contains_allocatable(IpAddr::V6("2001:2::a".parse().unwrap())));
    assert!(!default_pools.contains(IpAddr::V6("2001:3::1".parse().unwrap())));

    // 验证贴近 u128::MAX 的 /32 网段不会溢出。
    let high_v6 = parse_fake_ipv6_pool("fdff::/32").unwrap();
    let high_pools = FakeIpPools::from_nets(parse_fake_ipv4_pool("198.18.0.0/20").unwrap(), high_v6);
    assert_eq!(
        high_pools.alloc_v6_end(),
        "fdff:0:0:ffff:ffff:ffff:ffff:ffff"
            .parse::<Ipv6Addr>()
            .unwrap()
    );

    let max_v6 = Ipv6Net::new("fc00::".parse().unwrap(), 32).unwrap();
    let custom_max = FakeIpPools::from_nets(parse_fake_ipv4_pool("198.18.0.0/20").unwrap(), max_v6);
    assert_eq!(custom_max.alloc_v4_end(), Ipv4Addr::new(198, 18, 15, 254));
    assert_eq!(
        custom_max.alloc_v6_end(),
        "fc00:0:0:ffff:ffff:ffff:ffff:ffff"
            .parse::<Ipv6Addr>()
            .unwrap()
    );

    // 验证较小 IPv6 网段上界取 broadcast。
    let small_v6 = parse_fake_ipv6_pool("2001:db8::/116").unwrap();
    let small_pools = FakeIpPools::from_nets(parse_fake_ipv4_pool("198.18.0.0/15").unwrap(), small_v6);
    assert_eq!(
        small_pools.alloc_v6_end(),
        "2001:db8::fff".parse::<Ipv6Addr>().unwrap()
    );
}

#[test]
fn outbound_priority_and_invalid_pool_normalize_behavior() {
    let mut cfg = ProxyConfig::default();
    cfg.tun.fake_ipv4_pool = " 198.18.2.3/15 ".to_owned();
    cfg.tun.fake_ipv6_pool = " 2001:2::123/48 ".to_owned();
    normalize_proxy_config(&mut cfg);
    assert_eq!(cfg.tun.fake_ipv4_pool, "198.18.0.0/15");
    assert_eq!(cfg.tun.fake_ipv6_pool, "2001:2::/48");
    assert!(validate_proxy_config(&cfg).is_ok());

    cfg.tun.fake_ipv4_pool = " 127.0.0.0/8 ".to_owned();
    normalize_proxy_config(&mut cfg);
    assert_eq!(cfg.tun.fake_ipv4_pool, " 127.0.0.0/8 ");
    assert!(validate_proxy_config(&cfg).is_err());

    let parsed: ProxyConfig =
        serde_saphyr::from_str("dns:\n  outbound_priority: prefer_ipv6\n").unwrap();
    assert_eq!(parsed.dns.outbound_priority, OutboundPriority::PreferIpv6);
}

#[test]
fn routing_mode_serde_and_roundtrip() {
    assert_eq!(RoutingMode::default(), RoutingMode::Rule);
    assert_eq!(RoutingMode::from_u8(0), RoutingMode::Rule);
    assert_eq!(RoutingMode::from_u8(1), RoutingMode::Global);
    assert_eq!(RoutingMode::from_u8(2), RoutingMode::Direct);
    assert_eq!(RoutingMode::from_u8(99), RoutingMode::Rule);
    assert_eq!(RoutingMode::Rule.as_str(), "rule");
    assert_eq!(RoutingMode::Global.as_str(), "global");
    assert_eq!(RoutingMode::Direct.as_str(), "direct");
    assert_eq!(RoutingMode::parse_str("rule"), Some(RoutingMode::Rule));
    assert_eq!(RoutingMode::parse_str("global"), Some(RoutingMode::Global));
    assert_eq!(RoutingMode::parse_str("direct"), Some(RoutingMode::Direct));
    assert_eq!(RoutingMode::parse_str("unknown"), None);

    let default_cfg: ProxyConfig = serde_saphyr::from_str("proxy:\n  port: 7890\n").unwrap();
    assert_eq!(default_cfg.routing_mode, RoutingMode::Rule);

    let global_cfg: ProxyConfig = serde_saphyr::from_str("routing_mode: global\n").unwrap();
    assert_eq!(global_cfg.routing_mode, RoutingMode::Global);
    let dumped = serde_saphyr::to_string(&global_cfg).unwrap();
    assert!(dumped.contains("routing_mode: global"));
}

#[test]
fn parse_ip_cidr_and_listener_validation() {
    assert_eq!(
        parse_ip_cidr("192.168.0.0/16"),
        Some((IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16))
    );
    assert_eq!(
        parse_ip_cidr("fc00::/7"),
        Some((IpAddr::V6("fc00::".parse().unwrap()), 7))
    );
    for invalid in ["", "192.168.0.0", "192.168.0.0/33", "fc00::/129", "bad/8"] {
        assert_eq!(parse_ip_cidr(invalid), None, "应当拒绝: {invalid:?}");
    }

    assert!(validate_proxy_port(0).is_err());
    assert!(validate_proxy_port(7890).is_ok());
    assert_eq!(
        parse_bind_address(false, "bad-host").unwrap(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    assert_eq!(
        parse_bind_address(true, "*").unwrap(),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    );
    assert!(parse_bind_address(true, "bad-host").is_err());
    assert_eq!(
        system_proxy_host(&ProxyListenerConfig::new(true, "*", 7890)).unwrap(),
        "127.0.0.1"
    );
    assert_eq!(
        system_proxy_host(&ProxyListenerConfig::new(true, "192.168.1.2", 7890)).unwrap(),
        "192.168.1.2"
    );
}

#[test]
fn validate_proxy_config_checks_listener_mtu_exclude_and_device_normalize() {
    let mut cfg = ProxyConfig::default();
    cfg.tun.device = "   ".to_owned();
    normalize_proxy_config(&mut cfg);
    assert_eq!(cfg.tun.device, "vague");
    cfg.tun.device = "  custom0  ".to_owned();
    normalize_proxy_config(&mut cfg);
    assert_eq!(cfg.tun.device, "custom0");

    let mut bad_port = ProxyConfig::default();
    bad_port.proxy.port = 0;
    assert!(validate_proxy_config(&bad_port).is_err());

    let mut bad_bind = ProxyConfig::default();
    bad_bind.proxy.allow_lan = true;
    bad_bind.proxy.bind_address = "not-an-ip".to_owned();
    assert!(validate_proxy_config(&bad_bind).is_err());

    let mut low_mtu = ProxyConfig::default();
    low_mtu.tun.mtu = TUN_MTU_MIN - 1;
    assert!(validate_proxy_config(&low_mtu).is_err());

    let mut high_mtu = ProxyConfig::default();
    high_mtu.tun.mtu = TUN_MTU_MAX + 1;
    assert!(validate_proxy_config(&high_mtu).is_err());

    let mut bad_exclude = ProxyConfig::default();
    bad_exclude.tun.exclude_address = vec!["10.0.0.0/33".to_owned()];
    assert!(validate_proxy_config(&bad_exclude).is_err());
}
