use super::*;

#[test]
fn parses_port_boundaries() {
    assert_eq!(parse_proxy_port("1"), Ok(1));
    assert_eq!(parse_proxy_port("65535"), Ok(65535));
    assert!(parse_proxy_port("0").is_err());
    assert!(parse_proxy_port("65536").is_err());
    assert!(parse_proxy_port("abc").is_err());
}

#[test]
fn validates_proxy_bind_addresses() {
    assert!(is_valid_bind_address("*"));
    assert!(is_valid_bind_address("127.0.0.1"));
    assert!(is_valid_bind_address("2001:db8::1"));
    assert!(!is_valid_bind_address("proxy.local"));
    assert!(!is_valid_bind_address(""));
}

#[test]
fn renders_list_summaries() {
    assert_eq!(list_summary(&[]), "暂无");
    assert_eq!(
        list_summary(&["10.0.0.0/8".to_string(), "192.168.0.0/16".to_string()]),
        "10.0.0.0/8、192.168.0.0/16"
    );
}

#[test]
fn normalizes_lists_by_trim_dedup_and_order() {
    assert_eq!(
        normalize_list_items(&[" a".to_string(), "".to_string(), "b, a; b ".to_string()]),
        vec!["a".to_string(), "b, a; b".to_string()]
    );
}

#[test]
fn validates_ip_cidr_boundaries() {
    assert!(is_valid_ip_cidr("10.0.0.0/8"));
    assert!(is_valid_ip_cidr("2001:db8::/32"));
    assert!(is_valid_ip_cidr("0.0.0.0/0"));
    assert!(is_valid_ip_cidr("::/0"));
    assert!(!is_valid_ip_cidr("10.0.0.1"));
    assert!(!is_valid_ip_cidr("10.0.0.0/33"));
    assert!(!is_valid_ip_cidr("2001:db8::/129"));
    assert!(!is_valid_ip_cidr("not-an-ip/24"));
}

#[test]
fn validates_platform_bypass_entries() {
    assert!(is_valid_bypass_entry("localhost", true));
    assert!(is_valid_bypass_entry("127.*", true));
    assert!(is_valid_bypass_entry("2001:db8::1", true));
    assert!(!is_valid_bypass_entry("192.168.0.0/16", true));

    assert!(is_valid_bypass_entry("127.0.0.1/8", false));
    assert!(is_valid_bypass_entry("2001:db8::/32", false));
    assert!(is_valid_bypass_entry("*.example.com", false));
    assert!(is_valid_bypass_entry("<local>", false));
    assert!(!is_valid_bypass_entry("bad;entry", false));
    assert!(!is_valid_bypass_entry("bad entry", false));
}

#[test]
fn validates_only_supported_list_kinds() {
    assert!(validate_list(0, &["10.0.0.0/8".to_string()]).is_ok());
    assert!(validate_list(0, &["10.0.0.1".to_string()]).is_err());
    assert!(validate_list(2, &["localhost".to_string()]).is_ok());
    assert!(validate_list(2, &["bad;entry".to_string()]).is_err());
    assert!(
        validate_list(
            3,
            &[
                "DOMAIN,example.com".to_string(),
                "DOMAIN-SUFFIX,baidu.com".to_string(),
                "IP-CIDR,10.0.0.0/8".to_string(),
            ]
        )
        .is_ok()
    );
    assert!(validate_list(3, &["DOMAIN-SUFFIX,baidu.com,DIRECT".to_string()]).is_err());
    assert!(validate_list(3, &["bad_entry".to_string()]).is_err());
}

#[test]
fn validates_tun_settings_before_persistence() {
    let mut settings = TunConfig::default();
    assert!(validate_tun_settings(&settings).is_ok());
    assert_eq!(tun_device_or_default(" \t "), "vague");
    settings.device = tun_device_or_default(" \t ");
    assert!(validate_tun_settings(&settings).is_ok());

    #[cfg(target_os = "linux")]
    {
        assert!(validate_tun_device("abcdefghijklmnop").is_err());
        assert!(validate_tun_device("bad/name").is_err());
    }
    #[cfg(target_os = "windows")]
    {
        assert!(validate_tun_device(&"界".repeat(128)).is_err());
        assert!(validate_tun_device("bad/name").is_err());
    }

    settings.mtu = 1279;
    assert!(validate_tun_settings(&settings).is_err());
    settings.mtu = 1400;
    settings.exclude_address = vec!["192.0.2.1".to_string()];
    assert!(validate_tun_settings(&settings).is_err());
}

#[test]
fn default_lists_are_available_for_reset() {
    assert_eq!(default_list(0), Some(config::default_exclude_address()));
    assert_eq!(default_list(2), Some(config::default_proxy_bypass_list()));
    assert_eq!(default_list(1), None);
    assert_eq!(default_list(3), Some(probe_config::default_skip_list()));
}

#[test]
fn maps_enum_indices() {
    assert_eq!(
        log_level_from_index(log_level_index(LogLevel::Debug)),
        Some(LogLevel::Debug)
    );
    assert!(log_level_from_index(-1).is_none());
}
