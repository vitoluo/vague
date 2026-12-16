use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use super::*;

fn temp_config_path(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vague_core_probe_cfg_{tag}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir.join("probe-config.yaml")
}

#[test]
fn missing_file_returns_default_disabled_config() {
    let path = temp_config_path("missing");
    let cfg = load_probe_config(&path).unwrap();
    assert_eq!(cfg, ProbeConfig::default());
    assert!(!cfg.enabled);
    assert_eq!(cfg.probe_proxy, None);
    assert_eq!(cfg.connect_timeout_seconds, 3);
    assert!(!cfg.low_speed.enabled);
    assert_eq!(cfg.low_speed.window_seconds, 5);
    assert_eq!(cfg.low_speed.direct_kb_per_second, 50);
    assert_eq!(cfg.low_speed.proxy_kb_per_second, 500);
    assert_eq!(cfg.skip_list, vec!["GEOSITE,cn", "GEOIP,cn"]);
    assert_eq!(normalize_skip_list(&default_skip_list()), default_skip_list());
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn explicit_empty_skip_list_is_preserved_while_omitted_uses_default() {
    let path = temp_config_path("empty_skip");
    fs::write(&path, "enabled: false\nskip_list: []\n").unwrap();
    let empty_cfg = load_probe_config(&path).unwrap();
    assert!(empty_cfg.skip_list.is_empty());

    fs::write(&path, "enabled: false\n").unwrap();
    let omitted_cfg = load_probe_config(&path).unwrap();
    assert_eq!(omitted_cfg.skip_list, vec!["GEOSITE,cn", "GEOIP,cn"]);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn normalizes_blank_probe_proxy_and_ignores_unknown_fields() {
    let path = temp_config_path("unknown");
    let yaml = r#"
enabled: false
probe_proxy: "   "
connect_timeout_seconds: 6
extra_top_level: 123
low_speed:
  enabled: true
  window_seconds: 8
  direct_kb_per_second: 40
  proxy_kb_per_second: 200
  future_flag: true
"#;
    fs::write(&path, yaml).unwrap();
    let cfg = load_probe_config(&path).unwrap();
    assert_eq!(cfg.probe_proxy, None);
    assert_eq!(cfg.connect_timeout_seconds, 6);
    assert!(cfg.low_speed.enabled);
    assert_eq!(cfg.low_speed.window_seconds, 8);
    assert_eq!(cfg.low_speed.direct_kb_per_second, 40);
    assert_eq!(cfg.low_speed.proxy_kb_per_second, 200);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn rejects_invalid_config_boundaries() {
    let valid_enabled = ProbeConfig {
        enabled: true,
        probe_proxy: Some("ProxyA".to_owned()),
        connect_timeout_seconds: 3,
        low_speed: LowSpeedConfig::default(),
        skip_list: Vec::new(),
    };
    assert!(validate_probe_config(&valid_enabled).is_ok());

    let mut missing_proxy = valid_enabled.clone();
    missing_proxy.probe_proxy = None;
    assert!(validate_probe_config(&missing_proxy).is_err());

    for bad_timeout in [0, 11] {
        let mut cfg = valid_enabled.clone();
        cfg.connect_timeout_seconds = bad_timeout;
        assert!(validate_probe_config(&cfg).is_err());
    }

    let mut bad_window = valid_enabled.clone();
    bad_window.low_speed.window_seconds = 2;
    assert!(validate_probe_config(&bad_window).is_err());

    let mut bad_direct = valid_enabled.clone();
    bad_direct.low_speed.direct_kb_per_second = 0;
    assert!(validate_probe_config(&bad_direct).is_err());

    let mut bad_proxy_rate = valid_enabled;
    bad_proxy_rate.low_speed.direct_kb_per_second = 100;
    bad_proxy_rate.low_speed.proxy_kb_per_second = 100;
    assert!(validate_probe_config(&bad_proxy_rate).is_err());
}

#[test]
fn yaml_round_trip_preserves_snake_case_fields() {
    let path = temp_config_path("roundtrip");
    let expected = ProbeConfig {
        enabled: true,
        probe_proxy: Some("  HK-Node  ".to_owned()),
        connect_timeout_seconds: 10,
        low_speed: LowSpeedConfig {
            enabled: true,
            window_seconds: 3,
            direct_kb_per_second: 1,
            proxy_kb_per_second: 2,
        },
        skip_list: vec![
            " domain-suffix , Baidu.COM. ".to_owned(),
            "ip-cidr, 10.0.0.0/8".to_owned(),
            "process-name, curl.exe".to_owned(),
        ],
    };
    let yaml = serde_saphyr::to_string(&expected).unwrap();
    assert!(yaml.contains("probe_proxy"));
    assert!(yaml.contains("skip_list"));
    fs::write(&path, yaml).unwrap();

    let loaded = load_probe_config(&path).unwrap();
    assert_eq!(loaded.probe_proxy.as_deref(), Some("HK-Node"));
    assert_eq!(
        loaded.skip_list,
        vec![
            "DOMAIN-SUFFIX,baidu.com".to_owned(),
            "IP-CIDR,10.0.0.0/8".to_owned(),
            "PROCESS-NAME,curl.exe".to_owned(),
        ]
    );
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn normalize_skip_list_deduplicates_routing_rules() {
    let normalized = normalize_skip_list(&[
        "  ".to_owned(),
        "domain , Example.COM.".to_owned(),
        "DOMAIN,example.com".to_owned(),
        "domain-suffix, Baidu.COM.".to_owned(),
        "DOMAIN-SUFFIX,baidu.com".to_owned(),
        "ip-cidr , 10.0.0.0/8 , no-resolve".to_owned(),
        "IP-CIDR,10.0.0.0/8,no-resolve".to_owned(),
        "geoip, cn".to_owned(),
    ]);
    assert_eq!(
        normalized,
        vec![
            "DOMAIN,example.com",
            "DOMAIN-SUFFIX,baidu.com",
            "IP-CIDR,10.0.0.0/8,no-resolve",
            "GEOIP,cn",
        ]
    );
}

#[test]
fn validate_skip_list_matches_routing_rule_syntax() {
    for valid in [
        "DOMAIN,example.com",
        "DOMAIN-SUFFIX,baidu.com",
        "DOMAIN-KEYWORD,google",
        "DOMAIN-REGEX,^ads\\..*",
        "GEOSITE,cn",
        "IP-CIDR,10.0.0.0/8",
        "IP-CIDR,192.168.0.0/16,no-resolve",
        "IP-CIDR6,2001:db8::/32",
        "GEOIP,CN",
        "PROCESS-NAME,curl.exe",
        "AND,((DOMAIN-SUFFIX,baidu.com),(PROCESS-NAME,curl.exe))",
    ] {
        assert!(is_valid_skip_entry(valid), "expected valid: {valid}");
    }
    for invalid in [
        "",
        "baidu.com",
        "*.baidu.com",
        "10.0.0.0/8",
        "DOMAIN-SUFFIX,baidu.com,DIRECT",
        "MATCH",
        "RULE-SET,cn,no-resolve",
        "IP-CIDR,10.0.0.0/33",
        "IP-CIDR6,10.0.0.0/8",
        "DOMAIN-SUFFIX,bad host",
    ] {
        assert!(!is_valid_skip_entry(invalid), "expected invalid: {invalid}");
    }

    let invalid_cfg = ProbeConfig {
        skip_list: vec!["DOMAIN-SUFFIX,baidu.com,DIRECT".to_owned()],
        ..ProbeConfig::default()
    };
    assert!(validate_probe_config(&invalid_cfg).is_err());
}
