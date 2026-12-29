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
        "vague_rule_probe_cfg_{tag}_{}_{nanos}",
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
    assert_eq!(cfg.low_speed.proxy_speed_ratio, 3.0);
    assert_eq!(cfg.low_speed.min_proxy_kb_per_second, 50);
    assert!(!cfg.persist_ip_rules);
    assert_eq!(cfg.subdomain_aggregate_threshold, 5);
    assert_eq!(cfg.auto_skip_ttl_days, 7);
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
    assert_eq!(cfg.low_speed.proxy_speed_ratio, 3.0);
    assert_eq!(cfg.low_speed.min_proxy_kb_per_second, 50);
    assert!(!cfg.persist_ip_rules);
    assert_eq!(cfg.subdomain_aggregate_threshold, 5);
    assert_eq!(cfg.auto_skip_ttl_days, 7);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn rejects_omitted_or_explicit_low_min_proxy_speed_below_direct() {
    let path = temp_config_path("min_proxy_below_direct");
    let omitted_with_high_direct = r#"
enabled: false
low_speed:
  enabled: true
  direct_kb_per_second: 120
  proxy_kb_per_second: 500
"#;
    fs::write(&path, omitted_with_high_direct).unwrap();
    // 缺省 min_proxy_kb_per_second 回退为默认 50，小于直连阈值 120 时必须拒绝；旧配置由 vague-migrate 回填。
    assert!(load_probe_config(&path).is_err());

    let explicit_low = r#"
enabled: false
low_speed:
  enabled: true
  direct_kb_per_second: 120
  min_proxy_kb_per_second: 50
"#;
    fs::write(&path, explicit_low).unwrap();
    assert!(load_probe_config(&path).is_err());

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
        persist_ip_rules: false,
        subdomain_aggregate_threshold: 5,
        auto_skip_ttl_days: 7,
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

    for bad_ratio in [f64::NAN, f64::INFINITY, 0.5, 1.0, 20.1] {
        let mut cfg = valid_enabled.clone();
        cfg.low_speed.proxy_speed_ratio = bad_ratio;
        assert!(validate_probe_config(&cfg).is_err());
    }

    let mut bad_min_proxy = valid_enabled.clone();
    bad_min_proxy.low_speed.direct_kb_per_second = 100;
    bad_min_proxy.low_speed.min_proxy_kb_per_second = 99;
    assert!(validate_probe_config(&bad_min_proxy).is_err());

    let mut zero_agg = valid_enabled.clone();
    zero_agg.subdomain_aggregate_threshold = 0;
    assert!(validate_probe_config(&zero_agg).is_ok());

    let mut one_agg = valid_enabled.clone();
    one_agg.subdomain_aggregate_threshold = 1;
    assert!(validate_probe_config(&one_agg).is_err());

    let mut zero_ttl = valid_enabled;
    zero_ttl.auto_skip_ttl_days = 0;
    assert!(validate_probe_config(&zero_ttl).is_err());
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
            proxy_speed_ratio: 4.5,
            min_proxy_kb_per_second: 20,
        },
        skip_list: vec![
            " domain-suffix , Baidu.COM. ".to_owned(),
            "ip-cidr, 10.0.0.0/8".to_owned(),
            "process-name, curl.exe".to_owned(),
        ],
        persist_ip_rules: true,
        subdomain_aggregate_threshold: 3,
        auto_skip_ttl_days: 14,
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
        "IP-CIDR6,10.0.0.0/8",
        "IP-CIDR6,2001:db8::/32",
        "GEOIP,CN",
        "PROCESS-NAME,curl.exe",
        "AND,((DOMAIN-SUFFIX,baidu.com),(PROCESS-NAME,curl.exe))",
    ] {
        assert!(parse_skip_rule(valid).is_ok(), "expected valid: {valid}");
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
        "IP-CIDR6,not-a-cidr",
        "DOMAIN-SUFFIX,bad host",
    ] {
        assert!(parse_skip_rule(invalid).is_err(), "expected invalid: {invalid}");
    }

    for invalid_skip in ["", "   ", "DOMAIN-SUFFIX,baidu.com,DIRECT"] {
        let invalid_cfg = ProbeConfig {
            skip_list: vec![invalid_skip.to_owned()],
            ..ProbeConfig::default()
        };
        assert!(
            validate_probe_config(&invalid_cfg).is_err(),
            "expected validate_probe_config error for skip_list entry: {invalid_skip:?}"
        );
    }
}

#[test]
fn load_valid_probe_rules_rejects_invalid_domains_with_warnings() {
    let dir = temp_config_path("probe_invalid_domain");
    let dir = dir.parent().unwrap().to_path_buf();
    let probe_path = dir.join("probe.yaml");
    fs::write(
        &probe_path,
        "payload:\n  - DOMAIN,valid.example.com\n  - DOMAIN-SUFFIX,bad host\n  - DOMAIN,...\n",
    )
    .unwrap();

    let mut warnings = Vec::new();
    let rules = load_valid_probe_rules_with_warnings(&probe_path, &mut |args| {
        warnings.push(args.to_string());
    });
    assert_eq!(rules, vec!["DOMAIN,valid.example.com"]);
    assert_eq!(warnings.len(), 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn load_valid_probe_rules_reports_warnings_on_invalid_file() {
    let dir = temp_config_path("probe_warn");
    let dir = dir.parent().unwrap().to_path_buf();
    let probe_path = dir.join("probe.yaml");
    fs::write(&probe_path, "payload: not-a-list\n").unwrap();

    let mut warnings = Vec::new();
    let rules = load_valid_probe_rules_with_warnings(&probe_path, &mut |args| {
        warnings.push(args.to_string());
    });
    assert!(rules.is_empty());
    assert_eq!(warnings.len(), 1);
    assert!(!has_valid_probe_rules(&probe_path));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pick_unique_provider_name_avoids_case_insensitive_collisions() {
    assert_eq!(
        pick_unique_provider_name(["other", "ads"]),
        DEFAULT_PROBE_PROVIDER_NAME
    );
    assert_eq!(
        pick_unique_provider_name(["Probe_Proxy", "probe_proxy_1"]),
        "probe_proxy_2"
    );
}

#[test]
fn probe_provider_rel_path_points_inside_ruleset_dir() {
    assert_eq!(PROBE_PROVIDER_REL_PATH, "probe.yaml");
}
