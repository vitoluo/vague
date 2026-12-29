use std::fs;
use std::path::PathBuf;

use super::*;

fn tmp_probe_root(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vague_probe_cfg_test_{}_{}",
        name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("data")).expect("创建测试目录失败");
    dir
}

#[test]
fn load_creates_default_disabled_probe_config_when_missing() {
    let root = tmp_probe_root("default_missing");
    let cfg = load(&root).unwrap();
    let path = root.join(PROBE_CONFIG_PATH);

    assert!(path.is_file());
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
    assert_eq!(cfg.skip_list, default_skip_list());
    let core_loaded = vague_rule::probe::load_probe_config(&path).unwrap();
    assert_eq!(core_loaded.skip_list, cfg.skip_list);
}

#[test]
fn load_normalizes_probe_proxy_and_ignores_unknown_fields() {
    let root = tmp_probe_root("unknown_fields");
    let content = r#"enabled: true
probe_proxy: "  NodeAlpha  "
connect_timeout_seconds: 6
future_flag: true
low_speed:
  enabled: true
  window_seconds: 4
  direct_kb_per_second: 10
  proxy_kb_per_second: 120
  future_metric: 42
"#;
    fs::write(root.join(PROBE_CONFIG_PATH), content).unwrap();

    let cfg = load(&root).unwrap();
    assert!(cfg.enabled);
    assert_eq!(cfg.probe_proxy.as_deref(), Some("NodeAlpha"));
    assert_eq!(cfg.connect_timeout_seconds, 6);
    assert!(cfg.low_speed.enabled);
    assert_eq!(cfg.low_speed.window_seconds, 4);
    assert_eq!(cfg.low_speed.direct_kb_per_second, 10);
    assert_eq!(cfg.low_speed.proxy_speed_ratio, 3.0);
    assert_eq!(cfg.low_speed.min_proxy_kb_per_second, 50);

    let serialized = serde_saphyr::to_string(&cfg).unwrap();
    let reparsed: ProbeConfig = serde_saphyr::from_str(&serialized).unwrap();
    assert_eq!(reparsed, cfg);
}

#[test]
fn validates_all_probe_config_rules() {
    let mut cfg = ProbeConfig {
        enabled: true,
        probe_proxy: Some("ProxyA".to_string()),
        connect_timeout_seconds: 1,
        low_speed: LowSpeedConfig {
            enabled: true,
            window_seconds: 3,
            direct_kb_per_second: 1,
            proxy_speed_ratio: 3.0,
            min_proxy_kb_per_second: 50,
        },
        skip_list: Vec::new(),
        persist_ip_rules: false,
        subdomain_aggregate_threshold: 5,
        auto_skip_ttl_days: 7,
    };
    assert!(validate(&cfg).is_ok());

    cfg.connect_timeout_seconds = 10;
    assert!(validate(&cfg).is_ok());

    cfg.connect_timeout_seconds = 0;
    assert!(validate(&cfg).is_err());
    cfg.connect_timeout_seconds = 11;
    assert!(validate(&cfg).is_err());
    cfg.connect_timeout_seconds = 3;

    cfg.low_speed.window_seconds = 2;
    assert!(validate(&cfg).is_err());
    cfg.low_speed.window_seconds = 3;

    cfg.low_speed.direct_kb_per_second = 0;
    assert!(validate(&cfg).is_err());
    cfg.low_speed.direct_kb_per_second = 50;

    cfg.low_speed.proxy_speed_ratio = 1.0;
    assert!(validate(&cfg).is_err());
    cfg.low_speed.proxy_speed_ratio = 20.1;
    assert!(validate(&cfg).is_err());
    cfg.low_speed.proxy_speed_ratio = f64::NAN;
    assert!(validate(&cfg).is_err());
    cfg.low_speed.proxy_speed_ratio = 3.0;

    cfg.low_speed.min_proxy_kb_per_second = 49;
    assert!(validate(&cfg).is_err());
    cfg.low_speed.min_proxy_kb_per_second = 50;
    assert!(validate(&cfg).is_ok());

    cfg.subdomain_aggregate_threshold = 1;
    assert!(validate(&cfg).is_err());
    cfg.subdomain_aggregate_threshold = 0;
    assert!(validate(&cfg).is_ok());
    cfg.subdomain_aggregate_threshold = 5;

    cfg.auto_skip_ttl_days = 0;
    assert!(validate(&cfg).is_err());
    cfg.auto_skip_ttl_days = 7;

    cfg.probe_proxy = Some("   ".to_string());
    normalize(&mut cfg);
    assert!(cfg.probe_proxy.is_none());
    assert!(validate(&cfg).is_err());

    cfg.probe_proxy = Some("ProxyA".to_string());
    cfg.skip_list = vec![String::new()];
    assert!(validate_limits(&cfg).is_err());
    cfg.skip_list = vec!["   ".to_string()];
    assert!(validate_limits(&cfg).is_err());
    cfg.skip_list = vec!["DOMAIN-SUFFIX,baidu.com".to_string()];
    assert!(validate_limits(&cfg).is_ok());
}

#[test]
fn concurrent_try_update_serializes_cleanly() {
    let _lock = crate::clash::core::ControllerSnapshot::test_lock();
    let root = tmp_probe_root("concurrent");
    init_test_state(&root);

    let handles = (0..4)
        .map(|worker| {
            std::thread::spawn(move || {
                for step in 0..8_u32 {
                    let _ = try_update(|cfg| {
                        cfg.connect_timeout_seconds = ((worker + step) % 10) + 1;
                    });
                }
            })
        })
        .collect::<Vec<_>>();
    for handle in handles {
        handle.join().unwrap();
    }

    let reloaded = load(&root).unwrap();
    assert!((1..=10).contains(&reloaded.connect_timeout_seconds));
}

#[test]
fn load_normalizes_and_validates_skip_list() {
    let root = tmp_probe_root("skip_list");
    let content = r#"enabled: false
skip_list:
  - " domain-suffix,Example.COM "
  - "domain,example.com"
  - "DOMAIN-SUFFIX,example.com"
  - "ip-cidr,10.0.0.0/8"
  - "  "
"#;
    fs::write(root.join(PROBE_CONFIG_PATH), content).unwrap();

    let cfg = load(&root).unwrap();
    assert_eq!(
        cfg.skip_list,
        vec![
            "DOMAIN-SUFFIX,example.com".to_string(),
            "DOMAIN,example.com".to_string(),
            "IP-CIDR,10.0.0.0/8".to_string()
        ]
    );

    fs::write(
        root.join(PROBE_CONFIG_PATH),
        "enabled: false\nskip_list:\n  - \"DOMAIN-SUFFIX,baidu.com,DIRECT\"\n",
    )
    .unwrap();
    assert!(load(&root).is_err());
}

#[test]
fn preserves_explicit_empty_skip_list_and_uses_default_when_omitted() {
    let root = tmp_probe_root("empty_and_omitted");
    fs::write(root.join(PROBE_CONFIG_PATH), "enabled: false\nskip_list: []\n").unwrap();
    let empty_cfg = load(&root).unwrap();
    assert!(empty_cfg.skip_list.is_empty());

    fs::write(root.join(PROBE_CONFIG_PATH), "enabled: false\n").unwrap();
    let omitted_cfg = load(&root).unwrap();
    assert_eq!(omitted_cfg.skip_list, default_skip_list());
}
