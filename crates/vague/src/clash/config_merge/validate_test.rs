use std::fs;

use serde_json::Value;

use crate::app::config::AppConfig;
use crate::consts::CONFIGS_DIR;

use super::super::controlled::managed_dns_value;
use super::super::test_support::{build_candidate, enabled_entry, setup_root_dirs};
use super::validate_final_config;

#[test]
fn merge_overwrites_user_dns_with_managed_dns_and_validator_rejects_tampered_dns() {
    let root = setup_root_dirs(
        "managed_dns",
        "external-ui: ui\ndns:\n  enable: false\n  listen: 0.0.0.0:1053\n  enhanced-mode: fake-ip\n  nameserver:\n    - 8.8.8.8\n  proxy-server-nameserver:\n    - 1.1.1.1\n",
    );
    fs::write(
        root.join(CONFIGS_DIR).join("sub.yaml"),
        "dns:\n  enable: true\n  listen: 127.0.0.1:5353\n  default-nameserver:\n    - 9.9.9.9\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();

    let mut cfg = AppConfig::default();
    cfg.configs
        .push(enabled_entry(format!("{CONFIGS_DIR}/sub.yaml"), 0));

    let candidate = build_candidate(&root, &cfg, 18912);
    let mut value: Value = serde_saphyr::from_str(candidate.yaml()).unwrap();
    assert_eq!(value["dns"], managed_dns_value());
    assert!(value["dns"].get("listen").is_none());
    assert!(value["dns"].get("enhanced-mode").is_none());
    assert!(value["dns"].get("default-nameserver").is_none());

    // 确认最终校验严格拒绝被篡改或缺失的 dns 字段。
    value["dns"]["listen"] = Value::String("127.0.0.1:53".into());
    assert!(validate_final_config(&value, candidate.listener(), candidate.controller()).is_err());
    value.as_object_mut().unwrap().remove("dns");
    assert!(validate_final_config(&value, candidate.listener(), candidate.controller()).is_err());
}

#[test]
fn validator_rejects_forbidden_keys() {
    let root = setup_root_dirs("forbidden_keys", "external-ui: ui\n");
    let candidate = build_candidate(&root, &AppConfig::default(), 18915);
    let value: Value = serde_saphyr::from_str(candidate.yaml()).unwrap();

    for key in ["interface-name", "external-ui", "external-ui-url"] {
        let mut invalid = value.clone();
        invalid[key] = Value::String("invalid".to_string());
        assert!(
            validate_final_config(&invalid, candidate.listener(), candidate.controller()).is_err()
        );
    }
}
