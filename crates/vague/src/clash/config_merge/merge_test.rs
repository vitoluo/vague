use std::fs;

use serde_json::Value;

use crate::config::app_config::AppConfig;
use crate::consts::CONFIGS_DIR;

use super::super::test_support::{enabled_entry, setup_root_dirs};
use super::{deep_merge, merge_config_value};

#[test]
fn yaml_value_round_trip() {
    let yaml = "num: 9000\nflag: true\nempty: ~\nlist:\n  - a\n  - b\nnested:\n  k: v\n";
    let value: Value = serde_saphyr::from_str(yaml).unwrap();
    assert_eq!(value["num"].as_u64(), Some(9000));
    assert_eq!(value["flag"].as_bool(), Some(true));
    assert!(value["empty"].is_null());
    let output = serde_saphyr::to_string(&value).unwrap();
    let round_trip: Value = serde_saphyr::from_str(&output).unwrap();
    assert_eq!(value, round_trip);
}

#[test]
fn deep_merge_overwrites_and_preserves_missing_keys() {
    let mut base: Value = serde_json::from_str(r#"{"a":1,"b":{"x":1,"y":2}}"#).unwrap();
    let other: Value = serde_json::from_str(r#"{"b":{"y":20,"z":3},"c":4}"#).unwrap();
    deep_merge(&mut base, other).unwrap();
    assert_eq!(base["a"].as_i64(), Some(1));
    assert_eq!(base["b"]["y"].as_i64(), Some(20));
    assert_eq!(base["b"]["x"].as_i64(), Some(1));
    assert_eq!(base["b"]["z"].as_i64(), Some(3));
    assert_eq!(base["c"].as_i64(), Some(4));
}

#[test]
fn array_instructions_apply_without_leaking_instruction_keys() {
    let mut base = serde_json::json!({"list": ["a", "b"]});
    deep_merge(&mut base, serde_json::json!({"list::^": ["z"]})).unwrap();
    assert_eq!(base["list"], serde_json::json!(["z", "a", "b"]));
    assert!(base.get("list::^").is_none());

    let mut base = serde_json::json!({"list": ["a", "b"]});
    deep_merge(&mut base, serde_json::json!({"list::$": ["z"]})).unwrap();
    assert_eq!(base["list"], serde_json::json!(["a", "b", "z"]));

    let mut base = serde_json::json!({"list": ["a", "b", "c"]});
    deep_merge(&mut base, serde_json::json!({"list::1": ["x"]})).unwrap();
    assert_eq!(base["list"], serde_json::json!(["a", "b", "x", "c"]));

    let mut base = serde_json::json!({"list": ["a", "b"]});
    deep_merge(&mut base, serde_json::json!({"list::9": ["x"]})).unwrap();
    assert_eq!(base["list"], serde_json::json!(["a", "b", "x"]));

    let mut base = serde_json::json!({});
    deep_merge(&mut base, serde_json::json!({"list::$": ["x"]})).unwrap();
    assert_eq!(base["list"], serde_json::json!(["x"]));

    let mut base = serde_json::json!({"list": ["a", "b"]});
    deep_merge(
        &mut base,
        serde_json::json!({format!("list::{}", usize::MAX): ["x", "y"]}),
    )
    .unwrap();
    assert_eq!(base["list"], serde_json::json!(["a", "b", "x", "y"]));
}

#[test]
fn array_instruction_index_overflow_returns_error() {
    let mut base = serde_json::json!({"list": ["a"]});
    let key = format!("list::{}0", usize::MAX);

    assert!(deep_merge(&mut base, serde_json::json!({key: ["x"]})).is_err());
}

#[test]
fn large_array_merge_preserves_order() {
    let mut base = serde_json::json!({"items": (0..5000).collect::<Vec<_>>()});
    let suffix = (5000..10000).collect::<Vec<_>>();
    deep_merge(&mut base, serde_json::json!({"items::$": suffix})).unwrap();
    let items = base["items"].as_array().unwrap();
    assert_eq!(items.len(), 10000);
    assert_eq!(items.first().unwrap().as_i64(), Some(0));
    assert_eq!(items.last().unwrap().as_i64(), Some(9999));
}

#[test]
fn merge_rejects_out_of_bounds_entry_paths() {
    let root = setup_root_dirs("path_bounds", "external-ui: ui\n");
    fs::write(root.join("data/outside.yaml"), "foo: bar\n").unwrap();

    for bad_path in [
        format!("{CONFIGS_DIR}/../outside.yaml"),
        "data/outside.yaml".to_string(),
        root.join("data/outside.yaml").to_string_lossy().to_string(),
    ] {
        let mut cfg = AppConfig::default();
        cfg.configs.push(enabled_entry(bad_path, 0));
        assert!(
            merge_config_value(&root, &cfg).is_err(),
            "越界配置路径必须被拒绝"
        );
    }
}
