mod controlled;
mod merge;
mod types;
mod validate;

#[cfg(test)]
mod test_support;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Map, Value};

use crate::app::config::AppConfig;
use crate::consts::{PROBE_YAML_PATH, RULE_YAML_PATH, RUNTIME_DIR};

use super::core::CoreError;
use controlled::{
    build_controlled_listener, collect_proxy_targets, managed_dns_value, managed_listener_value,
    managed_rules_value,
};
use merge::{merge_config_value, sorted_enabled_configs};
use validate::{FORBIDDEN_FINAL_KEYS, validate_final_config, validate_seed_credentials};

pub(crate) use types::{
    ControlledListener, ControllerEndpoint, RuntimeCandidate, SensitiveString,
};
#[cfg(test)]
pub(crate) use types::ControlledUser;

const MANAGED_REWRITTEN_KEYS: &[&str] = &["listeners", "secret", "rules", "dns"];

fn resolve_runtime_dir(root: &Path) -> Result<PathBuf, CoreError> {
    let runtime_dir = root.join(RUNTIME_DIR);
    let runtime_dir = fs::canonicalize(&runtime_dir)
        .map_err(|error| CoreError::Io("解析核心数据目录失败".into(), error))?;
    if !runtime_dir.is_absolute() || !runtime_dir.is_dir() {
        return Err(CoreError::Serialize);
    }
    Ok(runtime_dir)
}

fn apply_managed_overrides(
    map: &mut Map<String, Value>,
    listener: &ControlledListener,
    controller: &ControllerEndpoint,
) {
    for key in FORBIDDEN_FINAL_KEYS
        .iter()
        .chain(MANAGED_REWRITTEN_KEYS.iter())
    {
        map.remove(*key);
    }
    map.insert("mode".into(), Value::String("rule".into()));
    map.insert("geodata-mode".into(), Value::Bool(true));
    map.insert("geo-auto-update".into(), Value::Bool(true));
    map.insert("allow-lan".into(), Value::Bool(false));
    map.insert(
        "listeners".into(),
        Value::Array(vec![managed_listener_value(listener)]),
    );
    map.insert("rules".into(), managed_rules_value(listener));
    map.insert("dns".into(), managed_dns_value());
    map.insert(
        "external-controller".into(),
        Value::String(controller.address().to_string()),
    );
    map.insert(
        "secret".into(),
        Value::String(controller.secret().expose().to_owned()),
    );
}

fn format_merged_configs(cfg: &AppConfig) -> String {
    let items: Vec<String> = sorted_enabled_configs(cfg)
        .into_iter()
        .map(|entry| {
            let label = if entry.name.trim().is_empty() {
                entry.path.as_str()
            } else {
                entry.name.as_str()
            };
            format!("{label}(sort={})", entry.sort)
        })
        .collect();
    if items.is_empty() {
        "无".to_owned()
    } else {
        items.join(" -> ")
    }
}

fn count_extracted_rules(rule_yaml: &str) -> (usize, usize) {
    let Ok(value) = serde_saphyr::from_str::<Value>(rule_yaml) else {
        return (0, 0);
    };
    let rules = value
        .get("rules")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let providers = value
        .get("rule-providers")
        .and_then(Value::as_object)
        .map_or(0, Map::len);
    (rules, providers)
}

/// 构造完整内存运行候选，不读取或写入旧 runtime/config.yaml。
pub(crate) fn merge_config(
    root: &Path,
    cfg: &AppConfig,
    listener: ControlledListener,
    controller: ControllerEndpoint,
) -> Result<RuntimeCandidate, CoreError> {
    validate_seed_credentials(&listener, &controller)?;
    let runtime_dir = resolve_runtime_dir(root)?;

    let mut merged = merge_config_value(root, cfg)?;
    let probe_group = super::probe_group::inject_probe_group(&mut merged);
    let inject_probe_rules = probe_group
        .as_ref()
        .filter(|_| vague_core::probe::has_valid_probe_rules(&root.join(PROBE_YAML_PATH)))
        .map(|group| group.name.as_str());
    let rule_yaml = super::rule_extract::extract_rules_with_probe(&merged, inject_probe_rules)?;
    let (rule_count, provider_count) = count_extracted_rules(&rule_yaml);
    crate::log::debug(format_args!(
        "配置合并完成 顺序=[{}] 提取规则={rule_count} 规则集={provider_count}",
        format_merged_configs(cfg)
    ));
    let targets = collect_proxy_targets(&merged, &rule_yaml)?;
    let listener = build_controlled_listener(listener, &targets, &controller)?;

    let map = merged.as_object_mut().ok_or(CoreError::Serialize)?;
    apply_managed_overrides(map, &listener, &controller);

    build_candidate_from_value(
        runtime_dir,
        root.join(RULE_YAML_PATH),
        Arc::from(rule_yaml),
        merged,
        Arc::new(listener),
        Arc::new(controller),
        probe_group,
    )
}

fn build_bootstrap_yaml(
    value: &mut Value,
    yaml: &Arc<str>,
    expected_log_level: &str,
) -> Result<Arc<str>, CoreError> {
    // 运行日志等级不是 info 时需要单独生成 bootstrap_yaml 以加快冷启动就绪判定。
    if expected_log_level != "info" {
        value["log-level"] = Value::String("info".into());
        Ok(Arc::from(
            serde_saphyr::to_string(value).map_err(|_| CoreError::Serialize)?,
        ))
    } else {
        Ok(Arc::clone(yaml))
    }
}

fn build_candidate_from_value(
    runtime_dir: PathBuf,
    rule_yaml_path: PathBuf,
    rule_yaml: Arc<str>,
    mut value: Value,
    listener: Arc<ControlledListener>,
    controller: Arc<ControllerEndpoint>,
    probe_group: Option<super::probe_group::InjectedProbeGroup>,
) -> Result<RuntimeCandidate, CoreError> {
    validate_final_config(&value, &listener, &controller)?;
    let yaml = serde_saphyr::to_string(&value).map_err(|_| CoreError::Serialize)?;
    if yaml.trim().is_empty() {
        return Err(CoreError::Serialize);
    }
    let yaml: Arc<str> = Arc::from(yaml);

    let expected_mode = value
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("rule")
        .to_owned();
    let expected_log_level = value
        .get("log-level")
        .and_then(Value::as_str)
        .unwrap_or("info")
        .to_owned();
    let expected_ipv6 = value.get("ipv6").and_then(Value::as_bool).unwrap_or(false);
    let bootstrap_yaml = build_bootstrap_yaml(&mut value, &yaml, &expected_log_level)?;

    let (probe_group_name, probe_group_members) = match probe_group {
        Some(group) => (Some(Arc::from(group.name)), Arc::from(group.members)),
        None => (None, Arc::from([])),
    };

    Ok(RuntimeCandidate {
        runtime_dir,
        rule_yaml_path,
        rule_yaml,
        yaml,
        bootstrap_yaml,
        listener,
        controller,
        expected_mode: Arc::from(expected_mode),
        expected_log_level: Arc::from(expected_log_level),
        expected_ipv6,
        probe_group_name,
        probe_group_members,
    })
}

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
