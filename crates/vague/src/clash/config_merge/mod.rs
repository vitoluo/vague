mod controlled;
mod merge;
mod types;

#[cfg(test)]
pub(super) mod test_support;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Map, Value};

use crate::config::app_config::AppConfig;
use crate::consts::{CLASH_DATA_DIR, PROBE_YAML_PATH, RULE_YAML_PATH};

use super::core::CoreError;
use controlled::{
    build_controlled_listener, collect_proxy_targets, managed_dns_value, managed_listener_value,
    managed_rules_value,
};
pub(in crate::clash) use controlled::{RESERVED_POLICY_NAMES, is_reserved_policy_name};
use merge::{merge_config_value, sorted_enabled_configs};

const STRIPPED_MANAGED_KEYS: &[&str] = &[
    "authentication",
    "skip-auth-prefixes",
    "interface-name",
    "rule-providers",
    "tun",
    "port",
    "socks-port",
    "mixed-port",
    "redir-port",
    "tproxy-port",
    "bind-address",
    "ss-config",
    "vmess-config",
    "tuic-server",
    "tunnels",
    "external-controller-tls",
    "external-controller-unix",
    "external-controller-pipe",
    "external-controller-routing-mark",
    "external-ui",
    "external-ui-url",
    "external-ui-name",
    "geodata-mode",
    "geo-auto-update",
    "geo-update-interval",
    "geox-url",
];

pub(crate) use types::{
    ControlledListener, ControllerEndpoint, RuntimeCandidate, SensitiveString,
};
#[cfg(test)]
pub(crate) use types::ControlledUser;

const MANAGED_REWRITTEN_KEYS: &[&str] = &["listeners", "secret", "rules", "dns"];

fn resolve_runtime_dir(root: &Path) -> Result<PathBuf, CoreError> {
    let runtime_dir = root.join(CLASH_DATA_DIR);
    let runtime_dir = fs::canonicalize(&runtime_dir)
        .map_err(|error| CoreError::Io("解析核心数据目录失败".into(), error))?;
    if !runtime_dir.is_dir() {
        return Err(CoreError::Io(
            "核心数据目录无效".into(),
            std::io::Error::new(std::io::ErrorKind::NotADirectory, "运行路径不是目录"),
        ));
    }
    Ok(runtime_dir)
}

fn apply_managed_overrides(
    map: &mut Map<String, Value>,
    listener: &ControlledListener,
    controller: &ControllerEndpoint,
) {
    for key in STRIPPED_MANAGED_KEYS
        .iter()
        .chain(MANAGED_REWRITTEN_KEYS.iter())
    {
        map.remove(*key);
    }
    map.insert("mode".into(), Value::String("rule".into()));
    map.insert(
        "geodata-loader".into(),
        Value::String("memconservative".into()),
    );
    map.insert("allow-lan".into(), Value::Bool(false));
    map.insert(
        "listeners".into(),
        Value::Array(vec![managed_listener_value(listener)]),
    );
    map.insert("rules".into(), managed_rules_value(listener));
    let dns = crate::config::proxy_config::try_get()
        .map_or_else(vague_rule::proxy_config::DnsConfig::default, |cfg| cfg.dns);
    map.insert("dns".into(), managed_dns_value(&dns));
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

/// 构造完整内存运行候选，不读取或写入旧 data/runtime/config.yaml。
pub(crate) fn merge_config(
    root: &Path,
    cfg: &AppConfig,
    listener: ControlledListener,
    controller: ControllerEndpoint,
) -> Result<RuntimeCandidate, CoreError> {
    let runtime_dir = resolve_runtime_dir(root)?;

    let mut merged = merge_config_value(root, cfg)?;
    let probe_group = super::probe_group::inject_probe_group(&mut merged);
    let inject_probe_rules = probe_group
        .as_ref()
        .filter(|_| {
            vague_rule::probe::has_valid_probe_rules_with_warnings(
                &root.join(PROBE_YAML_PATH),
                &mut crate::log::warning,
            )
        })
        .map(|group| group.name.as_str());
    let extracted = super::rule_extract::extract_rules_with_probe(&merged, inject_probe_rules)?;
    crate::log::debug(format_args!(
        "配置合并完成 顺序=[{}] 提取规则={} 规则集={}",
        format_merged_configs(cfg),
        extracted.rule_count,
        extracted.provider_count
    ));
    let targets = collect_proxy_targets(&merged, &extracted.proxy_targets);
    let listener = build_controlled_listener(listener, &targets, &controller)?;

    let map = merged.as_object_mut().ok_or(CoreError::Serialize)?;
    apply_managed_overrides(map, &listener, &controller);

    build_candidate_from_value(
        runtime_dir,
        root.join(RULE_YAML_PATH),
        extracted,
        merged,
        Arc::new(listener),
        Arc::new(controller),
        probe_group,
    )
}

fn build_candidate_from_value(
    runtime_dir: PathBuf,
    rule_yaml_path: PathBuf,
    extracted: super::rule_extract::ExtractedRules,
    value: Value,
    listener: Arc<ControlledListener>,
    controller: Arc<ControllerEndpoint>,
    probe_group: Option<super::probe_group::InjectedProbeGroup>,
) -> Result<RuntimeCandidate, CoreError> {
    let yaml: Arc<str> = Arc::from(serde_saphyr::to_string(&value).map_err(|_| CoreError::Serialize)?);

    let (probe_group_name, probe_group_members) = match probe_group {
        Some(group) => (Some(Arc::from(group.name)), Arc::from(group.members)),
        None => (None, Arc::from([])),
    };

    Ok(RuntimeCandidate {
        runtime_dir,
        rule_yaml_path,
        rule_yaml: Arc::from(extracted.yaml),
        yaml,
        listener,
        controller,
        probe_group_name,
        probe_group_members,
        providers: Arc::new(extracted.providers),
    })
}

#[cfg(test)]
#[path = "mod_test.rs"]
mod tests;
