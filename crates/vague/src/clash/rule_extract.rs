// 配置合并后的规则提取与过滤：写入明文 data/rule.yaml。

use std::collections::HashMap;
use std::path::Path;

use serde_json::{Map, Value};
use vague_rule::parser::{
    ParsedRuleProvider, RawProviderFields, RuleAction, RuleLineCheck, RuleProviderType,
    RuleSetBehavior, RuleSetFormat, parse_single_provider_fields, parse_top_level_rule_action,
};

use crate::consts::RULE_YAML_PATH;

use super::core::CoreError;

fn filter_rules(merged: &Value, providers: &Map<String, Value>) -> (Vec<Value>, Vec<String>) {
    let Some(raw_rules) = merged.get("rules") else {
        return (Vec::new(), Vec::new());
    };
    let Some(rules) = raw_rules.as_array() else {
        if !raw_rules.is_null() {
            crate::log::warning(format_args!("配置中的 rules 不是列表，已写入空规则"));
        }
        return (Vec::new(), Vec::new());
    };

    let has_provider = |name: &str| providers.contains_key(name);
    let mut kept = Vec::with_capacity(rules.len());
    let mut proxy_targets = Vec::new();
    for item in rules {
        let Some(text) = item.as_str() else {
            crate::log::warning(format_args!("已过滤非字符串规则项"));
            continue;
        };
        match parse_top_level_rule_action(text, &has_provider) {
            Ok(action) => {
                if let RuleAction::Proxy(target) = action {
                    proxy_targets.push(target);
                }
                kept.push(Value::String(text.trim().to_string()));
            }
            Err(RuleLineCheck::Unsupported) => {
                crate::log::warning(format_args!("已过滤不支持的规则：{text}"));
            }
            Err(RuleLineCheck::MissingProvider(name)) => {
                crate::log::warning(format_args!(
                    "已过滤引用了未保留规则集 {name} 的规则：{text}"
                ));
            }
        }
    }
    (kept, proxy_targets)
}

fn filter_rule_providers(
    merged: &Value,
) -> (Map<String, Value>, HashMap<String, ParsedRuleProvider>) {
    let Some(raw_providers) = merged.get("rule-providers") else {
        return (Map::new(), HashMap::new());
    };
    let Some(providers) = raw_providers.as_object() else {
        if !raw_providers.is_null() {
            crate::log::warning(format_args!("配置中的 rule-providers 不是映射，已忽略"));
        }
        return (Map::new(), HashMap::new());
    };

    let mut kept = Map::new();
    let mut parsed_map = HashMap::new();
    for (name, provider) in providers {
        if let Some(parsed) = parse_provider_entry(name, provider) {
            kept.insert(name.clone(), provider.clone());
            parsed_map.insert(name.clone(), parsed);
        }
    }
    (kept, parsed_map)
}

/// 规则提取结果，携带序列化后的 rule.yaml、统计数量、代理目标及已解析规则集。
pub(crate) struct ExtractedRules {
    pub(crate) yaml: String,
    pub(crate) rule_count: usize,
    pub(crate) provider_count: usize,
    pub(crate) proxy_targets: Vec<String>,
    pub(crate) providers: HashMap<String, ParsedRuleProvider>,
}

fn parse_provider_entry(name: &str, value: &Value) -> Option<ParsedRuleProvider> {
    let Some(map) = value.as_object() else {
        crate::log::warning(format_args!("规则集 {name} 配置不是映射，已跳过"));
        return None;
    };
    let optional_str = |key: &str| -> Result<Option<&str>, ()> {
        match map.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.as_str())),
            Some(_) => {
                crate::log::warning(format_args!("规则集 {name} 的 {key} 字段格式无效，已跳过"));
                Err(())
            }
        }
    };
    let format = optional_str("format").ok()?;
    let path = optional_str("path").ok()?;
    let url = optional_str("url").ok()?;
    let interval = match map.get("interval") {
        None | Some(Value::Null) => None,
        Some(Value::Number(num)) => num.as_u64().or_else(|| {
            crate::log::warning(format_args!("规则集 {name} 的 interval 格式无效，按 0 处理"));
            None
        }),
        Some(_) => {
            crate::log::warning(format_args!("规则集 {name} 的 interval 格式无效，按 0 处理"));
            None
        }
    };
    parse_single_provider_fields(
        name,
        RawProviderFields {
            provider_type: map.get("type").and_then(Value::as_str),
            behavior: map.get("behavior").and_then(Value::as_str),
            format,
            path,
            url,
            interval,
        },
        &mut crate::log::warning,
    )
}

/// 从合并配置中纯内存提取并过滤 rules 与 rule-providers，返回明文规则 YAML。
#[cfg(test)]
pub(crate) fn extract_rules(merged: &Value) -> Result<String, CoreError> {
    extract_rules_with_probe(merged, None).map(|extracted| extracted.yaml)
}

/// 从合并配置中提取规则与规则集，并按需在首条注入指向 `probe.yaml` 的 `RULE-SET`。
pub(crate) fn extract_rules_with_probe(
    merged: &Value,
    probe_group: Option<&str>,
) -> Result<ExtractedRules, CoreError> {
    let (mut providers, mut parsed_providers) = filter_rule_providers(merged);
    let (mut rules, mut proxy_targets) = filter_rules(merged, &providers);

    if let Some(group) = probe_group {
        let provider_name =
            vague_rule::probe::pick_unique_provider_name(providers.keys().map(String::as_str));
        providers.insert(
            provider_name.clone(),
            serde_json::json!({
                "type": "file",
                "behavior": "classical",
                "format": "yaml",
                "path": vague_rule::probe::PROBE_PROVIDER_REL_PATH,
            }),
        );
        parsed_providers.insert(
            provider_name.clone(),
            ParsedRuleProvider {
                name: provider_name.clone(),
                provider_type: RuleProviderType::File,
                behavior: RuleSetBehavior::Classical,
                format: RuleSetFormat::Yaml,
                path: Some(vague_rule::probe::PROBE_PROVIDER_REL_PATH.to_string()),
                url: None,
                interval: 0,
            },
        );
        rules.insert(0, Value::String(format!("RULE-SET,{provider_name},{group}")));
        proxy_targets.insert(0, group.to_string());
    }

    let rule_count = rules.len();
    let provider_count = providers.len();
    let mut out = Map::new();
    out.insert("rules".to_string(), Value::Array(rules));
    if !providers.is_empty() {
        out.insert("rule-providers".to_string(), Value::Object(providers));
    }

    let yaml = serde_saphyr::to_string(&Value::Object(out)).map_err(|_| CoreError::Serialize)?;
    Ok(ExtractedRules {
        yaml,
        rule_count,
        provider_count,
        proxy_targets,
        providers: parsed_providers,
    })
}

/// 将规则 YAML 原子写入目标路径。
pub(crate) fn write_rule_yaml(path: &Path, yaml: &str) -> Result<(), CoreError> {
    vague_common::fs::atomic_write_file(path, yaml.as_bytes(), None)
        .map_err(|error| CoreError::Io("写入规则文件失败".into(), error))
}

/// 将明文 data/rule.yaml 重置为空规则列表。
pub(crate) fn write_empty_rules(root: &Path) -> Result<(), CoreError> {
    write_rule_yaml(&root.join(RULE_YAML_PATH), "rules: []\n")
}

#[cfg(test)]
#[path = "rule_extract_test.rs"]
mod tests;
