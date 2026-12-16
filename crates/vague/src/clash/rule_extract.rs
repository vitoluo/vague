// 配置合并后的规则提取与过滤：写入明文 data/rule.yaml。

use std::path::Path;

use serde_json::{Map, Value};
use vague_core::routing::parser::{find_matching_paren, split_top_level_sub_rules};

use crate::consts::RULE_YAML_PATH;

use super::core::CoreError;

const SUPPORTED_BASIC_RULES: [&str; 11] = [
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-REGEX",
    "GEOSITE",
    "IP-CIDR",
    "IP-CIDR6",
    "GEOIP",
    "PROCESS-NAME",
    "PROCESS-PATH",
    "RULE-SET",
];

enum RuleReject {
    Unsupported,
    MissingProvider(String),
}

fn validate_logic_rule(
    rule_type: &str,
    rest: &str,
    is_sub_rule: bool,
    providers: &Map<String, Value>,
) -> Result<(), RuleReject> {
    let rest = rest.trim();
    if !rest.starts_with('(') {
        return Err(RuleReject::Unsupported);
    }
    let Some(close_idx) = find_matching_paren(rest) else {
        return Err(RuleReject::Unsupported);
    };
    let inner = &rest[1..close_idx];
    let trailing = rest[close_idx + 1..].trim();
    if is_sub_rule {
        if !trailing.is_empty() {
            return Err(RuleReject::Unsupported);
        }
    } else {
        let Some(action) = trailing.strip_prefix(',') else {
            return Err(RuleReject::Unsupported);
        };
        if action.trim().is_empty() {
            return Err(RuleReject::Unsupported);
        }
    }

    let Some(sub_rules) = split_top_level_sub_rules(inner) else {
        return Err(RuleReject::Unsupported);
    };
    let count_ok = match rule_type {
        "NOT" => sub_rules.len() == 1,
        "AND" | "OR" => !sub_rules.is_empty(),
        _ => false,
    };
    if !count_ok {
        return Err(RuleReject::Unsupported);
    }

    for sub in sub_rules {
        if !sub.starts_with('(') || !sub.ends_with(')') {
            return Err(RuleReject::Unsupported);
        }
        if find_matching_paren(sub) != Some(sub.len() - 1) {
            return Err(RuleReject::Unsupported);
        }
        let inner_sub = &sub[1..sub.len() - 1];
        validate_rule(inner_sub, true, providers)?;
    }
    Ok(())
}

fn validate_rule(
    rule: &str,
    is_sub_rule: bool,
    providers: &Map<String, Value>,
) -> Result<(), RuleReject> {
    let trimmed = rule.trim();
    let Some((raw_type, rest)) = trimmed.split_once(',') else {
        return Err(RuleReject::Unsupported);
    };
    let rule_type = raw_type.trim().to_ascii_uppercase();
    match rule_type.as_str() {
        "MATCH" | "FINAL" => {
            if !is_sub_rule && !rest.trim().is_empty() {
                Ok(())
            } else {
                Err(RuleReject::Unsupported)
            }
        }
        "AND" | "OR" | "NOT" => validate_logic_rule(&rule_type, rest, is_sub_rule, providers),
        "RULE-SET" => {
            let provider = if is_sub_rule {
                let target = rest.split(',').next().unwrap_or("").trim();
                if target.is_empty() {
                    return Err(RuleReject::Unsupported);
                }
                target
            } else {
                let Some((target, action)) = rest.split_once(',') else {
                    return Err(RuleReject::Unsupported);
                };
                let target = target.trim();
                if target.is_empty() || action.trim().is_empty() {
                    return Err(RuleReject::Unsupported);
                }
                target
            };
            if providers.contains_key(provider) {
                Ok(())
            } else {
                Err(RuleReject::MissingProvider(provider.to_string()))
            }
        }
        other if SUPPORTED_BASIC_RULES.contains(&other) => {
            if is_sub_rule {
                let first_arg = rest.split(',').next().unwrap_or("").trim();
                if first_arg.is_empty() {
                    Err(RuleReject::Unsupported)
                } else {
                    Ok(())
                }
            } else {
                let Some((target, action)) = rest.split_once(',') else {
                    return Err(RuleReject::Unsupported);
                };
                if target.trim().is_empty() || action.trim().is_empty() {
                    Err(RuleReject::Unsupported)
                } else {
                    Ok(())
                }
            }
        }
        _ => Err(RuleReject::Unsupported),
    }
}

fn filter_rules(merged: &Value, providers: &Map<String, Value>) -> Vec<Value> {
    let Some(raw_rules) = merged.get("rules") else {
        return Vec::new();
    };
    let Some(rules) = raw_rules.as_array() else {
        if !raw_rules.is_null() {
            crate::log::warning(format_args!("配置中的 rules 不是列表，已写入空规则"));
        }
        return Vec::new();
    };

    let mut kept = Vec::with_capacity(rules.len());
    for item in rules {
        let Some(text) = item.as_str() else {
            crate::log::warning(format_args!("已过滤非字符串规则项"));
            continue;
        };
        match validate_rule(text, false, providers) {
            Ok(()) => kept.push(Value::String(text.trim().to_string())),
            Err(RuleReject::Unsupported) => {
                crate::log::warning(format_args!("已过滤不支持的规则：{text}"));
            }
            Err(RuleReject::MissingProvider(name)) => {
                crate::log::warning(format_args!(
                    "已过滤引用了未保留规则集 {name} 的规则：{text}"
                ));
            }
        }
    }
    kept
}

fn is_supported_provider(value: &Value) -> bool {
    let Some(map) = value.as_object() else {
        return false;
    };
    let Some(provider_type) = map
        .get("type")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
    else {
        return false;
    };
    if !matches!(provider_type.as_str(), "file" | "http") {
        return false;
    }

    let Some(behavior) = map
        .get("behavior")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
    else {
        return false;
    };
    if !matches!(behavior.as_str(), "domain" | "ipcidr" | "classical") {
        return false;
    }

    match map.get("format") {
        None | Some(Value::Null) => true,
        Some(Value::String(format)) => {
            matches!(format.trim().to_ascii_lowercase().as_str(), "yaml" | "text")
        }
        _ => false,
    }
}

fn filter_rule_providers(merged: &Value) -> Map<String, Value> {
    let Some(raw_providers) = merged.get("rule-providers") else {
        return Map::new();
    };
    let Some(providers) = raw_providers.as_object() else {
        if !raw_providers.is_null() {
            crate::log::warning(format_args!("配置中的 rule-providers 不是映射，已忽略"));
        }
        return Map::new();
    };

    let mut kept = Map::new();
    for (name, provider) in providers {
        if is_supported_provider(provider) {
            kept.insert(name.clone(), provider.clone());
        } else {
            crate::log::warning(format_args!("已过滤不支持的规则集：{name}"));
        }
    }
    kept
}

/// 从合并配置中纯内存提取并过滤 rules 与 rule-providers，返回明文规则 YAML。
#[cfg(test)]
pub(crate) fn extract_rules(merged: &Value) -> Result<String, CoreError> {
    extract_rules_with_probe(merged, None)
}

/// 从合并配置中提取规则与规则集，并按需在首条注入指向 `../probe.yaml` 的 `RULE-SET`。
pub(crate) fn extract_rules_with_probe(
    merged: &Value,
    probe_group: Option<&str>,
) -> Result<String, CoreError> {
    let mut providers = filter_rule_providers(merged);
    let mut rules = filter_rules(merged, &providers);

    if let Some(group) = probe_group {
        let provider_name =
            vague_core::probe::pick_unique_provider_name(providers.keys().map(String::as_str));
        providers.insert(
            provider_name.clone(),
            serde_json::json!({
                "type": "file",
                "behavior": "classical",
                "format": "yaml",
                "path": vague_core::probe::PROBE_PROVIDER_REL_PATH,
            }),
        );
        rules.insert(0, Value::String(format!("RULE-SET,{provider_name},{group}")));
    }

    let mut out = Map::new();
    out.insert("rules".to_string(), Value::Array(rules));
    if !providers.is_empty() {
        out.insert("rule-providers".to_string(), Value::Object(providers));
    }

    serde_saphyr::to_string(&Value::Object(out)).map_err(|_| CoreError::Serialize)
}

/// 将规则 YAML 原子写入目标路径。
pub(crate) fn write_rule_yaml(path: &Path, yaml: &str) -> Result<(), CoreError> {
    vague_common::fs::atomic_write_file(path, yaml.as_bytes())
        .map_err(|error| CoreError::Io("写入规则文件失败".into(), error))
}

/// 将明文 data/rule.yaml 重置为空规则列表。
pub(crate) fn write_empty_rules(root: &Path) -> Result<(), CoreError> {
    write_rule_yaml(&root.join(RULE_YAML_PATH), "rules: []\n")
}

#[cfg(test)]
#[path = "rule_extract_test.rs"]
mod tests;
