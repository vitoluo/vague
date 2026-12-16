use std::collections::HashSet;

use serde_json::Value;

/// 注入 Clash 运行配置时的默认专属 probe 策略组名。
pub(crate) const DEFAULT_PROBE_GROUP_NAME: &str = "ProbeProxy";

/// 注入专属 probe 策略组的结果描述（包含避让重名后的实际组名与成员列表）。
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct InjectedProbeGroup {
    pub name: String,
    pub members: Vec<String>,
}

fn is_reserved_or_global(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "COMPATIBLE" | "PASS" | "GLOBAL"
    )
}

fn collect_existing_names(merged: &Value) -> HashSet<String> {
    let mut existing: HashSet<String> = ["DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "GLOBAL"]
        .into_iter()
        .map(str::to_ascii_lowercase)
        .collect();
    for section in ["proxy-groups", "proxies"] {
        if let Some(items) = merged.get(section).and_then(Value::as_array) {
            for item in items {
                if let Some(name) = item.get("name").and_then(Value::as_str) {
                    let trimmed = name.trim();
                    if !trimmed.is_empty() {
                        existing.insert(trimmed.to_ascii_lowercase());
                    }
                }
            }
        }
    }
    existing
}

fn collect_probe_members(merged: &Value) -> Vec<String> {
    let mut members = Vec::new();
    let mut seen = HashSet::new();
    for section in ["proxy-groups", "proxies"] {
        if let Some(items) = merged.get(section).and_then(Value::as_array) {
            for item in items {
                let Some(name) = item.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let trimmed = name.trim();
                if trimmed.is_empty() || is_reserved_or_global(trimmed) {
                    continue;
                }
                if seen.insert(trimmed.to_owned()) {
                    members.push(trimmed.to_owned());
                }
            }
        }
    }
    members
}

fn pick_unique_probe_group_name(existing: &HashSet<String>) -> String {
    if !existing.contains(&DEFAULT_PROBE_GROUP_NAME.to_ascii_lowercase()) {
        return DEFAULT_PROBE_GROUP_NAME.to_owned();
    }
    let mut index = 1_usize;
    loop {
        let candidate = format!("{DEFAULT_PROBE_GROUP_NAME}-{index}");
        if !existing.contains(&candidate.to_ascii_lowercase()) {
            return candidate;
        }
        index += 1;
    }
}

/// 在合并后的 Clash 配置中注入不冲突的专属 `select` 策略组；无可用成员时跳过注入。
pub(crate) fn inject_probe_group(merged: &mut Value) -> Option<InjectedProbeGroup> {
    let members = collect_probe_members(merged);
    if members.is_empty() {
        return None;
    }
    let existing = collect_existing_names(merged);
    let name = pick_unique_probe_group_name(&existing);
    let entry = serde_json::json!({
        "name": name,
        "type": "select",
        "proxies": members,
    });
    let map = merged.as_object_mut()?;
    match map.get_mut("proxy-groups").and_then(Value::as_array_mut) {
        Some(groups) => groups.push(entry),
        None => {
            map.insert("proxy-groups".to_owned(), Value::Array(vec![entry]));
        }
    }
    Some(InjectedProbeGroup { name, members })
}

#[cfg(test)]
#[path = "probe_group_test.rs"]
mod tests;
