use std::fs;
use std::path::Path;

use serde_json::Value;

use crate::config::app_config::{AppConfig, ConfigEntry};
use crate::config::crypto;
use crate::consts::{CONFIGS_DIR, FIXED_YAML_PATH};

use super::super::core::CoreError;

// 数组合并指令：前置、追加或插入到指定索引之后。
enum ArrayOp {
    Prepend,
    Append,
    Insert(usize),
}

// 解析数组合并指令键。
fn parse_instruction(key: &str) -> Result<Option<(String, ArrayOp)>, CoreError> {
    if let Some(stripped) = key.strip_suffix("::^") {
        return Ok(Some((stripped.to_string(), ArrayOp::Prepend)));
    }
    if let Some(stripped) = key.strip_suffix("::$") {
        return Ok(Some((stripped.to_string(), ArrayOp::Append)));
    }
    if let Some(index) = key.rfind("::") {
        let number = &key[index + 2..];
        if !number.is_empty() && number.chars().all(|c| c.is_ascii_digit()) {
            let position = number.parse().map_err(|_| CoreError::Serialize)?;
            return Ok(Some((key[..index].to_string(), ArrayOp::Insert(position))));
        }
    }
    Ok(None)
}

// 对目标数组应用前置、追加或插入操作。
fn apply_array_op(target: &mut Value, op: ArrayOp, other: Value) {
    let other_array = match other {
        Value::Array(values) => values,
        value => vec![value],
    };
    let mut base_array = match target {
        Value::Array(values) => std::mem::take(values),
        _ => Vec::new(),
    };
    match op {
        ArrayOp::Prepend => {
            let mut values = other_array;
            values.extend(base_array);
            base_array = values;
        }
        ArrayOp::Append => {
            base_array.extend(other_array);
        }
        ArrayOp::Insert(index) => {
            let position = index.saturating_add(1).min(base_array.len());
            base_array.splice(position..position, other_array);
        }
    }
    *target = Value::Array(base_array);
}

// 深度合并对象；数组默认整体覆盖，数组指令按键名执行。
pub(super) fn deep_merge(base: &mut Value, other: Value) -> Result<(), CoreError> {
    let Value::Object(other_map) = other else {
        *base = other;
        return Ok(());
    };
    let Value::Object(base_map) = base else {
        *base = Value::Object(other_map);
        return Ok(());
    };

    let mut instructions = Vec::new();
    for (key, value) in other_map {
        if let Some((target, op)) = parse_instruction(&key)? {
            instructions.push((target, op, value));
            continue;
        }
        match base_map.get_mut(&key) {
            Some(base_value) => deep_merge(base_value, value)?,
            None => {
                base_map.insert(key, value);
            }
        }
    }

    for (target, op, other_array) in instructions {
        match base_map.get_mut(&target) {
            Some(target_value) => apply_array_op(target_value, op, other_array),
            None => {
                let mut new_array = Value::Array(Vec::new());
                apply_array_op(&mut new_array, op, other_array);
                base_map.insert(target, new_array);
            }
        }
    }
    Ok(())
}

// 返回按 sort 升序正序排列的已启用配置列表。
pub(super) fn sorted_enabled_configs(cfg: &AppConfig) -> Vec<&ConfigEntry> {
    let mut configs: Vec<&ConfigEntry> = cfg.configs.iter().filter(|entry| entry.enabled).collect();
    configs.sort_by_key(|entry| entry.sort);
    configs
}

// 按配置 sort 升序正序与固定配置的顺序生成合并值（靠后配置覆盖靠前配置）。
pub(super) fn merge_config_value(root: &Path, cfg: &AppConfig) -> Result<Value, CoreError> {
    let mut merged = Value::Object(serde_json::Map::new());

    for entry in sorted_enabled_configs(cfg) {
        let safe_path = crate::config::app_config::safe_internal_path(root, CONFIGS_DIR, &entry.path)
            .map_err(CoreError::Parse)?;
        let raw = fs::read_to_string(&safe_path)
            .map_err(|error| CoreError::Io("读取配置失败".into(), error))?;
        let content = crypto::decrypt_if_needed(root, &raw)
            .map_err(|error| CoreError::Parse(format!("解密配置失败：{error}")))?;
        let value: Value = serde_saphyr::from_str(&content)
            .map_err(|_| CoreError::Parse("解析配置失败".into()))?;
        deep_merge(&mut merged, value)?;
    }

    let fixed_content = fs::read_to_string(root.join(FIXED_YAML_PATH))
        .map_err(|error| CoreError::Io("读取固定配置失败".into(), error))?;
    let fixed_value: Value = serde_saphyr::from_str(&fixed_content)
        .map_err(|_| CoreError::Parse("解析固定配置失败".into()))?;
    deep_merge(&mut merged, fixed_value)?;
    Ok(merged)
}

#[cfg(test)]
#[path = "merge_test.rs"]
mod tests;
