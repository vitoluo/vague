// app.yaml 结构升级、snake_case 键名统一与历史 settings.probe 提取归一化逻辑。

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::app::config::SourceType;
use crate::app::probe_config::{LowSpeedConfig, ProbeConfig};

const OBSOLETE_TUN_FIELDS: [&str; 6] = [
    "stack",
    "strict-route",
    "auto-detect-interface",
    "exclude-interface",
    "auto-route",
    "outbound-interface",
];

#[derive(Debug, Clone, Deserialize, Default)]
pub(super) struct LegacyOverrideEntry {
    #[serde(default)]
    pub(super) name: String,
    #[serde(default)]
    pub(super) enabled: bool,
    #[serde(default, alias = "source-type")]
    pub(super) source_type: SourceType,
    #[serde(default, alias = "source-uri")]
    pub(super) source_uri: String,
    #[serde(default)]
    pub(super) sort: i64,
    #[serde(default)]
    pub(super) path: String,
}

fn migrate_proxy_port(proxy: &mut Map<String, Value>, legacy: &Map<String, Value>) -> bool {
    if !proxy.contains_key("port") {
        let port = ["mixed-port", "port", "socks-port"]
            .iter()
            .filter_map(|key| legacy.get(*key))
            .filter_map(Value::as_u64)
            .find(|port| (1..=u16::MAX as u64).contains(port));
        if let Some(port) = port {
            proxy.insert("port".to_string(), Value::from(port));
            return true;
        }
        return false;
    }
    if !proxy
        .get("port")
        .and_then(Value::as_u64)
        .is_some_and(|port| (1..=u16::MAX as u64).contains(&port))
    {
        proxy.insert("port".to_string(), Value::from(7890));
        return true;
    }
    false
}

/// 将旧 `settings.clash` 下的入站配置迁移至 `settings.proxy` 并清理历史冗余键。
pub(super) fn migrate_proxy_ingress(raw: &mut Value) -> bool {
    let Some(settings) = raw.get_mut("settings").and_then(Value::as_object_mut) else {
        return false;
    };
    let legacy = settings
        .get("clash")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let proxy = settings
        .entry("proxy")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(proxy) = proxy.as_object_mut() else {
        return false;
    };
    let mut changed = false;
    for (snake, kebab) in [("allow_lan", "allow-lan"), ("bind_address", "bind-address")] {
        if !proxy.contains_key(snake)
            && !proxy.contains_key(kebab)
            && let Some(value) = legacy.get(kebab).or_else(|| legacy.get(snake))
        {
            proxy.insert(snake.to_string(), value.clone());
            changed = true;
        }
    }
    changed |= migrate_proxy_port(proxy, &legacy);
    if let Some(clash) = settings.get_mut("clash").and_then(Value::as_object_mut) {
        for key in [
            "allow-lan",
            "allow_lan",
            "bind-address",
            "bind_address",
            "mixed-port",
            "port",
            "socks-port",
        ] {
            changed |= clash.remove(key).is_some();
        }
    }
    changed
}

/// 将旧 `settings.clash.tun` 迁移至 `settings.tun` 并清理已废弃字段。
pub(super) fn migrate_tun_settings(raw: &mut Value) -> bool {
    let Some(settings) = raw.get_mut("settings").and_then(Value::as_object_mut) else {
        return false;
    };
    let legacy_tun = if settings.contains_key("tun") {
        None
    } else {
        settings
            .get("clash")
            .and_then(Value::as_object)
            .and_then(|clash| clash.get("tun"))
            .cloned()
    };
    let mut changed = false;
    if let Some(legacy_tun) = legacy_tun {
        settings.insert("tun".to_string(), legacy_tun);
        changed = true;
    }
    if let Some(tun) = settings.get_mut("tun") {
        if !tun.is_object() {
            *tun = Value::Object(Map::new());
            changed = true;
        }
        let tun = tun.as_object_mut().unwrap();
        if !tun.contains_key("exclude_address") && !tun.contains_key("exclude-address") {
            if let Some(addresses) = tun.remove("route-exclude-address") {
                tun.insert("exclude_address".to_string(), addresses);
                changed = true;
            }
        } else {
            changed |= tun.remove("route-exclude-address").is_some();
        }
        for field in OBSOLETE_TUN_FIELDS {
            changed |= tun.remove(field).is_some();
        }
    }
    if let Some(clash) = settings.get_mut("clash").and_then(Value::as_object_mut) {
        changed |= clash.remove("tun").is_some();
    }
    changed
}

fn rename_key_to_snake(map: &mut Map<String, Value>, kebab: &str, snake: &str) -> bool {
    let Some(value) = map.remove(kebab) else {
        return false;
    };
    // 当 snake_case 与 kebab-case 共存时优先保留前者并删除后者。
    if !map.contains_key(snake) {
        map.insert(snake.to_string(), value);
    }
    true
}

/// 统一 `app.yaml` 中所有历史 kebab-case 键名为 snake_case，有任一改写即返回 `true`。
pub(super) fn normalize_snake_case_keys(raw: &mut Value) -> bool {
    let Some(root) = raw.as_object_mut() else {
        return false;
    };
    let mut changed = rename_key_to_snake(root, "proxy-status", "proxy_status");
    if let Some(configs) = root.get_mut("configs").and_then(Value::as_array_mut) {
        for item in configs {
            if let Some(map) = item.as_object_mut() {
                changed |= rename_key_to_snake(map, "source-type", "source_type");
                changed |= rename_key_to_snake(map, "source-uri", "source_uri");
            }
        }
    }
    let Some(settings) = root.get_mut("settings").and_then(Value::as_object_mut) else {
        return changed;
    };
    if let Some(proxy) = settings.get_mut("proxy").and_then(Value::as_object_mut) {
        for (kebab, snake) in [
            ("allow-lan", "allow_lan"),
            ("bind-address", "bind_address"),
            ("bypass-list", "bypass_list"),
            ("block-quic-proxy", "block_quic_proxy"),
        ] {
            changed |= rename_key_to_snake(proxy, kebab, snake);
        }
    }
    if let Some(tun) = settings.get_mut("tun").and_then(Value::as_object_mut) {
        changed |= rename_key_to_snake(tun, "exclude-address", "exclude_address");
    }
    if let Some(clash) = settings.get_mut("clash").and_then(Value::as_object_mut) {
        changed |= rename_key_to_snake(clash, "log-level", "log_level");
    }
    changed
}

/// 提取并移除 `app.yaml` 中历史残留的 `settings.probe`，仅在存在非 `null` 值时返回提取内容。
pub(super) fn extract_legacy_probe(raw: &mut Value, changed: &mut bool) -> Option<Value> {
    let settings = raw.get_mut("settings")?.as_object_mut()?;
    let value = settings.remove("probe")?;
    *changed = true;
    (!value.is_null()).then_some(value)
}

fn read_u32_field(map: Option<&Map<String, Value>>, key: &str) -> Option<u32> {
    map?.get(key)?
        .as_u64()
        .and_then(|value| u32::try_from(value).ok())
}

/// 确定性归一化历史 `settings.probe`，容忍缺失或畸形字段回退至默认值以不阻断启动。
pub(super) fn normalize_migrated_probe(raw: &Value) -> ProbeConfig {
    let obj = raw.as_object();
    let connect_timeout_seconds = read_u32_field(obj, "connect_timeout_seconds")
        .filter(|value| (1..=10).contains(value))
        .unwrap_or(3);
    let ls_obj = obj
        .and_then(|map| map.get("low_speed"))
        .and_then(Value::as_object);
    let ls_enabled = ls_obj
        .and_then(|map| map.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let window_seconds = read_u32_field(ls_obj, "window_seconds")
        .filter(|value| *value >= 3)
        .unwrap_or(5);
    let direct = read_u32_field(ls_obj, "direct_kb_per_second")
        .filter(|value| *value >= 1)
        .unwrap_or(50);
    let proxy = read_u32_field(ls_obj, "proxy_kb_per_second")
        .filter(|value| *value > direct)
        .unwrap_or_else(|| 500.max(direct.saturating_add(1)));
    let probe_proxy = obj
        .and_then(|map| map.get("probe_proxy"))
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let raw_enabled = obj
        .and_then(|map| map.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    ProbeConfig {
        enabled: raw_enabled && probe_proxy.is_some(),
        probe_proxy,
        connect_timeout_seconds,
        low_speed: LowSpeedConfig {
            enabled: ls_enabled,
            window_seconds,
            direct_kb_per_second: direct,
            proxy_kb_per_second: proxy,
        },
        skip_list: crate::app::probe_config::default_skip_list(),
    }
}
