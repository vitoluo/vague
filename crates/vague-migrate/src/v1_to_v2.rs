// 1.0.0 -> 2.0.0 迁移：入站/TUN/键名归一化、overrides 合并、随机文件名、加密与 probe-config 提取。

use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};

use rand::RngExt;
use serde_json::{Map, Value};
use vague_rule::probe::config::{
    CONNECT_TIMEOUT_MAX_SECONDS, CONNECT_TIMEOUT_MIN_SECONDS, LOW_SPEED_DIRECT_KB_MIN,
    LOW_SPEED_RATIO_MAX, LOW_SPEED_RATIO_MIN, LOW_SPEED_WINDOW_MIN_SECONDS, LowSpeedConfig,
    ProbeConfig, default_skip_list,
};
use vague_rule::proxy_config::ProxySettings;

use crate::{APP_CONFIG_PATH, CONFIGS_DIR, LEGACY_OVERRIDES_DIR, PROBE_CONFIG_PATH, crypto};

const OBSOLETE_TUN_FIELDS: [&str; 6] = [
    "stack",
    "strict-route",
    "auto-detect-interface",
    "exclude-interface",
    "auto-route",
    "outbound-interface",
];

fn random_file_name() -> String {
    let number = rand::rng().random_range(0..10_000_000_000_000_000_u64);
    format!("{number:016}.yaml")
}

fn is_random_file_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".yaml") else {
        return false;
    };
    stem.len() == 16 && stem.bytes().all(|byte| byte.is_ascii_digit())
}

fn safe_internal_path(root: &Path, directory: &str, relative: &str) -> Result<PathBuf, String> {
    if !crypto::is_safe_relative_path(directory) || !crypto::is_safe_relative_path(relative) {
        return Err("内部文件路径不安全".to_string());
    }
    let dir = root.join(directory);
    let target = root.join(relative);
    if !target.starts_with(&dir) || target == dir {
        return Err(format!("内部文件路径必须位于 {} 下", dir.display()));
    }
    Ok(target)
}

fn is_legacy_override_path(path: &str) -> bool {
    path.replace('\\', "/")
        .starts_with(&format!("{LEGACY_OVERRIDES_DIR}/"))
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
        proxy.insert(
            "port".to_string(),
            Value::from(u64::from(ProxySettings::default().port)),
        );
        return true;
    }
    false
}

/// 将旧 `settings.clash` 下的入站配置迁移至 `settings.proxy` 并清理历史冗余键。
pub(crate) fn migrate_proxy_ingress(raw: &mut Value) -> bool {
    let Some(settings) = raw.get_mut("settings").and_then(Value::as_object_mut) else {
        return false;
    };
    let legacy = settings
        .get("clash")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    const INGRESS_KEYS: [&str; 7] = [
        "allow-lan",
        "allow_lan",
        "bind-address",
        "bind_address",
        "mixed-port",
        "port",
        "socks-port",
    ];
    let has_legacy_ingress = INGRESS_KEYS.iter().any(|key| legacy.contains_key(*key));
    if !settings.contains_key("proxy") && !has_legacy_ingress {
        return false;
    }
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
        for key in INGRESS_KEYS {
            changed |= clash.remove(key).is_some();
        }
    }
    changed
}

/// 将旧 `settings.clash.tun` 迁移至 `settings.tun` 并清理已废弃字段。
pub(crate) fn migrate_tun_settings(raw: &mut Value) -> bool {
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
        if let Some(tun) = tun.as_object_mut() {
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
    if !map.contains_key(snake) {
        map.insert(snake.to_string(), value);
    }
    true
}

/// 统一 `app.yaml` 中所有历史 kebab-case 键名为 snake_case。
pub(crate) fn normalize_snake_case_keys(raw: &mut Value) -> bool {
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
    changed
}

/// 提取并移除 `settings.probe`，仅在存在非 `null` 值时返回。
pub(crate) fn extract_legacy_probe(raw: &mut Value, changed: &mut bool) -> Option<Value> {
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

fn normalize_migrated_probe(raw: &Value) -> ProbeConfig {
    let defaults = ProbeConfig::default();
    let default_ls = &defaults.low_speed;
    let obj = raw.as_object();
    let connect_timeout_seconds = read_u32_field(obj, "connect_timeout_seconds")
        .filter(|value| (CONNECT_TIMEOUT_MIN_SECONDS..=CONNECT_TIMEOUT_MAX_SECONDS).contains(value))
        .unwrap_or(defaults.connect_timeout_seconds);
    let ls_obj = obj
        .and_then(|map| map.get("low_speed"))
        .and_then(Value::as_object);
    let ls_enabled = ls_obj
        .and_then(|map| map.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(default_ls.enabled);
    let window_seconds = read_u32_field(ls_obj, "window_seconds")
        .filter(|value| *value >= LOW_SPEED_WINDOW_MIN_SECONDS)
        .unwrap_or(default_ls.window_seconds);
    let direct = read_u32_field(ls_obj, "direct_kb_per_second")
        .filter(|value| *value >= LOW_SPEED_DIRECT_KB_MIN)
        .unwrap_or(default_ls.direct_kb_per_second);
    let proxy_speed_ratio = ls_obj
        .and_then(|map| map.get("proxy_speed_ratio"))
        .and_then(Value::as_f64)
        .filter(|value| {
            value.is_finite() && *value > LOW_SPEED_RATIO_MIN && *value <= LOW_SPEED_RATIO_MAX
        })
        .unwrap_or(default_ls.proxy_speed_ratio);
    let min_proxy_kb_per_second = read_u32_field(ls_obj, "min_proxy_kb_per_second")
        .filter(|value| *value >= direct)
        .unwrap_or_else(|| default_ls.min_proxy_kb_per_second.max(direct));
    let probe_proxy = obj
        .and_then(|map| map.get("probe_proxy"))
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let raw_enabled = obj
        .and_then(|map| map.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(defaults.enabled);

    ProbeConfig {
        enabled: raw_enabled && probe_proxy.is_some(),
        probe_proxy,
        connect_timeout_seconds,
        low_speed: LowSpeedConfig {
            enabled: ls_enabled,
            window_seconds,
            direct_kb_per_second: direct,
            proxy_speed_ratio,
            min_proxy_kb_per_second,
        },
        skip_list: default_skip_list(),
        ..defaults
    }
}

pub(crate) fn write_migrated_probe_file(
    root: &Path,
    extracted_probe: Option<Value>,
    created_new_files: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let Some(raw_probe) = extracted_probe else {
        return Ok(());
    };
    let probe_path = root.join(PROBE_CONFIG_PATH);
    if probe_path.exists() {
        return Ok(());
    }
    let normalized = normalize_migrated_probe(&raw_probe);
    let text = serde_saphyr::to_string(&normalized)
        .map_err(|error| format!("序列化迁移后的 probe-config.yaml 失败：{error}"))?;
    vague_common::fs::atomic_write_file(&probe_path, text.as_bytes(), None)
        .map_err(|error| format!("写回迁移后的 probe-config.yaml 失败：{error}"))?;
    created_new_files.push(probe_path);
    Ok(())
}

fn entry_sort(entry: &Value) -> i64 {
    entry.get("sort").and_then(Value::as_i64).unwrap_or(0)
}

fn entry_enabled(entry: &Value) -> bool {
    entry
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn entry_path(entry: &Value) -> &str {
    entry.get("path").and_then(Value::as_str).unwrap_or("")
}

fn merge_overrides_into_configs(raw: &mut Value, changed: &mut bool) -> Result<bool, String> {
    let Some(root_map) = raw.as_object_mut() else {
        return Ok(false);
    };
    let mut legacy_overrides: Vec<Value> = match root_map.remove("overrides") {
        Some(Value::Array(items)) => {
            *changed = true;
            items
        }
        Some(Value::Null) => {
            *changed = true;
            Vec::new()
        }
        Some(_) => return Err("解析旧 overrides 配置失败：期望数组".to_string()),
        None => Vec::new(),
    };
    let existing_configs: Vec<Value> = match root_map.get("configs") {
        Some(Value::Array(items)) => items.clone(),
        Some(Value::Null) | None => Vec::new(),
        Some(_) => return Err("解析 configs 配置失败：期望数组".to_string()),
    };
    let has_override_paths = existing_configs
        .iter()
        .any(|item| is_legacy_override_path(entry_path(item)));
    if legacy_overrides.is_empty() && !has_override_paths {
        return Ok(false);
    }

    for item in &mut legacy_overrides {
        if let Some(map) = item.as_object_mut() {
            rename_key_to_snake(map, "source-type", "source_type");
            rename_key_to_snake(map, "source-uri", "source_uri");
        }
    }
    legacy_overrides.sort_by_key(entry_sort);
    let mut merged: Vec<Value> = legacy_overrides
        .into_iter()
        .chain(existing_configs)
        .collect();
    merged.sort_by_key(|item| !entry_enabled(item));
    for (index, item) in merged.iter_mut().enumerate() {
        if let Some(map) = item.as_object_mut() {
            map.insert("sort".to_string(), Value::from(index as i64));
        }
    }
    root_map.insert("configs".to_string(), Value::Array(merged));
    *changed = true;
    Ok(true)
}

fn unique_migrated_config_path(root: &Path) -> Result<PathBuf, String> {
    let dir = root.join(CONFIGS_DIR);
    fs::create_dir_all(&dir).map_err(|error| format!("创建配置目录失败：{error}"))?;
    loop {
        let candidate = dir.join(random_file_name());
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
}

fn copy_encrypted_to_random(
    root: &Path,
    old_abs: &Path,
    read_label: &str,
    pending_old_files: &mut Vec<PathBuf>,
    created_new_files: &mut Vec<PathBuf>,
) -> Result<String, String> {
    let raw =
        fs::read_to_string(old_abs).map_err(|error| format!("读取{read_label}失败：{error}"))?;
    let plain = crypto::decrypt_if_needed(root, &raw)?;
    let encrypted = crypto::encrypt(root, &plain)?;
    let target_abs = unique_migrated_config_path(root)?;
    vague_common::fs::atomic_write_file(&target_abs, encrypted.as_bytes(), None)
        .map_err(|error| format!("写入迁移后的配置文件失败：{error}"))?;
    created_new_files.push(target_abs.clone());
    pending_old_files.push(old_abs.to_path_buf());
    Ok(target_abs
        .strip_prefix(root)
        .unwrap_or(&target_abs)
        .to_string_lossy()
        .replace('\\', "/"))
}

fn url_last_segment(url: &str) -> Option<&str> {
    let trimmed = url.trim();
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let after_scheme = without_query.split_once("://").map(|(_, rest)| rest)?;
    let (_, path) = after_scheme.split_once('/')?;
    let segment = path.trim_end_matches('/').rsplit('/').next()?;
    (!segment.is_empty()).then_some(segment)
}

fn random_name_for_path(path: &str) -> String {
    if let Some(file_name) = Path::new(path).file_name().and_then(|value| value.to_str())
        && is_random_file_name(file_name)
    {
        return file_name.to_string();
    }
    random_file_name()
}

fn migrate_config_entry(
    root: &Path,
    map: &mut Map<String, Value>,
    changed: &mut bool,
    pending_old_files: &mut Vec<PathBuf>,
    created_new_files: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let path_str = map
        .get("path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut old_non_random_name: Option<String> = None;

    let normalized_path = path_str.replace('\\', "/");
    if is_legacy_override_path(&normalized_path) {
        let old_abs = safe_internal_path(root, LEGACY_OVERRIDES_DIR, &normalized_path)
            .map_err(|_| "旧覆写文件路径不安全".to_string())?;
        if !old_abs.is_file() {
            return Err(format!("旧覆写文件不存在：{path_str}"));
        }
        old_non_random_name = old_abs
            .file_name()
            .and_then(|value| value.to_str())
            .filter(|name| !is_random_file_name(name))
            .map(str::to_string);
        let new_path = copy_encrypted_to_random(
            root,
            &old_abs,
            "旧覆写文件",
            pending_old_files,
            created_new_files,
        )?;
        map.insert("path".to_string(), Value::String(new_path));
        *changed = true;
    } else if let Ok(old_abs) = safe_internal_path(root, CONFIGS_DIR, &normalized_path)
        && let Some(file_name) = old_abs.file_name().and_then(|value| value.to_str())
        && !is_random_file_name(file_name)
        && old_abs.is_file()
    {
        old_non_random_name = Some(file_name.to_string());
        let new_path = copy_encrypted_to_random(
            root,
            &old_abs,
            "旧配置文件",
            pending_old_files,
            created_new_files,
        )?;
        map.insert("path".to_string(), Value::String(new_path));
        *changed = true;
    }

    let is_http = map
        .get("source_type")
        .and_then(Value::as_str)
        .is_some_and(|value| value.eq_ignore_ascii_case("http"));
    let raw_uri = map
        .get("source_uri")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if is_http {
        let plain_uri = if !raw_uri.is_empty() && crypto::is_encrypted(&raw_uri) {
            crypto::decrypt(root, &raw_uri)?
        } else {
            raw_uri.clone()
        };
        let trimmed_name = map.get("name").and_then(Value::as_str).unwrap_or("").trim();
        if !trimmed_name.is_empty() && !is_random_file_name(trimmed_name) {
            let matches_old_file = old_non_random_name
                .as_deref()
                .is_some_and(|old_name| trimmed_name == old_name);
            let matches_url_tail =
                url_last_segment(&plain_uri).is_some_and(|segment| trimmed_name == segment);
            if matches_old_file || matches_url_tail {
                let current_path = map.get("path").and_then(Value::as_str).unwrap_or("");
                map.insert(
                    "name".to_string(),
                    Value::String(random_name_for_path(current_path)),
                );
                *changed = true;
            }
        }
    }

    if !raw_uri.is_empty() && !crypto::is_encrypted(&raw_uri) {
        let encrypted_uri = crypto::encrypt(root, &raw_uri)?;
        map.insert("source_uri".to_string(), Value::String(encrypted_uri));
        *changed = true;
    }
    Ok(())
}

/// 补加密 `configs[*].source_uri` 中仍为明文的条目（已加密保留原 nonce）。
pub(crate) fn encrypt_plaintext_source_uris(
    root: &Path,
    raw: &mut Value,
    changed: &mut bool,
) -> Result<(), String> {
    let Some(configs) = raw.get_mut("configs").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    for item in configs {
        let Some(map) = item.as_object_mut() else {
            continue;
        };
        let Some(uri) = map.get("source_uri").and_then(Value::as_str) else {
            continue;
        };
        if !uri.is_empty() && !crypto::is_encrypted(uri) {
            let encrypted = crypto::encrypt(root, uri)?;
            map.insert("source_uri".to_string(), Value::String(encrypted));
            *changed = true;
        }
    }
    Ok(())
}

pub(crate) fn load_app_yaml(root: &Path) -> Result<Option<Value>, String> {
    let path = root.join(APP_CONFIG_PATH);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("读取 app.yaml 失败：{error}")),
    };
    let raw = serde_saphyr::from_str::<Value>(&text)
        .map_err(|error| format!("解析 app.yaml 失败：{error}"))?;
    Ok(Some(raw))
}

pub(crate) fn write_app_yaml(root: &Path, raw: &Value) -> Result<(), String> {
    let text = serde_saphyr::to_string(raw)
        .map_err(|error| format!("序列化迁移后的 app.yaml 失败：{error}"))?;
    let path = root.join(APP_CONFIG_PATH);
    vague_common::fs::atomic_write_file(&path, text.as_bytes(), None)
        .map_err(|error| format!("写回迁移后的 app.yaml 失败：{error}"))
}

pub(crate) fn ensure_v1_checkpoint(root: &Path) -> Result<(), String> {
    if vague_common::version::read_config_version(root)?.is_none() {
        vague_common::version::write_config_version(root, crate::V1_0_0)?;
    }
    Ok(())
}

pub(crate) fn migrate(root: &Path) -> Result<(), String> {
    crypto::check_master_key(root)?;

    let existed_master_key = root.join(crate::MASTER_KEY_PATH).exists();
    let mut raw_opt = load_app_yaml(root)?;
    let mut changed = false;
    let mut extracted_probe = None;
    let mut remove_overrides_dir = false;
    let mut pending_old_files = Vec::new();
    let mut created_new_files = Vec::new();
    let encrypted_in_place = Cell::new(false);

    let result = (|| -> Result<(), String> {
        if let Some(raw) = raw_opt.as_mut() {
            changed |= migrate_proxy_ingress(raw);
            changed |= migrate_tun_settings(raw);
            remove_overrides_dir = merge_overrides_into_configs(raw, &mut changed)?;
            changed |= normalize_snake_case_keys(raw);
            extracted_probe = extract_legacy_probe(raw, &mut changed);

            if let Some(configs) = raw.get_mut("configs").and_then(Value::as_array_mut) {
                for item in configs {
                    if let Some(map) = item.as_object_mut() {
                        migrate_config_entry(
                            root,
                            map,
                            &mut changed,
                            &mut pending_old_files,
                            &mut created_new_files,
                        )?;
                    }
                }
            }
        }

        // 若本阶段即将原地加密 `data/configs/*`，先落盘 `data/version=1.0.0` 并立即置位保护主密钥，
        // 防止中途失败时误删新建 `.master.key` 或重跑误判为 2.0.0。
        crypto::encrypt_plaintext_configs_dir(root, &pending_old_files, || {
            ensure_v1_checkpoint(root)?;
            encrypted_in_place.set(true);
            Ok(())
        })?;
        write_migrated_probe_file(root, extracted_probe, &mut created_new_files)?;
        if changed
            && let Some(raw) = raw_opt.as_ref()
        {
            write_app_yaml(root, raw)?;
        }
        Ok(())
    })();

    if let Err(error) = result {
        crate::rollback_created_files(&created_new_files);
        if !existed_master_key && !encrypted_in_place.get() {
            let key_path = root.join(crate::MASTER_KEY_PATH);
            match crypto::has_ciphertext(root) {
                Ok(false) => {
                    if let Err(remove_error) = fs::remove_file(&key_path)
                        && remove_error.kind() != std::io::ErrorKind::NotFound
                    {
                        vague_common::log::warning(format_args!(
                            "回滚删除新建主密钥失败 {}: {remove_error}",
                            key_path.display()
                        ));
                    }
                }
                Ok(true) => {
                    vague_common::log::warning(format_args!(
                        "检测到磁盘仍存在密文，保留主密钥 {}",
                        key_path.display()
                    ));
                }
                Err(scan_error) => {
                    vague_common::log::warning(format_args!(
                        "回滚时扫描密文失败，保守保留主密钥 {}: {scan_error}",
                        key_path.display()
                    ));
                }
            }
        }
        return Err(error);
    }

    for old_file in pending_old_files {
        if let Err(error) = fs::remove_file(&old_file)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            vague_common::log::warning(format_args!(
                "删除旧配置文件失败 {}: {error}",
                old_file.display()
            ));
        }
    }
    if remove_overrides_dir {
        let overrides_dir = root.join(LEGACY_OVERRIDES_DIR);
        if let Err(error) = fs::remove_dir(&overrides_dir)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            vague_common::log::warning(format_args!(
                "删除旧覆写目录失败 {}: {error}",
                overrides_dir.display()
            ));
        }
    }
    Ok(())
}
