// 2.0.0 -> 3.0.0 迁移：提取 proxy-config、移除 settings.clash、迁移 probe.yaml 与补齐字段。

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};
use vague_rule::probe::config::LowSpeedConfig;
use vague_rule::proxy_config::{
    DnsConfig, GeoDataConfig, ProxyConfig, ProxySettings, RoutingMode, TunConfig,
};

use crate::{
    LEGACY_PROBE_YAML_PATH, PROBE_CONFIG_PATH, PROBE_YAML_PATH, PROXY_CONFIG_PATH,
    SKIP_PROBE_AUTO_PATH, crypto, v1_to_v2,
};

fn remove_legacy_clash_section(raw: &mut Value) -> bool {
    let Some(settings) = raw.get_mut("settings").and_then(Value::as_object_mut) else {
        return false;
    };
    settings.remove("clash").is_some()
}

fn extract_legacy_proxy_and_tun(
    raw: &mut Value,
    changed: &mut bool,
) -> (Option<Value>, Option<Value>) {
    let Some(settings) = raw.get_mut("settings").and_then(Value::as_object_mut) else {
        return (None, None);
    };
    let proxy = settings
        .remove("proxy")
        .inspect(|_| *changed = true)
        .filter(|value| !value.is_null());
    let tun = settings
        .remove("tun")
        .inspect(|_| *changed = true)
        .filter(|value| !value.is_null());
    (proxy, tun)
}

fn normalize_migrated_proxy_config(
    raw_proxy: Option<&Value>,
    raw_tun: Option<&Value>,
) -> ProxyConfig {
    let proxy = match raw_proxy {
        Some(value) => match serde_json::from_value::<ProxySettings>(value.clone()) {
            Ok(parsed) => parsed,
            Err(error) => {
                vague_common::log::warning(format_args!(
                    "迁移旧 settings.proxy 失败，已回退默认值：{error}"
                ));
                ProxySettings::default()
            }
        },
        None => ProxySettings::default(),
    };
    let mut tun = match raw_tun {
        Some(value) => match serde_json::from_value::<TunConfig>(value.clone()) {
            Ok(parsed) => parsed,
            Err(error) => {
                vague_common::log::warning(format_args!(
                    "迁移旧 settings.tun 失败，已回退默认值：{error}"
                ));
                TunConfig::default()
            }
        },
        None => TunConfig::default(),
    };
    if tun.device.trim().is_empty() {
        tun.device = TunConfig::default().device;
    }
    ProxyConfig {
        routing_mode: RoutingMode::Rule,
        proxy,
        tun,
        dns: DnsConfig::default(),
        geodata: GeoDataConfig::default(),
    }
}

fn write_migrated_proxy_file(
    root: &Path,
    extracted_proxy: Option<Value>,
    extracted_tun: Option<Value>,
    created_new_files: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if extracted_proxy.is_none() && extracted_tun.is_none() {
        return Ok(());
    }
    let proxy_path = root.join(PROXY_CONFIG_PATH);
    if proxy_path.exists() {
        return Ok(());
    }
    let normalized =
        normalize_migrated_proxy_config(extracted_proxy.as_ref(), extracted_tun.as_ref());
    let text = serde_saphyr::to_string(&normalized)
        .map_err(|error| format!("序列化迁移后的 proxy-config.yaml 失败：{error}"))?;
    vague_common::fs::atomic_write_file(&proxy_path, text.as_bytes(), None)
        .map_err(|error| format!("写回迁移后的 proxy-config.yaml 失败：{error}"))?;
    created_new_files.push(proxy_path);
    Ok(())
}

fn migrate_legacy_probe_yaml(
    root: &Path,
) -> Result<Option<(PathBuf, PathBuf)>, String> {
    let legacy = root.join(LEGACY_PROBE_YAML_PATH);
    if !legacy.exists() {
        return Ok(None);
    }
    let target = root.join(PROBE_YAML_PATH);
    if target.exists() {
        vague_common::log::warning(format_args!(
            "检测到旧探针规则文件与新路径并存，已保留 {}，请手动清理旧文件 {}",
            target.display(),
            legacy.display()
        ));
        return Ok(None);
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("创建探针规则目标目录失败（{}）：{error}", parent.display()))?;
    }
    fs::rename(&legacy, &target).map_err(|error| {
        format!(
            "迁移旧探针规则文件失败（{} -> {}）：{error}",
            legacy.display(),
            target.display()
        )
    })?;
    vague_common::log::info(format_args!(
        "已迁移旧探针规则文件：{} -> {}",
        legacy.display(),
        target.display()
    ));
    Ok(Some((legacy, target)))
}

fn backfill_probe_config_min_proxy_speed(
    root: &Path,
) -> Result<Option<(PathBuf, Vec<u8>)>, String> {
    let path = root.join(PROBE_CONFIG_PATH);
    let original = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("读取 probe-config.yaml 失败：{error}")),
    };
    let text = String::from_utf8(original.clone())
        .map_err(|error| format!("读取 probe-config.yaml 失败：{error}"))?;
    let mut raw = serde_saphyr::from_str::<Value>(&text)
        .map_err(|error| format!("解析 probe-config.yaml 失败：{error}"))?;
    let Some(low_speed) = raw.get_mut("low_speed").and_then(Value::as_object_mut) else {
        return Ok(None);
    };
    let needs_backfill = match low_speed.get("min_proxy_kb_per_second") {
        None | Some(Value::Null) => true,
        Some(_) => false,
    };
    if !needs_backfill {
        return Ok(None);
    }
    let default_min_proxy = u64::from(LowSpeedConfig::default().min_proxy_kb_per_second);
    let direct = low_speed
        .get("direct_kb_per_second")
        .and_then(Value::as_u64)
        .unwrap_or(default_min_proxy);
    low_speed.insert(
        "min_proxy_kb_per_second".to_string(),
        Value::from(default_min_proxy.max(direct)),
    );
    let updated = serde_saphyr::to_string(&raw)
        .map_err(|error| format!("序列化更新后的 probe-config.yaml 失败：{error}"))?;
    vague_common::fs::atomic_write_file(&path, updated.as_bytes(), None)
        .map_err(|error| format!("写回更新后的 probe-config.yaml 失败：{error}"))?;
    Ok(Some((path, original)))
}

fn now_unix_secs() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|error| format!("读取系统时间戳失败：{error}"))
}

fn migrate_skip_probe_auto_entries(
    root: &Path,
) -> Result<Option<(PathBuf, Vec<u8>)>, String> {
    let path = root.join(SKIP_PROBE_AUTO_PATH);
    let original = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("读取 skip-probe-auto.yaml 失败：{error}")),
    };
    let text = String::from_utf8(original.clone())
        .map_err(|error| format!("读取 skip-probe-auto.yaml 失败：{error}"))?;
    let mut raw = serde_saphyr::from_str::<Value>(&text)
        .map_err(|error| format!("解析 skip-probe-auto.yaml 失败：{error}"))?;
    let Some(targets) = raw.get_mut("targets").and_then(Value::as_array_mut) else {
        return Ok(None);
    };
    let now = now_unix_secs()?;
    let mut changed = false;
    for entry in targets {
        if let Value::String(target) = entry.clone() {
            let mut obj = Map::new();
            obj.insert("target".to_string(), Value::String(target));
            obj.insert("skipped_at".to_string(), Value::from(now));
            *entry = Value::Object(obj);
            changed = true;
        }
    }
    if !changed {
        return Ok(None);
    }
    let updated = serde_saphyr::to_string(&raw)
        .map_err(|error| format!("序列化更新后的 skip-probe-auto.yaml 失败：{error}"))?;
    vague_common::fs::atomic_write_file(&path, updated.as_bytes(), None)
        .map_err(|error| format!("写回更新后的 skip-probe-auto.yaml 失败：{error}"))?;
    Ok(Some((path, original)))
}

fn rollback_v2_side_effects(
    moved_probe_yaml: Option<(PathBuf, PathBuf)>,
    overwritten_files: Vec<(PathBuf, Vec<u8>)>,
) {
    for (path, original) in overwritten_files.into_iter().rev() {
        if let Err(error) = vague_common::fs::atomic_write_file(&path, &original, None) {
            vague_common::log::warning(format_args!(
                "回滚恢复文件失败 {}: {error}",
                path.display()
            ));
        }
    }
    if let Some((legacy, target)) = moved_probe_yaml
        && let Err(error) = fs::rename(&target, &legacy)
    {
        vague_common::log::warning(format_args!(
            "回滚探针规则文件失败（{} -> {}）：{error}",
            target.display(),
            legacy.display()
        ));
    }
}

pub(crate) fn migrate(root: &Path) -> Result<(), String> {
    crypto::check_master_key(root)?;

    let mut raw_opt = v1_to_v2::load_app_yaml(root)?;
    let mut changed = false;
    let mut extracted_proxy_tun = (None, None);
    let mut extracted_probe = None;
    let mut created_new_files = Vec::new();
    let mut moved_probe_yaml = None;
    let mut overwritten_files = Vec::new();

    let result = (|| -> Result<(), String> {
        if let Some(raw) = raw_opt.as_mut() {
            changed |= v1_to_v2::migrate_proxy_ingress(raw);
            changed |= v1_to_v2::migrate_tun_settings(raw);
            changed |= v1_to_v2::normalize_snake_case_keys(raw);
            changed |= remove_legacy_clash_section(raw);
            extracted_proxy_tun = extract_legacy_proxy_and_tun(raw, &mut changed);
            extracted_probe = v1_to_v2::extract_legacy_probe(raw, &mut changed);
            crypto::encrypt_plaintext_configs_dir(root, &[], || Ok(()))?;
            v1_to_v2::encrypt_plaintext_source_uris(root, raw, &mut changed)?;
        } else {
            crypto::encrypt_plaintext_configs_dir(root, &[], || Ok(()))?;
        }

        write_migrated_proxy_file(
            root,
            extracted_proxy_tun.0,
            extracted_proxy_tun.1,
            &mut created_new_files,
        )?;
        v1_to_v2::write_migrated_probe_file(root, extracted_probe, &mut created_new_files)?;
        moved_probe_yaml = migrate_legacy_probe_yaml(root)?;
        if let Some(backup) = backfill_probe_config_min_proxy_speed(root)? {
            overwritten_files.push(backup);
        }
        if let Some(backup) = migrate_skip_probe_auto_entries(root)? {
            overwritten_files.push(backup);
        }
        if changed
            && let Some(raw) = raw_opt.as_ref()
        {
            v1_to_v2::write_app_yaml(root, raw)?;
        }
        Ok(())
    })();

    if let Err(error) = result {
        rollback_v2_side_effects(moved_probe_yaml, overwritten_files);
        crate::rollback_created_files(&created_new_files);
        return Err(error);
    }
    Ok(())
}
