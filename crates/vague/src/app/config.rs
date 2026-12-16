// 应用配置读写层：app.yaml 的类型安全内存模型与持久化。
//
// 作为全局配置的唯一来源，供核心管理与 UI 读写。
// 仅使用 serde + serde-saphyr：加载用 from_str，保存用 to_string。

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{OnceLock, RwLock};

use rand::RngExt;
use serde::{Deserialize, Serialize};

use crate::app::{config_migration, crypto};
use crate::consts::{
    APP_CONFIG_PATH, CONFIGS_DIR, DEFAULT_PROXY_BYPASS_LIST, DEFAULT_TUN_EXCLUDE_ADDRESS,
    PROBE_CONFIG_PATH,
};

/// 配置来源类型（file / http）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SourceType {
    #[default]
    File,
    Http,
}

/// 日志等级（silent 默认）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    #[default]
    Silent,
    Error,
    Warning,
    Info,
    Debug,
}

/// 主题（system 默认）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

/// 代理开启状态。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProxyStatus {
    #[serde(default)]
    pub system: bool,
    #[serde(default)]
    pub tun: bool,
}

/// 单条配置项。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConfigEntry {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub source_type: SourceType,
    #[serde(default)]
    pub source_uri: String,
    #[serde(default)]
    pub sort: i64,
    /// 导入内容在磁盘的实际路径（如 data/configs/config.yaml），合并时按此读取。
    #[serde(default)]
    pub path: String,
}

/// 应用设置（开机自启、主题、静默启动）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AppSettings {
    #[serde(default)]
    pub auto_start: bool,
    #[serde(default)]
    pub theme: ThemeMode,
    #[serde(default)]
    pub silent_start: bool,
}

fn default_true() -> bool {
    true
}

/// 应用代理监听、QUIC 代理拦截和跳过代理设置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxySettings {
    pub allow_lan: bool,
    pub bind_address: String,
    pub port: u16,
    pub bypass_list: Vec<String>,
    #[serde(default = "default_true")]
    pub block_quic_proxy: bool,
}

pub(crate) fn default_proxy_bypass_list() -> Vec<String> {
    DEFAULT_PROXY_BYPASS_LIST
        .iter()
        .copied()
        .map(String::from)
        .collect()
}

impl Default for ProxySettings {
    fn default() -> Self {
        Self {
            allow_lan: false,
            bind_address: "127.0.0.1".to_string(),
            port: 7890,
            bypass_list: default_proxy_bypass_list(),
            block_quic_proxy: true,
        }
    }
}

/// TUN 段配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TunConfig {
    pub device: String,
    pub mtu: u32,
    pub exclude_address: Vec<String>,
}

pub(crate) fn default_exclude_address() -> Vec<String> {
    DEFAULT_TUN_EXCLUDE_ADDRESS
        .iter()
        .copied()
        .map(String::from)
        .collect()
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            device: "vague".to_string(),
            mtu: 9000,
            exclude_address: default_exclude_address(),
        }
    }
}

/// clash 设置（日志等级、IPv6 等）。默认值遵循 docs.md。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClashSettings {
    pub log_level: LogLevel,
    pub ipv6: bool,
}

impl Default for ClashSettings {
    fn default() -> Self {
        Self {
            log_level: LogLevel::default(),
            ipv6: true,
        }
    }
}

/// 设置分段：应用、代理、Clash 与 TUN。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Settings {
    #[serde(default)]
    pub app: AppSettings,
    #[serde(default)]
    pub proxy: ProxySettings,
    #[serde(default)]
    pub clash: ClashSettings,
    #[serde(default)]
    pub tun: TunConfig,
}

/// 顶层应用配置（app.yaml）。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppConfig {
    #[serde(default)]
    pub proxy_status: ProxyStatus,
    #[serde(default)]
    pub configs: Vec<ConfigEntry>,
    #[serde(default)]
    pub settings: Settings,
}

/// 全局状态：内存中的配置快照与运行时根目录（用于落盘路径）。
/// 字段为模块内部读写接口预留，后续任务（核心管理、UI）消费，先标 allow。
struct ConfigState {
    config: AppConfig,
    root: PathBuf,
}

static STATE: OnceLock<RwLock<ConfigState>> = OnceLock::new();

fn read_state<T>(f: impl FnOnce(&ConfigState) -> T) -> T {
    let guard = STATE
        .get()
        .expect("配置未初始化，请先调用 config::init")
        .read()
        .expect("配置读锁被污染");
    f(&guard)
}

/// 生成 16 位数字随机配置文件名（`<16位数字>.yaml`）。
pub fn random_file_name() -> String {
    let number = rand::rng().random_range(0..10_000_000_000_000_000_u64);
    format!("{number:016}.yaml")
}

/// 判断文件名是否符合 16 位数字随机 `.yaml` 格式。
pub fn is_random_file_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".yaml") else {
        return false;
    };
    stem.len() == 16 && stem.bytes().all(|byte| byte.is_ascii_digit())
}

/// 解析并校验位于运行时根目录下的内部子目录。
pub fn resolve_directory(root: &Path, directory: &str) -> Result<PathBuf, String> {
    let relative = Path::new(directory);
    if relative.is_absolute()
        || relative.components().any(|component| {
            matches!(
                component,
                Component::CurDir
                    | Component::ParentDir
                    | Component::RootDir
                    | Component::Prefix(_)
            )
        })
    {
        return Err("内部目录路径不安全".to_string());
    }
    let target = root.join(relative);
    if target == *root || !target.starts_with(root) {
        return Err("内部目录必须位于运行时根目录下".to_string());
    }
    Ok(target)
}

/// 解析并校验指定内部目录下的相对路径。
pub fn safe_internal_path(root: &Path, directory: &str, relative: &str) -> Result<PathBuf, String> {
    let path = Path::new(relative);
    if path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::CurDir
                    | Component::ParentDir
                    | Component::RootDir
                    | Component::Prefix(_)
            )
        })
    {
        return Err("内部文件路径不安全".to_string());
    }

    let directory = resolve_directory(root, directory)?;
    let target = root.join(path);
    if !target.starts_with(&directory) || target == directory {
        return Err(format!("内部文件路径必须位于 {} 下", directory.display()));
    }
    Ok(target)
}

fn is_legacy_override_path(path: &str) -> bool {
    path.replace('\\', "/").starts_with("data/overrides/")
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

fn relative_path_string(root: &Path, target: &Path) -> String {
    target
        .strip_prefix(root)
        .unwrap_or(target)
        .to_string_lossy()
        .replace('\\', "/")
}

fn url_last_segment(url: &str) -> Option<&str> {
    let trimmed = url.trim();
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let after_scheme = without_query.split_once("://").map(|(_, rest)| rest)?;
    let (_, path) = after_scheme.split_once('/')?;
    let path = path.trim_end_matches('/');
    let segment = path.rsplit('/').next()?;
    if segment.is_empty() {
        None
    } else {
        Some(segment)
    }
}

fn random_name_for_path(path: &str) -> String {
    if let Some(file_name) = Path::new(path).file_name().and_then(|value| value.to_str())
        && is_random_file_name(file_name)
    {
        return file_name.to_string();
    }
    random_file_name()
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
    vague_common::fs::atomic_write_file(&target_abs, encrypted.as_bytes())
        .map_err(|error| format!("写入迁移后的配置文件失败：{error}"))?;
    created_new_files.push(target_abs.clone());
    pending_old_files.push(old_abs.to_path_buf());
    Ok(relative_path_string(root, &target_abs))
}

fn rollback_created_files(created_new_files: &[PathBuf]) {
    for path in created_new_files {
        if let Err(error) = fs::remove_file(path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            crate::log::warning(format_args!(
                "回滚删除迁移新建文件失败 {}: {error}",
                path.display()
            ));
        }
    }
}

fn migrate_config_files_and_names(
    root: &Path,
    cfg: &mut AppConfig,
    changed: &mut bool,
    pending_old_files: &mut Vec<PathBuf>,
    created_new_files: &mut Vec<PathBuf>,
) -> Result<(), String> {
    for entry in &mut cfg.configs {
        let mut old_non_random_name: Option<String> = None;

        if is_legacy_override_path(&entry.path) {
            let normalized = entry.path.replace('\\', "/");
            let old_abs = safe_internal_path(root, "data/overrides", &normalized)
                .map_err(|_| "旧覆写文件路径不安全".to_string())?;
            if !old_abs.is_file() {
                return Err(format!("旧覆写文件不存在：{}", entry.path));
            }
            old_non_random_name = old_abs
                .file_name()
                .and_then(|value| value.to_str())
                .filter(|name| !is_random_file_name(name))
                .map(str::to_string);
            entry.path = copy_encrypted_to_random(
                root,
                &old_abs,
                "旧覆写文件",
                pending_old_files,
                created_new_files,
            )?;
            *changed = true;
        } else if let Ok(old_abs) = safe_internal_path(root, CONFIGS_DIR, &entry.path)
            && let Some(file_name) = old_abs.file_name().and_then(|value| value.to_str())
            && !is_random_file_name(file_name)
            && old_abs.is_file()
        {
            old_non_random_name = Some(file_name.to_string());
            entry.path = copy_encrypted_to_random(
                root,
                &old_abs,
                "旧配置文件",
                pending_old_files,
                created_new_files,
            )?;
            *changed = true;
        }

        if entry.source_type == SourceType::Http {
            let trimmed_name = entry.name.trim();
            if !trimmed_name.is_empty() && !is_random_file_name(trimmed_name) {
                let matches_old_file = old_non_random_name
                    .as_deref()
                    .is_some_and(|old_name| trimmed_name == old_name);
                let matches_url_tail = url_last_segment(&entry.source_uri)
                    .is_some_and(|segment| trimmed_name == segment);
                if matches_old_file || matches_url_tail {
                    entry.name = random_name_for_path(&entry.path);
                    *changed = true;
                }
            }
        }
    }
    Ok(())
}

fn is_temp_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with('.') && name.ends_with(".tmp"))
}

fn encrypt_plaintext_configs_dir(root: &Path, skip_paths: &[PathBuf]) -> Result<(), String> {
    let dir = root.join(CONFIGS_DIR);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("读取配置目录失败 {}：{error}", dir.display())),
    };
    for entry in entries {
        let entry =
            entry.map_err(|error| format!("遍历配置目录失败 {}：{error}", dir.display()))?;
        let file_type = entry
            .file_type()
            .map_err(|error| format!("读取文件类型失败 {}：{error}", entry.path().display()))?;
        if !file_type.is_file() {
            continue;
        }
        let path = entry.path();
        if is_temp_file(&path) || skip_paths.iter().any(|skip| skip == &path) {
            continue;
        }
        let content = fs::read_to_string(&path)
            .map_err(|error| format!("读取配置文件失败 {}：{error}", path.display()))?;
        if crypto::is_encrypted(&content) {
            continue;
        }
        let encrypted = crypto::encrypt(root, &content)
            .map_err(|error| format!("加密明文配置文件失败 {}：{error}", path.display()))?;
        vague_common::fs::atomic_write_file(&path, encrypted.as_bytes())
            .map_err(|error| format!("写回加密配置文件失败 {}：{error}", path.display()))?;
    }
    Ok(())
}

fn serialize_for_disk(root: &Path, cfg: &AppConfig) -> Result<String, String> {
    crypto::check_master_key(root)?;
    let mut disk_cfg = cfg.clone();
    for entry in &mut disk_cfg.configs {
        if !entry.source_uri.is_empty() && !crypto::is_encrypted(&entry.source_uri) {
            entry.source_uri = crypto::encrypt(root, &entry.source_uri)?;
        }
    }
    serde_saphyr::to_string(&disk_cfg).map_err(|error| format!("序列化 app.yaml 失败：{error}"))
}

fn write_config_file(root: &Path, cfg: &AppConfig, context: &str) -> Result<(), String> {
    let path = root.join(APP_CONFIG_PATH);
    let text = serialize_for_disk(root, cfg)
        .map_err(|error| format!("序列化{context}的 app.yaml 失败：{error}"))?;
    vague_common::fs::atomic_write_file(&path, text.as_bytes())
        .map_err(|error| format!("写回{context}的 app.yaml 失败：{error}"))
}

fn persist_config(root: &Path, cfg: &AppConfig, context: &str) {
    if let Err(error) = write_config_file(root, cfg, context) {
        crate::log::error(format_args!("{error}"));
    }
}

fn extract_legacy_overrides(
    raw: &mut serde_json::Value,
    changed: &mut bool,
) -> Result<Vec<config_migration::LegacyOverrideEntry>, String> {
    let Some(map) = raw.as_object_mut() else {
        return Ok(Vec::new());
    };
    let Some(raw_overrides) = map.remove("overrides") else {
        return Ok(Vec::new());
    };
    *changed = true;
    if raw_overrides.is_null() {
        return Ok(Vec::new());
    }
    serde_json::from_value::<Vec<config_migration::LegacyOverrideEntry>>(raw_overrides)
        .map_err(|error| format!("解析旧覆写配置失败：{error}"))
}

fn merge_legacy_overrides(
    cfg: &mut AppConfig,
    mut legacy_overrides: Vec<config_migration::LegacyOverrideEntry>,
    changed: &mut bool,
) -> bool {
    let has_override_paths = cfg
        .configs
        .iter()
        .any(|entry| is_legacy_override_path(&entry.path));
    let remove_overrides_dir = !legacy_overrides.is_empty() || has_override_paths;
    if !remove_overrides_dir {
        return false;
    }
    legacy_overrides.sort_by_key(|entry| entry.sort);
    let mut merged: Vec<ConfigEntry> = legacy_overrides
        .into_iter()
        .map(|entry| ConfigEntry {
            name: entry.name,
            enabled: entry.enabled,
            source_type: entry.source_type,
            source_uri: entry.source_uri,
            sort: entry.sort,
            path: entry.path,
        })
        .collect();
    merged.extend(std::mem::take(&mut cfg.configs));
    for (index, entry) in merged.iter_mut().enumerate() {
        entry.sort = index as i64;
    }
    merged.sort_by_key(|entry| (!entry.enabled, entry.sort));
    for (index, entry) in merged.iter_mut().enumerate() {
        entry.sort = index as i64;
    }
    cfg.configs = merged;
    *changed = true;
    true
}

fn decrypt_config_uris(root: &Path, cfg: &mut AppConfig, changed: &mut bool) -> Result<(), String> {
    for entry in &mut cfg.configs {
        if entry.source_uri.is_empty() {
            continue;
        }
        if crypto::is_encrypted(&entry.source_uri) {
            entry.source_uri = crypto::decrypt(root, &entry.source_uri)
                .map_err(|error| format!("解密配置源地址失败 {}：{error}", entry.name))?;
        } else {
            *changed = true;
        }
    }
    Ok(())
}

fn write_migrated_probe_file(
    root: &Path,
    extracted_probe: Option<serde_json::Value>,
    created_new_files: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let Some(raw_probe) = extracted_probe else {
        return Ok(());
    };
    let probe_path = root.join(PROBE_CONFIG_PATH);
    if probe_path.exists() {
        return Ok(());
    }
    let normalized = config_migration::normalize_migrated_probe(&raw_probe);
    let text = serde_saphyr::to_string(&normalized)
        .map_err(|error| format!("序列化迁移后的 probe-config.yaml 失败：{error}"))?;
    vague_common::fs::atomic_write_file(&probe_path, text.as_bytes())
        .map_err(|error| format!("写回迁移后的 probe-config.yaml 失败：{error}"))?;
    created_new_files.push(probe_path);
    Ok(())
}

fn finalize_loaded_config(
    root: &Path,
    cfg: &mut AppConfig,
    changed: &mut bool,
    extracted_probe: Option<serde_json::Value>,
    remove_overrides_dir: bool,
) -> Result<(), String> {
    let mut pending_old_files = Vec::new();
    let mut created_new_files = Vec::new();
    let migrate_result = migrate_config_files_and_names(
        root,
        cfg,
        changed,
        &mut pending_old_files,
        &mut created_new_files,
    )
    .and_then(|()| encrypt_plaintext_configs_dir(root, &pending_old_files))
    .and_then(|()| write_migrated_probe_file(root, extracted_probe, &mut created_new_files))
    .and_then(|()| {
        if *changed {
            write_config_file(root, cfg, "迁移后")
        } else {
            Ok(())
        }
    });
    if let Err(error) = migrate_result {
        rollback_created_files(&created_new_files);
        return Err(error);
    }

    for old_file in pending_old_files {
        if let Err(error) = fs::remove_file(&old_file)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            crate::log::warning(format_args!(
                "删除旧配置文件失败 {}: {error}",
                old_file.display()
            ));
        }
    }
    if remove_overrides_dir {
        let _ = fs::remove_dir(root.join("data/overrides"));
    }
    Ok(())
}

/// 从磁盘加载配置：仅文件缺失时初始化默认配置；按需原子迁移旧数据并延迟清理旧文件。
fn load(root: &Path) -> Result<AppConfig, String> {
    crypto::check_master_key(root)?;

    let path = root.join(APP_CONFIG_PATH);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let cfg = AppConfig::default();
            write_config_file(root, &cfg, "默认")?;
            return Ok(cfg);
        }
        Err(error) => return Err(format!("读取 app.yaml 失败：{error}")),
    };

    let mut raw = serde_saphyr::from_str::<serde_json::Value>(&text)
        .map_err(|error| format!("解析 app.yaml 失败：{error}"))?;
    let mut changed = config_migration::migrate_proxy_ingress(&mut raw)
        | config_migration::migrate_tun_settings(&mut raw);
    let legacy_overrides = extract_legacy_overrides(&mut raw, &mut changed)?;
    changed |= config_migration::normalize_snake_case_keys(&mut raw);
    let extracted_probe = config_migration::extract_legacy_probe(&mut raw, &mut changed);

    let mut cfg = serde_json::from_value::<AppConfig>(raw)
        .map_err(|error| format!("反序列化 app.yaml 失败：{error}"))?;
    if cfg.settings.proxy.port == 0 {
        cfg.settings.proxy.port = 7890;
        changed = true;
    }
    if cfg.settings.tun.device.trim().is_empty() {
        cfg.settings.tun.device = "vague".to_string();
        changed = true;
    }
    let remove_overrides_dir = merge_legacy_overrides(&mut cfg, legacy_overrides, &mut changed);
    decrypt_config_uris(root, &mut cfg, &mut changed)?;
    finalize_loaded_config(
        root,
        &mut cfg,
        &mut changed,
        extracted_probe,
        remove_overrides_dir,
    )?;
    Ok(cfg)
}

/// 初始化全局配置：目录兜底由调用方完成，此处加载/生成并写入 OnceLock。
pub fn init(root: &Path) -> Result<(), String> {
    let config = load(root)?;
    let state = ConfigState {
        config,
        root: root.to_path_buf(),
    };
    if STATE.set(RwLock::new(state)).is_err() {
        crate::log::error(format_args!("配置已初始化，忽略重复 init"));
    }
    Ok(())
}

/// 读取当前配置快照（线程安全拷贝）。
pub fn get() -> AppConfig {
    read_state(|state| state.config.clone())
}

/// 读取代理开关字段快照。
pub fn proxy_status() -> ProxyStatus {
    read_state(|state| state.config.proxy_status.clone())
}

/// 读取配置来源列表快照。
pub fn configs() -> Vec<ConfigEntry> {
    read_state(|state| state.config.configs.clone())
}

/// 读取设置字段快照。
pub fn settings() -> Settings {
    read_state(|state| state.config.settings.clone())
}

static PERSIST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn persist_latest_config(context: &str) {
    let _persist_guard = PERSIST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(state) = STATE.get() else {
        return;
    };
    let (root, snapshot) = {
        let guard = state.read().expect("配置读锁被污染");
        (guard.root.clone(), guard.config.clone())
    };
    persist_config(&root, &snapshot, context);
}

/// 修改配置并先写盘校验，失败时回滚内存修改并返回错误。
/// 全局锁序统一为 PERSIST_LOCK -> STATE，避免并发写盘覆写或死锁。
pub fn try_update<F: FnOnce(&mut AppConfig)>(f: F) -> Result<(), String> {
    let _persist_guard = PERSIST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let state = STATE.get().expect("配置未初始化，请先调用 config::init");
    let mut guard = state.write().expect("配置写锁被污染");
    let mut next = guard.config.clone();
    f(&mut next);
    write_config_file(&guard.root, &next, "更新后")?;
    guard.config = next;
    Ok(())
}

/// 修改配置并写回磁盘。
pub fn update<F: FnOnce(&mut AppConfig)>(f: F) {
    if let Err(error) = try_update(f) {
        crate::log::error(format_args!("{error}"));
    }
}

/// 立即更新内存配置快照，并在阻塞线程池串行落盘最新快照，避免阻塞 UI 主线程。
pub(crate) fn update_async<F: FnOnce(&mut AppConfig)>(f: F) {
    let state = STATE.get().expect("配置未初始化，请先调用 config::init");
    {
        let mut guard = state.write().expect("配置写锁被污染");
        f(&mut guard.config);
    }
    drop(crate::runtime::spawn_blocking(|| {
        persist_latest_config("更新后")
    }));
}

/// 先写入磁盘，再替换内存中的 TUN 配置快照。
pub(crate) fn persist_tun_settings(settings: TunConfig) -> Result<(), String> {
    try_update(|cfg| cfg.settings.tun = settings)
}

#[cfg(test)]
pub(crate) fn init_test_state(root: &Path) {
    if STATE.get().is_none() {
        init(root).unwrap();
        return;
    }
    let loaded = load(root).unwrap();
    let _persist = PERSIST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut guard = STATE.get().unwrap().write().unwrap();
    guard.root = root.to_path_buf();
    guard.config = loaded;
}

#[cfg(test)]
#[path = "config_test.rs"]
mod tests;
