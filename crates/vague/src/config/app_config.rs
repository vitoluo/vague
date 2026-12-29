// 应用配置读写层：app.yaml 的类型安全内存模型与持久化。
//
// 作为全局配置的唯一来源，供核心管理与 UI 读写。
// 仅使用 serde + serde-saphyr：加载用 from_str，保存用 to_string。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};

use rand::RngExt;
use serde::{Deserialize, Serialize};

use super::crypto;
use crate::consts::APP_CONFIG_PATH;

/// 配置来源类型（file / http）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SourceType {
    #[default]
    File,
    Http,
    Content,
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

/// 设置分段：仅保留应用级设置（proxy/tun/dns 位于 `data/proxy-config.yaml`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Settings {
    #[serde(default)]
    pub app: AppSettings,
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

struct ConfigState {
    config: AppConfig,
    root: PathBuf,
}

static STATE: OnceLock<RwLock<ConfigState>> = OnceLock::new();

#[expect(
    clippy::expect_used,
    reason = "应用启动阶段在 AppContext 创建前已调用 config::init 初始化全局配置"
)]
fn read_state<T>(f: impl FnOnce(&ConfigState) -> T) -> T {
    let guard = STATE
        .get()
        .expect("配置未初始化，请先调用 config::init")
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
    if !crypto::is_safe_relative_path(directory) {
        return Err("内部目录路径不安全".to_string());
    }
    let target = root.join(directory);
    if target == *root {
        return Err("内部目录必须位于运行时根目录下".to_string());
    }
    Ok(target)
}

/// 解析并校验指定内部目录下的相对路径。
pub fn safe_internal_path(root: &Path, directory: &str, relative: &str) -> Result<PathBuf, String> {
    if !crypto::is_safe_relative_path(relative) {
        return Err("内部文件路径不安全".to_string());
    }

    let directory = resolve_directory(root, directory)?;
    let target = root.join(relative);
    if !target.starts_with(&directory) || target == directory {
        return Err(format!("内部文件路径必须位于 {} 下", directory.display()));
    }
    Ok(target)
}

fn serialize_for_disk(root: &Path, cfg: &AppConfig) -> Result<String, String> {
    let mut disk_cfg = cfg.clone();
    for entry in &mut disk_cfg.configs {
        if !entry.source_uri.is_empty() && !crypto::is_encrypted(&entry.source_uri) {
            entry.source_uri = crypto::encrypt(root, &entry.source_uri)?;
        }
    }
    serde_saphyr::to_string(&disk_cfg).map_err(|error| error.to_string())
}

fn write_config_file(root: &Path, cfg: &AppConfig, context: &str) -> Result<(), String> {
    crypto::check_master_key(root)?;
    write_config_file_with_checked_key(root, cfg, context)
}

fn write_config_file_with_checked_key(
    root: &Path,
    cfg: &AppConfig,
    context: &str,
) -> Result<(), String> {
    let path = root.join(APP_CONFIG_PATH);
    let text = serialize_for_disk(root, cfg)
        .map_err(|error| format!("序列化{context}的 app.yaml 失败：{error}"))?;
    vague_common::fs::atomic_write_file(&path, text.as_bytes(), None)
        .map_err(|error| format!("写回{context}的 app.yaml 失败：{error}"))
}

fn decrypt_config_uris(root: &Path, cfg: &mut AppConfig) -> Result<(), String> {
    for entry in &mut cfg.configs {
        if entry.source_uri.is_empty() || !crypto::is_encrypted(&entry.source_uri) {
            continue;
        }
        entry.source_uri = crypto::decrypt(root, &entry.source_uri)
            .map_err(|error| format!("解密配置源地址失败 {}：{error}", entry.name))?;
    }
    Ok(())
}

/// 从磁盘加载配置：仅文件缺失时初始化默认配置；旧版本升级由 `vague-migrate` 独立完成。
fn load(root: &Path) -> Result<AppConfig, String> {
    crypto::check_master_key(root)?;

    let path = root.join(APP_CONFIG_PATH);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let cfg = AppConfig::default();
            write_config_file_with_checked_key(root, &cfg, "默认")?;
            return Ok(cfg);
        }
        Err(error) => return Err(format!("读取 app.yaml 失败：{error}")),
    };

    let mut cfg: AppConfig =
        serde_saphyr::from_str(&text).map_err(|error| format!("解析 app.yaml 失败：{error}"))?;
    decrypt_config_uris(root, &mut cfg)?;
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

/// 修改配置并先写盘校验，失败时回滚内存修改并返回错误。
/// 全局锁序统一为 PERSIST_LOCK -> STATE，避免并发写盘覆写或死锁。
pub fn try_update<F: FnOnce(&mut AppConfig)>(f: F) -> Result<(), String> {
    let _persist_guard = PERSIST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let state = STATE
        .get()
        .ok_or_else(|| "配置未初始化，请先调用 config::init".to_string())?;
    let mut guard = state
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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

#[cfg(test)]
pub(crate) fn init_test_state(root: &Path) {
    if STATE.get().is_none() {
        init(root).unwrap();
        return;
    }
    let loaded = load(root).unwrap();
    let _persist = PERSIST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut guard = STATE.get().unwrap().write().unwrap();
    guard.root = root.to_path_buf();
    guard.config = loaded;
}

#[cfg(test)]
#[path = "app_config_test.rs"]
mod tests;
