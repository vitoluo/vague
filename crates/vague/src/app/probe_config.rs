// 独立探测配置读写层：data/probe-config.yaml 的内存模型与持久化。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, RwLock};

use serde::{Deserialize, Serialize};

use crate::consts::PROBE_CONFIG_PATH;

/// 返回默认的「跳过探测」规则列表副本。
pub(crate) fn default_skip_list() -> Vec<String> {
    vague_core::probe::default_skip_list()
}

/// 代理探测功能设置（与界面层及核心共用同构 schema，各自独立维护）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProbeConfig {
    pub enabled: bool,
    pub probe_proxy: Option<String>,
    pub connect_timeout_seconds: u32,
    pub low_speed: LowSpeedConfig,
    pub skip_list: Vec<String>,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            probe_proxy: None,
            connect_timeout_seconds: 3,
            low_speed: LowSpeedConfig::default(),
            skip_list: default_skip_list(),
        }
    }
}

/// 低速探测观察窗口与速率阈值配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LowSpeedConfig {
    pub enabled: bool,
    pub window_seconds: u32,
    pub direct_kb_per_second: u32,
    pub proxy_kb_per_second: u32,
}

impl Default for LowSpeedConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            window_seconds: 5,
            direct_kb_per_second: 50,
            proxy_kb_per_second: 500,
        }
    }
}

struct ProbeConfigState {
    config: ProbeConfig,
    root: PathBuf,
}

static STATE: OnceLock<RwLock<ProbeConfigState>> = OnceLock::new();
static PERSIST_LOCK: Mutex<()> = Mutex::new(());

/// 归一化跳过探测规则列表：裁剪空白、规范规则类型与有效载荷格式并去重。
pub(crate) fn normalize_skip_list(values: &[String]) -> Vec<String> {
    vague_core::probe::normalize_skip_list(values)
}

/// 逐项校验跳过探测规则列表（格式与路由规则一致，例如 `DOMAIN-SUFFIX,baidu.com`）。
pub(crate) fn validate_skip_list(values: &[String]) -> Result<(), String> {
    for (index, value) in values.iter().enumerate() {
        if let Err(error) = vague_core::probe::parse_skip_rule(value) {
            return Err(format!("跳过探测第 {} 项{error}", index + 1));
        }
    }
    Ok(())
}

/// 归一化探测配置：裁剪 `probe_proxy` 首尾空白并将空串归为 `None`，并归一化跳过列表。
pub(crate) fn normalize(cfg: &mut ProbeConfig) {
    cfg.probe_proxy = cfg
        .probe_proxy
        .take()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    cfg.skip_list = normalize_skip_list(&cfg.skip_list);
}

/// 校验探测配置中的数值边界、阈值关系与跳过列表。
pub(crate) fn validate_limits(cfg: &ProbeConfig) -> Result<(), String> {
    if !(1..=10).contains(&cfg.connect_timeout_seconds) {
        return Err("连接超时时间必须位于 1 到 10 秒之间".to_string());
    }
    if cfg.low_speed.window_seconds < 3 {
        return Err("低速观察窗口时长不能小于 3 秒".to_string());
    }
    if cfg.low_speed.direct_kb_per_second < 1 {
        return Err("直连低速阈值不能小于 1 KB/s".to_string());
    }
    if cfg.low_speed.proxy_kb_per_second <= cfg.low_speed.direct_kb_per_second {
        return Err("代理预期速率阈值必须大于直连低速阈值".to_string());
    }
    validate_skip_list(&cfg.skip_list)?;
    Ok(())
}

/// 校验探测配置参数合法性。
pub fn validate(cfg: &ProbeConfig) -> Result<(), String> {
    validate_limits(cfg)?;
    if cfg.enabled && cfg.probe_proxy.is_none() {
        return Err("启用代理探测时必须配置有效的探测代理出站".to_string());
    }
    Ok(())
}

fn write_file(root: &Path, cfg: &ProbeConfig, context: &str) -> Result<(), String> {
    let path = root.join(PROBE_CONFIG_PATH);
    let text = serde_saphyr::to_string(cfg)
        .map_err(|error| format!("序列化{context}的 probe-config.yaml 失败：{error}"))?;
    vague_common::fs::atomic_write_file(&path, text.as_bytes())
        .map_err(|error| format!("写回{context}的 probe-config.yaml 失败：{error}"))
}

fn load(root: &Path) -> Result<ProbeConfig, String> {
    let path = root.join(PROBE_CONFIG_PATH);
    let text = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let cfg = ProbeConfig::default();
            write_file(root, &cfg, "默认")?;
            return Ok(cfg);
        }
        Err(error) => return Err(format!("读取 probe-config.yaml 失败：{error}")),
    };
    let mut cfg: ProbeConfig = serde_saphyr::from_str(&text)
        .map_err(|error| format!("解析 probe-config.yaml 失败：{error}"))?;
    normalize(&mut cfg);
    validate(&cfg)?;
    Ok(cfg)
}

/// 初始化探测配置：文件缺失时写入默认禁用配置，文件存在时加载并严格校验。
pub fn init(root: &Path) -> Result<(), String> {
    let config = load(root)?;
    let state = ProbeConfigState {
        config,
        root: root.to_path_buf(),
    };
    if STATE.set(RwLock::new(state)).is_err() {
        crate::log::error(format_args!("探测配置已初始化，忽略重复 init"));
    }
    Ok(())
}

/// 读取当前探测配置快照（线程安全拷贝）。
pub fn get() -> ProbeConfig {
    let guard = STATE
        .get()
        .expect("探测配置未初始化，请先调用 probe_config::init")
        .read()
        .expect("探测配置读锁被污染");
    guard.config.clone()
}

/// 尝试读取当前探测配置快照；尚未初始化时返回 `None`。
pub fn try_get() -> Option<ProbeConfig> {
    let lock = STATE.get()?;
    let guard = lock.read().ok()?;
    Some(guard.config.clone())
}

/// 修改探测配置并校验写盘；写盘失败时保留原内存快照。
/// 全局锁序统一为 PERSIST_LOCK -> STATE，避免并发写盘覆写或死锁。
pub fn try_update<F: FnOnce(&mut ProbeConfig)>(f: F) -> Result<(), String> {
    let _persist_guard = PERSIST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let state = STATE
        .get()
        .expect("探测配置未初始化，请先调用 probe_config::init");
    let mut guard = state.write().expect("探测配置写锁被污染");
    let mut next = guard.config.clone();
    f(&mut next);
    normalize(&mut next);
    validate(&next)?;
    write_file(&guard.root, &next, "更新后")?;
    guard.config = next;
    Ok(())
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
#[path = "probe_config_test.rs"]
mod tests;
