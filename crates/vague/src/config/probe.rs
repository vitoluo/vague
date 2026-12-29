// 独立探测配置读写层：data/probe-config.yaml 的内存模型与持久化。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, RwLock};

use crate::consts::PROBE_CONFIG_PATH;
#[cfg(test)]
pub use vague_rule::probe::LowSpeedConfig;
pub use vague_rule::probe::ProbeConfig;

/// 返回默认的「跳过探测」规则列表副本。
pub(crate) fn default_skip_list() -> Vec<String> {
    vague_rule::probe::default_skip_list()
}

struct ProbeConfigState {
    config: ProbeConfig,
    root: PathBuf,
}

static STATE: OnceLock<RwLock<ProbeConfigState>> = OnceLock::new();
static PERSIST_LOCK: Mutex<()> = Mutex::new(());

/// 归一化跳过探测规则列表：裁剪空白、规范规则类型与有效载荷格式并去重。
pub(crate) fn normalize_skip_list(values: &[String]) -> Vec<String> {
    vague_rule::probe::normalize_skip_list(values)
}

/// 归一化探测配置：裁剪 `probe_proxy` 首尾空白并将空串归为 `None`，并归一化跳过列表。
pub(crate) fn normalize(cfg: &mut ProbeConfig) {
    vague_rule::probe::normalize_probe_config(cfg);
}

/// 校验探测配置中的数值边界、阈值关系与跳过列表（无分配纯校验，拒绝空串/空白项）。
pub(crate) fn validate_limits(cfg: &ProbeConfig) -> Result<(), String> {
    vague_rule::probe::validate_probe_limits(cfg).map_err(|error| error.to_string())?;
    vague_rule::probe::validate_skip_list(&cfg.skip_list).map_err(|error| error.to_string())
}

/// 校验探测配置参数合法性。
pub fn validate(cfg: &ProbeConfig) -> Result<(), String> {
    vague_rule::probe::validate_probe_config(cfg).map_err(|error| error.to_string())
}

fn write_file(root: &Path, cfg: &ProbeConfig, context: &str) -> Result<(), String> {
    let path = root.join(PROBE_CONFIG_PATH);
    let text = serde_saphyr::to_string(cfg)
        .map_err(|error| format!("序列化{context}的 probe-config.yaml 失败：{error}"))?;
    vague_common::fs::atomic_write_file(&path, text.as_bytes(), None)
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
#[expect(
    clippy::expect_used,
    reason = "应用启动阶段在 AppContext 创建前已调用 probe::init 初始化探测配置"
)]
pub fn get() -> ProbeConfig {
    let guard = STATE
        .get()
        .expect("探测配置未初始化，请先调用 probe::init")
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.config.clone()
}

/// 尝试读取当前探测配置快照；尚未初始化时返回 `None`。
pub fn try_get() -> Option<ProbeConfig> {
    let lock = STATE.get()?;
    let guard = lock.read().unwrap_or_else(std::sync::PoisonError::into_inner);
    Some(guard.config.clone())
}

/// 修改探测配置并校验写盘；写盘失败时保留原内存快照。
/// 全局锁序统一为 PERSIST_LOCK -> STATE，避免并发写盘覆写或死锁。
pub fn try_update<F: FnOnce(&mut ProbeConfig)>(f: F) -> Result<(), String> {
    let _persist_guard = PERSIST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let state = STATE
        .get()
        .ok_or_else(|| "探测配置未初始化，请先调用 probe::init".to_string())?;
    let mut guard = state
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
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
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut guard = STATE
        .get()
        .unwrap()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.root = root.to_path_buf();
    guard.config = loaded;
}

#[cfg(test)]
#[path = "probe_test.rs"]
mod tests;
