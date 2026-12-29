// 独立代理配置读写层：data/proxy-config.yaml 的内存模型与持久化。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, RwLock};

use crate::consts::PROXY_CONFIG_PATH;
#[cfg(test)]
pub use vague_rule::proxy_config::{DnsConfig, RoutingMode};
pub use vague_rule::proxy_config::{
    ProxyConfig, ProxyListenerConfig, ProxySettings, TUN_MTU_MAX, TUN_MTU_MIN, TunConfig,
    normalize_proxy_config, parse_bind_address, parse_ip_cidr, system_proxy_host,
    validate_proxy_config, validate_proxy_port,
};

struct ProxyConfigState {
    config: ProxyConfig,
    root: PathBuf,
}

static STATE: OnceLock<RwLock<ProxyConfigState>> = OnceLock::new();
static PERSIST_LOCK: Mutex<()> = Mutex::new(());

fn write_file(root: &Path, cfg: &ProxyConfig, context: &str) -> Result<(), String> {
    let path = root.join(PROXY_CONFIG_PATH);
    let text = serde_saphyr::to_string(cfg)
        .map_err(|error| format!("序列化{context}的 proxy-config.yaml 失败：{error}"))?;
    vague_common::fs::atomic_write_file(&path, text.as_bytes(), None)
        .map_err(|error| format!("写回{context}的 proxy-config.yaml 失败：{error}"))
}

fn load(root: &Path) -> Result<ProxyConfig, String> {
    let path = root.join(PROXY_CONFIG_PATH);
    let text = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let cfg = ProxyConfig::default();
            write_file(root, &cfg, "默认")?;
            return Ok(cfg);
        }
        Err(error) => return Err(format!("读取 proxy-config.yaml 失败：{error}")),
    };
    let mut cfg: ProxyConfig = serde_saphyr::from_str(&text)
        .map_err(|error| format!("解析 proxy-config.yaml 失败：{error}"))?;
    validate_proxy_config(&cfg).map_err(|error| error.to_string())?;
    normalize_proxy_config(&mut cfg);
    Ok(cfg)
}

/// 初始化代理配置：文件缺失时写入默认配置，文件存在时加载并校验 DNS 节。
pub fn init(root: &Path) -> Result<(), String> {
    let config = load(root)?;
    let state = ProxyConfigState {
        config,
        root: root.to_path_buf(),
    };
    if STATE.set(RwLock::new(state)).is_err() {
        crate::log::error(format_args!("代理配置已初始化，忽略重复 init"));
    }
    Ok(())
}

/// 读取当前代理配置快照（线程安全拷贝）。
#[expect(
    clippy::expect_used,
    reason = "应用启动阶段在 AppContext 创建前已调用 proxy_config::init 初始化代理配置"
)]
pub fn get() -> ProxyConfig {
    let guard = STATE
        .get()
        .expect("代理配置未初始化，请先调用 proxy_config::init")
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.config.clone()
}

/// 尝试读取当前代理配置快照；尚未初始化时返回 `None`。
pub fn try_get() -> Option<ProxyConfig> {
    let lock = STATE.get()?;
    let guard = lock.read().unwrap_or_else(std::sync::PoisonError::into_inner);
    Some(guard.config.clone())
}

/// 修改代理配置并校验写盘；写盘失败时保留原内存快照。
/// 全局锁序统一为 PERSIST_LOCK -> STATE，避免并发写盘覆写或死锁。
pub fn try_update<F: FnOnce(&mut ProxyConfig)>(f: F) -> Result<(), String> {
    let _persist_guard = PERSIST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let state = STATE
        .get()
        .ok_or_else(|| "代理配置未初始化，请先调用 proxy_config::init".to_string())?;
    let mut guard = state
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut next = guard.config.clone();
    f(&mut next);
    validate_proxy_config(&next).map_err(|error| error.to_string())?;
    normalize_proxy_config(&mut next);
    write_file(&guard.root, &next, "更新后")?;
    guard.config = next;
    Ok(())
}

/// 先写入磁盘，再替换内存中的 TUN 配置快照。
#[cfg(test)]
pub(crate) fn persist_tun_settings(settings: TunConfig) -> Result<(), String> {
    try_update(|cfg| cfg.tun = settings)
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
#[path = "proxy_config_test.rs"]
mod tests;
