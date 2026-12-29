// 语义化版本号（major.minor.patch）解析、比较与配置版本文件读写。

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use crate::consts::CONFIG_VERSION_PATH;
use crate::fs::atomic_write_file;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// 解析 `major.minor.patch` 版本字符串，忽略首尾空白与可选 `v`/`V` 前缀。
pub fn parse_version(value: &str) -> Option<Version> {
    let value = value.trim();
    let value = value
        .strip_prefix('v')
        .or_else(|| value.strip_prefix('V'))
        .unwrap_or(value);
    let mut components = value.split('.');
    let major = parse_component(components.next()?)?;
    let minor = parse_component(components.next()?)?;
    let patch = parse_component(components.next()?)?;
    if components.next().is_some() {
        return None;
    }
    Some(Version {
        major,
        minor,
        patch,
    })
}

fn parse_component(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// 读取 `<root>/data/version`；文件不存在时返回 `Ok(None)`，I/O 错误或格式非法时返回带上下文的 `Err`。
pub fn read_config_version(root: &Path) -> Result<Option<Version>, String> {
    let path = root.join(CONFIG_VERSION_PATH);
    let content = match fs::read_to_string(&path) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!("读取配置版本文件失败（{}）：{error}", path.display()));
        }
    };
    let version = parse_version(&content)
        .ok_or_else(|| format!("配置版本文件格式无效（{}）：{}", path.display(), content.trim()))?;
    Ok(Some(version))
}

/// 原子写入 `<root>/data/version`。
pub fn write_config_version(root: &Path, version: Version) -> Result<(), String> {
    let path = root.join(CONFIG_VERSION_PATH);
    let content = format!("{version}\n");
    atomic_write_file(&path, content.as_bytes(), None)
        .map_err(|error| format!("写入配置版本文件失败（{}）：{error}", path.display()))
}

#[cfg(test)]
#[path = "version_test.rs"]
mod tests;
