use std::io;
use std::path::{Path, PathBuf};

/// 返回 Unix 主程序按 HOME 选择的应用数据根目录。
pub fn resolve_unix_app_root() -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "无法获取当前用户目录"))?;
    Ok(unix_app_root_from_home(&home))
}

/// 返回给定 HOME 对应的 Unix 应用数据根目录。
pub fn unix_app_root_from_home(home: &Path) -> PathBuf {
    home.join(".config").join("vague")
}

/// 返回 Unix 主程序当前选择的业务 data 目录。
pub fn resolve_unix_data_dir() -> io::Result<PathBuf> {
    Ok(resolve_unix_app_root()?.join("data"))
}

#[cfg(test)]
#[path = "app_data_test.rs"]
mod tests;
