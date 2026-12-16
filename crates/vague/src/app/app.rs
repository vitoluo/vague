// 应用入口：准备运行目录和配置，并驱动主窗口生命周期。

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::{app_context::AppContext, config};
use crate::consts::{
    CLASH_DIR, CONFIGS_DIR, FIXED_YAML, FIXED_YAML_PATH, GEO_DATA_FILES, RUNTIME_DIR,
};
use crate::log;

/// 返回可执行文件所在目录（运行时资源根目录）。
fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .expect("无法获取可执行文件路径")
        .parent()
        .expect("可执行文件路径无父目录")
        .to_path_buf()
}

#[cfg(target_os = "windows")]
fn data_root(exe_root: &Path) -> Result<PathBuf, std::io::Error> {
    Ok(exe_root.to_path_buf())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn data_root(_exe_root: &Path) -> Result<PathBuf, std::io::Error> {
    vague_common::app_data::resolve_unix_app_root()
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
fn data_root(exe_root: &Path) -> Result<PathBuf, std::io::Error> {
    Ok(exe_root.to_path_buf())
}

/// 确保数据目录结构存在（忽略已存在的情况）。
fn ensure_data_dirs(root: &Path) {
    let dirs = [root.join(CONFIGS_DIR), root.join(RUNTIME_DIR)];
    for directory in dirs {
        if let Err(error) = fs::create_dir_all(&directory) {
            crate::log::error(format_args!(
                "创建目录失败 {}: {}",
                directory.display(),
                error
            ));
        }
    }
}

/// 确保随程序分发的资源目录存在（CLASH_DIR 会连带创建 ASSETS_DIR）。
fn ensure_resource_dirs(root: &Path) {
    let directory = root.join(CLASH_DIR);
    if let Err(error) = fs::create_dir_all(&directory) {
        crate::log::error(format_args!(
            "创建目录失败 {}: {}",
            directory.display(),
            error
        ));
    }
}

/// 将资源目录中缺少的地理数据库复制到运行时目录。
fn copy_missing_geo_data(resource_root: &Path, data_root: &Path) {
    let source_dir = resource_root.join(CLASH_DIR);
    let runtime_dir = data_root.join(RUNTIME_DIR);
    for file_name in GEO_DATA_FILES {
        let destination = runtime_dir.join(file_name);
        if destination.exists() {
            continue;
        }

        let source = source_dir.join(file_name);
        if let Err(error) = fs::copy(&source, &destination) {
            crate::log::error(format_args!(
                "复制地理数据库失败 {} -> {}: {}",
                source.display(),
                destination.display(),
                error
            ));
        }
    }
}

/// 若文件不存在则写入默认内容。
fn write_if_missing(path: &Path, content: &str) {
    if !path.exists()
        && let Err(error) = fs::write(path, content)
    {
        crate::log::error(format_args!("写入文件失败 {}: {}", path.display(), error));
    }
}

pub fn run() -> Result<(), anyhow::Error> {
    let resource_root = exe_dir();
    let data_root = data_root(&resource_root)?;
    log::init(&data_root);
    let start = Instant::now();
    ensure_resource_dirs(&resource_root);
    ensure_data_dirs(&data_root);
    let single_instance_guard = match super::single_instance::acquire_or_activate(&data_root)? {
        super::single_instance::SingleInstanceOutcome::Primary(guard) => guard.map(|g| *g),
        super::single_instance::SingleInstanceOutcome::ActivatedExisting => return Ok(()),
    };
    copy_missing_geo_data(&resource_root, &data_root);
    write_if_missing(&resource_root.join(FIXED_YAML_PATH), FIXED_YAML);
    if let Err(error) = config::init(&data_root) {
        crate::log::error(format_args!("初始化配置失败：{error}"));
        crate::desktop::show_error_dialog("配置加载失败", &error);
        return Err(anyhow::anyhow!(error));
    }
    if let Err(error) = crate::app::probe_config::init(&data_root) {
        crate::log::error(format_args!("初始化探测配置失败：{error}"));
        crate::desktop::show_error_dialog("配置加载失败", &error);
        return Err(anyhow::anyhow!(error));
    }

    let context = AppContext::new(data_root, start, single_instance_guard)?;
    context.bind_callbacks();
    context.start_services();
    context.show_and_run().map_err(|e| anyhow::anyhow!(e))
}

#[cfg(test)]
#[path = "app_test.rs"]
mod tests;
