// 运行目录初始化与随包资源种子准备。

use std::fs;
use std::path::Path;

use crate::consts::{
    CLASH_DATA_DIR, CLASH_DIR, CONFIGS_DIR, FIXED_YAML, FIXED_YAML_PATH, GEO_DATA_FILES,
    GEODATA_DIR,
};

/// 确保随程序分发的资源目录与用户数据目录结构存在（忽略已存在的情况）。
pub(crate) fn ensure_runtime_dirs(resource_root: &Path, data_root: &Path) {
    let dirs = [
        resource_root.join(CLASH_DIR),
        data_root.join(CONFIGS_DIR),
        data_root.join(CLASH_DATA_DIR),
        data_root.join(GEODATA_DIR),
    ];
    for directory in dirs {
        if let Err(error) = fs::create_dir_all(&directory) {
            crate::log::error(format_args!(
                "创建目录失败 {}: {error}",
                directory.display()
            ));
        }
    }
}

/// 将资源目录中缺少的地理数据库复制到 Clash 数据目录，并按需写入默认 `fixed.yaml`。
pub(crate) fn seed_runtime_resources(resource_root: &Path, data_root: &Path) {
    copy_missing_geo_data(resource_root, data_root);
    write_if_missing(&data_root.join(FIXED_YAML_PATH), FIXED_YAML);
}

fn copy_missing_geo_data(resource_root: &Path, data_root: &Path) {
    let source_dir = resource_root.join(CLASH_DIR);
    let clash_data_dir = data_root.join(CLASH_DATA_DIR);
    for file_name in GEO_DATA_FILES {
        let destination = clash_data_dir.join(file_name);
        if destination.exists() {
            continue;
        }

        let source = source_dir.join(file_name);
        if let Err(error) = fs::copy(&source, &destination) {
            crate::log::error(format_args!(
                "复制地理数据库失败 {} -> {}: {error}",
                source.display(),
                destination.display()
            ));
        }
    }
}

fn write_if_missing(path: &Path, content: &str) {
    if !path.exists()
        && let Err(error) = vague_common::fs::atomic_write_file(path, content.as_bytes(), None)
    {
        crate::log::error(format_args!("写入文件失败 {}: {error}", path.display()));
    }
}

#[cfg(test)]
#[path = "bootstrap_test.rs"]
mod tests;
