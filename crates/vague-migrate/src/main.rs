#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

mod args;
mod crypto;
mod v1_to_v2;
mod v2_to_v3;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use vague_common::version::{Version, parse_version, read_config_version, write_config_version};

pub(crate) const APP_CONFIG_PATH: &str = "data/app.yaml";
pub(crate) const CONFIGS_DIR: &str = "data/configs";
pub(crate) const LEGACY_OVERRIDES_DIR: &str = "data/overrides";
pub(crate) const MASTER_KEY_PATH: &str = "data/.master.key";
pub(crate) const LEGACY_PROBE_YAML_PATH: &str = "data/probe.yaml";
pub(crate) const PROBE_YAML_PATH: &str = "data/ruleset/probe.yaml";
pub(crate) const PROBE_CONFIG_PATH: &str = "data/probe-config.yaml";
pub(crate) const PROXY_CONFIG_PATH: &str = "data/proxy-config.yaml";
pub(crate) const SKIP_PROBE_AUTO_PATH: &str = "data/skip-probe-auto.yaml";

const V1_0_0: Version = Version {
    major: 1,
    minor: 0,
    patch: 0,
};
const V2_0_0: Version = Version {
    major: 2,
    minor: 0,
    patch: 0,
};
const V3_0_0: Version = Version {
    major: 3,
    minor: 0,
    patch: 0,
};

fn dir_has_entries(path: &Path) -> Result<bool, String> {
    let mut entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("读取目录失败（{}）：{error}", path.display())),
    };
    entries
        .next()
        .transpose()
        .map(|entry| entry.is_some())
        .map_err(|error| format!("遍历目录失败（{}）：{error}", path.display()))
}

/// 仅在 `data/version` 缺失时推断起始配置版本；空目录返回 `None`（全新安装）。
fn detect_legacy_start_version(root: &Path) -> Result<Option<Version>, String> {
    if root.join(MASTER_KEY_PATH).exists() {
        return Ok(Some(V2_0_0));
    }
    let has_legacy_file = [
        APP_CONFIG_PATH,
        LEGACY_PROBE_YAML_PATH,
        PROBE_CONFIG_PATH,
        PROXY_CONFIG_PATH,
        SKIP_PROBE_AUTO_PATH,
    ]
    .iter()
    .any(|rel| root.join(rel).exists());
    // `vague` 在调用本程序前已创建空 `data/configs`，因此必须检查目录非空以避免全新安装误判。
    if has_legacy_file
        || dir_has_entries(&root.join(CONFIGS_DIR))?
        || dir_has_entries(&root.join(LEGACY_OVERRIDES_DIR))?
    {
        return Ok(Some(V1_0_0));
    }
    Ok(None)
}

pub(crate) fn rollback_created_files(created_new_files: &[PathBuf]) {
    for path in created_new_files {
        if let Err(error) = fs::remove_file(path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            vague_common::log::warning(format_args!(
                "回滚删除迁移新建文件失败 {}: {error}",
                path.display()
            ));
        }
    }
}

pub(crate) fn run_migration(root: &Path, target_version: Version) -> Result<(), String> {
    let start_version = match read_config_version(root)? {
        Some(disk_version) if disk_version > target_version => {
            return Err(format!(
                "当前配置版本（{disk_version}）高于迁移程序版本（{target_version}），拒绝降级"
            ));
        }
        Some(disk_version) if disk_version == target_version => {
            vague_common::log::info(format_args!("配置版本已是最新：version={disk_version}"));
            return Ok(());
        }
        Some(disk_version) => disk_version,
        None => match detect_legacy_start_version(root)? {
            Some(version) => version,
            None => {
                write_config_version(root, target_version)?;
                vague_common::log::info(format_args!(
                    "全新数据目录，已写入配置版本：version={target_version}"
                ));
                return Ok(());
            }
        },
    };

    let mut current = start_version;
    if current < V2_0_0 {
        v1_to_v2::migrate(root)?;
        write_config_version(root, V2_0_0)?;
        vague_common::log::info(format_args!("配置迁移阶段完成：from={current} to={V2_0_0}"));
        current = V2_0_0;
    }
    if current < V3_0_0 {
        v2_to_v3::migrate(root)?;
        write_config_version(root, target_version)?;
        vague_common::log::info(format_args!(
            "配置迁移阶段完成：from={current} to={target_version}"
        ));
    } else if current < target_version {
        write_config_version(root, target_version)?;
        vague_common::log::info(format_args!(
            "配置版本已对齐：from={current} to={target_version}"
        ));
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = match args::parse_from(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(error) => {
            vague_common::log::error(format_args!("迁移参数错误：{error}"));
            return ExitCode::FAILURE;
        }
    };

    vague_common::log::init(&args.data_dir);
    let Some(target_version) = parse_version(env!("CARGO_PKG_VERSION")) else {
        vague_common::log::error(format_args!(
            "迁移程序版本号无效：{}",
            env!("CARGO_PKG_VERSION")
        ));
        return ExitCode::FAILURE;
    };

    match run_migration(&args.data_dir, target_version) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            vague_common::log::error(format_args!("配置迁移失败：{error}"));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[path = "migrate_test.rs"]
mod tests;
