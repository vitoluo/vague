// 应用启动准备：解析运行目录、初始化日志、检查单实例并加载配置与探测规则。

use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::Instant;

use anyhow::Context;
use vague_common::version::{Version, parse_version, read_config_version};

use crate::config::app_config as config;
use crate::service::bootstrap::{ensure_runtime_dirs, seed_runtime_resources};
use crate::single_instance::{self, SingleInstanceGuard, SingleInstanceOutcome};

#[cfg(target_os = "windows")]
const MIGRATE_EXECUTABLE_NAME: &str = "vague-migrate.exe";
#[cfg(not(target_os = "windows"))]
const MIGRATE_EXECUTABLE_NAME: &str = "vague-migrate";
#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const VERSION_INCOMPATIBLE_TITLE: &str = "版本不兼容";
const VERSION_INCOMPATIBLE_MESSAGE: &str = "当前配置版本大于程序版本，请下载最新程序运行";
const MIGRATION_FAILED_TITLE: &str = "配置迁移失败";

#[derive(Debug, PartialEq, Eq)]
enum VersionCheckOutcome {
    UpToDate,
    NeedsMigration,
    TooNew,
}

fn decide_version_action(disk_version: Option<Version>, app_version: Version) -> VersionCheckOutcome {
    match disk_version {
        None => VersionCheckOutcome::NeedsMigration,
        Some(disk) if disk < app_version => VersionCheckOutcome::NeedsMigration,
        Some(disk) if disk == app_version => VersionCheckOutcome::UpToDate,
        Some(_) => VersionCheckOutcome::TooNew,
    }
}

fn format_migration_exit_error(status: ExitStatus) -> String {
    format_migration_exit_code(status.code())
}

fn format_migration_exit_code(code: Option<i32>) -> String {
    match code {
        Some(code) => format!("配置迁移程序执行失败（退出码 {code}），请查看日志后重试"),
        None => "配置迁移程序被异常终止，请查看日志后重试".to_string(),
    }
}

fn run_migration_process(data_root: &Path) -> Result<(), String> {
    let exe_path = crate::desktop::require_sibling_executable(MIGRATE_EXECUTABLE_NAME)
        .map_err(|error| format!("未找到配置迁移程序（{MIGRATE_EXECUTABLE_NAME}）：{error}"))?;
    let mut command = Command::new(&exe_path);
    command
        .arg("--data-dir")
        .arg(data_root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        // 避免 Windows 启动无头迁移子进程时闪烁控制台窗口。
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let status = command
        .status()
        .map_err(|error| format!("启动配置迁移程序失败：{error}"))?;
    if !status.success() {
        return Err(format_migration_exit_error(status));
    }
    Ok(())
}

fn ensure_config_version_ready(data_root: &Path) -> Result<(), anyhow::Error> {
    let app_version = parse_version(env!("CARGO_PKG_VERSION"))
        .ok_or_else(|| anyhow::anyhow!("程序版本号无效：{}", env!("CARGO_PKG_VERSION")))?;
    let disk_version = match read_config_version(data_root) {
        Ok(version) => version,
        Err(error) => {
            crate::log::error(format_args!("读取配置版本失败：{error}"));
            crate::desktop::show_error_dialog(MIGRATION_FAILED_TITLE, &error);
            return Err(anyhow::anyhow!(error));
        }
    };
    match decide_version_action(disk_version, app_version) {
        VersionCheckOutcome::UpToDate => Ok(()),
        VersionCheckOutcome::TooNew => {
            crate::log::error(format_args!(
                "配置版本高于程序版本：disk={} app={app_version}",
                disk_version.as_ref().map_or_default(ToString::to_string)
            ));
            crate::desktop::show_error_dialog(
                VERSION_INCOMPATIBLE_TITLE,
                VERSION_INCOMPATIBLE_MESSAGE,
            );
            Err(anyhow::anyhow!(VERSION_INCOMPATIBLE_MESSAGE))
        }
        VersionCheckOutcome::NeedsMigration => {
            if let Err(error) = run_migration_process(data_root) {
                crate::log::error(format_args!("执行配置迁移失败：{error}"));
                crate::desktop::show_error_dialog(MIGRATION_FAILED_TITLE, &error);
                return Err(anyhow::anyhow!(error));
            }
            Ok(())
        }
    }
}

/// 启动准备阶段产出的运行时上下文，供窗口壳层接管。
pub(crate) struct BootstrapEnv {
    pub(crate) data_root: PathBuf,
    pub(crate) start: Instant,
    pub(crate) single_instance_guard: Option<SingleInstanceGuard>,
}

/// 返回可执行文件所在目录（运行时资源根目录）。
fn exe_dir() -> Result<PathBuf, anyhow::Error> {
    let exe = std::env::current_exe().context("无法获取可执行文件路径")?;
    exe.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| anyhow::anyhow!("可执行文件路径无父目录：{}", exe.display()))
}

#[cfg(target_os = "windows")]
fn data_root(exe_root: &Path) -> Result<PathBuf, std::io::Error> {
    Ok(exe_root.to_path_buf())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn data_root(_exe_root: &Path) -> Result<PathBuf, std::io::Error> {
    vague_common::app_data::resolve_unix_app_root()
}

/// 执行启动前的全部非 UI 准备工作；若已有实例运行则唤醒旧实例并返回 `Ok(None)`。
pub(crate) fn prepare() -> Result<Option<BootstrapEnv>, anyhow::Error> {
    let resource_root = exe_dir()?;
    let data_root = data_root(&resource_root)?;
    // 日志初始化必须早于目录创建、单实例检查与配置加载。
    crate::log::init(&data_root);
    let start = Instant::now();
    ensure_runtime_dirs(&resource_root, &data_root);
    let single_instance_guard = match single_instance::acquire_or_activate(&data_root)? {
        SingleInstanceOutcome::Primary(guard) => guard.map(|g| *g),
        SingleInstanceOutcome::ActivatedExisting => return Ok(None),
    };
    ensure_config_version_ready(&data_root)?;
    seed_runtime_resources(&resource_root, &data_root);
    if let Err(error) = config::init(&data_root) {
        crate::log::error(format_args!("初始化配置失败：{error}"));
        crate::desktop::show_error_dialog("配置加载失败", &error);
        return Err(anyhow::anyhow!(error));
    }
    if let Err(error) = crate::config::probe::init(&data_root) {
        crate::log::error(format_args!("初始化探测配置失败：{error}"));
        crate::desktop::show_error_dialog("配置加载失败", &error);
        return Err(anyhow::anyhow!(error));
    }
    if let Err(error) = crate::config::proxy_config::init(&data_root) {
        crate::log::error(format_args!("初始化代理配置失败：{error}"));
        crate::desktop::show_error_dialog("配置加载失败", &error);
        return Err(anyhow::anyhow!(error));
    }
    Ok(Some(BootstrapEnv {
        data_root,
        start,
        single_instance_guard,
    }))
}

#[cfg(test)]
#[path = "bootstrap_test.rs"]
mod tests;
