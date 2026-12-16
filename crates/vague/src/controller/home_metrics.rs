// 主页客户端内存采样与客户端版本更新检查。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde::Deserialize;
use slint::ComponentHandle;
use sysinfo::{Pid, ProcessesToUpdate, System};

use crate::controller::common::business;
use crate::{MainWindow, platform};

const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/vitoluo/vague/releases/latest";
const GITHUB_RELEASE_URL_PREFIX: &str = "https://github.com/vitoluo/vague/releases/";
const VERSION_CHECK_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ReleaseVersion {
    major: u64,
    minor: u64,
    patch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VersionUpdate {
    new_version: String,
    release_url: String,
}

fn parse_release_version(value: &str) -> Option<ReleaseVersion> {
    let value = value.trim();
    let value = value
        .strip_prefix('v')
        .or_else(|| value.strip_prefix('V'))
        .unwrap_or(value);
    let mut components = value.split('.');
    let major = parse_version_component(components.next()?)?;
    let minor = parse_version_component(components.next()?)?;
    let patch = parse_version_component(components.next()?)?;
    if components.next().is_some() {
        return None;
    }
    Some(ReleaseVersion {
        major,
        minor,
        patch,
    })
}

fn parse_version_component(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn is_valid_release_url(value: &str) -> bool {
    value.starts_with(GITHUB_RELEASE_URL_PREFIX)
        && value.len() > GITHUB_RELEASE_URL_PREFIX.len()
        && !value.bytes().any(|byte| byte.is_ascii_whitespace())
}

fn version_update_from_release(
    release: GithubRelease,
    current_version: &str,
) -> Option<VersionUpdate> {
    let new_version = release.tag_name.trim().to_string();
    let release_url = release.html_url.trim().to_string();
    let current_version = parse_release_version(current_version)?;
    let latest_version = parse_release_version(&new_version)?;
    if latest_version <= current_version || !is_valid_release_url(&release_url) {
        return None;
    }
    Some(VersionUpdate {
        new_version,
        release_url,
    })
}

async fn check_for_update() -> Option<VersionUpdate> {
    let release: GithubRelease = crate::network::http::get_json(
        GITHUB_LATEST_RELEASE_API,
        None,
        None,
        VERSION_CHECK_TIMEOUT,
    )
    .await
    .ok()?;
    version_update_from_release(release, env!("CARGO_PKG_VERSION"))
}

/// 字节格式化为 MB。
pub(super) fn fmt_mb(bytes: u64) -> String {
    format!("{} MB", bytes / 1024 / 1024)
}

/// 汇总客户端主进程与网络模块进程的内存占用。
pub(super) fn total_client_memory_bytes(vague_rss: u64, helper_rss: u64) -> u64 {
    vague_rss.saturating_add(helper_rss)
}

#[derive(Debug, Default)]
pub(super) struct HomeMetricsSampler {
    system: Mutex<System>,
    pending: AtomicBool,
}

impl HomeMetricsSampler {
    pub(super) fn new() -> Self {
        Self {
            system: Mutex::new(System::new()),
            pending: AtomicBool::new(false),
        }
    }

    pub(super) fn request(self: &Arc<Self>, weak: slint::Weak<MainWindow>) {
        if !self.try_begin() {
            return;
        }
        let sampler = self.clone();
        crate::runtime::spawn_blocking(move || {
            let pid = Pid::from_u32(std::process::id());
            let vague_rss = {
                let mut system = crate::controller::common::ui::lock_unpoisoned(&sampler.system);
                system.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
                system
                    .process(pid)
                    .map(|process| process.memory())
                    .unwrap_or(0)
            };
            let total_rss = total_client_memory_bytes(vague_rss, business::helper_memory_bytes());
            sampler.finish();
            crate::controller::common::ui::invoke_ui(
                &weak,
                "投递客户端内存刷新任务失败",
                move |window| {
                    if super::home::home_is_visible(&window) {
                        window
                            .global::<crate::HomeModel>()
                            .set_client_mem(fmt_mb(total_rss).into());
                    }
                },
            );
        });
    }

    pub(super) fn try_begin(&self) -> bool {
        !self.pending.swap(true, Ordering::AcqRel)
    }

    pub(super) fn finish(&self) {
        self.pending.store(false, Ordering::Release);
    }
}

static METRICS_SAMPLER: OnceLock<Arc<HomeMetricsSampler>> = OnceLock::new();

pub(super) fn metrics_sampler() -> &'static Arc<HomeMetricsSampler> {
    METRICS_SAMPLER.get_or_init(|| Arc::new(HomeMetricsSampler::new()))
}

pub(super) fn bind_version_update(window: &MainWindow) {
    let weak = window.as_weak();
    window.global::<crate::HomeModel>().on_open_client_update({
        let weak = weak.clone();
        move || {
            let Some(window) = weak.upgrade() else {
                return;
            };
            let release_url = window
                .global::<crate::HomeModel>()
                .get_client_update_url()
                .to_string();
            if !is_valid_release_url(&release_url) {
                return;
            }
            crate::runtime::spawn_blocking(move || {
                if let Err(error) = platform::open_url(&release_url) {
                    crate::log::error(format_args!("打开版本更新页面失败：{error}"));
                }
            });
        }
    });

    crate::runtime::spawn_task(async move {
        let Some(update) = check_for_update().await else {
            return;
        };
        crate::controller::common::ui::invoke_ui(
            &weak,
            "投递版本更新状态失败",
            move |window| {
                let home = window.global::<crate::HomeModel>();
                home.set_client_update_tooltip(format!("可更新：{}", update.new_version).into());
                home.set_client_update_url(update.release_url.into());
                home.set_client_update_visible(true);
            },
        );
    });
}

#[cfg(test)]
#[path = "home_metrics_test.rs"]
mod tests;
