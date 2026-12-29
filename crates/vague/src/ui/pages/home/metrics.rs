// 主页 GitHub Release 版本更新检查与内存格式化。

use std::time::Duration;

use serde::Deserialize;
use vague_common::version::parse_version;

const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/vitoluo/vague/releases/latest";
const GITHUB_RELEASE_URL_PREFIX: &str = "https://github.com/vitoluo/vague/releases/";
const VERSION_CHECK_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VersionUpdate {
    pub(crate) new_version: String,
    pub(crate) release_url: String,
}

pub(crate) fn is_valid_release_url(value: &str) -> bool {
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
    let current_version = parse_version(current_version)?;
    let latest_version = parse_version(&new_version)?;
    if latest_version <= current_version || !is_valid_release_url(&release_url) {
        return None;
    }
    Some(VersionUpdate {
        new_version,
        release_url,
    })
}

pub(crate) async fn check_for_update() -> Option<VersionUpdate> {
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
pub(crate) fn fmt_mb(bytes: u64) -> String {
    format!("{} MB", bytes / 1024 / 1024)
}

#[cfg(test)]
#[path = "metrics_test.rs"]
mod tests;
