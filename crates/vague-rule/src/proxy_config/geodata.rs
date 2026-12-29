use anyhow::bail;
use serde::{Deserialize, Serialize};

pub const DEFAULT_GEOIP_URL: &str =
    "https://github.com/XTLS/Xray-rules-dat/releases/latest/download/geoip-lite.dat";
pub const DEFAULT_GEOSITE_URL: &str =
    "https://github.com/XTLS/Xray-rules-dat/releases/latest/download/geosite.dat";
pub const DEFAULT_GEODATA_UPDATE_INTERVAL_DAYS: u32 = 7;
pub const GEODATA_MAX_UPDATE_INTERVAL_DAYS: u32 = 365;

const ALLOWED_GEODATA_SCHEMES: &[&str] = &["https://", "http://"];

fn default_geoip_url() -> String {
    DEFAULT_GEOIP_URL.to_owned()
}

fn default_geosite_url() -> String {
    DEFAULT_GEOSITE_URL.to_owned()
}

fn default_update_interval_days() -> u32 {
    DEFAULT_GEODATA_UPDATE_INTERVAL_DAYS
}

/// GeoData 托管更新配置（持久化于 `data/proxy-config.yaml` 的 `geodata` 节）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeoDataConfig {
    #[serde(default = "default_geoip_url")]
    pub geoip_url: String,
    #[serde(default = "default_geosite_url")]
    pub geosite_url: String,
    #[serde(default = "default_update_interval_days")]
    pub update_interval_days: u32,
}

impl Default for GeoDataConfig {
    fn default() -> Self {
        Self {
            geoip_url: default_geoip_url(),
            geosite_url: default_geosite_url(),
            update_interval_days: default_update_interval_days(),
        }
    }
}

/// 校验并归一化单条 GeoData 下载 URL（仅允许 `http://` 或 `https://`、无控制/空白字符且主机非空）。
pub fn validate_geodata_url(raw: &str) -> Result<String, String> {
    if raw.chars().any(char::is_control) {
        return Err("GeoData 下载地址包含非法控制字符".to_owned());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("GeoData 下载地址不能为空".to_owned());
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err("GeoData 下载地址包含非法空白字符".to_owned());
    }
    let Some(scheme) = ALLOWED_GEODATA_SCHEMES
        .iter()
        .find(|prefix| trimmed.starts_with(*prefix))
    else {
        return Err("GeoData 下载地址仅支持 http:// 或 https:// 前缀".to_owned());
    };
    let rest = &trimmed[scheme.len()..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((ipv6_host, _)) = after_open.split_once(']') else {
            return Err("GeoData 下载地址 IPv6 主机缺少闭合方括号".to_owned());
        };
        ipv6_host
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err("GeoData 下载地址缺少有效主机名".to_owned());
    }
    Ok(trimmed.to_owned())
}

/// 归一化 `GeoDataConfig` URL 字段首尾空白。
pub fn normalize_geodata_config(config: &mut GeoDataConfig) {
    config.geoip_url = config.geoip_url.trim().to_owned();
    config.geosite_url = config.geosite_url.trim().to_owned();
}

/// 校验 `GeoDataConfig` 下载地址与更新周期范围（`0..=365`）。
pub fn validate_geodata_config(config: &GeoDataConfig) -> anyhow::Result<()> {
    validate_geodata_url(&config.geoip_url)
        .map_err(|err| anyhow::anyhow!("geoip 下载地址无效：{err}"))?;
    validate_geodata_url(&config.geosite_url)
        .map_err(|err| anyhow::anyhow!("geosite 下载地址无效：{err}"))?;
    if config.update_interval_days > GEODATA_MAX_UPDATE_INTERVAL_DAYS {
        bail!(
            "GeoData 自动更新周期必须在 0 到 {GEODATA_MAX_UPDATE_INTERVAL_DAYS} 天之间：{}",
            config.update_interval_days
        );
    }
    Ok(())
}
