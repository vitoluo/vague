// Clash 外部控制 API：定义核心数据模型并封装具体端点。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::network::http as http_client;

use super::config_merge::SensitiveString;

// ===== 模型：仅建模页面/统计确需字段，其余不解析 =====
mod model {
    use serde::Deserialize;

    #[derive(Debug, Clone, Deserialize)]
    pub struct Version {
        pub meta: bool,
        pub version: String,
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct ProxyHistory {
        pub delay: u16,
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct ProxyEntry {
        pub name: String,
        #[serde(rename = "type")]
        pub type_: String,
        #[serde(default)]
        pub history: Vec<ProxyHistory>,
        // 策略组额外字段
        #[serde(default)]
        pub now: Option<String>,
        #[serde(default)]
        pub all: Vec<String>,
        #[serde(rename = "testUrl", default)]
        pub test_url: Option<String>,
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct ProxiesResponse {
        pub proxies: std::collections::HashMap<String, ProxyEntry>,
    }

    #[derive(Debug, Clone, Deserialize, Default)]
    pub struct MemorySnapshot {
        #[serde(default)]
        pub inuse: u64,
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct LogLine {
        pub time: String,
        pub level: String,
        pub message: String,
    }
}

pub use model::*;

// ===== 错误模型 =====
#[derive(Debug)]
pub enum ApiError {
    Core(super::core::CoreError),
    Http(http_client::Error),
    NoSession,
    StaleSnapshot,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiError::Core(error) => write!(f, "核心会话错误：{error}"),
            ApiError::Http(error) => write!(f, "{error}"),
            ApiError::NoSession => write!(f, "核心会话未建立（未启动或无端口）"),
            ApiError::StaleSnapshot => write!(f, "核心配置已变化，当前响应已失效"),
        }
    }
}

impl std::error::Error for ApiError {}

const NORMAL_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const UPGRADE_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

pub(crate) struct ControllerClient {
    endpoint: SocketAddr,
    authorization: Arc<str>,
}

impl ControllerClient {
    pub(crate) fn new(endpoint: SocketAddr, secret: SensitiveString) -> Self {
        let authorization = Arc::from(format!("Bearer {}", secret.expose()));
        Self {
            endpoint,
            authorization,
        }
    }

    pub(crate) fn authorization(&self) -> &str {
        &self.authorization
    }

    fn http_url(&self, path: &str) -> String {
        format!("http://{}{path}", self.endpoint)
    }

    pub(crate) fn ws_url(&self, path: &str) -> String {
        format!("ws://{}{path}", self.endpoint)
    }

    pub(crate) async fn get_version(&self, timeout: Duration) -> Result<Version, ApiError> {
        http_client::get_json(
            &self.http_url("/version"),
            Some(self.authorization()),
            None,
            timeout,
        )
        .await
        .map_err(ApiError::Http)
    }

    pub(crate) async fn put_config_payload(
        &self,
        payload: &str,
        timeout: Duration,
    ) -> Result<(), ApiError> {
        let body = serde_json::json!({ "path": "", "payload": payload });
        http_client::request_status(
            http::Method::PUT,
            &self.http_url("/configs"),
            Some(self.authorization()),
            None,
            Some(&body),
            timeout,
        )
        .await
        .map_err(ApiError::Http)?;
        Ok(())
    }

    pub(crate) async fn select_proxy(
        &self,
        group: &str,
        node: &str,
        timeout: Duration,
    ) -> Result<(), ApiError> {
        let path = format!("/proxies/{}", encode_path_segment(group));
        let body = serde_json::json!({ "name": node });
        http_client::request_status(
            http::Method::PUT,
            &self.http_url(&path),
            Some(self.authorization()),
            None,
            Some(&body),
            timeout,
        )
        .await
        .map_err(ApiError::Http)?;
        Ok(())
    }
}

struct Controller {
    lease: super::core::ControllerSnapshot,
}

impl Controller {
    fn client(&self) -> &ControllerClient {
        self.lease.controller_client()
    }

    fn ensure_current(&self) -> Result<(), ApiError> {
        if self.lease.is_current() {
            Ok(())
        } else {
            Err(ApiError::StaleSnapshot)
        }
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        query: Option<&[(&str, &str)]>,
        timeout: Duration,
    ) -> Result<T, ApiError> {
        let response = http_client::get_json(
            &self.client().http_url(path),
            Some(self.client().authorization()),
            query,
            timeout,
        )
        .await
        .map_err(ApiError::Http)?;
        self.ensure_current()?;
        Ok(response)
    }

    async fn request_status(
        &self,
        method: http::Method,
        path: &str,
        query: Option<&[(&str, &str)]>,
        body: Option<&serde_json::Value>,
        timeout: Duration,
    ) -> Result<(), ApiError> {
        http_client::request_status(
            method,
            &self.client().http_url(path),
            Some(self.client().authorization()),
            query,
            body,
            timeout,
        )
        .await
        .map_err(ApiError::Http)?;
        self.ensure_current()
    }
}

fn controller() -> Result<Controller, ApiError> {
    let lease = super::core::get_controller_snapshot()
        .map_err(ApiError::Core)?
        .ok_or(ApiError::NoSession)?;
    Ok(Controller { lease })
}

fn hex_digit(nibble: u8) -> char {
    let value = nibble & 0x0f;
    if value < 10 {
        char::from(b'0' + value)
    } else {
        char::from(b'A' + (value - 10))
    }
}

/// 将字符串编码为 RFC3986 URL 路径段。
fn encode_path_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        if matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~') {
            encoded.push(*byte as char);
        } else {
            encoded.push('%');
            encoded.push(hex_digit(byte >> 4));
            encoded.push(hex_digit(*byte));
        }
    }
    encoded
}

// ===== Clash API 端点 =====
pub async fn get_version() -> Result<Version, ApiError> {
    get_version_request(NORMAL_REQUEST_TIMEOUT).await
}

async fn get_version_request(timeout: Duration) -> Result<Version, ApiError> {
    let controller = controller()?;
    controller.get_json("/version", None, timeout).await
}

pub async fn get_proxies()
-> Result<(std::collections::HashMap<String, ProxyEntry>, Option<String>), ApiError> {
    let controller = controller()?;
    let probe_group_name = controller.lease.probe_group_name().map(str::to_owned);
    let response: ProxiesResponse = controller
        .get_json("/proxies", None, NORMAL_REQUEST_TIMEOUT)
        .await?;
    Ok((response.proxies, probe_group_name))
}

pub async fn get_proxy_delay(name: &str, url: &str, timeout: u32) -> Result<u16, ApiError> {
    let controller = controller()?;
    let path = format!("/proxies/{}/delay", encode_path_segment(name));
    let timeout_str = timeout.to_string();
    let query = [("url", url), ("timeout", timeout_str.as_str())];
    #[derive(Deserialize)]
    struct DelayResponse {
        delay: u16,
    }
    let response: DelayResponse = controller
        .get_json(&path, Some(&query), NORMAL_REQUEST_TIMEOUT)
        .await?;
    Ok(response.delay)
}

pub async fn get_group_delay(
    group: &str,
    url: &str,
    timeout: u32,
) -> Result<std::collections::HashMap<String, u16>, ApiError> {
    let controller = controller()?;
    let path = format!("/group/{}/delay", encode_path_segment(group));
    let timeout_str = timeout.to_string();
    let query = [("url", url), ("timeout", timeout_str.as_str())];
    controller
        .get_json(&path, Some(&query), NORMAL_REQUEST_TIMEOUT)
        .await
}

pub async fn select_proxy(group: &str, node: &str) -> Result<(), ApiError> {
    let controller = controller()?;
    controller
        .client()
        .select_proxy(group, node, NORMAL_REQUEST_TIMEOUT)
        .await?;
    controller.ensure_current()
}

/// 更新核心
pub async fn upgrade() -> Result<(), ApiError> {
    let controller = controller()?;
    controller
        .request_status(
            http::Method::POST,
            "/upgrade",
            None,
            None,
            UPGRADE_REQUEST_TIMEOUT,
        )
        .await
}

#[cfg(test)]
#[path = "api_test.rs"]
pub(crate) mod tests;
