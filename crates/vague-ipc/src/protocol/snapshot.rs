use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// 通用 Shadowsocks 上游；凭据仅存在于 UI 模块-网络模块 IPC 帧和双方内存中。
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SsProxySnapshot {
    pub endpoint: SocketAddr,
    pub password: String,
    pub user_psks: BTreeMap<String, String>,
}

/// UI 模块发给网络模块的运行态输入；静态代理配置统一由 `data/proxy-config.yaml` 承载。
/// 凭据不实现 Debug，调用方不得记录或持久化此结构。
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DataPlaneSnapshot {
    pub system_proxy_enabled: bool,
    pub tun_enabled: bool,
    pub ss_proxy: SsProxySnapshot,
    pub clash_executable: String,
    #[serde(default)]
    pub probe_group_name: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotValidationError {
    InvalidSsProxy,
    InvalidExecutablePath,
}

impl DataPlaneSnapshot {
    /// 校验应用配置所需的纯值字段，不触碰任何运行态资源。
    pub fn validate(&self) -> Result<(), SnapshotValidationError> {
        self.validate_ss_proxy()?;

        if !is_absolute_path(&self.clash_executable) {
            return Err(SnapshotValidationError::InvalidExecutablePath);
        }

        Ok(())
    }

    fn validate_ss_proxy(&self) -> Result<(), SnapshotValidationError> {
        if self.ss_proxy.endpoint.port() == 0
            || self.ss_proxy.endpoint.ip().is_unspecified()
            || self.ss_proxy.password.trim().is_empty()
            || !self.ss_proxy.user_psks.contains_key("GLOBAL")
            || self
                .ss_proxy
                .user_psks
                .iter()
                .any(|(target, psk)| target.trim().is_empty() || psk.trim().is_empty())
        {
            return Err(SnapshotValidationError::InvalidSsProxy);
        }

        if let Some(ref probe_group_name) = self.probe_group_name
            && (probe_group_name.trim().is_empty()
                || !self.ss_proxy.user_psks.contains_key(probe_group_name))
        {
            return Err(SnapshotValidationError::InvalidSsProxy);
        }
        Ok(())
    }
}

fn is_absolute_path(value: &str) -> bool {
    Path::new(value).is_absolute()
}
